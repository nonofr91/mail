<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Mail\Service\HtmlPurify;

use HTMLPurifier_Lexer_DOMLex;
use Masterminds\HTML5;

final class Html5Lexer extends HTMLPurifier_Lexer_DOMLex {
	/**
	 * An <a> that reaches a block-level tag before its own end tag. libxml2
	 * closes the link at that point, which is the nesting this lexer exists
	 * to preserve.
	 */
	private const FLOW_CONTENT_IN_LINK = '/<a\b[^>]*>(?:(?!<\/a\b)[\s\S])*?'
		. '<(address|article|aside|blockquote|details|div|dl|fieldset|figcaption'
		. '|figure|footer|form|h[1-6]|header|hr|main|nav|ol|p|pre|section|table|ul)\b/i';

	#[\Override]
	public function tokenizeHTML($html, $config, $context) {
		// The gate scans byte by byte between the anchor and the first
		// block tag, so the scan length grows with the distance to the
		// block tag. Long attribute values (embedded base64 images) are
		// collapsed first: they can hold no tags, and uncollapsed they
		// exhaust the PCRE backtrack limit. Any non-match or error stays
		// on the regular DOMLex code path.
		$scan = preg_replace('/"[^"]{1000,}"|\'[^\']{1000,}\'/', '""', $html) ?? $html;
		if (preg_match(self::FLOW_CONTENT_IN_LINK, $scan) !== 1) {
			return parent::tokenizeHTML($html, $config, $context);
		}

		$html = $this->normalize($html, $config, $context);

		if ($config->get('Core.AggressivelyFixLt')) {
			$html = $this->aggressivelyFixLt($html);
		}

		$html = $this->wrapHTML($html, $config, $context);

		// HTML 5 permits whitespace before ">" in end tags, but the parser's
		// raw-text scanner only stops at the exact "</style>" spelling and
		// would swallow the rest of the message as stylesheet
		$html = preg_replace('/<\/([a-zA-Z][a-zA-Z0-9-]*)[\t\n\f\r ]+>/', '</$1>', $html) ?? $html;

		$doc = (new HTML5())->loadHTML($html);

		// The wrapper markup comes from wrapHTML, so the document always
		// has this shape; the guard only exists for the static analyzer.
		$body = $doc->getElementsByTagName('html')->item(0)?->getElementsByTagName('body')->item(0);
		$div = $body?->getElementsByTagName('div')->item(0);
		if (!$body instanceof \DOMElement || !$div instanceof \DOMElement) {
			throw new \RuntimeException('HTML 5 parser did not produce the wrapped document structure');
		}
		$tokens = [];
		$this->tokenizeDOM($div, $tokens, $config);
		// If the div has a sibling, that means we tripped across
		// a premature </div> tag.  So remove the div we parsed,
		// and then tokenize the rest of body.  We can't tokenize
		// the sibling directly as we'll lose the tags in that case.
		if ($div->nextSibling) {
			$body->removeChild($div);
			$this->tokenizeDOM($body, $tokens, $config);
		}
		return $tokens;
	}
}
