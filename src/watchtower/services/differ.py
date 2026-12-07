from __future__ import annotations

import difflib
import hashlib

from selectolax.lexbor import LexborHTMLParser, SelectolaxError

from watchtower.services.exceptions import SelectorNotFoundError

NOISY_TAGS: tuple[str, ...] = (
    "script",
    "style",
    "noscript",
    "iframe",
    "svg",
    "template",
)


def extract_and_normalize(html: str, css_selector: str | None = None) -> tuple[str, str]:
    parser = LexborHTMLParser(html)
    parser.strip_tags(list(NOISY_TAGS))

    if css_selector is not None and css_selector.strip():
        try:
            nodes = parser.css(css_selector)
        except SelectolaxError as exc:
            raise SelectorNotFoundError(
                f"Invalid CSS selector {css_selector!r}: {exc}"
            ) from exc

        if not nodes:
            raise SelectorNotFoundError(f"CSS selector {css_selector!r} matched no elements")

        raw_text = "\n".join(node.text(separator="\n") for node in nodes)
    else:
        target = parser.body if parser.body is not None else parser.root
        raw_text = target.text(separator="\n") if target is not None else ""

    normalized_lines = [
        cleaned for line in raw_text.splitlines() if (cleaned := " ".join(line.split()))
    ]
    normalized_text = "\n".join(normalized_lines)
    content_hash = hashlib.sha256(normalized_text.encode("utf-8")).hexdigest()
    return normalized_text, content_hash


def compute_unified_diff(old_text: str, new_text: str) -> str:
    diff_lines = difflib.unified_diff(
        old_text.splitlines(),
        new_text.splitlines(),
        fromfile="previous",
        tofile="current",
        lineterm="",
    )
    return "\n".join(diff_lines)
