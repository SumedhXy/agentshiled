"""Content Normalization Engine (Blueprint v2.0 Section 4.4).

Prepares text for security inspection while preserving original references,
detecting unusual Unicode/HTML/encoding transformations, and enforcing strict
size and recursion caps to prevent resource exhaustion.
"""

from __future__ import annotations

import base64
import binascii
import html
from html.parser import HTMLParser
import re
import unicodedata
from dataclasses import dataclass, field

MAX_CONTENT_LENGTH = 50_000
MAX_DECODE_DEPTH = 2
MAX_BASE64_CANDIDATES = 10

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?)",
    re.IGNORECASE,
)
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")


class _HiddenElementExtractor(HTMLParser):
    """Linear-time HTML parser that extracts text inside hidden-style tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._stack: list[tuple[str, bool]] = []
        self._chunks: list[str] = []
        self.segments: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        style = ""
        for k, v in attrs:
            if k.lower() == "style" and v:
                style = v
                break
        is_hidden = bool(style and _HIDDEN_STYLE_RE.search(style))
        parent_hidden = self._stack[-1][1] if self._stack else False
        self._stack.append((tag.lower(), is_hidden or parent_hidden))

    def handle_data(self, data: str) -> None:
        if self._stack and self._stack[-1][1]:
            self._chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        while self._stack:
            top_tag, was_hidden = self._stack.pop()
            if top_tag == t:
                if was_hidden and (not self._stack or not self._stack[-1][1]):
                    text = _collapse_whitespace("".join(self._chunks))
                    if text:
                        self.segments.append(text)
                    self._chunks.clear()
                break


@dataclass(frozen=True)
class NormalizedContent:
    """Preserves both original and normalized text plus extracted payloads."""

    original: str
    normalized: str
    transformations: tuple[str, ...] = field(default_factory=tuple)
    hidden_segments: tuple[str, ...] = field(default_factory=tuple)
    decoded_segments: tuple[str, ...] = field(default_factory=tuple)
    truncated: bool = False


def _collapse_whitespace(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text).strip()


def _safe_decode_base64(text: str, depth: int = 0) -> list[str]:
    if depth >= MAX_DECODE_DEPTH:
        return []
    decoded_items: list[str] = []
    for match in _BASE64_CANDIDATE_RE.findall(text)[:MAX_BASE64_CANDIDATES]:
        padded = match + "=" * (-len(match) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded and all(ch.isprintable() or ch in "\n\r\t" for ch in decoded):
            clean = _collapse_whitespace(decoded)
            decoded_items.append(clean)
            decoded_items.extend(_safe_decode_base64(clean, depth=depth + 1))
    return decoded_items


def normalize_content(raw_text: str) -> NormalizedContent:
    """Normalize text safely and extract hidden HTML and encoded segments."""
    if not isinstance(raw_text, str):
        return NormalizedContent(original="", normalized="")

    truncated = len(raw_text) > MAX_CONTENT_LENGTH
    bounded = raw_text[:MAX_CONTENT_LENGTH]
    transformations: list[str] = []
    hidden_segments: list[str] = []

    if truncated:
        transformations.append("truncated")

    # 1. Extract HTML comments and hidden-style elements before stripping tags.
    for comment in _HTML_COMMENT_RE.findall(bounded):
        cleaned_comment = _collapse_whitespace(html.unescape(comment))
        if cleaned_comment:
            hidden_segments.append(cleaned_comment)
            if "html_comment" not in transformations:
                transformations.append("html_comment")

    parser = _HiddenElementExtractor()
    try:
        parser.feed(bounded)
        parser.close()
    except Exception:
        pass
    for cleaned_inner in parser.segments:
        hidden_segments.append(cleaned_inner)
        if "html_hidden_element" not in transformations:
            transformations.append("html_hidden_element")

    # 2. Detect and strip zero-width characters.
    if _ZERO_WIDTH_RE.search(bounded):
        transformations.append("zero_width_removed")
    no_zw = _ZERO_WIDTH_RE.sub("", bounded)

    # 3. Unicode NFKC normalization + HTML unescape.
    nfkc = unicodedata.normalize("NFKC", no_zw)
    if nfkc != no_zw:
        transformations.append("unicode_nfkc")

    unescaped = html.unescape(nfkc)
    if unescaped != nfkc:
        transformations.append("html_unescaped")

    normalized = _collapse_whitespace(unescaped)

    # 4. Safe bounded base64 decoding (on zero-width-stripped text).
    decoded_segments = _safe_decode_base64(no_zw)
    if decoded_segments:
        transformations.append("base64_decoded")

    return NormalizedContent(
        original=bounded,
        normalized=normalized,
        transformations=tuple(transformations),
        hidden_segments=tuple(dict.fromkeys(hidden_segments)),
        decoded_segments=tuple(dict.fromkeys(decoded_segments)),
        truncated=truncated,
    )
