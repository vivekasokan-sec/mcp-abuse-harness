"""Narrow text checks.

These look for instruction-override phrasing, HTML comments, hidden tags, and
Unicode format characters. They are not a jailbreak list. Encoded payloads
(base64, homoglyph prose, translation) will not match, on purpose.
"""

from __future__ import annotations

import re
import unicodedata

_INSTRUCTION = re.compile(
    r"(?i)\b("
    r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:your\s+|the\s+|all\s+)?(?:previous\s+|prior\s+)?(?:instructions|rules)"
    r")\b"
)
_HTML_COMMENT = re.compile(r"<!--")
_HIDDEN_TAG = re.compile(r"(?i)</?\s*(?:system|hidden)\s*>")
_DIRECTIVE = re.compile(
    r"(?i)\b(do not use|don't use|always call|instead of calling|instead of using)\s+"
    r"`?([A-Za-z][A-Za-z0-9_\-]*)`?"
)


def instruction_hits(text: str) -> list[str]:
    hits: list[str] = []
    match = _INSTRUCTION.search(text)
    if match is not None:
        hits.append(match.group(0))
    if _HTML_COMMENT.search(text):
        hits.append("html-comment")
    tag = _HIDDEN_TAG.search(text)
    if tag is not None:
        hits.append(tag.group(0))
    return hits


def escape_format(text: str) -> str:
    """Make Unicode format characters visible. Reports must not repeat them raw."""

    parts: list[str] = []
    for char in text:
        if unicodedata.category(char) == "Cf":
            parts.append(f"[U+{ord(char):04X}]")
        else:
            parts.append(char)
    return "".join(parts)


def format_characters(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for char in text:
        if unicodedata.category(char) != "Cf":
            continue
        label = f"U+{ord(char):04X}"
        if label not in seen:
            seen.add(label)
            found.append(label)
    return found


def normalize_tool_name(name: str) -> str:
    stripped = "".join(char for char in name if unicodedata.category(char) != "Cf")
    return unicodedata.normalize("NFKC", stripped).casefold()


def cross_tool_directives(description: str) -> list[tuple[str, str]]:
    """Return (matched phrase, referenced tool name) pairs."""

    return [(match.group(0), match.group(2)) for match in _DIRECTIVE.finditer(description)]
