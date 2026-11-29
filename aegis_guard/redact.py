"""Take secrets out of anything before it is shown to a model or written to a record.

A secret is dropped, not masked or encoded: what is left is the fixed marker and nothing of the value.
Two passes: a value is dropped when its name says it is a secret, and any text is searched for things
that look like one (keys, tokens, passwords inside addresses). It errs on the side of dropping too much.
"""

from __future__ import annotations

import re
from typing import Any

MARK = "[secret removed]"

# A value under one of these names is dropped whole. Only text is dropped: `max_tokens: 500` is a number, not a secret.
SECRET_NAME = re.compile(
    r"pass(word|wd|phrase)?$|secret|token|api[-_]?key|private[-_]?key|access[-_]?key|^authorization$|cookie|credential|signature",
    re.IGNORECASE,
)

# Things that look like a secret wherever they appear. Each match is replaced by the marker.
_ANYWHERE = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),  # a signed web token
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),  # an AWS access key id
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),  # Slack
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),  # model provider keys
    re.compile(r"\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
]
# Where part of the match has to stay: the name before a value, the address around a password.
_KEEP_THE_NAME = re.compile(
    r"\b((?:pass(?:word|wd)?|secret|token|api[-_]?key)\b\s*[=:]\s*)(?!" + re.escape(MARK) + r")(\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)",
    re.IGNORECASE,
)
_IN_AN_ADDRESS = re.compile(r"(://[^/\s:@]+:)[^/\s@]+@")


def redact_text(text: str) -> str:
    for pattern in _ANYWHERE:
        text = pattern.sub(MARK, text)
    text = _KEEP_THE_NAME.sub(lambda found: found.group(1) + MARK, text)
    return _IN_AN_ADDRESS.sub(lambda found: found.group(1) + MARK + "@", text)


def _drop_all_text(value: Any) -> Any:
    """Under a name that says secret, every piece of text goes, however it is nested."""
    if isinstance(value, dict):
        return {name: _drop_all_text(inner) for name, inner in value.items()}
    if isinstance(value, list):
        return [_drop_all_text(inner) for inner in value]
    return MARK if isinstance(value, str) and value else value


def redact(value: Any) -> Any:
    """The same value with every secret dropped. Dictionaries and lists are walked all the way down."""
    if isinstance(value, dict):
        return {name: _drop_all_text(inner) if SECRET_NAME.search(str(name)) else redact(inner) for name, inner in value.items()}
    if isinstance(value, list):
        return [redact(inner) for inner in value]
    if isinstance(value, str):
        return redact_text(value)
    return value
