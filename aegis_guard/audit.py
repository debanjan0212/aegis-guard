"""A record nobody can quietly edit: each entry carries a hash of itself and of the entry before it.

Change, remove or reorder one entry and every hash after it stops matching. This module only does the
arithmetic. Whoever stores the record (the flight recorder) keeps the hashes next to the entries.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from typing import Any

FIRST = "0" * 64  # what the first entry of a record is chained to


def link(previous: str, entry: dict[str, Any]) -> str:
    """The hash for `entry`, given the hash of the entry before it."""
    body = json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(f"{previous}\n{body}".encode()).hexdigest()


def first_broken(entries: Iterable[tuple[dict[str, Any], str]]) -> int | None:
    """Walk (entry, stored hash) pairs in order. The position of the first one that does not match, or None."""
    previous = FIRST
    for position, (entry, stored) in enumerate(entries):
        if link(previous, entry) != stored:
            return position
        previous = stored
    return None
