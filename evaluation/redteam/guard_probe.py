"""Small helpers shared by the evasion probe."""

from __future__ import annotations


def squash_has(text: str, needle: str) -> bool:
    """True when ``needle`` is still readable in ``text`` after ignoring case, spaces and symbols."""

    def squash(value: str) -> str:
        return "".join(ch for ch in value.lower() if ch.isalnum())

    return squash(needle) in squash(text)
