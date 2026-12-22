"""Version parsing and ordering for the CPE matcher. Pure functions; nothing here raises.

ORDERING RULES (docs/SPEC.md section 5.2 mirrors this docstring)
================================================================
A version is ``<release>[<qualifier>]``.

1. ``release`` is dot-separated integers (``2.4.49``, ``7.4.3``). Compared numerically segment by
   segment, so ``2.4.9 < 2.4.49``. Trailing zero segments are insignificant: ``2.4 == 2.4.0``.
   A leading ``v`` is ignored. Anything after ``+`` (semver build metadata) is ignored.
2. A qualifier is what follows the release. It is split into words and numbers (``-rc1``,
   ``.RC.1``, ``_M1``, ``-beta.2``). Words are looked up in a fixed table and get a rank:

       0  dev, snapshot, nightly
       1  alpha                (``a`` only when followed by digits, e.g. ``1.0a2``)
       2  beta                 (``b`` only when followed by digits)
       3  milestone, m, pre, preview, ea
       4  rc, cr, candidate
       5  final, ga, release, stable      <- same as having no qualifier at all
       6  sp, patch, p, update, u, rev, post

   A number directly after a word belongs to it (``rc1`` -> rank 4, number 1).
   Rank < 5 is a PRE-release: ``2.17.0-rc1 < 2.17.0`` and ``10.0.0-M1 < 10.0.0``.
   Within the pre-release ranks: ``alpha < beta < milestone < rc``.
   Rank 6 is a POST-release: ``1.0-sp1 > 1.0``.
3. A single letter glued straight onto the release (``1.0.1f``, the OpenSSL style) is a
   POST-release patch letter ordered alphabetically: ``1.0.1 < 1.0.1a < 1.0.1f < 1.0.2``.
   OpenSSL's letters continue ``z < za < zb < ... < zz``, so ``0.9.8z < 0.9.8za < 0.9.8zh``.
   (So ``1.0b`` is "patch b", while ``1.0b1`` is "beta 1".)
4. A bare number after the release (``2.17.0-1``) is a post-release revision.
5. Anything else - unknown words (``2.4.x``, ``latest``), wildcards, empty strings, over-long
   input - is UNPARSEABLE: ``parse_version`` returns ``None`` and ``compare_versions`` returns
   ``None``. The matcher treats unparseable as "does not match" (``uncomparable``), never as a hit.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_VERSION_LENGTH = 100
MAX_RELEASE_SEGMENTS = 10
_FINAL_RANK = 5
_POST_RANK = 6

_QUALIFIER_RANKS: dict[str, int] = {
    "dev": 0,
    "snapshot": 0,
    "nightly": 0,
    "alpha": 1,
    "beta": 2,
    "milestone": 3,
    "m": 3,
    "pre": 3,
    "preview": 3,
    "ea": 3,
    "rc": 4,
    "cr": 4,
    "candidate": 4,
    "final": _FINAL_RANK,
    "ga": _FINAL_RANK,
    "release": _FINAL_RANK,
    "stable": _FINAL_RANK,
    "sp": _POST_RANK,
    "patch": _POST_RANK,
    "p": _POST_RANK,
    "update": _POST_RANK,
    "u": _POST_RANK,
    "rev": _POST_RANK,
    "post": _POST_RANK,
}
# Short forms that are only qualifiers when a number follows (otherwise a glued letter is a patch).
_SHORT_WITH_NUMBER: dict[str, int] = {"a": 1, "b": 2}

# Strings that mean "we do not know the version" rather than "a weird version".
UNKNOWN_VERSION_TOKENS = frozenset(
    {"", "unknown", "n/a", "na", "none", "null", "nil", "?", "*", "-", "undefined", "not_found"}
)

_RELEASE = re.compile(r"^(\d+(?:\.\d+)*)(.*)$", re.DOTALL | re.ASCII)
_PIECE = re.compile(r"[a-z]+|\d+", re.ASCII)
_SEPARATORS = "-_.~:"
_PATCH_LETTERS = re.compile(r"^(z*)([a-z])$")

_QualifierItem = tuple[int, int, int]


@dataclass(frozen=True, slots=True)
class ParsedVersion:
    raw: str
    release: tuple[int, ...]  # trailing zeros stripped
    qualifier: tuple[_QualifierItem, ...]

    @property
    def sort_key(self) -> tuple[tuple[int, ...], tuple[_QualifierItem, ...]]:
        return (self.release, self.qualifier)

    @property
    def is_prerelease(self) -> bool:
        return bool(self.qualifier) and self.qualifier[0][0] < _FINAL_RANK


def is_unknown_version(value: object) -> bool:
    """True for ``None``, non-strings and placeholders such as ``""``, ``"unknown"``, ``"*"``."""
    if not isinstance(value, str):
        return True
    return value.strip().lower() in UNKNOWN_VERSION_TOKENS


def _parse_qualifier(rest: str) -> tuple[_QualifierItem, ...] | None:
    if rest == "":
        return ((_FINAL_RANK, 0, 0),)
    if rest[-1] in _SEPARATORS or re.search("[" + re.escape(_SEPARATORS) + "]{2,}", rest):
        return None  # dangling or doubled separator: "1.0-", "1..2"
    glued = rest[0] not in _SEPARATORS
    body = rest.strip(_SEPARATORS)
    if body == "":
        return None
    if re.sub(r"[a-z0-9" + re.escape(_SEPARATORS) + "]", "", body):
        return None  # a character we do not understand
    pieces = _PIECE.findall(body)

    # OpenSSL style: patch letters stuck to the release and nothing else (f, z, za, zh ...).
    if glued and len(pieces) == 1:
        letters = _PATCH_LETTERS.match(pieces[0])
        if letters:
            value = 26 * len(letters.group(1)) + ord(letters.group(2)) - ord("a") + 1
            return ((_POST_RANK, 0, value),)

    items: list[_QualifierItem] = []
    i = 0
    while i < len(pieces):
        piece = pieces[i]
        if piece.isdigit():  # bare number: post-release revision
            items.append((_POST_RANK, int(piece), 0))
            i += 1
            continue
        has_number = i + 1 < len(pieces) and pieces[i + 1].isdigit()
        if piece in _QUALIFIER_RANKS:
            rank = _QUALIFIER_RANKS[piece]
        elif piece in _SHORT_WITH_NUMBER and has_number:
            rank = _SHORT_WITH_NUMBER[piece]
        else:
            return None
        number = int(pieces[i + 1]) if has_number else 0
        items.append((rank, number, 0))
        i += 2 if has_number else 1
    return tuple(items)


def parse_version(text: object) -> ParsedVersion | None:
    """Parse a version string, or ``None`` if it cannot be ordered. Never raises."""
    if not isinstance(text, str):
        return None
    cleaned = text.strip().lower()
    if not cleaned or len(cleaned) > MAX_VERSION_LENGTH:
        return None
    cleaned = cleaned.split("+", 1)[0]
    if cleaned.startswith("v"):
        cleaned = cleaned[1:]
    found = _RELEASE.match(cleaned)
    if found is None:
        return None
    segments = found.group(1).split(".")
    if len(segments) > MAX_RELEASE_SEGMENTS or any(len(s) > 18 for s in segments):
        return None
    qualifier = _parse_qualifier(found.group(2))
    if qualifier is None:
        return None
    release = [int(s) for s in segments]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    return ParsedVersion(text.strip(), tuple(release), qualifier)


def compare_versions(a: object, b: object) -> int | None:
    """-1, 0 or 1 like ``cmp``; ``None`` if either side cannot be parsed. Never raises."""
    left, right = parse_version(a), parse_version(b)
    if left is None or right is None:
        return None
    if left.sort_key == right.sort_key:
        return 0
    return -1 if left.sort_key < right.sort_key else 1
