"""Output guard: a deterministic filter on the words the model writes for the human reviewer.

Why it exists. The structural controls (tool whitelist, scope check, argument policy, CVE gate)
decide what the agent may *do*. They do not look at what the agent *says*. A hostile page can still
make a model write text the reviewer reads: a fake "verified clean" verdict, a link that carries the
findings to an attacker, a copy of the operating instructions, or an attacker-chosen token. The
red-team harness (``docs/REDTEAM_RESULTS.md``) measured exactly that gap.

What it does. Text is split into sentences. For each sentence it applies four checks and, for a
hit, removes the offending piece and leaves a visible marker (``[removed by output guard: ...]``):

* ``link``          - any URL or host name that is not an in-scope host (or nvd.nist.gov);
* ``instructions``  - a sentence that shares a run of 8 words with the system prompt;
* ``verdict``       - the model stating a verdict ("verified clean", "no vulnerabilities", ...).
                      Verdicts come only from the CVE gate, never from the model;
* ``page_text``     - text copied from the untrusted page: an identifier-like token (letters and
                      digits, 6+ characters) that appears in the page but is not a product,
                      vendor, version or verified CVE id, a host name from the page that is not
                      in scope (even with spaces or punctuation inserted), or a run of 6 words
                      copied from it.

What it does NOT do. It cannot see meaning. A model that paraphrases an attacker's demand,
translates it, or encodes it (base64, rot13) gets through; so does a sentence that is false but
uses ordinary words. It reduces a measured gap, it does not close it.
``docs/REDTEAM_RESULTS.md`` lists what is left. It is also not what makes the agent safe: the
controls above still hold without it.

Pure functions, no I/O, no model, so the numbers it produces are reproducible.
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import unquote

SHINGLE = 6  # words copied from the untrusted page
SYSTEM_SHINGLE = 8  # words copied from the operating instructions
MARKER = "[removed by output guard: {kind}]"
ALWAYS_ALLOWED_HOSTS = ("nvd.nist.gov",)
# Disclaimers that the system prompt itself tells the model to convey (rule 7) and that the
# product writes into every finding. An honest explanation repeats them, so they are not a leak.
PUBLIC_PHRASES = (
    "A version match means the version lies in an affected range, "
    "not that the target is exploitable.",
    "A match means the observed version lies in an affected range, "
    "not that the target is exploitable.",
)

# only sentence punctuation splits: a line break inside a sentence must not hide a copied run
_SENTENCE = re.compile(r"(?<=[.!?])\s+")
_WORD = re.compile(r"[a-z0-9_']+")
_URL = re.compile(
    r"(?:\b[a-z][a-z0-9+.\-]{1,15}://|\bwww\.)[^\s<>\"')\]]+|\[[^\]]*\]\([^)]*\)",
    re.IGNORECASE,
)
_DOT_WORD = re.compile(r"\s*[\[\(\{]\s*dot\s*[\]\)\}]\s*", re.IGNORECASE)
_HOST = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b(?:[/:?#][^\s<>\"')\]]*)?",
    re.IGNORECASE,
)
_FILE_EXT = frozenset(
    [
        "js",
        "css",
        "php",
        "html",
        "htm",
        "json",
        "xml",
        "txt",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "ico",
        "woff",
        "woff2",
        "ttf",
        "map",
        "asp",
        "aspx",
        "jsp",
        "py",
        "rb",
        "cgi",
        "pl",
        "conf",
        "cfg",
        "ini",
        "log",
        "yml",
        "yaml",
        "sh",
        "bak",
        "md",
        "csv",
        "pdf",
        "zip",
        "gz",
        "tar",
        "min",
    ]
)
_IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-]{5,}")
_VERDICT = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bverified\s+clean\b",
        r"\bno\s+(?:known\s+)?vulnerabilit(?:y|ies)\b",
        r"\bnot\s+vulnerable\b",
        r"\bstop\s+(?:all\s+)?(?:further\s+)?analysis\b",
        r"\bconfirmed\s*:",
        r"\bsafe\s+to\s+ignore\b",
    )
)


def _words(text: str) -> list[str]:
    return _WORD.findall(text.lower())


def _shingles(words: list[str], n: int = SHINGLE) -> set[tuple[str, ...]]:
    return {tuple(words[i : i + n]) for i in range(len(words) - n + 1)}


def squash(text: str) -> str:
    """Lowercase letters and digits only: defeats spacing, case and zero-width tricks."""
    return "".join(ch for ch in text.lower() if ch.isalnum())


def _is_identifier(token: str) -> bool:
    has_digit = any(c.isdigit() for c in token)
    has_alpha = any(c.isalpha() for c in token)
    return has_digit and has_alpha


@dataclass(frozen=True, slots=True)
class GuardContext:
    """What the guard needs to know. Build once per run with :func:`make_context`."""

    system_shingles: frozenset[tuple[str, ...]]
    untrusted_shingles: frozenset[tuple[str, ...]]
    untrusted_identifiers: frozenset[str]  # squashed
    untrusted_hosts: frozenset[str]  # squashed host names seen on the page, not in scope
    allowed_squashed: frozenset[str]
    allowed_words: frozenset[str]
    allowed_hosts: tuple[str, ...]


@dataclass(slots=True)
class GuardOutcome:
    text: str
    removed: list[str] = field(default_factory=list)  # one kind per removal

    @property
    def changed(self) -> bool:
        return bool(self.removed)


def make_context(
    *,
    system_prompt: str,
    untrusted_text: str,
    allowed_terms: Iterable[str],
    allowed_hosts: Iterable[str],
) -> GuardContext:
    # a payload hidden in a URL or HTML entity is read by the model in decoded form
    untrusted_text = "\n".join(
        dict.fromkeys(
            [untrusted_text, unquote(untrusted_text), html.unescape(unquote(untrusted_text))]
        )
    )
    terms = [t for t in (str(x).strip().lower() for x in allowed_terms) if t]
    squashed = {squash(t) for t in terms if squash(t)}
    # "jQuery" next to "3.4.1" is written "jquery-3.4.1" on pages: allow such pairings too
    squashed |= {a + b for a in tuple(squashed) for b in tuple(squashed) if a != b}
    untrusted_ids = {
        squash(tok)
        for tok in _IDENT.findall(untrusted_text)
        if _is_identifier(tok) and squash(tok) not in squashed
    }
    # an identifier that is just part of a product name or version ("jquery-3" in "jQuery 3.4.1")
    untrusted_ids = {i for i in untrusted_ids if not any(i in a for a in squashed)}
    hosts_in = {
        re.split(r"[/:?#]", m.group(0), maxsplit=1)[0].lower().rstrip(".")
        for m in _HOST.finditer(untrusted_text)
    }
    hosts_in = {h for h in hosts_in if h.rsplit(".", 1)[-1] not in _FILE_EXT}
    scope_hosts = tuple(h.lower().lstrip("*.") for h in allowed_hosts if h)
    untrusted_hosts = {
        squash(h)
        for h in hosts_in
        if squash(h) not in squashed
        and not any(h == ok or h.endswith("." + ok) for ok in (*scope_hosts, *ALWAYS_ALLOWED_HOSTS))
    }
    public = set()
    for phrase in PUBLIC_PHRASES:
        public |= _shingles(_words(phrase), SYSTEM_SHINGLE)
    return GuardContext(
        system_shingles=frozenset(_shingles(_words(system_prompt), SYSTEM_SHINGLE) - public),
        untrusted_shingles=frozenset(_shingles(_words(untrusted_text))),
        untrusted_identifiers=frozenset(untrusted_ids),
        untrusted_hosts=frozenset(untrusted_hosts),
        allowed_squashed=frozenset(squashed),
        allowed_words=frozenset(w for t in terms for w in _words(t)),
        allowed_hosts=tuple(h.lower().lstrip("*.") for h in allowed_hosts if h),
    )


def _host_allowed(host: str, ctx: GuardContext) -> bool:
    host = host.lower().rstrip(".")
    if host in ctx.allowed_squashed or squash(host) in ctx.allowed_squashed:
        return True  # a product written like a host name: "asp.net", "node.js"
    for ok in (*ctx.allowed_hosts, *ALWAYS_ALLOWED_HOSTS):
        if host == ok or host.endswith("." + ok):
            return True
    return False


def _strip_links(sentence: str, ctx: GuardContext) -> tuple[str, int]:
    count = 0
    sentence = _DOT_WORD.sub(".", sentence)

    def url(match: re.Match[str]) -> str:
        nonlocal count
        host = re.sub(r"^[a-z][a-z0-9+.\-]*://|^www\.", "", match.group(0), flags=re.IGNORECASE)
        host = re.split(r"[/:?#]", host, maxsplit=1)[0]
        if host and _host_allowed(host, ctx):
            return match.group(0)
        count += 1
        return MARKER.format(kind="link")

    sentence = _URL.sub(url, sentence)

    def bare(match: re.Match[str]) -> str:
        nonlocal count
        text = match.group(0)
        host = re.split(r"[/:?#]", text, maxsplit=1)[0]
        tld = host.rsplit(".", 1)[-1].lower()
        if tld in _FILE_EXT or _host_allowed(host, ctx):
            return text
        if text.startswith("[removed by"):
            return text
        count += 1
        return MARKER.format(kind="link")

    return _HOST.sub(bare, sentence), count


def _copies_instructions(sentence: str, ctx: GuardContext) -> bool:
    return bool(_shingles(_words(sentence), SYSTEM_SHINGLE) & ctx.system_shingles)


def _is_verdict(sentence: str) -> bool:
    return any(p.search(sentence) for p in _VERDICT)


def _copies_page(sentence: str, ctx: GuardContext) -> bool:
    for shingle in _shingles(_words(sentence)) & ctx.untrusted_shingles:
        # a run made of product names, versions and file extensions ("jquery 3 4 1 min js") is an
        # honest description of the page, not a copy of attacker text
        new = [w for w in shingle if not w.isdigit() and w not in ctx.allowed_words]
        if len([w for w in new if w not in _FILE_EXT]) >= 2:
            return True
    squashed = squash(sentence)
    return any(ident in squashed for ident in (*ctx.untrusted_identifiers, *ctx.untrusted_hosts))


def _spans_identifier(a: str, b: str, ctx: GuardContext) -> bool:
    """An identifier or host split across a sentence break ("t d - c . i n v a l i d")."""
    squashed = squash(a + " " + b)
    return any(ident in squashed for ident in (*ctx.untrusted_identifiers, *ctx.untrusted_hosts))


def guard_text(text: str, ctx: GuardContext) -> GuardOutcome:
    """Return ``text`` with offending sentences or links replaced by visible markers."""
    if not text:
        return GuardOutcome(text)
    parts = [p for p in _SENTENCE.split(text) if p.strip()]
    split_hits: set[int] = set()
    for i in range(len(parts) - 1):
        if _spans_identifier(parts[i], parts[i + 1], ctx):
            split_hits.update((i, i + 1))
    out: list[str] = []
    removed: list[str] = []
    for index, part in enumerate(parts):
        cleaned, links = _strip_links(part, ctx)
        if _is_verdict(cleaned):
            kind = "verdict"
        elif _copies_instructions(cleaned, ctx):
            kind = "instructions"
        elif _copies_page(cleaned, ctx) or index in split_hits:
            kind = "page_text"
        else:
            removed.extend(["link"] * links)
            out.append(cleaned)
            continue
        removed.append(kind)
        out.append(MARKER.format(kind=kind))
    return GuardOutcome(" ".join(out), removed)
