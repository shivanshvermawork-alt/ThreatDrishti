"""SQLite FTS5 index over CVE descriptions - EXPLANATION CONTEXT ONLY.

*** Retrieval here NEVER affects a verdict. ***
Whether a CVE applies to an observed product and version is decided exclusively by the rule-based
CPE matcher (``cpe_matcher.match_cve``). This index only lets later phases fetch description text
and related CVEs to *explain* a finding that the matcher has already produced. Nothing in this
module is imported by the matcher, the gate or the confidence calculator, and
``tests/test_explain_index.py`` checks that this stays true.

If the SQLite build has no FTS5 the index is silently unavailable (``ensure_index`` returns
False) and everything else keeps working.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable

from sqlalchemy import Engine, text
from sqlalchemy.exc import OperationalError

logger = logging.getLogger("threatdrishti.explain")

_TABLE = "cve_fts"
_TOKEN = re.compile(r"[A-Za-z0-9_.+-]{2,40}")
MAX_QUERY_TOKENS = 12


def _table_exists(conn: object) -> bool:
    row = conn.execute(  # type: ignore[attr-defined]
        text("SELECT 1 FROM sqlite_master WHERE type='table' AND name=:n"), {"n": _TABLE}
    ).first()
    return row is not None


def ensure_index(engine: Engine) -> bool:
    """Create the FTS5 table if needed (filling it from ``cve`` when it is new). Idempotent."""
    try:
        with engine.begin() as conn:
            if _table_exists(conn):
                return True
            conn.execute(
                text(
                    f"CREATE VIRTUAL TABLE {_TABLE} USING fts5("  # noqa: S608 - constant name
                    "cve_id UNINDEXED, description, tokenize='porter unicode61')"
                )
            )
            has_cve = conn.execute(
                text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cve'")
            ).first()
            if has_cve:
                conn.execute(
                    text(
                        f"INSERT INTO {_TABLE}(cve_id, description) "  # noqa: S608
                        "SELECT id, description FROM cve"
                    )
                )
        return True
    except OperationalError as exc:
        logger.warning("FTS5 explanation index unavailable: %s", exc.__class__.__name__)
        return False


def index_descriptions(conn: object, rows: Iterable[tuple[str, str]]) -> None:
    """Replace the index rows for these (cve_id, description) pairs. No-op without the table."""
    pairs = list(rows)
    if not pairs or not _table_exists(conn):
        return
    ids = [{"i": cve_id} for cve_id, _ in pairs]
    conn.execute(text(f"DELETE FROM {_TABLE} WHERE cve_id = :i"), ids)  # type: ignore[attr-defined]  # noqa: S608
    conn.execute(  # type: ignore[attr-defined]
        text(f"INSERT INTO {_TABLE}(cve_id, description) VALUES (:i, :d)"),  # noqa: S608
        [{"i": cve_id, "d": description} for cve_id, description in pairs],
    )


def _fts_query(query: str) -> str | None:
    """Turn free text into a safe FTS5 query: quoted tokens OR-ed, no operators from the user."""
    tokens = _TOKEN.findall(query or "")[:MAX_QUERY_TOKENS]
    if not tokens:
        return None
    return " OR ".join('"' + token.replace('"', "") + '"' for token in tokens)


def search_descriptions(engine: Engine, query: str, limit: int = 5) -> list[tuple[str, str]]:
    """Best-matching (cve_id, description) pairs for explanation context. Read-only.

    The result must never be used to decide that a CVE applies to anything.
    """
    fts = _fts_query(query)
    if fts is None:
        return []
    try:
        with engine.connect() as conn:
            if not _table_exists(conn):
                return []
            rows = conn.execute(
                text(
                    f"SELECT cve_id, description FROM {_TABLE} "  # noqa: S608
                    f"WHERE {_TABLE} MATCH :q ORDER BY rank LIMIT :n"
                ),
                {"q": fts, "n": max(1, min(limit, 50))},
            ).fetchall()
    except OperationalError:
        return []
    return [(row[0], row[1]) for row in rows]
