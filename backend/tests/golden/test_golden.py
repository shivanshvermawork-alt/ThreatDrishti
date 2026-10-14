"""Golden tests against the REAL NVD snapshot.

Two kinds of checks, deliberately separated:

* HARD checks (rules and invariants that must hold for any correct NVD data): every returned CVE
  exists, was produced by a vulnerable rule of exactly the queried product, unknown versions match
  nothing, rule boundaries behave, and an independent integer-tuple oracle agrees with the matcher.
* CANDIDATE checks (expected_cves.json, "TO BE VERIFIED against NVD"): specific CVE IDs. A mismatch
  is reported as an xfail that lists the differences; it never fails the suite.

If the snapshot is missing every test here SKIPS with the command to create it.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.grounding.cpe_matcher import CpeRule, evaluate_rule, parse_cpe23
from app.grounding.nvd_lookup import lookup_cves
from app.models import CpeMatch, Cve
from tests.golden.conftest import load_expected, require_product

CASES = load_expected()["cases"]
NEVER_FOR = load_expected()["never_for"]

PRODUCT_VERSIONS: list[tuple[str, str, str]] = [
    (vendor, product, version)
    for vendor, product, versions in [
        ("apache", "http_server", ["2.4.7", "2.4.49", "2.4.51", "2.4.58"]),
        ("apache", "log4j", ["1.2.17", "2.14.1", "2.17.1"]),
        ("apache", "tomcat", ["9.0.30", "9.0.60", "10.0.0"]),
        ("php", "php", ["5.6.0", "7.4.3", "8.0.0"]),
        ("jquery", "jquery", ["1.12.4", "3.4.1", "3.7.1"]),
        ("f5", "nginx", ["1.20.0", "1.25.0"]),
        ("getbootstrap", "bootstrap", ["3.3.7", "4.6.0"]),
        ("openssl", "openssl", ["1.0.1f", "1.1.1k"]),
    ]
    for version in versions
]
IDS = [f"{v}:{p}@{ver}" for v, p, ver in PRODUCT_VERSIONS]

_NUMERIC = re.compile(r"^\d+(\.\d+)*$")


def ids_for(engine: Engine, vendor: str, product: str, version: str) -> set[str]:
    return {h.cve.id for h in lookup_cves(engine, vendor, product, version).hits}


# ----------------------------------------------------------------------------- HARD checks


@pytest.mark.parametrize(("vendor", "product", "version"), PRODUCT_VERSIONS, ids=IDS)
class TestHardRules:
    def test_every_returned_cve_exists_in_the_cve_table(
        self, golden_engine: Engine, vendor: str, product: str, version: str
    ) -> None:
        require_product(golden_engine, vendor, product)
        returned = ids_for(golden_engine, vendor, product, version)
        with Session(golden_engine) as session:
            known = set(session.execute(select(Cve.id)).scalars())
        assert returned <= known

    def test_every_hit_was_fired_by_a_vulnerable_rule_of_exactly_that_product(
        self, golden_engine: Engine, vendor: str, product: str, version: str
    ) -> None:
        require_product(golden_engine, vendor, product)
        for hit in lookup_cves(golden_engine, vendor, product, version).hits:
            assert hit.verdict.fired, hit.cve.id
            for fired in hit.verdict.fired:
                cpe = parse_cpe23(fired.criteria)
                assert cpe is not None
                assert (cpe.vendor.lower(), cpe.product.lower()) == (vendor, product), hit.cve.id

    def test_unknown_version_matches_nothing(
        self, golden_engine: Engine, vendor: str, product: str, version: str
    ) -> None:
        require_product(golden_engine, vendor, product)
        for unknown in [None, "", "unknown", "*", "-"]:
            result = lookup_cves(golden_engine, vendor, product, unknown)
            assert result.status == "needs_version" and result.hits == ()

    def test_matcher_agrees_with_an_independent_integer_oracle(
        self, golden_engine: Engine, vendor: str, product: str, version: str
    ) -> None:
        """Differential test on 'simple' CVEs: a plain re-implementation must give the same set."""
        require_product(golden_engine, vendor, product)
        if not _NUMERIC.match(version):
            pytest.skip("oracle only handles purely numeric versions")
        simple, oracle_hits = oracle(golden_engine, vendor, product, version)
        matcher_hits = ids_for(golden_engine, vendor, product, version) & simple
        assert simple, "no simple CVEs to compare against - the test would be meaningless"
        assert matcher_hits == oracle_hits, {
            "only_matcher": sorted(matcher_hits - oracle_hits),
            "only_oracle": sorted(oracle_hits - matcher_hits),
        }


def _tuple(version: str) -> tuple[int, ...]:
    parts = [int(p) for p in version.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _rule_covers(row: CpeMatch, version: tuple[int, ...]) -> bool | None:
    """Independent range check on integer tuples. None = not purely numeric (not 'simple')."""
    cpe = parse_cpe23(row.criteria)
    if cpe is None or cpe.update != "*" or cpe.has_embedded_wildcard:
        return None
    bounds = {
        "si": row.version_start_including,
        "sx": row.version_start_excluding,
        "ei": row.version_end_including,
        "ex": row.version_end_excluding,
    }
    if cpe.version == "-":
        return False
    if cpe.version != "*":
        if not _NUMERIC.match(cpe.version):
            return None
        return _tuple(cpe.version) == version
    if any(v and not _NUMERIC.match(v) for v in bounds.values()):
        return None
    checks = [
        bounds["si"] is None or version >= _tuple(bounds["si"]),
        bounds["sx"] is None or version > _tuple(bounds["sx"]),
        bounds["ei"] is None or version <= _tuple(bounds["ei"]),
        bounds["ex"] is None or version < _tuple(bounds["ex"]),
    ]
    return all(checks)


def oracle(engine: Engine, vendor: str, product: str, version: str) -> tuple[set[str], set[str]]:
    """(ids of simple CVEs, ids among them that cover ``version``) computed without the matcher."""
    wanted = _tuple(version)
    simple: set[str] = set()
    hits: set[str] = set()
    with Session(engine) as session:
        candidates = set(
            session.execute(
                select(CpeMatch.cve_id).where(
                    CpeMatch.vendor == vendor,  # type: ignore[arg-type]
                    CpeMatch.product == product,  # type: ignore[arg-type]
                )
            ).scalars()
        )
        for cve_id in sorted(candidates):
            cve = session.get(Cve, cve_id)
            if cve is None or (cve.vuln_status or "").lower() in ("rejected", "reject"):
                continue
            rows = list(
                session.execute(select(CpeMatch).where(CpeMatch.cve_id == cve_id)).scalars()
            )
            is_simple = all(
                r.vulnerable
                and (r.vendor, r.product) == (vendor, product)
                and (r.config_operator or "OR") == "OR"
                and r.node_operator == "OR"
                and not r.node_negate
                and _rule_covers(r, wanted) is not None
                for r in rows
            )
            if not is_simple:
                continue
            simple.add(cve_id)
            if any(_rule_covers(r, wanted) for r in rows):
                hits.add(cve_id)
    return simple, hits


@pytest.mark.parametrize(("vendor", "product"), [(v, p) for v, p, _ in PRODUCT_VERSIONS[::1]][::1])
def test_range_boundaries_on_real_rules(golden_engine: Engine, vendor: str, product: str) -> None:
    """For every numeric range rule, probe just below / at / just above each bound."""
    require_product(golden_engine, vendor, product)
    checked = 0
    with Session(golden_engine) as session:
        rows = list(
            session.execute(
                select(CpeMatch).where(
                    CpeMatch.vendor == vendor,  # type: ignore[arg-type]
                    CpeMatch.product == product,  # type: ignore[arg-type]
                    CpeMatch.version == "*",  # type: ignore[arg-type]
                    CpeMatch.vulnerable == True,  # type: ignore[arg-type]  # noqa: E712
                )
            ).scalars()
        )
    seen: set[int] = set()
    for row in rows:
        values = [
            v
            for v in (
                row.version_start_including,
                row.version_start_excluding,
                row.version_end_including,
                row.version_end_excluding,
            )
            if v
        ]
        if not values or not all(_NUMERIC.match(v) for v in values):
            continue
        rule = CpeRule.from_row(row)
        assert rule is not None
        probes: set[str] = set()
        for value in values:
            parts = value.split(".")
            probes.add(value)
            last = int(parts[-1])
            probes.add(".".join([*parts[:-1], str(last + 1)]))
            if last > 0:
                probes.add(".".join([*parts[:-1], str(last - 1)]))
        if any(_rule_covers(row, _tuple(p)) is None for p in probes):
            continue  # e.g. a concrete update/edition field; the oracle does not model those
        for probe in sorted(probes):
            expected = _rule_covers(row, _tuple(probe))
            got = evaluate_rule(rule, probe).status == "match"
            assert got == expected, (row.cve_id, row.criteria, values, probe)
            checked += 1
        seen.add(row.id or 0)
    assert checked > 0 or not rows


# ----------------------------------------------------------------------------- CANDIDATE checks


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_candidate_expectations(
    golden_engine: Engine, report: list[dict[str, Any]], case: dict[str, Any]
) -> None:
    """expected_cves.json entries: TO BE VERIFIED against NVD, so mismatches xfail loudly."""
    vendor, product, version = case["vendor"], case["product"], case["version"]
    require_product(golden_engine, vendor, product)
    found = ids_for(golden_engine, vendor, product, version)
    missing = [c for c in case["must_include"] if c not in found]
    unexpected = [c for c in case["must_exclude"] if c in found]
    if case.get("expect_none") and found:
        unexpected += sorted(found)
    report.append(
        {
            "id": case["id"],
            "vendor": vendor,
            "product": product,
            "version": version,
            "total": len(found),
            "include": ", ".join(
                f"{c}={'yes' if c in found else 'NO'}" for c in case["must_include"]
            )
            or "-",
            "report_only": ", ".join(
                f"{c}={'yes' if c in found else 'no'}" for c in case["report_only"]
            )
            or "-",
            "exclude": ", ".join(
                f"{c}={'ABSENT' if c not in found else 'PRESENT'}" for c in case["must_exclude"]
            )
            or ("none returned" if case.get("expect_none") and not found else "-"),
        }
    )
    if missing or unexpected:
        pytest.xfail(
            f"CANDIDATE MISMATCH for {case['id']} (expected_cves.json is TO BE VERIFIED against "
            f"NVD): expected but not returned: {missing}; returned but expected absent: "
            f"{unexpected}. Check these IDs on nvd.nist.gov before trusting either side."
        )


@pytest.mark.parametrize("entry", NEVER_FOR, ids=[e["label"] for e in NEVER_FOR])
def test_log4shell_never_appears_for_httpd_or_php(
    golden_engine: Engine, entry: dict[str, Any]
) -> None:
    for vendor, product in entry["products"]:
        require_product(golden_engine, vendor, product)
        for version in entry["versions"]:
            assert entry["cve"] not in ids_for(golden_engine, vendor, product, version), (
                vendor,
                product,
                version,
            )


def test_cves_of_one_product_never_leak_into_another(golden_engine: Engine) -> None:
    """Every CVE that only has log4j rules must be absent from httpd and php results."""
    for vendor, product in [("apache", "log4j"), ("apache", "http_server"), ("php", "php")]:
        require_product(golden_engine, vendor, product)
    with Session(golden_engine) as session:
        rows = session.execute(select(CpeMatch.cve_id, CpeMatch.vendor, CpeMatch.product)).all()
    products_of: dict[str, set[tuple[str, str]]] = {}
    for cve_id, vendor, product in rows:
        products_of.setdefault(cve_id, set()).add((vendor, product))
    log4j_only = {c for c, ps in products_of.items() if ps == {("apache", "log4j")}}
    assert log4j_only, "expected log4j-only CVEs in the snapshot"
    for vendor, product, version in [
        ("apache", "http_server", "2.4.49"),
        ("apache", "http_server", "2.4.7"),
        ("php", "php", "7.4.3"),
        ("php", "php", "5.6.0"),
    ]:
        assert not (ids_for(golden_engine, vendor, product, version) & log4j_only)
