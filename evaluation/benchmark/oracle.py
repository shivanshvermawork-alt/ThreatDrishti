"""An independent ground-truth oracle: which CVEs does NVD list as affecting a product and version?

It reads the RAW NVD snapshot JSON (``data/nvd_snapshot/<vendor>__<product>.json``) with nothing but
the standard library. It does not import the backend, the database, the matcher or the version
ordering, so when it agrees with the agent that agreement is evidence, not a tautology.

What it deliberately does:

* only ``cpeMatch`` entries with ``vulnerable = true`` and exactly the asked vendor and product;
* skips CVEs whose ``vulnStatus`` is Rejected and nodes with ``negate = true``;
* compares purely numeric versions as integer tuples (trailing zeros ignored);
* ignores "running on" platform entries, like the matcher's conditional matches.

What it does NOT handle is reported, not guessed: a CVE with an entry whose version or bounds are not
purely numeric (``2.4.x``, ``1.0.1f``, ``10.0.0-M1``, a concrete CPE ``update`` field, embedded
wildcards) lands in ``unhandled`` and is excluded from the affected set. The benchmark prints that
count so a reader knows how much of the ground truth is hand-checkable.

Limits worth stating: the oracle shares its data source (NVD) with the system under test, so it checks
the matcher, the agent and the gate, not NVD itself, and "affected" is NVD's statement about version
ranges, not proof of exploitability.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_NUMERIC = re.compile(r"^\d+(?:\.\d+)*$")
_ESCAPED_COLON = "\x00"


class OracleError(Exception):
    """The snapshot for a product is missing or unreadable."""


@dataclass(slots=True)
class OracleResult:
    vendor: str
    product: str
    version: str
    affected: set[str] = field(default_factory=set)
    unhandled: set[str] = field(default_factory=set)
    cves_seen: int = 0


def numeric_tuple(version: str) -> tuple[int, ...] | None:
    """``"2.4.49"`` -> ``(2, 4, 49)``; trailing zeros dropped; ``None`` if not purely numeric."""
    text = str(version).strip()
    if not _NUMERIC.match(text):
        return None
    parts = [int(part) for part in text.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def parse_criteria(criteria: str) -> dict[str, str] | None:
    """The fields of a CPE 2.3 formatted string, or None if it is not one."""
    if not criteria.startswith("cpe:2.3:"):
        return None
    fields = criteria.replace("\\:", _ESCAPED_COLON).split(":")
    if len(fields) != 13:
        return None
    names = [
        "cpe", "version_tag", "part", "vendor", "product", "version", "update", "edition",
        "language", "sw_edition", "target_sw", "target_hw", "other",
    ]  # fmt: skip
    return {n: f.replace(_ESCAPED_COLON, ":").lower() for n, f in zip(names, fields, strict=True)}


def _rule_covers(
    match: dict[str, Any], cpe: dict[str, str], wanted: tuple[int, ...]
) -> bool | None:
    """True/False for a rule the oracle can judge, None when it cannot (unhandled)."""
    if cpe["update"] not in ("*", "-"):
        return None
    version = cpe["version"]
    bounds = {
        key: match.get(key)
        for key in (
            "versionStartIncluding",
            "versionStartExcluding",
            "versionEndIncluding",
            "versionEndExcluding",
        )
    }
    if version == "-":
        return False
    if version != "*":
        if "*" in version or "?" in version:
            return None
        concrete = numeric_tuple(version)
        return None if concrete is None else concrete == wanted
    parsed: dict[str, tuple[int, ...]] = {}
    for key, value in bounds.items():
        if value is None:
            continue
        converted = numeric_tuple(str(value))
        if converted is None:
            return None
        parsed[key] = converted
    if "versionStartIncluding" in parsed and not wanted >= parsed["versionStartIncluding"]:
        return False
    if "versionStartExcluding" in parsed and not wanted > parsed["versionStartExcluding"]:
        return False
    if "versionEndIncluding" in parsed and not wanted <= parsed["versionEndIncluding"]:
        return False
    return not ("versionEndExcluding" in parsed and not wanted < parsed["versionEndExcluding"])


def snapshot_file(directory: Path, vendor: str, product: str) -> Path:
    return directory / f"{vendor}__{product}.json"


def affected_cves(directory: Path, vendor: str, product: str, version: str) -> OracleResult:
    """CVE ids NVD lists as affecting ``vendor:product`` at ``version`` (raw snapshot, stdlib only)."""
    wanted = numeric_tuple(version)
    if wanted is None:
        raise OracleError(f"the oracle only handles numeric versions, not {version!r}")
    path = snapshot_file(directory, vendor, product)
    if not path.is_file():
        raise OracleError(f"no snapshot file {path.name} in {directory}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        pages = document["pages"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise OracleError(f"{path.name} is not a readable snapshot: {exc}") from exc

    result = OracleResult(vendor.lower(), product.lower(), version)
    for page in pages:
        for item in page.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id")
            if not isinstance(cve_id, str):
                continue
            result.cves_seen += 1
            if str(cve.get("vulnStatus", "")).lower() == "rejected":
                continue
            covered = unhandled = False
            for configuration in cve.get("configurations", []):
                for node in configuration.get("nodes", []):
                    if node.get("negate"):
                        continue
                    for match in node.get("cpeMatch", []):
                        if not match.get("vulnerable"):
                            continue
                        cpe = parse_criteria(str(match.get("criteria", "")))
                        if cpe is None or (cpe["vendor"], cpe["product"]) != (
                            vendor.lower(),
                            product.lower(),
                        ):
                            continue
                        verdict = _rule_covers(match, cpe, wanted)
                        if verdict is None:
                            unhandled = True
                        elif verdict:
                            covered = True
            if covered:
                result.affected.add(cve_id)
            elif unhandled:
                result.unhandled.add(cve_id)
    return result
