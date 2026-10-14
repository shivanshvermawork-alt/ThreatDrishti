"""Advisory export: approved findings only, as JSON and Markdown (docs/SPEC.md section 3.5).

The structure follows the *shape* of an ISO/IEC 29147 vulnerability advisory (identification,
affected product and version, description, severity, evidence, discovery method, reporter,
timestamps, disclaimer). It is not a certified or standards-compliant document.

``approved_findings`` is the only place that decides what is exportable: a ``Finding`` whose status
is exactly ``approved``. Pending and rejected findings never reach the builders.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Engine
from sqlmodel import Session, select

from app.agent.cards import card_details
from app.grounding.fixed_in import DISTRO_CAVEAT
from app.models import FINDING_APPROVED, Finding, Project
from app.security import sanitize_telemetry

EXPORT_FORMAT = "threatdrishti-advisory-export"
EXPORT_VERSION = 1
STANDARD_NOTE = (
    "Structured after ISO/IEC 29147 (vulnerability disclosure) advisory content; "
    "this document is not certified or reviewed against the standard."
)
DISCOVERY_METHOD = "passive observation"
DISCLAIMER = (
    "These findings come from passive observation of what a browser already received (response "
    "headers, script URLs, page markers) matched against NIST NVD version-range data. Nothing was "
    "actively verified, probed or exploited. A match means the observed version lies inside a "
    "range that NVD lists as affected; back-ported patches, disabled features or configuration "
    "can make a match a false positive. Each finding was approved by a human reviewer."
)
UNSPECIFIED_REPORTER = "not specified"

_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.IGNORECASE)
OTHER_CVE_PLACEHOLDER = "[other CVE id omitted]"
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]#|])")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def approved_findings(
    engine: Engine, project_id: str, session_id: str | None = None
) -> list[Finding]:
    """Approved findings of one project (optionally one session), oldest decision first."""
    with Session(engine) as session:
        statement = select(Finding).where(
            Finding.project_id == project_id,
            Finding.status == FINDING_APPROVED,  # exactly "approved": never pending or rejected
        )
        if session_id:
            statement = statement.where(Finding.session_id == session_id)
        rows = session.exec(statement).all()
    return sorted(rows, key=lambda f: (f.reviewed_at or f.created_at, f.id))


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def _clean(value: Any, limit: int = 4000) -> str:
    text = _CONTROL.sub("", str(value if value is not None else ""))
    return text[:limit]


def _only_own_cve(value: Any, own: str | None) -> Any:
    """Replace every CVE id except the finding's own, recursively.

    A model-written explanation can mention sibling CVEs of the same product, including ones the
    reviewer rejected or never decided. An approved advisory must not carry those ids.
    """
    if isinstance(value, str):
        return _CVE_ID.sub(
            lambda m: (
                m.group(0) if own and m.group(0).upper() == own.upper() else OTHER_CVE_PLACEHOLDER
            ),
            value,
        )
    if isinstance(value, dict):
        return {k: _only_own_cve(v, own) for k, v in value.items()}
    if isinstance(value, list):
        return [_only_own_cve(v, own) for v in value]
    return value


def build_advisory(finding: Finding) -> dict[str, Any]:
    """One advisory record. Free text is sanitised: it can contain data from the inspected page."""
    details = card_details(finding)
    evidence = _only_own_cve(sanitize_telemetry(finding.evidence), finding.cve_id)
    return {
        "advisory_id": f"TDAI-{finding.id[:12].upper()}",
        "title": _only_own_cve(_clean(finding.title, 300), finding.cve_id),
        "affected_product": {
            "name": _clean(finding.technology, 200),
            "version": _clean(finding.version, 100),
            "observed_at_url": _clean(details["target_url"], 500) or None,
        },
        "cve_ids": [finding.cve_id] if finding.cve_id else [],
        "description": _only_own_cve(_clean(finding.description), finding.cve_id),
        "severity": {
            "label": _clean(finding.severity, 16),
            "cvss_v3_score": details["cvss_v3_score"],
            "cvss_v3_vector": details["cvss_v3_vector"],
            "source": "NIST NVD (copied from the CVE record; not computed or changed by the tool)",
        },
        "confidence": finding.confidence,
        "confidence_breakdown": finding.confidence_breakdown,
        "evidence": evidence,
        "matched_rule": details["matched_rule"],
        "fixed_in": details["fixed_in"],
        "risk": {
            **details["risk"],
            "note": "KEV and EPSS are shown for context and ordering only; they did not decide "
            "whether this CVE applies. Missing data means no data, not low risk.",
        },
        "affected_ranges": details["range_bar"],
        "backport_caveat": DISTRO_CAVEAT,
        "nvd_data_as_of": details["nvd_data_as_of"],
        "cve_published": details["cve_published"],
        "discovery_method": DISCOVERY_METHOD,
        "timestamps": {
            "observed_at": details["observed_at"],
            "finding_created_at": _iso(finding.created_at),
            "approved_at": _iso(finding.reviewed_at),
        },
        "reviewer_note": _only_own_cve(_clean(finding.reviewer_note, 2000), finding.cve_id) or None,
        "status": finding.status,
    }


def build_export(
    project: Project, findings: list[Finding], *, reporter: str = "", now: datetime | None = None
) -> dict[str, Any]:
    """The JSON export document. ``findings`` must already be approved-only (re-checked here)."""
    approved = [f for f in findings if f.status == FINDING_APPROVED]
    return {
        "format": EXPORT_FORMAT,
        "format_version": EXPORT_VERSION,
        "standard": STANDARD_NOTE,
        "generated_at": _iso(now or datetime.now(UTC)),
        "project": {"id": project.id, "name": _clean(project.name, 200)},
        "reporter": _clean(reporter, 200) or UNSPECIFIED_REPORTER,
        "discovery_method": DISCOVERY_METHOD,
        "disclaimer": DISCLAIMER,
        "advisory_count": len(approved),
        "advisories": [build_advisory(f) for f in approved],
    }


# --------------------------------------------------------------------------- Markdown


def _md(text: Any) -> str:
    """Escape Markdown and HTML metacharacters in untrusted text; keep one logical line."""
    line = _clean(text, 1000).replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_SPECIAL.sub(r"\\\1", line).strip()


def _md_block(text: Any) -> str:
    return "\n".join(
        f"> {_md(line)}" if line.strip() else ">" for line in _clean(text).splitlines()
    )


def _evidence_line(item: Any) -> str:
    if not isinstance(item, dict):
        return f"- {_md(item)}"
    kind = _md(item.get("kind", "evidence"))
    detail = _md(item.get("detail") or item.get("url") or "")
    extra = []
    if item.get("source"):
        extra.append(f"source: {_md(item['source'])}")
    if item.get("weight") is not None:
        extra.append(f"weight: {_md(item['weight'])}")
    suffix = f" ({', '.join(extra)})" if extra else ""
    return f"- **{kind}**: {detail}{suffix}".rstrip()


def render_markdown(document: dict[str, Any]) -> str:
    lines: list[str] = [
        f"# Vulnerability advisories - {_md(document['project']['name'])}",
        "",
        f"- Generated: {_md(document['generated_at'])}",
        f"- Reporter: {_md(document['reporter'])}",
        f"- Discovery method: {_md(document['discovery_method'])}",
        f"- Advisories: {document['advisory_count']} (approved findings only)",
        f"- Format: {_md(document['standard'])}",
        "",
        "> **Disclaimer.** " + _md(document["disclaimer"]),
        "",
    ]
    if not document["advisories"]:
        lines += ["_No approved findings._", ""]
    for index, adv in enumerate(document["advisories"], start=1):
        product = adv["affected_product"]
        severity = adv["severity"]
        score = severity["cvss_v3_score"]
        rule = adv["matched_rule"] or {}
        stamps = adv["timestamps"]
        lines += [
            f"## {index}. {_md(adv['title'])}",
            "",
            f"- **Advisory ID:** {_md(adv['advisory_id'])}",
            f"- **CVE:** {', '.join(_md(c) for c in adv['cve_ids']) or 'none'}",
            f"- **Affected product:** {_md(product['name'])} {_md(product['version'])}",
        ]
        if product["observed_at_url"]:
            lines.append(f"- **Observed at:** {_md(product['observed_at_url'])}")
        lines.append(
            f"- **Severity:** {_md(severity['label'])}"
            + (f" (CVSS v3 {score})" if score is not None else "")
        )
        if severity.get("cvss_v3_vector"):
            lines.append(f"- **CVSS vector:** `{_clean(severity['cvss_v3_vector'], 120)}`")
        lines += [
            f"- **Confidence:** {adv['confidence']:.2f} (computed from evidence, not by the model)",
            f"- **Matched rule:** {_md(rule.get('summary') or 'not recorded')}",
            f"- **CISA KEV:** {_md(adv['risk']['kev']['text'])}"
            + (
                f" (ransomware use: {_md(adv['risk']['kev'].get('ransomware', 'unknown'))})"
                if adv["risk"]["kev"]["status"] == "listed"
                else ""
            ),
            f"- **EPSS:** {_md(adv['risk']['epss']['text'])}"
            + (
                f", as of {_md(adv['risk']['epss'].get('score_date') or 'unknown')}"
                if adv["risk"]["epss"]["status"] == "scored"
                else ""
            ),
            f"- **Fix guidance:** {_md(adv['fixed_in']['text'])} "
            "(derived from the matched NVD range; never guessed)",
            "- **Affected range:** "
            + _md((adv["affected_ranges"] or {}).get("text", "not recorded")),
            f"- **Backport caveat:** {_md(adv['backport_caveat'])}",
            f"- **NVD data as of:** {_md(adv['nvd_data_as_of'] or 'not recorded')}",
            f"- **Discovery method:** {_md(adv['discovery_method'])}",
            f"- **Observed:** {_md(stamps['observed_at'] or 'not recorded')}; "
            f"**approved:** {_md(stamps['approved_at'] or 'not recorded')}",
            "",
            "### Description",
            "",
            _md_block(adv["description"]),
            "",
            "### Evidence",
            "",
        ]
        lines += [_evidence_line(item) for item in adv["evidence"]] or ["- none recorded"]
        if rule.get("checks"):
            lines += ["", "### Version checks", ""]
            for check in rule["checks"]:
                lines.append(
                    f"- {_md(check.get('bound'))} {_md(check.get('limit'))}: "
                    f"{'satisfied' if check.get('satisfied') else 'not satisfied'}"
                )
        if adv["reviewer_note"]:
            lines += ["", "### Reviewer note", "", _md_block(adv["reviewer_note"])]
        lines.append("")
    lines += ["---", "", "_" + _md(document["disclaimer"]) + "_", ""]
    return "\n".join(lines)
