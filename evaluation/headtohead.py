"""Head-to-head: this project's detector against Retire.js patterns and Wappalyzer rules.

Ground truth is NOT written by this project's own rules. It is either

* the ``true_components`` of ``evaluation/real_sites.yaml`` (versions taken from ``docker exec ... -v``
  and similar, on sites the person owns), or
* labels a human fills in on a sheet this script writes (``--label-sheet``) and scores
  (``--score-labels``).

    python evaluation/headtohead.py run --wappalyzer-dir evaluation/baselines/wappalyzer
    python evaluation/headtohead.py fetch-wappalyzer evaluation/baselines/wappalyzer
    python evaluation/headtohead.py label-sheet --out evaluation/labels.csv
    python evaluation/headtohead.py score-labels evaluation/labels.csv

Detectors, all fed the same captured telemetry (headers, script URLs, cookie names):

* ``project``          the project's own rules (``recon.fingerprint``)
* ``project+retire``   the same plus Retire.js URL patterns (``recon.retire_js``)
* ``wappalyzer``       Wappalyzer-format rules (``wappalyzer_lite``), header / script / cookie-name rules only

What the numbers are: N sites, with the true components listed. They are not a benchmark of arbitrary
sites, and precision is not computed from true components alone, because the list of true components
is not a list of everything the site runs. Detections outside the list are counted as ``unlabelled``;
the label sheet is how their precision gets measured.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for path in (HERE, ROOT / "backend"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import wappalyzer_lite  # noqa: E402

from app.recon import fingerprint, retire_js  # noqa: E402

DEFAULT_TELEMETRY = HERE / "real-telemetry"
DEFAULT_SITES = HERE / "real_sites.yaml"
DEFAULT_WAPP = HERE / "baselines" / "wappalyzer"
DETECTORS = ("project", "project+retire", "wappalyzer")

# Retire.js library name -> this project's technology id (others keep their own name)
RETIRE_TO_ID = {
    "jquery-ui": "jquery_ui",
    "moment.js": "momentjs",
    "underscore.js": "underscore",
    "react-dom": "react",
}
# Extra names a Wappalyzer technology may use for a project id
WAPP_ALIASES = {
    "apache_httpd": {"apache", "apachehttpserver", "apachehttpd"},
    "jquery_ui": {"jqueryui"},
    "momentjs": {"momentjs", "moment"},
    "aspnet": {"aspnet", "microsoftaspnet"},
    "iis": {"iis", "microsoftiis"},
    "angularjs": {"angularjs"},
    "tomcat": {"apachetomcat", "tomcat"},
    "openssl": {"openssl"},
    "phpmyadmin": {"phpmyadmin"},
}


def norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def wapp_product(name: str, known: set[str]) -> str:
    key = norm(name)
    for product in known:
        if key == norm(product) or key in WAPP_ALIASES.get(product, set()):
            return product
    return name


Claims = dict[str, str | None]  # product -> version (None = detected, no version)


def read_telemetry(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    payload = data.get("payload", data) if isinstance(data, dict) else {}
    return payload if isinstance(payload, dict) else {}


def run_project(tel: dict[str, Any]) -> Claims:
    found = fingerprint.detect(
        tel.get("headers"), tel.get("script_urls"), tel.get("dom_markers"), tel.get("cookie_names")
    )
    return {d.tech.id: d.version for d in found}


def run_project_retire(tel: dict[str, Any]) -> Claims:
    claims = run_project(tel)
    for lib in retire_js.detect_js_libraries(tel.get("script_urls")):
        product = RETIRE_TO_ID.get(lib.library, lib.library)
        if claims.get(product) is None:
            claims[product] = lib.version
    return claims


def make_wappalyzer(engine: wappalyzer_lite.Engine, known: set[str]) -> Callable[[dict], Claims]:
    def run(tel: dict[str, Any]) -> Claims:
        found = engine.detect(
            tel.get("headers") or {}, tel.get("script_urls") or [], tel.get("cookie_names") or []
        )
        claims: Claims = {}
        for item in found:
            product = wapp_product(item.name, known)
            if claims.get(product) is None:
                claims[product] = item.version
        return claims

    return run


def same_version(a: str | None, b: str | None) -> bool:
    def n(v: str | None) -> str | None:
        return None if v is None else v.strip().lower().removeprefix("v")

    return n(a) is not None and n(a) == n(b)


def classify(claims: Claims, product: str, true_version: str | None) -> str:
    """correct | wrong | not_observed | unknown_correct | unverifiable | missed"""
    if product not in claims:
        return "missed"
    said = claims[product]
    if true_version is None:
        return "unverifiable" if said else "unknown_correct"
    if said is None:
        return "not_observed"
    return "correct" if same_version(said, true_version) else "wrong"


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def evaluate(
    sites: list[dict[str, Any]], detectors: dict[str, Callable[[dict], Claims]]
) -> dict[str, Any]:
    """``sites``: [{name, telemetry, components: [{product, version}]}]"""
    out: dict[str, Any] = {"sites": len(sites), "detectors": {}}
    for dname, run in detectors.items():
        outcomes: Counter[str] = Counter()
        unlabelled = 0
        per_site = {}
        for site in sites:
            claims = run(site["telemetry"])
            true = {c["product"] for c in site["components"]}
            unlabelled += sum(1 for p in claims if p not in true)
            rows = []
            for comp in site["components"]:
                outcome = classify(claims, comp["product"], comp.get("version"))
                outcomes[outcome] += 1
                rows.append(
                    {
                        "product": comp["product"],
                        "outcome": outcome,
                        "said": claims.get(comp["product"]),
                    }
                )
            per_site[site["name"]] = rows
        total = sum(outcomes.values())
        detected = total - outcomes["missed"]
        versioned = sum(1 for s in sites for c in s["components"] if c.get("version") is not None)
        out["detectors"][dname] = {
            "components": total,
            "outcomes": dict(outcomes),
            "recall_detect": _rate(detected, total),
            "version_correct": _rate(outcomes["correct"], versioned),
            "version_wrong": outcomes["wrong"],
            "unlabelled_detections": unlabelled,
            "per_site": per_site,
        }
    return out


def _rate(k: int, n: int) -> dict[str, Any]:
    low, high = wilson(k, n)
    return {
        "k": k,
        "n": n,
        "rate": round(k / n, 3) if n else None,
        "ci95": [round(low, 3), round(high, 3)],
    }


def render(result: dict[str, Any], notes: list[str]) -> str:
    n = result["sites"]
    lines = [
        "# Head-to-head on sites with known components",
        "",
        f"Real sites, {n} site{'s' if n != 1 else ''}, not a benchmark of arbitrary sites. Ground truth: "
        "the `true_components` of `real_sites.yaml` (versions read from the running software), not this "
        "project's rules.",
        "",
        "| Detector | Component found | Right version | Wrong version | Detections outside the list |",
        "|---|---|---|---|---|",
    ]
    for name, d in result["detectors"].items():
        f, v = d["recall_detect"], d["version_correct"]
        lines.append(
            f"| {name} | {f['k']}/{f['n']} ({_pct(f)}) | {v['k']}/{v['n']} ({_pct(v)}) | "
            f"{d['version_wrong']} | {d['unlabelled_detections']} |"
        )
    lines += [
        "",
        "Brackets: Wilson 95% interval in the JSON file. Detections outside the list are NOT counted as errors: "
        "the list is not everything a site runs. Use the label sheet to measure their precision.",
        "",
    ]
    lines += [f"* {note}" for note in notes]
    return "\n".join(lines) + "\n"


def _pct(rate: dict[str, Any]) -> str:
    if rate["rate"] is None:
        return "n/a"
    low, high = rate["ci95"]
    return f"{rate['rate']:.0%}, {low:.0%}-{high:.0%}"


# ----------------------------------------------------------------------------- label sheet

SHEET_FIELDS = ["site", "detector", "product", "version", "evidence_hint", "correct", "note"]


def label_rows(
    sites: list[dict[str, Any]], detectors: dict[str, Callable[[dict], Claims]]
) -> list[dict]:
    rows = []
    for site in sites:
        for dname, run in detectors.items():
            for product, version in sorted(run(site["telemetry"]).items()):
                rows.append(
                    {
                        "site": site["name"],
                        "detector": dname,
                        "product": product,
                        "version": version or "",
                        "evidence_hint": site["url"],
                        "correct": "",
                        "note": "",
                    }
                )
    return rows


def score_labels(path: Path) -> dict[str, Any]:
    """``correct`` is y / n / blank (skipped). Precision counts a claim right only if the version is too."""
    stats: dict[str, Counter[str]] = {}
    with path.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            mark = (row.get("correct") or "").strip().lower()
            if mark not in {"y", "n"}:
                continue
            stats.setdefault(row["detector"], Counter())[mark] += 1
    result = {}
    for dname, counts in stats.items():
        n = counts["y"] + counts["n"]
        result[dname] = {"labelled": n, "correct": counts["y"], "precision": _rate(counts["y"], n)}
    return result


# ----------------------------------------------------------------------------- CLI


def load_sites(sites_file: Path, telemetry_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    from realsites.config import load_sites as load_config

    notes: list[str] = []
    sites = []
    for site in load_config(sites_file).sites:
        file = telemetry_dir / site.name / "telemetry.json"
        if not file.exists():
            notes.append(f"{site.name}: no telemetry at {file}; skipped")
            continue
        sites.append(
            {
                "name": site.name,
                "url": site.url,
                "telemetry": read_telemetry(file),
                "components": [
                    {"product": c.product, "version": c.version} for c in site.true_components
                ],
            }
        )
    return sites, notes


def build_detectors(
    wapp_dir: Path | None, known: set[str], notes: list[str]
) -> dict[str, Callable]:
    detectors: dict[str, Callable] = {"project": run_project, "project+retire": run_project_retire}
    if wapp_dir and wapp_dir.is_dir() and any(wapp_dir.glob("*.json")):
        engine = wappalyzer_lite.Engine(wappalyzer_lite.load_directory(wapp_dir))
        engine.count_skipped()
        notes.append(
            f"Wappalyzer rules: {len(engine.techs)} technologies; {engine.skipped_rules} html/meta/dom/js/url "
            "rules were not used because the extension does not capture the page body. Cookie rules that need "
            "a cookie value were not used either."
        )
        detectors["wappalyzer"] = make_wappalyzer(engine, known)
    else:
        notes.append(
            "Wappalyzer not run: pass --wappalyzer-dir (download with the fetch-wappalyzer command)."
        )
    return detectors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("run", "label-sheet"):
        p = sub.add_parser(name)
        p.add_argument("--sites", type=Path, default=DEFAULT_SITES)
        p.add_argument("--telemetry-dir", type=Path, default=DEFAULT_TELEMETRY)
        p.add_argument("--wappalyzer-dir", type=Path, default=DEFAULT_WAPP)
        p.add_argument("--out", type=Path, default=None)
    fetch_p = sub.add_parser("fetch-wappalyzer")
    fetch_p.add_argument("directory", type=Path, nargs="?", default=DEFAULT_WAPP)
    score_p = sub.add_parser("score-labels")
    score_p.add_argument("sheet", type=Path)
    args = parser.parse_args(argv)

    if args.cmd == "fetch-wappalyzer":
        print(f"downloaded {wappalyzer_lite.fetch(args.directory)} files to {args.directory}")
        return 0
    if args.cmd == "score-labels":
        print(json.dumps(score_labels(args.sheet), indent=1))
        return 0

    sites, notes = load_sites(args.sites, args.telemetry_dir)
    if not sites:
        print("error: no site with telemetry found\n" + "\n".join(notes), file=sys.stderr)
        return 2
    from realsites.config import known_products

    detectors = build_detectors(args.wappalyzer_dir, set(known_products()), notes)
    if args.cmd == "label-sheet":
        out = args.out or HERE / "labels.csv"
        with out.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=SHEET_FIELDS)
            writer.writeheader()
            writer.writerows(label_rows(sites, detectors))
        print(f"wrote {out}: fill the 'correct' column with y or n, then run score-labels")
        return 0
    result = evaluate(sites, detectors)
    text = render(result, notes)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        args.out.with_suffix(".json").write_text(json.dumps(result, indent=1), encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
