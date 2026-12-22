"""How well do the two script-URL detectors read library versions?

    python evaluation/js_coverage.py [--out docs/JS_DETECTION.md]

Compares the project's own rules (``recon.fingerprint``) with the Retire.js URL patterns
(``recon.retire_js``) on a hand-written corpus of script URLs in the shapes real CDNs and sites use.
Each positive case has a known library and version; each negative case has NO version in the URL, so
the right answer is "no version" (a wrong version is worse than none).

Limits, stated up front: the corpus is written by the author, from CDN URL conventions, so it measures
parsing of those shapes and not how often real sites use them. The head-to-head on URLs collected
from real sites is in Phase 4. The numbers here are a regression gate, not a headline.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.recon import fingerprint, retire_js  # noqa: E402

# (url, library family, version). The family is how each detector names it, mapped below.
POSITIVE = [
    ("https://code.jquery.com/jquery-3.4.1.min.js", "jquery", "3.4.1"),
    ("https://code.jquery.com/jquery-1.12.4.js", "jquery", "1.12.4"),
    ("https://ajax.googleapis.com/ajax/libs/jquery/2.2.4/jquery.min.js", "jquery", "2.2.4"),
    ("https://cdnjs.cloudflare.com/ajax/libs/jquery/1.11.3/jquery.min.js", "jquery", "1.11.3"),
    ("https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.min.js", "jquery", "3.3.1"),
    ("https://unpkg.com/jquery@1.9.1/dist/jquery.js", "jquery", "1.9.1"),
    ("/static/js/jquery-1.7.2.min.js", "jquery", "1.7.2"),
    ("https://code.jquery.com/ui/1.12.1/jquery-ui.min.js", "jquery-ui", "1.12.1"),
    (
        "https://ajax.googleapis.com/ajax/libs/jqueryui/1.11.4/jquery-ui.min.js",
        "jquery-ui",
        "1.11.4",
    ),
    ("https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/js/bootstrap.min.js", "bootstrap", "3.3.7"),
    (
        "https://stackpath.bootstrapcdn.com/bootstrap/4.1.3/js/bootstrap.min.js",
        "bootstrap",
        "4.1.3",
    ),
    (
        "https://cdn.jsdelivr.net/npm/bootstrap@5.0.2/dist/js/bootstrap.bundle.min.js",
        "bootstrap",
        "5.0.2",
    ),
    ("/assets/bootstrap-2.3.2.min.js", "bootstrap", "2.3.2"),
    ("https://ajax.googleapis.com/ajax/libs/angularjs/1.6.9/angular.min.js", "angularjs", "1.6.9"),
    (
        "https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.5.8/angular.min.js",
        "angularjs",
        "1.5.8",
    ),
    ("https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.4/lodash.min.js", "lodash", "4.17.4"),
    ("https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js", "lodash", "4.17.15"),
    ("https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.18.1/moment.min.js", "moment", "2.18.1"),
    ("https://cdn.jsdelivr.net/npm/moment@2.29.1/moment.js", "moment", "2.29.1"),
    ("https://cdn.jsdelivr.net/npm/vue@2.5.17/dist/vue.js", "vue", "2.5.17"),
    ("https://unpkg.com/vue@2.6.10/dist/vue.min.js", "vue", "2.6.10"),
    (
        "https://cdnjs.cloudflare.com/ajax/libs/handlebars.js/4.0.5/handlebars.min.js",
        "handlebars",
        "4.0.5",
    ),
    (
        "https://cdnjs.cloudflare.com/ajax/libs/underscore.js/1.8.3/underscore-min.js",
        "underscore",
        "1.8.3",
    ),
    (
        "https://cdnjs.cloudflare.com/ajax/libs/backbone.js/1.1.2/backbone-min.js",
        "backbone",
        "1.1.2",
    ),
    ("https://cdnjs.cloudflare.com/ajax/libs/select2/4.0.3/js/select2.min.js", "select2", "4.0.3"),
    ("https://cdnjs.cloudflare.com/ajax/libs/Chart.js/2.7.2/Chart.min.js", "chart.js", "2.7.2"),
    ("https://cdn.jsdelivr.net/npm/marked@0.3.5/marked.min.js", "marked", "0.3.5"),
    ("https://cdnjs.cloudflare.com/ajax/libs/swiper/4.4.6/js/swiper.min.js", "swiper", "4.4.6"),
    ("https://cdnjs.cloudflare.com/ajax/libs/video.js/5.20.1/video.min.js", "video.js", "5.20.1"),
    ("https://cdnjs.cloudflare.com/ajax/libs/knockout/3.4.2/knockout-min.js", "knockout", "3.4.2"),
]

NEGATIVE = [  # no version in the URL: any reported version is wrong
    "https://code.jquery.com/jquery.min.js",
    "/static/js/jquery.js",
    "/js/app.min.js?ver=5.8",
    "/js/bootstrap.min.js",
    "https://cdn.example.test/lib/lodash.js",
    "/assets/vue.min.js",
    "https://www.google-analytics.com/analytics.js",
    "/js/app.8f3a2c1.js",
    "/static/main.chunk.js",
    "https://example.test/js/jquery.validate.min.js",
]

# Names each detector uses for the same library.
ALIASES = {
    "jquery": {"jquery"},
    "jquery-ui": {"jquery_ui", "jquery-ui"},
    "bootstrap": {"bootstrap"},
    "angularjs": {"angularjs"},
    "lodash": {"lodash"},
    "moment": {"momentjs", "moment.js"},
    "vue": {"vue"},
    "handlebars": {"handlebars"},
    "underscore": {"underscore.js"},
    "backbone": {"backbone.js"},
    "select2": {"select2"},
    "chart.js": {"chart.js"},
    "marked": {"marked"},
    "swiper": {"swiper"},
    "video.js": {"video.js"},
    "knockout": {"knockout"},
}


def project_rules(url: str) -> dict[str, str | None]:
    return {d.tech.id: d.version for d in fingerprint.detect(script_urls=[url])}


def retire_rules(url: str) -> dict[str, str | None]:
    return {d.library: d.version for d in retire_js.detect_js_libraries([url])}


def score(detector) -> dict:
    right = wrong = missed = 0
    wrong_cases: list[str] = []
    for url, family, version in POSITIVE:
        got = detector(url)
        reported = [got[name] for name in ALIASES[family] if name in got]
        if not reported or all(v is None for v in reported):
            missed += 1
        elif version in reported:
            right += 1
        else:
            wrong += 1
            wrong_cases.append(f"{url} -> {reported}")
    false_versions = []
    for url in NEGATIVE:
        versions = {n: v for n, v in detector(url).items() if v}
        if versions:
            false_versions.append(f"{url} -> {versions}")
    return {
        "right": right,
        "wrong": wrong,
        "missed": missed,
        "false_versions": false_versions,
        "wrong_cases": wrong_cases,
    }


def render(own: dict, retire: dict, both: dict) -> str:
    n = len(POSITIVE)
    lines = [
        "# Script-URL version detection",
        "",
        f"{n} URLs with a known library and version, {len(NEGATIVE)} URLs with no version "
        "(the right answer is none). Hand-written corpus: it checks URL parsing, not real-world frequency.",
        "",
        "| Detector | Correct version | Wrong version | Missed | Versions invented on no-version URLs |",
        "|---|---|---|---|---|",
    ]
    for name, r in (
        ("Project rules (before)", own),
        ("Retire.js URL patterns", retire),
        ("Both together", both),
    ):
        lines.append(
            f"| {name} | {r['right']}/{n} | {r['wrong']} | {r['missed']} | {len(r['false_versions'])}/{len(NEGATIVE)} |"
        )
    for title, r in (("Retire.js", retire), ("Project rules", own)):
        if r["wrong_cases"] or r["false_versions"]:
            lines += ["", f"{title} errors:"]
            lines += [f"* {c}" for c in r["wrong_cases"] + r["false_versions"]]
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    def combined(url: str) -> dict[str, str | None]:
        merged = dict(retire_rules(url))
        for tech, version in project_rules(url).items():
            canonical = next((f for f, names in ALIASES.items() if tech in names), tech)
            if not any(n in merged for n in ALIASES.get(canonical, {tech})):
                merged[tech] = version
        return merged

    text = render(score(project_rules), score(retire_rules), score(combined))
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
