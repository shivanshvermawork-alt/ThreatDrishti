"""Command line for recon fixtures.

    python -m app.recon list
    python -m app.recon fingerprint <target>
    python -m app.recon record <target> [--domain D] [--ip IP] [--provider internetdb|shodan|censys]

``record`` is the only command that goes online: it forces LIVE mode for crt.sh and the exposure
provider, replaces ``crtsh.json`` / ``exposure.json`` of the target with the real responses (the old
file is kept as ``*.json.bak``) and labels them as recorded. It asks crt.sh and a third-party index
only; the target itself is never contacted. Telemetry cannot be recorded here: it comes from the
browser extension.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from app.clients.censys_client import CensysClient, CensysError
from app.clients.crtsh_client import CrtShClient, CrtShError
from app.clients.shodan_client import ShodanClient, ShodanError, public_ip
from app.config import get_settings
from app.recon.fingerprint import detect
from app.recon.fixtures import (
    DEFAULT_FIXTURES_DIR,
    FixtureError,
    list_targets,
    load_fixture,
    target_dir,
    write_fixture,
)
from app.scope import ScopeValidator


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.recon", description=__doc__)
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list the fixture targets")
    fp = sub.add_parser("fingerprint", help="fingerprint a target's fixture telemetry (offline)")
    fp.add_argument("target")
    rec = sub.add_parser("record", help="LIVE: record crt.sh and exposure data for a target")
    rec.add_argument("target")
    rec.add_argument("--domain", help="domain to search on crt.sh (default: meta.json)")
    rec.add_argument("--ip", help="public IP to look up (default: meta.json)")
    rec.add_argument("--provider", choices=["internetdb", "shodan", "censys"], default="internetdb")
    return parser


def _backup_and_write(
    fixtures_dir: Path, target: str, kind: str, data: object, label: dict
) -> Path:
    path = target_dir(fixtures_dir, target) / f"{kind}.json"
    if path.exists():
        shutil.copyfile(path, path.with_suffix(".json.bak"))
    return write_fixture(fixtures_dir, target, kind, data, label)


def _cmd_fingerprint(fixtures_dir: Path, target: str) -> int:
    payload = load_fixture(fixtures_dir, target, "telemetry")
    found = detect(
        payload.get("headers"),
        payload.get("script_urls"),
        payload.get("dom_markers"),
        payload.get("cookie_names"),
    )
    for d in found:
        version = d.version or "(no version in the evidence)"
        print(f"{d.tech.name:<22} {version:<28} confidence {d.confidence:.2f}")
        for item in d.evidence:
            print(f"    {item.weight:.2f}  {item.detail}")
        for note in d.notes:
            print(f"    note: {note}")
    if not found:
        print("nothing recognised")
    return 0


def _cmd_record(args: argparse.Namespace) -> int:
    fixtures_dir: Path = args.fixtures_dir
    meta = load_fixture(fixtures_dir, args.target, "meta")
    scope = ScopeValidator.from_lists(
        meta["scope"]["allowed_domains"], meta["scope"]["allowed_cidrs"]
    )
    domain = args.domain or meta.get("crtsh_domain")
    ip = args.ip or meta.get("ip")
    recorded_at = datetime.now(UTC).isoformat()
    status = 0

    if not domain or not scope.is_in_scope(domain):
        print(f"crt.sh: skipped - {domain!r} is not in the target's scope", file=sys.stderr)
        status = 1
    else:
        client = CrtShClient()
        try:
            rows = client.search(domain)
        except CrtShError as exc:
            print(f"crt.sh: failed - {exc}", file=sys.stderr)
            status = 1
        else:
            label = {
                "synthetic": False,
                "recorded_at": recorded_at,
                "source": "crt.sh",
                "q": domain,
            }
            path = _backup_and_write(fixtures_dir, args.target, "crtsh", rows, label)
            print(f"crt.sh: {len(rows)} rows -> {path}")
        finally:
            client.close()

    if not ip or not scope.is_in_scope(ip):
        print(f"exposure: skipped - {ip!r} is not in the target's scope", file=sys.stderr)
        status = 1
    elif public_ip(ip) is None:
        print(
            f"exposure: {ip} is a private/reserved address; third-party indexes do not know it "
            "and it is never sent to them. The synthetic exposure fixture is kept.",
            file=sys.stderr,
        )
        status = 1
    else:
        settings = get_settings()
        try:
            if args.provider == "internetdb":
                shodan = ShodanClient()
                raw = shodan.internetdb(ip)
                shodan.close()
            elif args.provider == "shodan":
                shodan = ShodanClient(settings.shodan_api_key.get_secret_value() or None)
                raw = shodan.host(ip)
                shodan.close()
            else:
                censys = CensysClient(
                    settings.censys_api_id.get_secret_value(),
                    settings.censys_api_secret.get_secret_value(),
                )
                raw = censys.host(ip)
                censys.close()
        except (ShodanError, CensysError) as exc:
            print(f"exposure: failed - {exc}", file=sys.stderr)
            status = 1
        else:
            label = {
                "synthetic": False,
                "recorded_at": recorded_at,
                "source": args.provider,
                "ip": ip,
            }
            path = _backup_and_write(fixtures_dir, args.target, "exposure", raw or {}, label)
            print(f"exposure: {'indexed' if raw else 'not indexed'} -> {path}")
    return status


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "list":
            for target in list_targets(args.fixtures_dir):
                meta = load_fixture(args.fixtures_dir, target, "meta")
                print(f"{target}  {meta['name']}  ({meta['pinned']})")
            return 0
        if args.command == "fingerprint":
            return _cmd_fingerprint(args.fixtures_dir, args.target)
        return _cmd_record(args)
    except FixtureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
