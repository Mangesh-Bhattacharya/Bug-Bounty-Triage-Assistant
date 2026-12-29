"""Command line interface. No network access, no target contact."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .cvss import cvss31_base_score, cvss40_base_score
from .triage import load_existing, load_report, ticket_markdown, triage


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bug-bounty-triage",
                                     description="Triage a bug bounty report safely.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_triage = sub.add_parser("triage", help="dedupe, score, and create a ticket")
    p_triage.add_argument("report", help="researcher report (.json or .md)")
    p_triage.add_argument("--existing", help="existing reports file or directory")
    p_triage.add_argument("--out", help="write ticket markdown here")
    p_triage.add_argument("--json-out", help="write ticket JSON here")

    p_score = sub.add_parser("score", help="score CVSS vectors")
    p_score.add_argument("--cvss31")
    p_score.add_argument("--cvss40")

    args = parser.parse_args(argv)
    try:
        if args.command == "score":
            if not args.cvss31 and not args.cvss40:
                parser.error("score needs --cvss31 and/or --cvss40")
            out = {}
            if args.cvss31:
                out["cvss31"] = cvss31_base_score(args.cvss31)
            if args.cvss40:
                out["cvss40"] = cvss40_base_score(args.cvss40)
            print(json.dumps(out, indent=2))
            return 0
        report = load_report(args.report)
        existing = load_existing(args.existing) if args.existing else []
        result = triage(report, existing)
        markdown = ticket_markdown(result)
        if args.out:
            Path(args.out).write_text(markdown, encoding="utf-8")
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(markdown)
        return 0
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
