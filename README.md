# Bug Bounty Triage Assistant

A defensive triage tool for bug bounty and production threat-hunting teams.
It takes a researcher report, checks it against existing reports for
duplicates, plans a safe lab reproduction, scores CVSS 3.1 and 4.0, and
produces a ticket with evidence, affected asset, and remediation steps.

**Safety boundary:** this tool never contacts a target, never exploits
anything, and sends no traffic. Reproduction is a checklist for an authorized,
isolated lab copy with synthetic accounts and synthetic data only. Never use
it to test production or third-party assets.

## Architecture

```text
Researcher report (JSON or Markdown)
        |
        v
Parse + normalize (title, asset, vuln type, evidence, CVSS vectors)
        |
        +--> Deduplication: exact content hash, normalized title similarity,
        |    asset match, vuln-type match, SimHash similarity
        +--> Lab reproduction checklist + report completeness score
        +--> CVSS 3.1 exact FIRST formula; CVSS 4.0 MacroVector + estimate
        +--> Remediation steps mapped from vulnerability type
        |
        v
Ticket (Markdown + JSON): disposition, evidence, asset, scores, fix steps
```

Dispositions are deliberately conservative: a duplicate still needs analyst
confirmation before closing, and an incomplete report asks the researcher for
more detail instead of guessing.

## Run it yourself

```bash
git clone <your-fork-url>
cd bug-bounty-triage-assistant
python cli.py triage examples/report.json --existing examples/existing.json \
  --out ticket.md --json-out ticket.json
python cli.py triage examples/report.md
python cli.py score \
  --cvss31 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" \
  --cvss40 "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
```

No third-party runtime dependencies: Python 3.11+ standard library only.

## Tests

```bash
pip install pytest
pytest tests/ -v
```

CI runs the suite on Ubuntu, macOS, and Windows with Python 3.11 and 3.12,
plus lint, secret scan, and dependency audit.

## Report format

JSON fields: `title`, `asset`, `vuln_type`, `reporter`, `description`,
`steps`, `evidence`, `expected`, `actual`, `environment`, `cvss31`, `cvss40`.
Markdown: an `#` title, `Asset:` / `Vulnerability Type:` / `Reporter:` /
`CVSS 3.1:` lines, then `## Description`, `## Steps to Reproduce`,
`## Evidence`, `## Expected Result`, `## Actual Result`, `## Environment`
sections. See `examples/`. All examples are synthetic lab reports.

## Limitations

- CVSS 3.1 uses the exact FIRST base-score formula. CVSS 4.0 has no formula:
  FIRST scores it from a 270-entry MacroVector lookup table plus
  interpolation. This tool computes the MacroVector exactly and gives a
  calibrated estimate anchored to published FIRST examples (10.0 full
  impact, 9.3 vulnerable-system-only, 0.0 no impact). Verify the final 4.0
  score with the FIRST calculator before disclosure or payout decisions.
- Deduplication is similarity-based triage, not proof. An analyst confirms
  every duplicate before a report is closed.
- Remediation steps are starting points mapped by vulnerability type; the
  owning team confirms the root-cause fix.
- No live asset inventory, ticketing-system, or HackerOne/Bugcrowd
  integration. Output is Markdown/JSON you can paste or pipe anywhere.
- Synthetic examples only. No real vulnerability, target, or customer data
  is included or claimed.

## Licence

MIT. See `LICENSE`.

## Live demo (browser, no backend)

The dashboard demo mirrors the PRISM alert pipeline layout: header chips,
animated flow canvas (intake, normalize, dedupe gate, CVSS score, lab
checklist, ticket), stat tiles, live triage stream with severity filters,
severity distribution, top vulnerability types, ticket queue, and a detail
drawer. Synthetic reports replay through the real browser triage logic, and
you can paste your own researcher report (JSON or Markdown) in the intake
panel for real-time duplicate check, CVSS 3.1 score, lab checklist, and
ticket preview. Nothing is uploaded or stored.

Try locally:

```bash
python scripts/serve.py
# open http://localhost:8000
```

Publish on GitHub Pages: `.github/workflows/pages.yml` runs the tests and
deploys `web/` on every push to `main`, giving
`https://<username>.github.io/Bug-Bounty-Triage-Assistant/`. The simpler
single-page demo in `demo/` still works with
`cd demo && python3 -m http.server 8000`.

There is no FastAPI service in this project; the Python CLI is the backend
option (`python cli.py triage ...`). The static demo mirrors its duplicate,
CVSS 3.1, checklist, and ticket logic in `demo/triage.js`, covered by
`node tests_js/triage.test.js`.
