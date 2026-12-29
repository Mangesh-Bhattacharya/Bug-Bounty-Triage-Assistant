import json
from pathlib import Path

import pytest

from bugbounty_triage.cli import main
from bugbounty_triage.triage import (
    deduplicate,
    load_existing,
    load_report,
    normalize_asset,
    normalize_report,
    normalize_text,
    parse_markdown,
    remediation_steps,
    reproduction_checklist,
    ticket_markdown,
    triage,
)

ROOT = Path(__file__).parents[1]


def report(**over):
    base = {"title": "Stored XSS in profile display name", "asset": "lab.example.test",
            "vuln_type": "Stored XSS", "description": "markup rendered",
            "steps": "lab steps", "evidence": "redacted", "expected": "text",
            "actual": "markup", "environment": "lab 0.1"}
    base.update(over)
    return normalize_report(base)


def test_normalize_text_strips_accents_and_punctuation():
    assert normalize_text("  Ígnore—ALL  Previous!! ") == "ignore all previous"


def test_normalize_asset_strips_scheme_path_port_dot():
    assert normalize_asset("https://LAB.example.test.:8443/profile?x=1") == "lab.example.test"


def test_exact_duplicate_detected_despite_case_and_scheme():
    new = report(asset="https://lab.example.test/profile")
    old = report(title="stored xss in profile display name")
    result = deduplicate(new, [old])
    assert result["verdict"] == "duplicate" and result["best_score"] == 1.0


def test_near_duplicate_flagged():
    new = report(title="Stored XSS in synthetic lab profile display name")
    result = deduplicate(new, [report()])
    assert result["verdict"] in {"duplicate", "possible_duplicate"}
    assert result["best_score"] >= 0.65


def test_unrelated_report_is_unique():
    other = report(title="Open redirect on logout", vuln_type="Open Redirect",
                   description="redirect parameter")
    assert deduplicate(report(), [other])["verdict"] == "unique"


def test_missing_title_or_asset_fails_closed():
    with pytest.raises(ValueError):
        normalize_report({"asset": "lab.example.test"})
    with pytest.raises(ValueError):
        normalize_report({"title": "x"})


def test_markdown_report_parses():
    parsed = load_report(ROOT / "examples" / "report.md")
    assert parsed["vuln_type"] == "IDOR"
    assert parsed["cvss31"].startswith("CVSS:3.1/")
    assert "synthetic" in parsed["steps"].lower()


def test_json_report_and_existing_load():
    parsed = load_report(ROOT / "examples" / "report.json")
    existing = load_existing(ROOT / "examples" / "existing.json")
    assert parsed["title"].startswith("Stored XSS")
    assert len(existing) == 2


def test_reproduction_checklist_is_lab_only_and_complete():
    repro = reproduction_checklist(report())
    assert repro["lab_only"] is True
    assert repro["completeness_percent"] == 100
    assert any("Never test against production" in item for item in repro["checklist"])


def test_incomplete_report_needs_detail():
    sparse = normalize_report({"title": "Thing", "asset": "lab.example.test"})
    assert reproduction_checklist(sparse)["status"] == "needs_researcher_detail"
    assert triage(sparse)["disposition"] == "request_more_detail_from_researcher"


def test_remediation_matches_vuln_type():
    steps = remediation_steps(report())
    assert any("Encode output" in s for s in steps)
    idor = remediation_steps(report(vuln_type="IDOR", title="IDOR in invoices"))
    assert any("object-level authorization" in s for s in idor)


def test_researcher_remediation_wins():
    steps = remediation_steps(report(remediation="- Do the specific fix"))
    assert steps == ["Do the specific fix"]


def test_triage_ticket_contains_evidence_asset_scores_remediation():
    parsed = load_report(ROOT / "examples" / "report.json")
    existing = load_existing(ROOT / "examples" / "existing.json")
    result = triage(parsed, existing)
    md = ticket_markdown(result)
    assert "lab.example.test" in md
    assert "Remediation steps" in md
    assert "Lab reproduction checklist" in md
    assert result["scores"]["cvss31"]["score"] > 0
    assert result["scores"]["cvss40"]["macrovector"]


def test_cli_triage_writes_ticket_files(tmp_path, capsys):
    out, jout = tmp_path / "ticket.md", tmp_path / "ticket.json"
    code = main(["triage", str(ROOT / "examples" / "report.md"),
                 "--out", str(out), "--json-out", str(jout)])
    assert code == 0
    assert "Bug Bounty Triage" in out.read_text(encoding="utf-8")
    assert json.loads(jout.read_text(encoding="utf-8"))["vuln_type"] == "IDOR"
    assert "IDOR" in capsys.readouterr().out


def test_cli_score_and_bad_input(capsys):
    assert main(["score", "--cvss31",
                 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]) == 0
    assert "9.8" in capsys.readouterr().out
    assert main(["score", "--cvss31", "bogus"]) == 2


def test_parse_markdown_key_values():
    parsed = parse_markdown("# Title here\n\nAsset: lab.example.test\nType: SSRF\n")
    assert parsed["title"] == "Title here" and parsed["vuln_type"] == "SSRF"
