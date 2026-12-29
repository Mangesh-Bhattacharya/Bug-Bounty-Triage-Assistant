"""Bug bounty report triage: parse, deduplicate, plan lab reproduction, ticket.

Safety boundary: this tool never contacts a target, never exploits anything,
and never sends traffic. Reproduction is a checklist for an authorized,
synthetic lab copy of the affected asset only.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from difflib import SequenceMatcher
from pathlib import Path

from .cvss import cvss31_base_score, cvss40_base_score

ALIASES = {
    "title": ("title", "name", "summary"),
    "asset": ("asset", "affected_asset", "affected asset", "target", "url", "host"),
    "vuln_type": ("vuln_type", "vulnerability_type", "vulnerability type", "type", "category", "cwe"),
    "reporter": ("reporter", "researcher", "submitted_by"),
    "description": ("description", "details", "summary_detail"),
    "steps": ("steps", "steps_to_reproduce", "reproduction", "poc"),
    "evidence": ("evidence", "proof", "attachments"),
    "expected": ("expected", "expected_result"),
    "actual": ("actual", "actual_result", "observed"),
    "environment": ("environment", "version", "build"),
    "remediation": ("remediation", "fix", "recommendation"),
    "cvss31": ("cvss31", "cvss_3_1", "cvss 3.1", "cvss_v3"),
    "cvss40": ("cvss40", "cvss_4_0", "cvss 4.0", "cvss_v4"),
    "id": ("id", "report_id", "reference"),
}

REMEDIATION = [
    (("xss", "cross-site scripting", "cross site scripting"),
     ["Encode output for the exact context (HTML, attribute, JavaScript, URL) at render time.",
      "Prefer framework auto-escaping; never insert untrusted data with innerHTML.",
      "Add a restrictive Content-Security-Policy as defence in depth, not as the primary fix.",
      "Add regression tests with the reported payload class in a synthetic lab."]),
    (("sql injection", "sqli"),
     ["Use parameterized queries / prepared statements for every database call.",
      "Apply least-privilege database accounts so a flaw cannot reach unrelated data.",
      "Add regression tests proving the reported input is treated as data, not SQL."]),
    (("idor", "broken access", "authorization", "authorisation"),
     ["Enforce object-level authorization on the server for every request, not in the UI.",
      "Use indirect references or verify ownership before returning or mutating a record.",
      "Add negative tests: user A must not read or modify user B's synthetic records."]),
    (("ssrf",),
     ["Allowlist outbound destinations; block private, loopback, and metadata addresses.",
      "Resolve and validate the final address to prevent DNS-rebinding bypasses.",
      "Egress-filter the service so it can only reach approved dependencies."]),
    (("rce", "remote code", "command injection"),
     ["Remove shell invocation; call APIs with argument arrays and validated input.",
      "Run the service with least privilege and no unnecessary filesystem or network access.",
      "Add regression tests with metacharacter inputs in an isolated lab."]),
    (("csrf", "cross-site request forgery"),
     ["Require unpredictable anti-CSRF tokens on state-changing requests.",
      "Set SameSite cookies appropriately and verify Origin/Referer as defence in depth."]),
    (("open redirect",),
     ["Redirect only to relative paths or an explicit allowlist of destinations.",
      "Reject protocol-relative and backslash variants in regression tests."]),
    (("information disclosure", "info disclosure", "data exposure", "sensitive data"),
     ["Remove the exposed data from the response and from logs, caches, and error messages.",
      "Rotate any secret that was exposed and review access logs for misuse.",
      "Add a response-schema test so extra fields cannot silently return."]),
    (("authentication", "auth bypass", "session"),
     ["Fix the server-side authentication check; never trust client-supplied identity claims.",
      "Invalidate affected sessions and review logs for account misuse.",
      "Add negative authentication tests for expired, forged, and missing credentials."]),
]
DEFAULT_REMEDIATION = [
    "Confirm the root cause in a synthetic lab copy before changing production code.",
    "Fix at the trust boundary where untrusted input first enters the system.",
    "Add a regression test that fails on the vulnerable build and passes on the fix.",
    "Search for the same pattern in sibling endpoints and components.",
]


def normalize_text(value: str) -> str:
    text = unicodedata.normalize("NFKC", str(value or ""))
    text = "".join(c for c in unicodedata.normalize("NFD", text)
                   if unicodedata.category(c) != "Mn")
    text = text.lower()
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def normalize_asset(value: str) -> str:
    text = str(value or "").strip().lower()
    text = re.sub(r"^https?://", "", text)
    text = text.split("/")[0].split("?")[0]
    text = re.sub(r":\d+$", "", text).rstrip(".")
    return text


def _pick(data: dict, field: str) -> str:
    lowered = {str(k).lower().strip(): v for k, v in data.items()}
    for alias in ALIASES[field]:
        if alias in lowered and lowered[alias] not in (None, ""):
            value = lowered[alias]
            if isinstance(value, list):
                return "\n".join(str(v) for v in value)
            return str(value).strip()
    return ""


def normalize_report(data: dict) -> dict:
    report = {field: _pick(data, field) for field in ALIASES}
    if not report["title"]:
        raise ValueError("report is missing a title")
    if not report["asset"]:
        raise ValueError("report is missing an affected asset")
    if not report["vuln_type"]:
        report["vuln_type"] = "unspecified"
    return report


def parse_markdown(text: str) -> dict:
    data: dict[str, str] = {}
    section = None
    buffer: list[str] = []

    def flush():
        if section:
            data[section] = "\n".join(buffer).strip()

    for line in text.splitlines():
        heading = re.match(r"^#{1,3}\s+(.*)$", line)
        if heading:
            flush()
            buffer = []
            title_text = heading.group(1).strip()
            if "title" not in data and line.startswith("# "):
                data["title"] = title_text
                section = None
            else:
                section = normalize_text(title_text).replace(" ", "_")
            continue
        kv = re.match(r"^\s*[-*]?\s*(?:\*\*)?([A-Za-z0-9 ._-]+?)(?:\*\*)?\s*:\s*(.+)$", line)
        if kv and section is None:
            data[kv.group(1).strip().lower()] = kv.group(2).strip()
            continue
        if section:
            buffer.append(line)
    flush()
    # Map section names onto aliases.
    section_map = {
        "description": "description", "steps_to_reproduce": "steps",
        "reproduction": "steps", "evidence": "evidence",
        "expected_result": "expected", "actual_result": "actual",
        "remediation": "remediation", "environment": "environment",
    }
    for src, dst in section_map.items():
        if src in data and dst not in data:
            data[dst] = data[src]
    return normalize_report(data)


def load_report(path: str | Path) -> dict:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, list):
            raise ValueError("expected a single report object, got a list")
        return normalize_report(data)
    return parse_markdown(text)


def load_existing(path: str | Path) -> list[dict]:
    p = Path(path)
    if p.is_dir():
        reports = []
        for child in sorted(p.iterdir()):
            if child.suffix.lower() in {".json", ".md", ".markdown"}:
                reports.append(load_report(child))
        return reports
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("reports", [data])
        return [normalize_report(item) for item in data]
    return [parse_markdown(text)]


def content_hash(report: dict) -> str:
    key = "|".join([
        normalize_text(report["title"]),
        normalize_asset(report["asset"]),
        normalize_text(report["vuln_type"]),
    ])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def simhash(report: dict) -> int:
    tokens = normalize_text(
        f"{report['title']} {report['vuln_type']} {report['description']}"
    ).split()
    weights = [0] * 64
    for token in tokens:
        digest = int(hashlib.md5(token.encode("utf-8")).hexdigest()[:16], 16)
        for bit in range(64):
            weights[bit] += 1 if (digest >> bit) & 1 else -1
    value = 0
    for bit, weight in enumerate(weights):
        if weight > 0:
            value |= 1 << bit
    return value


def _jaccard(a: str, b: str) -> float:
    sa, sb = set(a.split()), set(b.split())
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def similarity(new: dict, existing: dict) -> dict:
    title_a, title_b = normalize_text(new["title"]), normalize_text(existing["title"])
    title_sim = max(_jaccard(title_a, title_b),
                    SequenceMatcher(None, title_a, title_b).ratio())
    asset_match = 1.0 if normalize_asset(new["asset"]) == normalize_asset(existing["asset"]) else 0.0
    type_match = 1.0 if normalize_text(new["vuln_type"]) == normalize_text(existing["vuln_type"]) else 0.0
    hamming = (simhash(new) ^ simhash(existing)).bit_count()
    hash_sim = 1.0 - (hamming / 64.0)
    exact = content_hash(new) == content_hash(existing)
    score = 1.0 if exact else round(
        0.45 * title_sim + 0.25 * asset_match + 0.15 * type_match + 0.15 * hash_sim, 4)
    return {"score": score, "title_similarity": round(title_sim, 4),
            "asset_match": bool(asset_match), "type_match": bool(type_match),
            "hash_similarity": round(hash_sim, 4), "exact_key_match": exact}


def deduplicate(report: dict, existing: list[dict]) -> dict:
    matches = []
    for item in existing:
        sim = similarity(report, item)
        if sim["score"] >= 0.55:
            matches.append({"id": item.get("id") or "(no id)",
                            "title": item["title"], "asset": item["asset"],
                            **sim})
    matches.sort(key=lambda m: m["score"], reverse=True)
    best = matches[0]["score"] if matches else 0.0
    if best >= 0.85:
        verdict = "duplicate"
    elif best >= 0.65:
        verdict = "possible_duplicate"
    else:
        verdict = "unique"
    return {"verdict": verdict, "best_score": best, "matches": matches[:5]}


def reproduction_checklist(report: dict) -> dict:
    fields = {
        "steps_present": bool(report["steps"]),
        "evidence_present": bool(report["evidence"]),
        "expected_present": bool(report["expected"]),
        "actual_present": bool(report["actual"]),
        "environment_present": bool(report["environment"]),
    }
    completeness = round(100 * sum(fields.values()) / len(fields))
    checklist = [
        "Confirm written authorization and scope before touching any system.",
        "Reproduce only in an isolated lab copy with synthetic accounts and synthetic data.",
        "Never test against production, real customer data, or third-party assets.",
        "Record lab build/version, test-account role, and timestamp (UTC).",
        "Follow the researcher steps exactly once; note every deviation.",
        "Capture redacted request/response evidence; strip tokens, cookies, and personal data.",
        "Hash each evidence file (SHA-256) and record the hashes in the ticket.",
        "Run a negative control: the same flow without the reported condition must not trigger.",
        "Record expected result versus actual result in plain language.",
        "Clean up lab accounts/data and confirm no persistence was left behind.",
    ]
    return {"lab_only": True, "completeness_percent": completeness,
            "fields": fields, "checklist": checklist,
            "status": "ready_for_lab" if completeness >= 60 else "needs_researcher_detail"}


def remediation_steps(report: dict) -> list[str]:
    if report["remediation"]:
        return [line.strip("-* ").strip()
                for line in report["remediation"].splitlines() if line.strip()]
    haystack = normalize_text(f"{report['vuln_type']} {report['title']}")
    for keywords, steps in REMEDIATION:
        if any(normalize_text(k) in haystack for k in keywords):
            return list(steps)
    return list(DEFAULT_REMEDIATION)


def triage(report: dict, existing: list[dict] | None = None) -> dict:
    dedupe = deduplicate(report, existing or [])
    scores = {}
    if report["cvss31"]:
        scores["cvss31"] = cvss31_base_score(report["cvss31"])
    if report["cvss40"]:
        scores["cvss40"] = cvss40_base_score(report["cvss40"])
    reproduction = reproduction_checklist(report)
    if dedupe["verdict"] == "duplicate":
        disposition = "close_as_duplicate_pending_analyst_confirmation"
    elif reproduction["status"] != "ready_for_lab":
        disposition = "request_more_detail_from_researcher"
    else:
        disposition = "accept_for_lab_reproduction"
    return {
        "title": report["title"],
        "affected_asset": report["asset"],
        "normalized_asset": normalize_asset(report["asset"]),
        "vuln_type": report["vuln_type"],
        "reporter": report["reporter"] or "(not provided)",
        "content_hash": content_hash(report),
        "deduplication": dedupe,
        "reproduction": reproduction,
        "scores": scores,
        "evidence": report["evidence"] or "(none provided)",
        "description": report["description"] or "(none provided)",
        "steps": report["steps"] or "(none provided)",
        "remediation_steps": remediation_steps(report),
        "disposition": disposition,
        "safety": "Lab reproduction only with synthetic data. No production testing.",
    }


def ticket_markdown(result: dict) -> str:
    lines = [
        f"# Bug Bounty Triage: {result['title']}",
        "",
        f"- **Affected asset:** {result['affected_asset']}",
        f"- **Vulnerability type:** {result['vuln_type']}",
        f"- **Reporter:** {result['reporter']}",
        f"- **Disposition:** {result['disposition']}",
        f"- **Content hash:** `{result['content_hash']}`",
        f"- **Safety:** {result['safety']}",
        "",
        "## Deduplication",
        f"- Verdict: **{result['deduplication']['verdict']}** (best similarity {result['deduplication']['best_score']})",
    ]
    for match in result["deduplication"]["matches"]:
        lines.append(f"- Match {match['id']}: {match['title']} "
                     f"(score {match['score']}, asset match {match['asset_match']}, "
                     f"type match {match['type_match']})")
    if not result["deduplication"]["matches"]:
        lines.append("- No similar existing reports found.")
    lines += ["", "## Scores"]
    if result["scores"]:
        for key, score in result["scores"].items():
            extra = f", MacroVector {score['macrovector']}" if "macrovector" in score else ""
            note = f" {score['note']}" if score.get("note") else ""
            lines.append(f"- {key}: **{score['score']} ({score['severity']})** "
                         f"`{score['vector']}`{extra}.{note}")
    else:
        lines.append("- No CVSS vector supplied; analyst to score after lab reproduction.")
    repro = result["reproduction"]
    lines += ["", "## Lab reproduction checklist",
              f"- Status: {repro['status']} (report completeness {repro['completeness_percent']}%)"]
    lines += [f"- [ ] {item}" for item in repro["checklist"]]
    lines += ["", "## Description", result["description"],
              "", "## Researcher steps", result["steps"],
              "", "## Evidence", result["evidence"],
              "", "## Remediation steps"]
    lines += [f"{n}. {step}" for n, step in enumerate(result["remediation_steps"], 1)]
    lines.append("")
    return "\n".join(lines)
