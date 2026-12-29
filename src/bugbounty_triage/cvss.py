"""CVSS scoring.

CVSS 3.1 base score follows the FIRST specification formula exactly,
including its Roundup function.

CVSS 4.0 has no closed-form formula: FIRST scores it from a 270-entry
MacroVector lookup table plus interpolation. This module computes the
MacroVector (EQ1-EQ6) exactly as specified and then produces a calibrated
*estimate* anchored to published FIRST examples (full impact = 10.0,
vulnerable-system-only high impact = 9.3, no impact = 0.0). Treat the 4.0
number as a triage estimate and verify the final score with the FIRST
calculator before disclosure or payout decisions. That limitation is stated
in the README rather than hidden.
"""
from __future__ import annotations

import math


def severity(score: float) -> str:
    if score <= 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def parse_vector(vector: str, version: str) -> dict[str, str]:
    vector = vector.strip()
    prefix = f"CVSS:{version}/"
    if not vector.startswith(prefix):
        raise ValueError(f"vector must start with {prefix}")
    metrics: dict[str, str] = {}
    for part in vector[len(prefix):].split("/"):
        if not part:
            continue
        if ":" not in part:
            raise ValueError(f"malformed metric: {part!r}")
        key, value = part.split(":", 1)
        if key in metrics:
            raise ValueError(f"duplicate metric: {key}")
        metrics[key] = value
    return metrics


def _require(metrics: dict[str, str], allowed: dict[str, set[str]]) -> None:
    for key, values in allowed.items():
        if key not in metrics:
            raise ValueError(f"missing required metric: {key}")
        if metrics[key] not in values:
            raise ValueError(f"invalid value for {key}: {metrics[key]!r}")


def _roundup(value: float) -> float:
    """FIRST CVSS 3.1 Roundup: smallest 1-decimal number >= value."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


_V31_ALLOWED = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "R"},
    "S": {"U", "C"},
    "C": {"N", "L", "H"},
    "I": {"N", "L", "H"},
    "A": {"N", "L", "H"},
}


def cvss31_base_score(vector: str) -> dict:
    m = parse_vector(vector, "3.1")
    _require(m, _V31_ALLOWED)
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
    ac = {"L": 0.77, "H": 0.44}[m["AC"]]
    if m["S"] == "U":
        pr = {"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
    else:
        pr = {"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]]
    ui = {"N": 0.85, "R": 0.62}[m["UI"]]
    impact_values = {"N": 0.0, "L": 0.22, "H": 0.56}
    c, i, a = (impact_values[m[k]] for k in ("C", "I", "A"))
    isc_base = 1 - ((1 - c) * (1 - i) * (1 - a))
    if m["S"] == "U":
        impact = 6.42 * isc_base
    else:
        # FIRST: ISC for Scope Changed, and Impact equals that ISC.
        impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        score = 0.0
    elif m["S"] == "U":
        score = _roundup(min(impact + exploitability, 10))
    else:
        score = _roundup(min(1.08 * (impact + exploitability), 10))
    return {"version": "3.1", "vector": vector.strip(), "score": round(score, 1),
            "severity": severity(score), "official_formula": True}


_V40_ALLOWED = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "AT": {"N", "P"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"},
    "VI": {"H", "L", "N"},
    "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"},
    "SI": {"H", "L", "N"},
    "SA": {"H", "L", "N"},
}


def cvss40_macrovector(m: dict[str, str]) -> str:
    """EQ1-EQ6 levels for a base vector (E and requirements default worst case)."""
    easiest = [m["AV"] == "N", m["PR"] == "N", m["UI"] == "N"]
    if m["AV"] == "P" or not any(easiest):
        eq1 = 2
    elif all(easiest):
        eq1 = 0
    else:
        eq1 = 1
    eq2 = 0 if (m["AC"] == "L" and m["AT"] == "N") else 1
    vuln = [m["VC"], m["VI"], m["VA"]]
    if m["VC"] == "H" and m["VI"] == "H":
        eq3 = 0
    elif "H" in vuln:
        eq3 = 1
    else:
        eq3 = 2
    sub = [m["SC"], m["SI"], m["SA"]]
    eq4 = 1 if "H" in sub else 2
    eq5 = {"A": 0, "X": 0, "P": 1, "U": 2}.get(m.get("E", "X"), 0)
    # Requirements default to High, so EQ6 is 0 when a paired impact is High.
    eq6 = 0 if "H" in vuln else 1
    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def cvss40_base_score(vector: str) -> dict:
    m = parse_vector(vector, "4.0")
    _require(m, _V40_ALLOWED)
    if "E" in m and m["E"] not in {"X", "A", "P", "U"}:
        raise ValueError(f"invalid value for E: {m['E']!r}")
    macro = cvss40_macrovector(m)
    impact_keys = ("VC", "VI", "VA", "SC", "SI", "SA")
    if all(m[k] == "N" for k in impact_keys):
        return {"version": "4.0", "vector": vector.strip(), "score": 0.0,
                "severity": "None", "macrovector": macro, "official_formula": False,
                "note": "Estimate; verify with the FIRST CVSS 4.0 calculator."}
    level = {"H": 1.0, "L": 0.45, "N": 0.0}
    vuln_norm = 0.35 * level[m["VC"]] + 0.40 * level[m["VI"]] + 0.25 * level[m["VA"]]
    sub_norm = 0.35 * level[m["SC"]] + 0.40 * level[m["SI"]] + 0.25 * level[m["SA"]]
    # Anchors: vuln-only max = 9.3, both-system max = 10.0 (FIRST examples).
    impact_raw = 9.3 * max(vuln_norm, 0.85 * sub_norm) + 0.7 * min(vuln_norm, sub_norm)
    exploit_parts = [
        {"N": 1.0, "A": 0.7, "L": 0.4, "P": 0.1}[m["AV"]],
        {"L": 1.0, "H": 0.6}[m["AC"]],
        {"N": 1.0, "P": 0.7}[m["AT"]],
        {"N": 1.0, "L": 0.6, "H": 0.3}[m["PR"]],
        {"N": 1.0, "P": 0.7, "A": 0.4}[m["UI"]],
    ]
    exploit_factor = 0.55 + 0.45 * (sum(exploit_parts) / len(exploit_parts))
    threat_factor = {"A": 1.0, "X": 1.0, "P": 0.95, "U": 0.87}[m.get("E", "X")]
    score = round(min(10.0, impact_raw * exploit_factor * threat_factor), 1)
    return {"version": "4.0", "vector": vector.strip(), "score": score,
            "severity": severity(score), "macrovector": macro,
            "official_formula": False,
            "note": "Estimate; verify with the FIRST CVSS 4.0 calculator."}
