import pytest

from bugbounty_triage.cvss import cvss31_base_score, cvss40_base_score, severity


def test_cvss31_critical_known_vector():
    r = cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert r["score"] == 9.8 and r["severity"] == "Critical"


def test_cvss31_scope_changed_xss_known_vector():
    r = cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert r["score"] == 6.1 and r["severity"] == "Medium"


def test_cvss31_no_impact_is_zero():
    r = cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    assert r["score"] == 0.0 and r["severity"] == "None"


def test_cvss31_scope_changed_full_impact_caps_at_10():
    r = cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    assert r["score"] == 10.0


def test_cvss31_rejects_bad_vector():
    with pytest.raises(ValueError):
        cvss31_base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    with pytest.raises(ValueError):
        cvss31_base_score("AV:N/AC:L")


def test_cvss40_full_impact_anchor():
    r = cvss40_base_score(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H")
    assert r["score"] == 10.0 and r["macrovector"] == "000100"


def test_cvss40_vulnerable_only_anchor():
    r = cvss40_base_score(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert r["score"] == 9.3 and r["macrovector"] == "000200"


def test_cvss40_no_impact_zero():
    r = cvss40_base_score(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N")
    assert r["score"] == 0.0


def test_cvss40_local_privileged_lower_than_network():
    net = cvss40_base_score(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    local = cvss40_base_score(
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert local["score"] == 8.5 and local["score"] < net["score"]


def test_cvss40_threat_unproven_lowers_score():
    r = cvss40_base_score(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U")
    assert r["score"] == 8.1


def test_cvss40_rejects_missing_metric():
    with pytest.raises(ValueError):
        cvss40_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H")


def test_severity_bands():
    assert [severity(s) for s in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)] == [
        "None", "Low", "Low", "Medium", "Medium", "High", "High", "Critical"]
