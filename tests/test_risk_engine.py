"""
Tests for the risk scoring engine.
"""

from backend.risk_engine import score_port, score_script_output, highest_risk


def test_open_high_risk_port():
    risk, rec = score_port({"port": 3389, "state": "open"})
    assert risk == "High"
    assert "RDP" in rec or "restrict" in rec.lower()


def test_open_critical_risk_port():
    risk, rec = score_port({"port": 6379, "state": "open"})
    assert risk == "Critical"


def test_open_unknown_port_defaults_low():
    risk, rec = score_port({"port": 8081, "state": "open"})
    assert risk == "Low"


def test_closed_port_is_info():
    risk, rec = score_port({"port": 80, "state": "closed"})
    assert risk == "Info"


def test_script_output_vulnerable_keyword_high():
    risk, rec = score_script_output({
        "id": "vulners",
        "output": "VULNERABLE: CVE-2021-1234 remote code execution possible",
    })
    assert risk in ("Critical", "High")


def test_script_output_benign_is_info():
    risk, rec = score_script_output({"id": "banner", "output": "SSH-2.0-OpenSSH_8.9"})
    assert risk in ("Info", "Low")


def test_highest_risk_picks_max():
    assert highest_risk(["Low", "Critical", "Medium"]) == "Critical"
    assert highest_risk([]) == "Info"
    assert highest_risk(["Info", "Low"]) == "Low"
