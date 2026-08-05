"""
Risk scoring engine.

Assigns a risk level (Critical / High / Medium / Low / Info) to each
finding based on:
  - Port/service risk heuristics (well-known risky services/ports)
  - NSE `vuln` / `vulners` script output keywords
  - CVSS score, when available via CVE enrichment (cve_lookup.py)

This is intentionally rule-based and transparent (not a black box),
which is appropriate for a portfolio/academic project and produces
consistent, explainable results.
"""

import re

RISK_ORDER = ["Info", "Low", "Medium", "High", "Critical"]

# Ports/services considered inherently higher risk when exposed.
HIGH_RISK_PORTS = {
    21: ("FTP", "Medium", "FTP often transmits credentials in cleartext. Prefer SFTP/FTPS."),
    23: ("Telnet", "High", "Telnet is unencrypted. Disable and use SSH instead."),
    25: ("SMTP", "Low", "Ensure SMTP relay is authenticated and not open-relay."),
    135: ("MSRPC", "Medium", "Restrict RPC endpoint mapper exposure to trusted networks."),
    139: ("NetBIOS", "Medium", "Legacy SMB/NetBIOS exposure; restrict to internal network."),
    445: ("SMB", "High", "SMB has a long history of critical RCE vulnerabilities (e.g. EternalBlue). Patch and restrict exposure."),
    1433: ("MSSQL", "High", "Database port should not be internet-facing; restrict via security group / firewall."),
    3306: ("MySQL", "High", "Database port should not be internet-facing; restrict via security group / firewall."),
    3389: ("RDP", "High", "RDP is a common ransomware entry vector. Restrict source IPs and enforce MFA."),
    5432: ("PostgreSQL", "High", "Database port should not be internet-facing; restrict via security group / firewall."),
    6379: ("Redis", "Critical", "Redis frequently runs without authentication and allows RCE if exposed publicly."),
    27017: ("MongoDB", "Critical", "MongoDB is frequently found exposed with no authentication, leading to data breaches."),
}

# Keywords found in NSE vuln script output that signal severity.
VULN_KEYWORDS = {
    "Critical": [r"\bCRITICAL\b", r"remote code execution", r"RCE\b", r"CVE-\d{4}-\d{4,7}.*critical"],
    "High": [r"\bVULNERABLE\b", r"exploit", r"backdoor", r"authentication bypass"],
    "Medium": [r"outdated", r"deprecated", r"weak cipher", r"self-signed"],
    "Low": [r"information disclosure", r"banner", r"version detected"],
}


def _risk_from_keywords(text: str) -> str:
    text = text or ""
    for level in ["Critical", "High", "Medium", "Low"]:
        for pattern in VULN_KEYWORDS[level]:
            if re.search(pattern, text, re.IGNORECASE):
                return level
    return "Info"


def score_port(port_entry: dict) -> tuple:
    """Return (risk_level, recommendation) for an open port based on
    well-known service risk, independent of NSE script output."""
    if port_entry.get("state") != "open":
        return "Info", "Port is not open; no immediate action required."

    port_num = port_entry.get("port")
    if port_num in HIGH_RISK_PORTS:
        service_name, risk, rec = HIGH_RISK_PORTS[port_num]
        return risk, rec

    return "Low", "Open port detected. Confirm this service is intended to be exposed and kept patched."


def score_script_output(script: dict) -> tuple:
    """Return (risk_level, recommendation) for an individual NSE script
    result (e.g. from --script vuln or --script http-enum)."""
    output = script.get("output", "")
    script_id = script.get("id", "")

    risk = _risk_from_keywords(output)

    recommendations = {
        "Critical": "Immediate remediation required: patch, disable the service, or restrict network access now.",
        "High": "High priority: schedule patching/mitigation within days, restrict exposure in the interim.",
        "Medium": "Plan remediation in the next patch cycle; review configuration hardening.",
        "Low": "Low priority; monitor and address during routine maintenance.",
        "Info": "Informational finding; no immediate action required.",
    }

    if script_id == "http-enum" and output:
        risk = max(risk, "Low", key=lambda r: RISK_ORDER.index(r))
        recommendations["Low"] = "Enumerated web paths may reveal admin panels, backups, or sensitive files. Review and restrict access."

    return risk, recommendations[risk]


def highest_risk(levels: list) -> str:
    """Return the single highest risk level from a list of risk strings."""
    if not levels:
        return "Info"
    return max(levels, key=lambda r: RISK_ORDER.index(r) if r in RISK_ORDER else 0)
