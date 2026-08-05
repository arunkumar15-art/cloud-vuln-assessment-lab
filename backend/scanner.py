"""
Secure Nmap execution engine.

SECURITY DESIGN:
  - subprocess.run() is ALWAYS called with a list of arguments and
    shell=False. User input is NEVER concatenated into a shell string.
  - Only a fixed, hardcoded set of Nmap flags per profile is used.
  - The target is validated (validators.validate_target) AND checked
    against the authorized-targets whitelist BEFORE any subprocess call.
  - A hard timeout is enforced on every scan to prevent resource exhaustion.
  - Output is written to XML (-oX) for reliable, structured parsing.

This module performs vulnerability *detection* only (via Nmap NSE scripts
such as `vuln` and `http-enum`), never exploitation.
"""

import os
import shutil
import subprocess
import time
import uuid

from backend.validators import (
    validate_target, validate_profile, is_authorized_target, ValidationError
)


class ScanAuthorizationError(Exception):
    """Raised when a scan is attempted against a non-whitelisted target."""


class ScanExecutionError(Exception):
    """Raised when the Nmap subprocess fails or times out."""


# Fixed, non-negotiable argument sets per profile. No user input is ever
# interpolated into these lists beyond the pre-validated target string,
# which itself is appended as a single, separate list element.
PROFILE_ARGS = {
    "basic":       [],                                   # nmap <target>
    "version":     ["-sV"],                               # nmap -sV <target>
    "os":          ["-O"],                                 # nmap -O <target>
    "aggressive":  ["-A"],                                 # nmap -A <target>
    "full_port":   ["-p-"],                                # nmap -p- <target>
    "vuln":        ["--script", "vuln"],                   # nmap --script vuln <target>
    "http_enum":   ["--script", "http-enum"],               # nmap --script http-enum <target>
    "ssl_enum":    ["--script", "ssl-enum-ciphers", "-p", "443"],
}


def _nmap_binary(configured_path: str) -> str:
    """Resolve the Nmap binary path, falling back to PATH lookup."""
    if configured_path and os.path.exists(configured_path):
        return configured_path
    found = shutil.which("nmap")
    if not found:
        raise ScanExecutionError("nmap binary not found on this system.")
    return found


def build_command(nmap_binary: str, profile: str, target: str, output_xml_path: str) -> list:
    """Build the exact, fixed argument list for a given profile.

    Returns a list suitable for subprocess.run(..., shell=False).
    """
    if profile not in PROFILE_ARGS:
        raise ValidationError(f"Unsupported scan profile: {profile}")

    args = [nmap_binary, "-Pn"] + PROFILE_ARGS[profile] + ["-oX", output_xml_path, target]
    return args


def run_scan(target: str, profile: str, app_config: dict) -> dict:
    """Execute a validated, authorized Nmap scan.

    Returns a dict: {
        "command": " ".join(args),   # for audit/display only
        "xml_path": str,
        "duration_seconds": float,
    }

    Raises ValidationError / ScanAuthorizationError / ScanExecutionError.
    """
    target = validate_target(target)
    profile = validate_profile(profile)

    whitelist_path = app_config["AUTHORIZED_TARGETS_FILE"]
    if not is_authorized_target(target, whitelist_path):
        raise ScanAuthorizationError(
            f"Target '{target}' is not in the authorized-targets whitelist. "
            f"Add it to {whitelist_path} before scanning. Only scan systems "
            f"you own or have explicit written authorization to test."
        )

    nmap_binary = _nmap_binary(app_config.get("NMAP_BINARY"))

    reports_dir = app_config["REPORTS_DIR"]
    xml_dir = os.path.join(reports_dir, "xml")
    os.makedirs(xml_dir, exist_ok=True)

    file_id = uuid.uuid4().hex[:12]
    xml_path = os.path.join(xml_dir, f"scan_{file_id}.xml")

    command = build_command(nmap_binary, profile, target, xml_path)
    timeout = app_config.get("SCAN_TIMEOUT_SECONDS", 900)

    start = time.monotonic()
    try:
        result = subprocess.run(
            command,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanExecutionError(
            f"Scan timed out after {timeout} seconds for target '{target}'."
        ) from exc
    except OSError as exc:
        raise ScanExecutionError(f"Failed to execute nmap: {exc}") from exc

    duration = time.monotonic() - start

    if result.returncode != 0 and not os.path.exists(xml_path):
        raise ScanExecutionError(
            f"nmap exited with code {result.returncode}: {result.stderr.strip()[:500]}"
        )

    return {
        "command": " ".join(command),
        "xml_path": xml_path,
        "duration_seconds": round(duration, 2),
        "stderr": result.stderr.strip()[:2000] if result.stderr else "",
    }
