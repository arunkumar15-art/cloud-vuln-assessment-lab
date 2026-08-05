"""
Input validation.

This module is the primary defense against:
  1. Command injection (strict whitelist regex, no shell metacharacters allowed)
  2. Unauthorized scanning (target must appear in authorized_targets.txt)

No user-supplied string is ever passed to a shell. scanner.py additionally
never uses shell=True, but validation here is the first line of defense.
"""

import ipaddress
import os
import re

# Conservative hostname pattern (RFC 1123-ish): letters, digits, hyphens, dots.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

VALID_PROFILES = {
    "basic": "Basic Scan",
    "version": "Version Detection",
    "os": "OS Detection",
    "aggressive": "Aggressive Scan",
    "full_port": "Full Port Scan",
    "vuln": "Vulnerability Scan",
    "http_enum": "HTTP Enumeration",
    "ssl_enum": "SSL Enumeration",
}


class ValidationError(Exception):
    """Raised when user input fails validation."""


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_valid_hostname(value: str) -> bool:
    return bool(_HOSTNAME_RE.match(value))


def validate_target(target: str) -> str:
    """Validate that `target` is a syntactically safe IP or hostname.

    Returns the normalized (stripped) target on success.
    Raises ValidationError on any failure.
    """
    if not target or not isinstance(target, str):
        raise ValidationError("Target must be a non-empty string.")

    target = target.strip()

    if len(target) > 253:
        raise ValidationError("Target is too long.")

    # Reject anything containing shell/command metacharacters outright,
    # even though subprocess calls never use shell=True. Defense in depth.
    if re.search(r"[;&|`$(){}<>\\\s'\"!*?#]", target):
        raise ValidationError("Target contains illegal characters.")

    if is_valid_ip(target) or is_valid_hostname(target):
        return target

    raise ValidationError("Target is not a valid IP address or hostname.")


def validate_profile(profile: str) -> str:
    if profile not in VALID_PROFILES:
        raise ValidationError(f"Unknown scan profile: {profile}")
    return profile


def load_authorized_targets(filepath: str) -> set:
    """Load the whitelist of authorized scan targets from disk.

    Lines starting with # are treated as comments and skipped.
    Supports exact IPs, hostnames, or CIDR ranges.
    """
    if not os.path.exists(filepath):
        return set()

    targets = set()
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            targets.add(line)
    return targets


def is_authorized_target(target: str, filepath: str) -> bool:
    """Check whether `target` is explicitly authorized for scanning.

    Supports exact match against IPs/hostnames, and CIDR containment
    for IP targets against CIDR entries in the whitelist file.
    """
    authorized = load_authorized_targets(filepath)

    if target in authorized:
        return True

    if is_valid_ip(target):
        ip_obj = ipaddress.ip_address(target)
        for entry in authorized:
            try:
                network = ipaddress.ip_network(entry, strict=False)
                if ip_obj in network:
                    return True
            except ValueError:
                continue

    return False


def validate_username(username: str) -> str:
    username = (username or "").strip()
    if not re.match(r"^[A-Za-z0-9_]{3,32}$", username):
        raise ValidationError(
            "Username must be 3-32 characters: letters, digits, underscore only."
        )
    return username


def validate_email(email: str) -> str:
    email = (email or "").strip()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise ValidationError("Invalid email address.")
    return email


def validate_password_strength(password: str) -> str:
    if not password or len(password) < 8:
        raise ValidationError("Password must be at least 8 characters long.")
    if not re.search(r"[A-Z]", password):
        raise ValidationError("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValidationError("Password must contain at least one lowercase letter.")
    if not re.search(r"\d", password):
        raise ValidationError("Password must contain at least one digit.")
    return password
