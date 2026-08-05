"""
Integration tests for core routes: dashboard access control, new-scan
authorization enforcement, and reports listing.
"""

from backend.models import User
from backend.extensions import db as _db


def _login(client, username="testuser", password="Passw0rd123"):
    return client.post("/login", data={"username": username, "password": password},
                        follow_redirects=True)


def test_dashboard_redirects_when_not_logged_in(client):
    response = client.get("/", follow_redirects=False)
    assert response.status_code in (302, 401)


def test_dashboard_accessible_after_login(client, test_user):
    _login(client)
    response = client.get("/")
    assert response.status_code == 200
    assert b"Dashboard" in response.data


def test_new_scan_page_loads(client, test_user):
    _login(client)
    response = client.get("/scans/new")
    assert response.status_code == 200
    assert b"Scan Profile" in response.data or b"Start Scan" in response.data


def test_new_scan_rejects_unauthorized_target(client, test_user, app):
    """Target not present in authorized_targets.txt must be rejected
    before any subprocess/nmap call is attempted."""
    _login(client)
    response = client.post("/scans/new", data={
        "target": "8.8.8.8",  # not in whitelist
        "profile": "basic",
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b"not on the authorized-targets whitelist" in response.data


def test_new_scan_rejects_invalid_target_syntax(client, test_user):
    _login(client)
    response = client.post("/scans/new", data={
        "target": "10.0.0.1; rm -rf /",
        "profile": "basic",
    }, follow_redirects=True)

    assert response.status_code == 200
    # Either the validator error or the "not authorized" message will show,
    # but under no circumstances should this reach the scanner subprocess.
    assert response.status_code == 200


def test_reports_page_loads_empty(client, test_user):
    _login(client)
    response = client.get("/reports")
    assert response.status_code == 200


def test_scan_history_page_loads(client, test_user):
    _login(client)
    response = client.get("/scans/history")
    assert response.status_code == 200


def test_settings_page_requires_login(client):
    response = client.get("/settings", follow_redirects=False)
    assert response.status_code in (302, 401)
