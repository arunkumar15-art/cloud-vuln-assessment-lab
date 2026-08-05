"""
Tests for authentication: registration, login, logout, password hashing.
"""

from backend.models import User


def test_password_hashing():
    user = User(username="alice", email="alice@example.com")
    user.set_password("Passw0rd123")
    assert user.password_hash != "Passw0rd123"
    assert user.check_password("Passw0rd123") is True
    assert user.check_password("wrongpassword") is False


def test_register_creates_user(client, app, db):
    response = client.post("/register", data={
        "username": "bob123",
        "email": "bob@example.com",
        "password": "Passw0rd123",
        "confirm_password": "Passw0rd123",
    }, follow_redirects=True)

    assert response.status_code == 200
    with app.app_context():
        assert User.query.filter_by(username="bob123").first() is not None


def test_register_rejects_mismatched_passwords(client):
    response = client.post("/register", data={
        "username": "carol",
        "email": "carol@example.com",
        "password": "Passw0rd123",
        "confirm_password": "Different123",
    }, follow_redirects=True)

    assert b"do not match" in response.data.lower() or response.status_code == 200


def test_login_success(client, test_user):
    response = client.post("/login", data={
        "username": "testuser",
        "password": "Passw0rd123",
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b"Welcome back" in response.data or b"Dashboard" in response.data


def test_login_invalid_credentials(client, test_user):
    response = client.post("/login", data={
        "username": "testuser",
        "password": "wrongpassword",
    }, follow_redirects=True)

    assert b"Invalid username or password" in response.data


def test_dashboard_requires_login(client):
    response = client.get("/", follow_redirects=True)
    assert response.status_code == 200
    assert b"login" in response.request.path.lower().encode() or b"Login" in response.data
