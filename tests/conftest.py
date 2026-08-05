"""
Shared pytest fixtures for the test suite.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app import create_app
from backend.extensions import db as _db
from backend.models import User


@pytest.fixture
def app():
    application = create_app("testing")
    yield application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def db(app):
    with app.app_context():
        yield _db


@pytest.fixture
def test_user(app, db):
    with app.app_context():
        user = User(username="testuser", email="test@example.com")
        user.set_password("Passw0rd123")
        db.session.add(user)
        db.session.commit()
        return user.id
