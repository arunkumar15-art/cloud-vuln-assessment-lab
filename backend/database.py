"""
Database initialization and helper utilities.

Uses Flask-SQLAlchemy for ORM access. Works transparently with SQLite
(development) and PostgreSQL (Docker / production) via SQLALCHEMY_DATABASE_URI.
"""

import os
from backend.extensions import db


def init_db(app):
    """Create all tables if they do not already exist and ensure
    supporting directories (database/, reports/, logs/) exist."""

    os.makedirs(app.config["REPORTS_DIR"], exist_ok=True)
    os.makedirs(app.config["LOG_DIR"], exist_ok=True)

    for sub in ("txt", "xml", "html", "pdf"):
        os.makedirs(os.path.join(app.config["REPORTS_DIR"], sub), exist_ok=True)

    db_uri = app.config["SQLALCHEMY_DATABASE_URI"]
    if db_uri.startswith("sqlite:///"):
        db_path = db_uri.replace("sqlite:///", "")
        os.makedirs(os.path.dirname(db_path), exist_ok=True)

    with app.app_context():
        # Import models so SQLAlchemy is aware of them before create_all()
        from backend import models  # noqa: F401
        db.create_all()


def reset_db(app):
    """Drop and recreate all tables. Intended for tests / local dev only."""
    with app.app_context():
        db.drop_all()
        db.create_all()
