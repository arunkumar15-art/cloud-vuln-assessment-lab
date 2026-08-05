"""
Centralized application logging.

Configures a rotating file handler (app.log) plus a console handler.
Also provides `log_event()` to write structured audit events to the
`logs` database table (login attempts, scans started, report downloads).
"""

import logging
import os
from logging.handlers import RotatingFileHandler


def configure_logging(app):
    log_dir = app.config["LOG_DIR"]
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "app.log")

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
    )

    file_handler = RotatingFileHandler(log_file, maxBytes=5 * 1024 * 1024, backupCount=5)
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.INFO)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    console_handler.setLevel(logging.DEBUG if app.debug else logging.INFO)

    app.logger.handlers.clear()
    app.logger.addHandler(file_handler)
    app.logger.addHandler(console_handler)
    app.logger.setLevel(logging.DEBUG if app.debug else logging.INFO)

    return app.logger


def log_event(action: str, details: str = "", user_id: int = None, ip_address: str = None):
    """Persist a structured audit event to the `logs` table.

    Wrapped in try/except so logging failures never break the request.
    """
    from backend.extensions import db
    from backend.models import Log

    try:
        entry = Log(user_id=user_id, action=action, details=details, ip_address=ip_address)
        db.session.add(entry)
        db.session.commit()
    except Exception as exc:  # pragma: no cover - defensive
        db.session.rollback()
        logging.getLogger(__name__).error("Failed to write audit log: %s", exc)
