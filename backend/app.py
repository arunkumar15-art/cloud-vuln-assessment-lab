"""
Flask application factory.

Run locally with:
    export FLASK_APP=backend.app:create_app
    flask run

Or directly:
    python backend/app.py

Production (Gunicorn):
    gunicorn "backend.app:create_app()" -c docker/gunicorn/gunicorn_config.py
"""

import os
from flask import Flask, render_template
from dotenv import load_dotenv

load_dotenv()

from backend.config import get_config
from backend.extensions import db, login_manager, csrf, limiter
from backend.database import init_db
from backend.logger import configure_logging


def create_app(config_name: str = None) -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(os.path.dirname(__file__), "..", "frontend", "templates"),
        static_folder=os.path.join(os.path.dirname(__file__), "..", "frontend", "static"),
    )
    app.config.from_object(get_config(config_name))

    # --- Extensions ---
    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # --- Logging ---
    configure_logging(app)

    # --- Database ---
    init_db(app)

    # --- Blueprints ---
    from backend.auth import auth_bp
    from backend.routes import routes_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(routes_bp)

    # --- Context processors ---
    @app.context_processor
    def inject_globals():
        from flask_login import current_user
        return {"current_user": current_user}

    # --- Error handlers ---
    @app.errorhandler(403)
    def forbidden(e):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def server_error(e):
        app.logger.exception("Internal server error: %s", e)
        return render_template("errors/500.html"), 500

    # --- Security headers ---
    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    app.logger.info("Cloud-Based Vulnerability Assessment Lab started (env=%s)",
                     config_name or os.environ.get("FLASK_ENV", "development"))

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="0.0.0.0", port=5000, debug=application.config.get("DEBUG", False))
