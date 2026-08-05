"""
Authentication blueprint.

Handles registration, login, logout, and Flask-Login user loading.
Passwords are hashed with PBKDF2-SHA256 (via werkzeug.security through
the User model). Sessions are server-side, cookie-based, HttpOnly.
"""

from flask import (
    Blueprint, render_template, redirect, url_for, flash, request, current_app
)
from flask_login import login_user, logout_user, login_required, current_user

from backend.extensions import db, login_manager, limiter
from backend.models import User
from backend.validators import (
    validate_username, validate_email, validate_password_strength, ValidationError
)
from backend.logger import log_event

auth_bp = Blueprint("auth", __name__, template_folder="../frontend/templates/auth")


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour")
def register():
    if current_user.is_authenticated:
        return redirect(url_for("routes.dashboard"))

    if request.method == "POST":
        try:
            username = validate_username(request.form.get("username", ""))
            email = validate_email(request.form.get("email", ""))
            password = validate_password_strength(request.form.get("password", ""))
            confirm = request.form.get("confirm_password", "")

            if password != confirm:
                raise ValidationError("Passwords do not match.")

            if User.query.filter_by(username=username).first():
                raise ValidationError("Username already taken.")
            if User.query.filter_by(email=email).first():
                raise ValidationError("Email already registered.")

            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()

            log_event("USER_REGISTERED", details=username, user_id=user.id,
                       ip_address=request.remote_addr)

            flash("Account created successfully. Please log in.", "success")
            return redirect(url_for("auth.login"))

        except ValidationError as e:
            flash(str(e), "danger")

    return render_template("auth/register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("15 per hour")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("routes.dashboard"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        remember = bool(request.form.get("remember"))

        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password) and user.is_active:
            login_user(user, remember=remember)
            user.last_login_at = db.func.now()
            db.session.commit()

            log_event("LOGIN_SUCCESS", user_id=user.id, ip_address=request.remote_addr)
            flash(f"Welcome back, {user.username}!", "success")

            next_page = request.args.get("next")
            return redirect(next_page or url_for("routes.dashboard"))

        log_event("LOGIN_FAILED", details=f"username={username}",
                   ip_address=request.remote_addr)
        flash("Invalid username or password.", "danger")

    return render_template("auth/login.html")


@auth_bp.route("/logout")
@login_required
def logout():
    log_event("LOGOUT", user_id=current_user.id, ip_address=request.remote_addr)
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
