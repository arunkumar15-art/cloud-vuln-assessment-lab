"""
Custom view decorators.
"""

from functools import wraps
from flask import abort
from flask_login import current_user


def admin_required(view_func):
    """Restrict a view to admin users only (Flask-Login must already
    guarantee authentication via @login_required applied alongside this)."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return view_func(*args, **kwargs)

    return wrapped
