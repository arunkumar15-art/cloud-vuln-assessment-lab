"""
Application configuration.

All secrets and environment-specific values are read from environment
variables (see .env.example). Never hardcode credentials here.
"""

import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class BaseConfig:
    """Shared configuration across all environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "change-me-in-.env")

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session / cookie security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    WTF_CSRF_TIME_LIMIT = None

    # File system paths
    REPORTS_DIR = os.path.join(BASE_DIR, "reports")
    LOG_DIR = os.path.join(BASE_DIR, "logs")
    AUTHORIZED_TARGETS_FILE = os.path.join(BASE_DIR, "scripts", "authorized_targets.txt")

    # Scanning limits
    NMAP_BINARY = os.environ.get("NMAP_BINARY", "/usr/bin/nmap")
    SCAN_TIMEOUT_SECONDS = int(os.environ.get("SCAN_TIMEOUT_SECONDS", 900))
    MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", 2))

    # CVE lookup
    NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
    NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # Rate limiting
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")


class DevelopmentConfig(BaseConfig):
    DEBUG = True
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'database', 'vuln_lab.db')}"
    )
    SESSION_COOKIE_SECURE = False


class DockerConfig(BaseConfig):
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        "postgresql+psycopg2://vulnlab:vulnlab@db:5432/vulnlab",
    )
    SESSION_COOKIE_SECURE = False


class ProductionConfig(BaseConfig):
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL")
    SESSION_COOKIE_SECURE = True

    def __init__(self):
        if not self.SQLALCHEMY_DATABASE_URI:
            raise RuntimeError("DATABASE_URL must be set in production.")
        if self.SECRET_KEY == "change-me-in-.env":
            raise RuntimeError("SECRET_KEY must be set to a strong random value in production.")


class TestingConfig(BaseConfig):
    TESTING = True
    DEBUG = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False
    SESSION_COOKIE_SECURE = False


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "docker": DockerConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}


def get_config(env_name: str = None):
    """Return the config class matching FLASK_ENV (defaults to development)."""
    env_name = env_name or os.environ.get("FLASK_ENV", "development")
    return CONFIG_MAP.get(env_name, DevelopmentConfig)
