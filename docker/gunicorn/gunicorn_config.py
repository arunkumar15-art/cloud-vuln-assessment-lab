"""
Gunicorn configuration for the Cloud-Based Vulnerability Assessment Lab.

Usage:
    gunicorn "backend.app:create_app()" -c docker/gunicorn/gunicorn_config.py
"""

import multiprocessing

bind = "0.0.0.0:8000"

# Scans can run synchronously within a request (subprocess call), so we
# keep worker count modest and rely on Nginx's proxy_read_timeout plus a
# generous Gunicorn timeout to accommodate long-running scans (full-port,
# aggressive). For higher concurrency, migrate scan execution to a task
# queue (Celery/RQ) — noted as a future enhancement in docs/ARCHITECTURE.md.
workers = max(2, multiprocessing.cpu_count())
worker_class = "sync"
threads = 2

timeout = 950          # Slightly above the app's SCAN_TIMEOUT_SECONDS (900s)
graceful_timeout = 30
keepalive = 5

accesslog = "-"
errorlog = "-"
loglevel = "info"

max_requests = 500
max_requests_jitter = 50
