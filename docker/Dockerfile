# ============================================================================
# Cloud-Based Vulnerability Assessment Lab — Production Docker Image
# ============================================================================
FROM python:3.12-slim

LABEL maintainer="Cloud-Based Vulnerability Assessment Lab"
LABEL description="Flask app + Nmap scanning engine, served via Gunicorn"

# System dependencies: nmap (scanning), postgres client libs, WeasyPrint/
# reportlab deps, and build tools for any compiled Python packages.
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    libpq-dev \
    gcc \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libcairo2 \
    && rm -rf /var/lib/apt/lists/*

# Least privilege: dedicated non-root application user.
RUN useradd --system --create-home --shell /usr/sbin/nologin vulnlab

# Allow the vulnlab user's nmap to do raw-socket scans without full root.
RUN setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap || true

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p reports/txt reports/xml reports/html reports/pdf database logs \
    && chown -R vulnlab:vulnlab /app

USER vulnlab

EXPOSE 8000

ENV FLASK_ENV=docker \
    PYTHONUNBUFFERED=1

CMD ["gunicorn", "backend.app:create_app()", "-c", "docker/gunicorn/gunicorn_config.py"]
