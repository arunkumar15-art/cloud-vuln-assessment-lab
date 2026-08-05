# Troubleshooting

## "nmap binary not found on this system"
Install Nmap: `sudo apt install nmap` (Debian/Ubuntu) or `brew install nmap`
(macOS). Verify with `which nmap`, and set `NMAP_BINARY` in `.env` if it's
in a non-standard location.

## Scans fail immediately with a permissions-related error
Some scan profiles (`-O`, `-A`) require raw-socket access. Grant the
capability to the nmap binary instead of running the whole app as root:
```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(which nmap)
```
In Docker, the container already runs with `NET_RAW`/`NET_ADMIN`
capabilities added via `docker-compose.yml`.

## "Target is not in the authorized-targets whitelist"
This is expected behavior, not a bug. Add the target (exact IP, hostname,
or CIDR) to `scripts/authorized_targets.txt`. Only add systems you own or
have explicit written authorization to test.

## Scan hangs / times out
Full-port (`-p-`) and aggressive (`-A`) scans can legitimately take
several minutes, especially over a slow or filtered network path. The
default timeout is `SCAN_TIMEOUT_SECONDS=900` (15 minutes) — increase it
in `.env` if needed, and make sure `gunicorn`'s `timeout` in
`docker/gunicorn/gunicorn_config.py` and Nginx's `proxy_read_timeout`
stay above that value.

## PDF report generation fails
The default PDF backend is ReportLab, which has no system dependencies
and should work out of the box. If you've modified `report.py` to use
WeasyPrint instead, install its system libraries:
```bash
sudo apt install libpango-1.0-0 libpangocairo-1.0-0 libcairo2
```

## `sqlalchemy.exc.OperationalError: unable to open database file`
The `database/` directory doesn't exist or isn't writable. `init_db()`
creates it automatically on startup — check file permissions if running
as a restricted user (e.g. the `vulnlab` systemd user), and confirm
`SQLALCHEMY_DATABASE_URI` in `.env`/`config.py` points to a writable path.

## Port 5000 (or 80/443) already in use
Another process is bound to that port. Find and stop it:
```bash
sudo lsof -i :5000
sudo kill <PID>
```
Or change the port Flask/Gunicorn binds to.

## CSRF token errors on form submit
Make sure cookies are enabled in your browser and that you're not mixing
HTTP and HTTPS origins (e.g. accessing via `http://` when `SECRET_KEY`
/session cookies were issued over `https://`, or vice versa after
enabling Certbot).

## Nginx returns 502 Bad Gateway
The Gunicorn/Flask backend isn't running or isn't reachable on the port
Nginx expects. Check:
```bash
sudo systemctl status vuln-lab      # bare-metal deployment
docker compose ps                    # Docker deployment
```

## Login works but dashboard shows no data after a scan
Check `logs/app.log` for exceptions during scan storage
(`_store_parsed_results` in `routes.py`) — a parsing error on unusual
Nmap XML output (e.g. from an unsupported profile combination) would
surface there. Also confirm the scan's `status` in the database is
`completed`, not `failed`.

## NVD API / CVE enrichment not working
The NVD API has a low unauthenticated rate limit. Request a free API key
at https://nvd.nist.gov/developers/request-an-api-key and set
`NVD_API_KEY` in `.env`. CVE enrichment failures are non-fatal — scans
and risk scoring still work without it.
