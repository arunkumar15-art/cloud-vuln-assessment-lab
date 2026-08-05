# API Documentation

The application is primarily server-rendered (Jinja2 templates), but
exposes a small set of routes that can be scripted or called
programmatically. All endpoints below require an authenticated session
cookie (obtained via `/login`) unless noted otherwise. State-changing
POST endpoints require a valid CSRF token from the corresponding form.

## Authentication

### `POST /register`
Create a new account.

| Field | Type | Required |
|---|---|---|
| `username` | string (3–32 chars, alphanumeric/underscore) | Yes |
| `email` | string | Yes |
| `password` | string (min 8 chars, upper/lower/digit) | Yes |
| `confirm_password` | string | Yes |

### `POST /login`
Authenticate and start a session.

| Field | Type | Required |
|---|---|---|
| `username` | string | Yes |
| `password` | string | Yes |
| `remember` | checkbox | No |

### `GET /logout`
Ends the current session.

---

## Dashboard

### `GET /`
Renders the dashboard (stat cards, recent scans, charts).

### `GET /api/dashboard-stats`
Returns JSON for the dashboard's Chart.js visualizations.

**Response:**
```json
{
  "risk_counts": {"Critical": 1, "High": 3, "Medium": 5, "Low": 8, "Info": 12},
  "port_states": {"open": 14, "closed": 6, "filtered": 2}
}
```

---

## Scans

### `GET /scans/new`
Renders the new-scan form.

### `POST /scans/new`
Triggers a new scan. **Synchronous** — the request blocks until the scan
completes or times out (`SCAN_TIMEOUT_SECONDS`, default 900s).

| Field | Type | Required | Notes |
|---|---|---|---|
| `target` | string | Yes | IP or hostname; must be in `scripts/authorized_targets.txt` |
| `profile` | string | Yes | One of: `basic`, `version`, `os`, `aggressive`, `full_port`, `vuln`, `http_enum`, `ssl_enum` |

On success, redirects to `/scans/<id>`. On failure (unauthorized target,
invalid input, nmap error/timeout), redirects back with a flash message.

### `GET /scans/history`
Paginated scan history.

**Query parameters:**
| Param | Type | Description |
|---|---|---|
| `page` | int | Page number (default 1) |
| `search` | string | Filter by target substring |
| `status` | string | `pending` \| `running` \| `completed` \| `failed` |
| `risk` | string | `Critical` \| `High` \| `Medium` \| `Low` \| `Info` |

### `GET /scans/<int:scan_id>`
Renders full details for a single scan: open ports, services, OS
detection, vulnerabilities, and recommendations.

---

## Reports

### `GET /reports`
Lists all generated reports for the current user's scans.

### `POST /scans/<int:scan_id>/generate-reports`
Generates TXT, XML, HTML, and PDF reports for a completed scan. Fails
(with a flash message) if the scan is not yet `completed`.

### `GET /reports/<int:report_id>/download`
Downloads a previously generated report file as an attachment. Returns
`403` if the report does not belong to the current user's scan, `404` if
the underlying file is missing.

---

## Settings

### `GET /settings`
Renders account settings (profile info, dark mode toggle).

### `POST /settings`
Updates preferences.

| Field | Type | Required |
|---|---|---|
| `dark_mode` | checkbox | No |

---

## Error Responses

| Status | Meaning |
|---|---|
| 302 | Redirect (e.g. to `/login` when unauthenticated) |
| 403 | Forbidden (e.g. accessing another user's report) |
| 404 | Resource not found |
| 429 | Rate limit exceeded (login: 15/hour, register: 10/hour, new scan: 20/hour) |
| 500 | Internal server error (logged to `logs/app.log` and the `logs` DB table) |

## Rate Limiting

Enforced via Flask-Limiter, keyed by client IP:
- `/login` — 15 requests/hour
- `/register` — 10 requests/hour
- `/scans/new` (POST) — 20 requests/hour
