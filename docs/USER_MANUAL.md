# User Manual

## 1. Creating an Account

1. Navigate to the application URL.
2. Click **Register**.
3. Enter a username (3–32 characters), email, and a password (min 8
   characters with at least one uppercase letter, lowercase letter, and
   digit).
4. Log in with your new credentials.

## 2. Before You Scan: Authorization

This tool only scans targets explicitly listed in
`scripts/authorized_targets.txt` on the server. If you're the operator,
add your own systems (or a lab target like a second EC2 instance /
Metasploitable2 VM) before attempting a scan. **Never add systems you do
not own or lack written authorization to test** — doing so may violate
the Computer Fraud and Abuse Act (US), the Computer Misuse Act (UK), or
equivalent laws elsewhere.

## 3. Running a Scan

1. Click **New Scan** in the navigation bar.
2. Enter the target IP address or hostname.
3. Choose a scan profile:

   | Profile | What it does | Typical duration |
   |---|---|---|
   | Basic | Default port scan | Seconds |
   | Version Detection | Identifies service versions (`-sV`) | ~30s–2min |
   | OS Detection | Fingerprints the target OS (`-O`) | ~30s–2min |
   | Aggressive | OS + version + scripts + traceroute (`-A`) | 1–5min |
   | Full Port Scan | Scans all 65535 ports (`-p-`) | 2–15min |
   | Vulnerability Scan | Runs NSE `vuln` scripts | 2–10min |
   | HTTP Enumeration | Runs NSE `http-enum` (finds web paths) | 1–5min |
   | SSL Enumeration | Checks TLS/SSL cipher strength on port 443 | 30s–2min |

4. Click **Start Scan**. The page will show a spinner while the scan runs
   — this is a synchronous operation, so please be patient for longer
   profiles.
5. On completion, you're redirected to the **Scan Details** page.

## 4. Reading Scan Results

The **Scan Details** page shows:
- **Open Ports / Services**: port number, protocol, state, service name,
  product, and version.
- **OS Detection**: best-guess operating system and confidence percentage.
- **Vulnerabilities**: findings from NSE scripts, each tagged with a
  **risk level** (Critical/High/Medium/Low/Info), a linked CVE ID where
  identified, and a plain-language **recommendation**.
- **Overall Risk**: the highest risk level found across the entire scan.

## 5. Generating & Downloading Reports

1. From a completed scan's detail page, click **Generate Reports**.
2. This creates four files: `.txt`, `.xml`, `.html`, `.pdf`.
3. Go to the **Reports** page to download any of them.

## 6. Scan History

Use the **History** page to search by target, filter by status or risk
level, and page through past scans.

## 7. Settings

Toggle **Dark Mode** from the Settings page (or the moon/sun icon in the
navbar for an instant preview) — your preference is saved to your
account.

## 8. Logging Out

Click your username in the top-right → **Logout**.
