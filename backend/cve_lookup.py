"""
CVE enrichment via the NVD (National Vulnerability Database) REST API.

Best-effort, network-dependent, and cached in-process per scan to avoid
hammering the API. Never blocks scan storage if the API is unreachable
or rate-limited — failures degrade gracefully to "no enrichment".
"""

import re
import time
import requests
import logging

logger = logging.getLogger(__name__)

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}")

_cache = {}


def extract_cve_ids(text: str) -> list:
    """Extract unique CVE identifiers mentioned in NSE script output."""
    if not text:
        return []
    return sorted(set(CVE_PATTERN.findall(text)))


def lookup_cve(cve_id: str, api_base_url: str, api_key: str = "", timeout: int = 5) -> dict:
    """Fetch CVSS score / summary for a CVE ID from the NVD API.

    Returns {"cve_id": ..., "cvss_score": float|None, "summary": str}
    On any failure, returns cvss_score=None and an empty summary rather
    than raising — CVE enrichment is a nice-to-have, not a hard dependency.
    """
    if cve_id in _cache:
        return _cache[cve_id]

    headers = {"apiKey": api_key} if api_key else {}
    result = {"cve_id": cve_id, "cvss_score": None, "summary": ""}

    try:
        resp = requests.get(
            api_base_url,
            params={"cveId": cve_id},
            headers=headers,
            timeout=timeout,
        )
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulnerabilities", [])
            if vulns:
                cve_data = vulns[0].get("cve", {})
                metrics = cve_data.get("metrics", {})

                score = None
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if key in metrics and metrics[key]:
                        score = metrics[key][0]["cvssData"].get("baseScore")
                        break

                descriptions = cve_data.get("descriptions", [])
                summary = next(
                    (d["value"] for d in descriptions if d.get("lang") == "en"), ""
                )

                result["cvss_score"] = score
                result["summary"] = summary[:500]
        elif resp.status_code == 429:
            logger.warning("NVD API rate limit hit for %s", cve_id)
            time.sleep(1)
    except requests.RequestException as exc:
        logger.warning("NVD API lookup failed for %s: %s", cve_id, exc)

    _cache[cve_id] = result
    return result
