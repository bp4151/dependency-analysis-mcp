"""OSV (Open Source Vulnerabilities) query and criticality helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError

from dependency_analysis_mcp.utils.package_types import normalize_package_type

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
RECENT_SECURITY_WINDOW_DAYS = 30
CRITICAL_CVSS3_MIN = 9.0
CRITICAL_CVSS4_MIN = 9.0


def osv_ecosystem(package_type: str) -> str:
    pt = normalize_package_type(package_type)
    m = {"npm": "npm", "pypi": "PyPI", "nuget": "NuGet"}
    if pt not in m:
        raise ValueError(f"Unsupported package_type for OSV: {package_type!r}")
    return m[pt]


def parse_osv_datetime(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def vuln_is_critical(vuln: dict[str, Any]) -> bool:
    """GitHub advisory CRITICAL label or CVSS v3/v4 base score in critical range."""
    ds = vuln.get("database_specific")
    if isinstance(ds, dict):
        ghs = ds.get("severity")
        if isinstance(ghs, str) and ghs.strip().upper() == "CRITICAL":
            return True
    for item in vuln.get("severity") or []:
        if not isinstance(item, dict):
            continue
        score_str = item.get("score")
        if not isinstance(score_str, str):
            continue
        stype = str(item.get("type", ""))
        try:
            if "CVSS_V3" in stype or "CVSS_3" in stype:
                if float(CVSS3(score_str).base_score) >= CRITICAL_CVSS3_MIN:
                    return True
            if "CVSS_V4" in stype or "CVSS_4" in stype:
                c4 = CVSS4(score_str)
                sev = (getattr(c4, "severity", None) or "").lower()
                if sev == "critical" or float(c4.base_score) >= CRITICAL_CVSS4_MIN:
                    return True
        except (CVSSError, ValueError, TypeError, ArithmeticError):
            continue
    return False


def _summarize_osv_vuln(vuln: dict[str, Any]) -> dict[str, Any]:
    ds = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
    return {
        "id": vuln.get("id"),
        "summary": (vuln.get("summary") or "")[:280],
        "published": vuln.get("published"),
        "modified": vuln.get("modified"),
        "aliases": (vuln.get("aliases") or [])[:6],
        "github_severity": ds.get("severity"),
    }


async def recent_critical_vulnerabilities_and_incidents(
    client: httpx.AsyncClient,
    package_name: str,
    package_type: str,
    days: int = RECENT_SECURITY_WINDOW_DAYS,
) -> dict[str, Any]:
    """
    Use OSV (Open Source Vulnerabilities) to find **critical** issues tied to the package.

    - **Disclosures**: ``published`` within the last ``days`` (new critical CVEs/advisories).
    - **Incident-style activity**: ``modified`` within the window but ``published`` before it
      (e.g. advisory refreshed, metadata or severity updates on existing critical issues).
    """
    ecosystem = osv_ecosystem(package_type)
    r = await client.post(
        OSV_QUERY_URL,
        json={"package": {"name": package_name, "ecosystem": ecosystem}},
        follow_redirects=True,
    )
    r.raise_for_status()
    body = r.json()
    vulns_raw = body.get("vulns") or []
    if not isinstance(vulns_raw, list):
        vulns_raw = []

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)

    new_critical: list[dict[str, Any]] = []
    incident_updates: list[dict[str, Any]] = []

    for v in vulns_raw:
        if not isinstance(v, dict):
            continue
        if not vuln_is_critical(v):
            continue
        pub = parse_osv_datetime(v.get("published"))
        mod = parse_osv_datetime(v.get("modified")) or pub
        summ = _summarize_osv_vuln(v)
        if pub and pub >= cutoff:
            new_critical.append(summ)
        elif mod and mod >= cutoff and (pub is None or pub < cutoff):
            incident_updates.append(summ)

    cap = 25
    return {
        "package_name": package_name,
        "package_type": normalize_package_type(package_type),
        "osv_ecosystem": ecosystem,
        "source": OSV_QUERY_URL,
        "window_days": days,
        "window_start_utc": cutoff.isoformat(),
        "critical_disclosures_in_window": new_critical[:cap],
        "critical_incident_activity_in_window": incident_updates[:cap],
        "critical_disclosures_count": len(new_critical),
        "critical_incident_activity_count": len(incident_updates),
        "osv_vulnerabilities_returned": len(vulns_raw),
        "note": (
            "Critical = GitHub advisory severity CRITICAL and/or CVSS v3 base ≥ "
            f"{CRITICAL_CVSS3_MIN} / CVSS v4 labeled Critical or base ≥ {CRITICAL_CVSS4_MIN}. "
            "Data is from the public OSV API and may omit ecosystem-specific issues."
        ),
    }
