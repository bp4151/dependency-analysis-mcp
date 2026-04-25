"""Fetch and parse Snyk security.snyk.io per-version vulnerability tables."""

from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import quote, urljoin

import httpx
from bs4 import BeautifulSoup

from dependency_analysis_mcp.registries.recent_versions import fetch_recent_published_versions
from dependency_analysis_mcp.snyk.client import snyk_package_url


def snyk_package_version_page_url(package_type: str, package_name: str, version: str) -> str:
    """Canonical package URL with a trailing encoded version segment."""
    base = snyk_package_url(package_type, package_name).rstrip("/")
    return f"{base}/{quote(str(version).strip(), safe='')}"


_VULN_ID_RE = re.compile(r"(SNYK-[A-Z0-9-]+)", re.IGNORECASE)


def _severity_from_row(row: Any) -> str | None:
    abbr = row.select_one("abbr.severity__text")
    if abbr is not None:
        t = abbr.get_text(strip=True)
        if t:
            return t
        title = (abbr.get("title") or "").strip().lower()
        if "critical" in title:
            return "C"
        if "high" in title:
            return "H"
        if "medium" in title:
            return "M"
        if "low" in title:
            return "L"
    return None


def _vulnerable_ranges_from_row(row: Any) -> list[str]:
    out: list[str] = []
    for chip in row.select(".vulnerable-versions__chip"):
        t = chip.get_text(strip=True)
        if t:
            out.append(t)
    return out


def parse_snyk_version_vulnerabilities_html(html: str) -> list[dict[str, Any]]:
    """
    Parse the Direct Vulnerabilities table from a Snyk package-version HTML page.

    Returns a list of dicts with ``snyk_id``, ``title``, ``severity`` (compact letter if present),
    and ``vulnerable_ranges`` (version constraint chips).
    """
    soup = BeautifulSoup(html, "html.parser")
    table = soup.select_one("table.table")
    if table is None:
        return []
    tbody = table.select_one("tbody")
    if tbody is None:
        return []
    rows = tbody.select("tr.table__row")
    found: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for tr in rows:
        title_a = tr.select_one('a[data-snyk-test="vuln table title"]')
        if title_a is None:
            title_a = tr.select_one('a.anchor[href*="/vuln/SNYK"]')
        if title_a is None:
            continue
        href = title_a.get("href") or ""
        m = _VULN_ID_RE.search(href)
        if not m:
            continue
        snyk_id = m.group(1).upper()
        if snyk_id in seen_ids:
            continue
        seen_ids.add(snyk_id)
        title = title_a.get_text(strip=True) or snyk_id
        abs_href = urljoin("https://security.snyk.io/", href)
        found.append(
            {
                "snyk_id": snyk_id,
                "title": title,
                "severity": _severity_from_row(tr),
                "vulnerable_ranges": _vulnerable_ranges_from_row(tr),
                "vulnerability_url": abs_href,
            }
        )
    return found


async def fetch_snyk_version_vulnerabilities(
    client: httpx.AsyncClient,
    package_name: str,
    package_type: str,
    version: str,
) -> dict[str, Any]:
    """
    GET the public Snyk version page and extract direct vulnerabilities for that version.

    On non-success HTTP status, returns ``vulnerabilities``: [] and ``http_status`` / ``note``.
    """
    url = snyk_package_version_page_url(package_type, package_name, version)
    try:
        r = await client.get(url, follow_redirects=True)
    except httpx.HTTPError as exc:
        return {
            "version": version,
            "snyk_version_url": url,
            "vulnerabilities": [],
            "http_status": None,
            "note": f"Request failed: {exc!r}",
        }
    if r.status_code != 200:
        return {
            "version": version,
            "snyk_version_url": url,
            "vulnerabilities": [],
            "http_status": r.status_code,
            "note": "Snyk did not return a successful HTML page for this version.",
        }
    vulns = parse_snyk_version_vulnerabilities_html(r.text)
    return {
        "version": version,
        "snyk_version_url": url,
        "vulnerabilities": vulns,
        "http_status": r.status_code,
        "vulnerability_count": len(vulns),
    }


_SHARED_NOTE = (
    "Vulnerabilities are parsed from public security.snyk.io HTML per version; "
    "layout changes may affect extraction. Counts reflect rows in the Direct "
    "Vulnerabilities table, not transitive dependency issues."
)


async def collect_snyk_vulnerabilities_for_recent_versions(
    client: httpx.AsyncClient,
    package_name: str,
    package_type: str,
    n: int,
) -> dict[str, Any]:
    """
    Resolve the ``n`` newest registry versions and load each version's Snyk direct vuln table.

    Used by ``check_snyk_vulnerabilities_for_recent_versions`` and ``dependency_health_summary``.
    ``n`` must be between 1 and 50.
    """
    if n < 1 or n > 50:
        return {
            "status": "invalid_input",
            "package_name": package_name,
            "package_type": package_type,
            "message": "N must be between 1 and 50 (inclusive).",
            "received": n,
        }
    try:
        versions = await fetch_recent_published_versions(
            client, package_name, package_type, n
        )
    except Exception as exc:
        return {
            "status": "registry_error",
            "package_name": package_name,
            "package_type": package_type,
            "requested_versions": n,
            "message": str(exc),
        }

    per_version = await asyncio.gather(
        *[
            fetch_snyk_version_vulnerabilities(client, package_name, package_type, ver)
            for ver in versions
        ]
    )
    rows = list(per_version)
    total_vulns = sum(
        int(v.get("vulnerability_count") or len(v.get("vulnerabilities") or []))
        for v in rows
    )
    return {
        "status": "ok",
        "package_name": package_name,
        "package_type": package_type,
        "requested_versions": n,
        "resolved_versions": versions,
        "per_version": rows,
        "total_vulnerability_rows": total_vulns,
        "note": _SHARED_NOTE,
    }
