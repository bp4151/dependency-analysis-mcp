"""Parse security.snyk.io package health HTML."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx
from bs4 import BeautifulSoup

from dependency_analysis_mcp.utils.package_types import normalize_package_type


def snyk_package_url(package_type: str, package_name: str) -> str:
    pt = normalize_package_type(package_type)
    segment = {
        "npm": "npm",
        "pypi": "pip",
        "nuget": "nuget",
        "maven": "maven",
        "cocoapods": "cocoapods",
        "composer": "composer",
        "golang": "golang",
        "go": "golang",
        "rubygems": "rubygems",
        "ruby": "rubygems",
        "unmanaged": "unmanaged",
        "cargo": "cargo",
        "rust": "cargo",
        "swift": "swift",
        "hex": "hex",
        "elixir": "hex",
        "pub": "pub",
        "dart": "pub",
        "conan": "conan",
    }.get(pt)
    if not segment:
        raise ValueError(
            "Unsupported package_type for Snyk package URL. "
            "Use npm, pypi/pip, nuget, maven, cocoapods, composer, golang/go, "
            "rubygems/ruby, unmanaged, cargo/rust, swift, hex/elixir, pub/dart, or conan."
        )
    enc = quote(package_name, safe="@")
    return f"https://security.snyk.io/package/{segment}/{enc}"


def _snyk_criterion_badges(ph: Any) -> dict[str, dict[str, str | None]]:
    """Parse package-health criterion rows (label + assessment badge)."""
    out: dict[str, dict[str, str | None]] = {}
    if ph is None:
        return out
    for li in ph.select("li.criterion-item"):
        lab = li.select_one(".criterion-label")
        badge = li.select_one(".criterion-badge")
        if lab is None or badge is None:
            continue
        key = lab.get_text(strip=True).lower()
        if not key:
            continue
        classes = badge.get("class") or []
        level: str | None = None
        if "badge--success" in classes:
            level = "success"
        elif "badge--warn" in classes:
            level = "warn"
        elif "badge--danger" in classes:
            level = "danger"
        out[key] = {
            "assessment": badge.get_text(strip=True),
            "level": level,
        }
    return out


def format_snyk_dimension_markdown(dim: Any) -> str:
    """Render a Snyk criterion dict (assessment + level) for Markdown summaries."""
    if not isinstance(dim, dict):
        return "—"
    assessment = dim.get("assessment")
    level = dim.get("level")
    if not assessment:
        return "—"
    if level:
        return f"{assessment} ({level})"
    return str(assessment)


def _parse_snyk_advisor_soup(soup: BeautifulSoup) -> dict[str, Any]:
    """Extract advisor fields from parsed security.snyk.io package HTML."""
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    out: dict[str, Any] = {
        "package_name_parsed": None,
        "package_type_parsed": None,
        "package_health_score": None,
        "latest_version_reported": None,
        "security_issues_flag": None,
        "no_vulns_latest_wording_found": False,
        "maintenance": None,
        "community": None,
        "popularity": None,
    }

    h1 = soup.select_one(".package-heading h1.title")
    if h1:
        name = h1.get_text(strip=True)
        if name:
            out["package_name_parsed"] = name

    bc_links = soup.select("nav.breadcrumbs a.breadcrumbs__url")
    if len(bc_links) >= 2:
        eco = bc_links[1].get_text(strip=True)
        if eco:
            out["package_type_parsed"] = normalize_package_type(eco)

    score_el = soup.select_one(".package-health .score-number")
    if score_el:
        raw = score_el.get_text(strip=True)
        if "/" in raw:
            left = raw.split("/", 1)[0].strip()
            if left.isdigit():
                out["package_health_score"] = int(left)

    for item in soup.select(".package-heading .metadata-item"):
        line = item.get_text(" ", strip=True)
        low = line.lower()
        if low.startswith("latest version:"):
            out["latest_version_reported"] = line.split(":", 1)[1].strip()
            break

    ph = soup.select_one(".package-health")
    if ph is not None:
        security_issues: bool | None = None
        for badge in ph.select(".badge"):
            t = badge.get_text(" ", strip=True).lower()
            if "security" not in t:
                continue
            if "no known security" in t:
                security_issues = False
                break
            if "security issues found" in t:
                security_issues = True
                break
        out["security_issues_flag"] = security_issues

        criteria = _snyk_criterion_badges(ph)
        for dim in ("maintenance", "community", "popularity"):
            out[dim] = criteria.get(dim)

    needle = "no vulnerabilities found in the latest version"
    for root in (
        soup.select_one(".package-heading"),
        soup.select_one(".package-health"),
        soup.select_one(".dependencies-container"),
    ):
        if root is not None and needle in root.get_text(" ", strip=True).lower():
            out["no_vulns_latest_wording_found"] = True
            break

    return out


async def fetch_snyk_advisor_page(
    client: httpx.AsyncClient, package_name: str, package_type: str
) -> dict[str, Any]:
    url = snyk_package_url(package_type, package_name)
    r = await client.get(url, follow_redirects=True)
    r.raise_for_status()
    soup = BeautifulSoup(r.text, "html.parser")
    parsed = _parse_snyk_advisor_soup(soup)
    pt = parsed["package_type_parsed"] or normalize_package_type(package_type)
    name = parsed["package_name_parsed"] or package_name
    return {
        "package_name": name,
        "package_type": pt,
        "snyk_package_url": url,
        "package_health_score": parsed["package_health_score"],
        "latest_version_reported": parsed["latest_version_reported"],
        "security_issues_flag": parsed["security_issues_flag"],
        "no_vulns_latest_wording_found": parsed["no_vulns_latest_wording_found"],
        "maintenance": parsed["maintenance"],
        "community": parsed["community"],
        "popularity": parsed["popularity"],
        "note": (
            "Fields are parsed from the public security.snyk.io HTML and may be incomplete "
            "if the page layout changes."
        ),
    }
