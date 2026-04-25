"""Orchestrate release sync, Snyk, Scorecard, OSV, and OWASP into one payload."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import httpx

from dependency_analysis_mcp.http_config import DEFAULT_TIMEOUT, USER_AGENT
from dependency_analysis_mcp.github.client import is_github_com_repository_url
from dependency_analysis_mcp.owasp.client import fetch_owasp_third_party_dependency_guidance
from dependency_analysis_mcp.osv.client import recent_critical_vulnerabilities_and_incidents
from dependency_analysis_mcp.registries.client import fetch_registry_latest
from dependency_analysis_mcp.release_sync.client import check_release_sync
from dependency_analysis_mcp.markdown_format import format_dependency_summary_snyk_recent_versions_lines
from dependency_analysis_mcp.scorecard.client import fetch_openssf_scorecard
from dependency_analysis_mcp.snyk.client import fetch_snyk_advisor_page, format_snyk_dimension_markdown
from dependency_analysis_mcp.snyk.version_vulnerabilities import (
    collect_snyk_vulnerabilities_for_recent_versions,
)
from dependency_analysis_mcp.utils.package_types import normalize_package_type


async def dependency_health_summary(
    package_name: str,
    package_type: str,
    repository_url: str,
) -> dict[str, Any]:
    raw_n = os.environ.get("DEPENDENCY_SUMMARY_SNYK_RECENT_VERSIONS", "5").strip()
    try:
        n_recent = int(raw_n)
    except ValueError:
        n_recent = 5
    n_recent = max(1, min(50, n_recent))

    async with httpx.AsyncClient(
        timeout=DEFAULT_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        if is_github_com_repository_url(repository_url):
            sync = await check_release_sync(client, package_name, package_type, repository_url)
        else:
            reg = await fetch_registry_latest(client, package_type, package_name)
            sync = {
                "package_name": package_name,
                "package_type": normalize_package_type(package_type),
                "repository": repository_url.strip(),
                "registry_latest": reg["latest_version"],
                "github_tag_or_release": None,
                "comparison": {
                    "in_sync": None,
                    "uncertain_due_to_non_semver": False,
                    "registry_version": reg["latest_version"],
                    "github_normalized": None,
                },
                "details": {
                    "registry": reg,
                    "github": {
                        "note": (
                            "Registry vs Git tag/release comparison is only implemented for "
                            "github.com repository URLs."
                        )
                    },
                },
            }
        snyk, snyk_recent, scorecard, recent_crit, owasp = await asyncio.gather(
            fetch_snyk_advisor_page(client, package_name, package_type),
            collect_snyk_vulnerabilities_for_recent_versions(
                client, package_name, package_type, n_recent
            ),
            fetch_openssf_scorecard(client, repository_url),
            recent_critical_vulnerabilities_and_incidents(
                client, package_name, package_type
            ),
            fetch_owasp_third_party_dependency_guidance(client),
        )

    snyk_recent_version_vulns: dict[str, Any] = dict(snyk_recent)
    snyk_recent_version_vulns["summary_source_note"] = (
        "Matches tool `check_snyk_vulnerabilities_for_recent_versions` output shape; "
        f"this summary uses **N={n_recent}** (env `DEPENDENCY_SUMMARY_SNYK_RECENT_VERSIONS`, 1–50)."
    )

    _github_release_sync = is_github_com_repository_url(repository_url)
    lines = [
        f"## Dependency health summary: {package_name} ({normalize_package_type(package_type)})",
        "",
    ]
    if _github_release_sync:
        lines.extend(
            [
                "### Release sync (registry vs GitHub)",
                "",
                f"- Registry latest: **{sync['registry_latest']}**",
                f"- GitHub tag/release: **{sync['github_tag_or_release']!s}**",
                f"- In sync (semver): **{sync['comparison']['in_sync']}**",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "### Release sync (registry; GitHub tag comparison skipped)",
                "",
                f"- Registry latest: **{sync['registry_latest']}**",
                "- **GitHub tag/release sync:** not run (requires a `github.com` repository URL).",
                f"- **In sync (semver):** **{sync['comparison']['in_sync']}** (N/A without GitHub comparison)",
                "",
            ]
        )
    lines.extend(
        [
            "### Snyk (security.snyk.io)",
            "",
            f"- URL: {snyk.get('snyk_package_url')}",
            f"- Package health score: **{snyk.get('package_health_score')}**/100",
            f"- Latest version (page): **{snyk.get('latest_version_reported')}**",
            f"- Security issues flag (page): **{snyk.get('security_issues_flag')}**",
            f"- Maintenance: **{format_snyk_dimension_markdown(snyk.get('maintenance'))}**",
            f"- Community: **{format_snyk_dimension_markdown(snyk.get('community'))}**",
            f"- Popularity: **{format_snyk_dimension_markdown(snyk.get('popularity'))}**",
            "",
        ]
    )
    lines.extend(format_dependency_summary_snyk_recent_versions_lines(snyk_recent_version_vulns))
    lines.extend(
        [
            "",
            f"### Critical security (OSV, last {recent_crit['window_days']} days)",
            f"- New **critical** disclosures (by publish date): **{recent_crit['critical_disclosures_count']}**",
            f"- Critical **incident/advisory activity** (modified in window, published earlier): **{recent_crit['critical_incident_activity_count']}**",
            f"- Source: `{recent_crit['source']}` ({recent_crit['osv_ecosystem']})",
            "",
            "### OpenSSF Scorecard",
            f"- Aggregate score: **{scorecard.get('score')}**/10",
            f"- As of: {scorecard.get('date')}",
            f"- API: {scorecard.get('scorecard_api_url')}",
        ]
    )
    if scorecard.get("error"):
        lines.append(f"- Note: {scorecard['error']}")

    lines.extend(
        [
            "",
            "### OWASP third-party dependency guidance",
            "",
            "Practices (aligned with the OWASP *Vulnerable Dependency Management* cheat sheet):",
        ]
    )
    for b in owasp["key_practices"]:
        lines.append(f"- {b}")
    lines.extend(
        [
            "",
            "**References**",
            f"- [Vulnerable Dependency Management Cheat Sheet]({owasp['vulnerable_dependency_management_cheat_sheet_url']})",
            f"- [{owasp['owasp_top_10_dependency_category_label']}]({owasp['owasp_top_10_dependency_category_url']})",
        ]
    )
    if owasp.get("fetch_ok") and owasp.get("cheat_sheet_section_titles"):
        lines.append("")
        lines.append("**Current cheat sheet section outline** (from live OWASP source):")
        for t in owasp["cheat_sheet_section_titles"][:8]:
            lines.append(f"- {t}")
    if owasp.get("excerpt"):
        lines.append("")
        lines.append(f"*Excerpt (abridged):* {owasp['excerpt']}")
    if not owasp.get("fetch_ok") and owasp.get("fetch_error"):
        lines.append("")
        lines.append(
            f"*Note: Could not refresh live cheat sheet ({owasp['fetch_error']}). "
            "Practices and reference links above still apply.*"
        )

    if recent_crit["critical_disclosures_count"] or recent_crit["critical_incident_activity_count"]:
        lines.append("")
        lines.append("#### Recent critical items (sample)")
        for row in recent_crit["critical_disclosures_in_window"][:5]:
            lines.append(
                f"- **NEW** `{row.get('id')}` — {row.get('summary', '')[:120]}"
            )
        for row in recent_crit["critical_incident_activity_in_window"][:5]:
            lines.append(
                f"- **ACTIVITY** `{row.get('id')}` — {row.get('summary', '')[:120]}"
            )

    return {
        "markdown": "\n".join(lines),
        "release_sync": sync,
        "snyk_advisor": snyk,
        "snyk_recent_version_vulnerabilities": snyk_recent_version_vulns,
        "openssf_scorecard": scorecard,
        "recent_critical_security": recent_crit,
        "owasp_dependency_guidance": owasp,
    }
