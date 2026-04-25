"""OpenSSF Scorecard REST client."""

from __future__ import annotations

from typing import Any

import httpx

from dependency_analysis_mcp.scorecard.repo_url import build_scorecard_api_project_path

SCORECARD_BASE = "https://api.securityscorecards.dev/projects"


async def fetch_openssf_scorecard(
    client: httpx.AsyncClient, repository_url: str
) -> dict[str, Any]:
    project_path = build_scorecard_api_project_path(repository_url)
    url = f"{SCORECARD_BASE}/{project_path}"
    r = await client.get(url, follow_redirects=True)
    if r.status_code == 404:
        return {
            "repository": project_path,
            "scorecard_project_path": project_path,
            "error": "No published Scorecard result for this repository (404).",
            "scorecard_api_url": url,
        }
    r.raise_for_status()
    data = r.json()
    checks = data.get("checks") or []
    summary_checks = [
        {
            "name": c.get("name"),
            "score": c.get("score"),
            "reason": (c.get("reason") or "")[:240],
        }
        for c in checks[:25]
    ]
    default_repo_name = project_path
    return {
        "repository": data.get("repo", {}).get("name", default_repo_name),
        "score": data.get("score"),
        "date": data.get("date"),
        "commit": (data.get("repo") or {}).get("commit"),
        "scorecard_version": (data.get("scorecard") or {}).get("version"),
        "checks_sample": summary_checks,
        "checks_total": len(checks),
        "scorecard_api_url": url,
        "scorecard_project_path": project_path,
    }
