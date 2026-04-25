"""Registry vs GitHub version comparison."""

from __future__ import annotations

from typing import Any

import httpx

from dependency_analysis_mcp.github.client import fetch_github_release_version, parse_github_repo
from dependency_analysis_mcp.registries.client import fetch_registry_latest
from dependency_analysis_mcp.utils.package_types import normalize_package_type
from dependency_analysis_mcp.utils.versioning import versions_equivalent


async def check_release_sync(
    client: httpx.AsyncClient,
    package_name: str,
    package_type: str,
    repository_url: str,
) -> dict[str, Any]:
    owner, repo = parse_github_repo(repository_url)
    reg = await fetch_registry_latest(client, package_type, package_name)
    gh = await fetch_github_release_version(client, owner, repo)
    reg_v = reg["latest_version"]
    gh_v = gh.get("github_version_hint") or gh.get("github_release_tag")
    eq = versions_equivalent(reg_v, gh_v)
    in_sync = eq is True
    uncertain = eq is None and bool(reg_v and gh_v)
    return {
        "package_name": package_name,
        "package_type": normalize_package_type(package_type),
        "repository": f"github.com/{owner}/{repo}",
        "registry_latest": reg_v,
        "github_tag_or_release": gh.get("github_release_tag"),
        "comparison": {
            "in_sync": in_sync,
            "uncertain_due_to_non_semver": uncertain,
            "registry_version": reg_v,
            "github_normalized": gh_v,
        },
        "details": {"registry": reg, "github": gh},
    }
