"""Registry HTTP clients and GitHub link extraction."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx
from packaging.version import InvalidVersion, Version

from dependency_analysis_mcp.github.client import github_https_from_text, parse_github_repo
from dependency_analysis_mcp.utils.package_types import normalize_package_type
from dependency_analysis_mcp.utils.versioning import pick_latest_semver


async def fetch_registry_latest(
    client: httpx.AsyncClient, package_type: str, package_name: str
) -> dict[str, Any]:
    pt = normalize_package_type(package_type)
    if pt == "npm":
        path = quote(package_name, safe="@")
        r = await client.get(f"https://registry.npmjs.org/{path}", follow_redirects=True)
        r.raise_for_status()
        data = r.json()
        latest = (data.get("dist-tags") or {}).get("latest")
        if not latest:
            raise ValueError("npm registry response missing dist-tags.latest")
        return {"package_manager": "npm", "latest_version": latest, "source": "registry.npmjs.org"}

    if pt == "pypi":
        name = package_name.strip()
        r = await client.get(f"https://pypi.org/pypi/{quote(name)}/json", follow_redirects=True)
        r.raise_for_status()
        ver = r.json()["info"]["version"]
        return {"package_manager": "pypi", "latest_version": ver, "source": "pypi.org"}

    if pt == "nuget":
        pid = package_name.strip().lower()
        r = await client.get(
            f"https://api.nuget.org/v3-flatcontainer/{quote(pid, safe='')}/index.json",
            follow_redirects=True,
        )
        r.raise_for_status()
        vers = r.json().get("versions") or []
        latest = pick_latest_semver(vers)
        if not latest:
            raise ValueError("NuGet index returned no versions")
        return {"package_manager": "nuget", "latest_version": latest, "source": "api.nuget.org"}

    raise ValueError(
        f"Unsupported package_type {package_type!r}. Use npm, pypi, or nuget."
    )


async def iter_nuget_catalog_entries(
    client: httpx.AsyncClient, package_id: str
) -> list[dict[str, Any]]:
    """Load all catalogEntry dicts from NuGet v3 registration (handles paged indexes)."""
    pid = package_id.strip().lower()
    idx_url = f"https://api.nuget.org/v3/registration5-gz-semver2/{quote(pid, safe='')}/index.json"
    r = await client.get(idx_url, follow_redirects=True)
    r.raise_for_status()
    data = r.json()
    out: list[dict[str, Any]] = []
    for item in data.get("items") or []:
        if item.get("items"):
            for sub in item["items"]:
                ce = sub.get("catalogEntry")
                if isinstance(ce, dict):
                    out.append(ce)
            continue
        page_url = item.get("@id")
        if not page_url:
            continue
        pr = await client.get(page_url, follow_redirects=True)
        pr.raise_for_status()
        for sub in pr.json().get("items") or []:
            ce = sub.get("catalogEntry")
            if isinstance(ce, dict):
                out.append(ce)
    return out


def _pick_latest_catalog_entry(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not entries:
        return None
    scored: list[tuple[Version, dict[str, Any]]] = []
    for ce in entries:
        v = ce.get("version")
        if not v or not isinstance(v, str):
            continue
        try:
            scored.append((Version(v), ce))
        except InvalidVersion:
            continue
    if not scored:
        return entries[-1]
    stable = [(pv, ce) for pv, ce in scored if not pv.is_prerelease]
    pool = stable or scored
    return max(pool, key=lambda x: x[0])[1]


def _github_from_npm_registry_payload(data: dict[str, Any]) -> tuple[str | None, str | None]:
    repo = data.get("repository")
    url: str | None
    if isinstance(repo, str):
        url = repo
    elif isinstance(repo, dict):
        url = repo.get("url")
    else:
        url = None
    gh = github_https_from_text(url) if url else None
    if gh:
        return gh, "npm.package.repository"
    bugs = data.get("bugs")
    if isinstance(bugs, dict):
        bu = bugs.get("url")
        gh = github_https_from_text(bu) if isinstance(bu, str) else None
        if gh:
            return gh, "npm.package.bugs.url"
    return None, None


def _pypi_project_url_priority(label: str) -> int:
    l = label.lower()
    hints = (
        "github",
        "source",
        "repository",
        "code",
        "development",
        "homepage",
        "home",
        "url",
    )
    for i, h in enumerate(hints):
        if h in l:
            return i
    return len(hints)


def _github_from_pypi_info(info: dict[str, Any]) -> tuple[str | None, str | None]:
    urls = info.get("project_urls")
    pairs: list[tuple[str, str]] = []
    if isinstance(urls, dict):
        for k, v in urls.items():
            if isinstance(k, str) and isinstance(v, str):
                pairs.append((k, v))
    pairs.sort(key=lambda kv: _pypi_project_url_priority(kv[0]))
    for label, v in pairs:
        gh = github_https_from_text(v)
        if gh:
            return gh, f"pypi.info.project_urls[{label}]"
    for field in ("home_page", "download_url"):
        v = info.get(field)
        if isinstance(v, str):
            gh = github_https_from_text(v)
            if gh:
                return gh, f"pypi.info.{field}"
    return None, None


def _github_from_nuget_catalog_entry(ce: dict[str, Any]) -> tuple[str | None, str | None]:
    repo = ce.get("repository")
    if isinstance(repo, dict):
        u = repo.get("url")
        if isinstance(u, str):
            gh = github_https_from_text(u)
            if gh:
                return gh, "nuget.catalogEntry.repository.url"
    elif isinstance(repo, str):
        gh = github_https_from_text(repo)
        if gh:
            return gh, "nuget.catalogEntry.repository"
    pu = ce.get("projectUrl")
    if isinstance(pu, str):
        gh = github_https_from_text(pu)
        if gh:
            return gh, "nuget.catalogEntry.projectUrl"
    return None, None


async def resolve_package_github_repository(
    client: httpx.AsyncClient, package_name: str, package_type: str
) -> dict[str, Any]:
    """
    Resolve a canonical GitHub repo URL from npm / PyPI / NuGet package metadata.

    Used as input for check_package_release_sync and check_openssf_scorecard.
    """
    pt = normalize_package_type(package_type)
    out: dict[str, Any] = {
        "package_name": package_name,
        "package_type": pt,
        "github_repository_url": None,
        "owner": None,
        "repo": None,
        "source_field": None,
    }
    if pt == "npm":
        path = quote(package_name, safe="@")
        r = await client.get(f"https://registry.npmjs.org/{path}", follow_redirects=True)
        r.raise_for_status()
        data = r.json()
        gh, src = _github_from_npm_registry_payload(data)
        if gh:
            owner, repo = parse_github_repo(gh)
            out.update(
                {
                    "github_repository_url": gh,
                    "owner": owner,
                    "repo": repo,
                    "source_field": src,
                }
            )
        else:
            out["note"] = "No GitHub URL found in npm package.repository or bugs.url."
        return out

    if pt == "pypi":
        name = package_name.strip()
        r = await client.get(
            f"https://pypi.org/pypi/{quote(name)}/json", follow_redirects=True
        )
        r.raise_for_status()
        info = r.json().get("info") or {}
        gh, src = _github_from_pypi_info(info)
        if gh:
            owner, repo = parse_github_repo(gh)
            out.update(
                {
                    "github_repository_url": gh,
                    "owner": owner,
                    "repo": repo,
                    "source_field": src,
                }
            )
        else:
            out["note"] = (
                "No GitHub URL found in PyPI project_urls, home_page, or download_url."
            )
        return out

    if pt == "nuget":
        entries = await iter_nuget_catalog_entries(client, package_name)
        ce = _pick_latest_catalog_entry(entries)
        if not ce:
            out["note"] = "NuGet registration contained no catalog entries."
            return out
        gh, src = _github_from_nuget_catalog_entry(ce)
        out["nuget_catalog_version"] = ce.get("version")
        if gh:
            owner, repo = parse_github_repo(gh)
            out.update(
                {
                    "github_repository_url": gh,
                    "owner": owner,
                    "repo": repo,
                    "source_field": src,
                }
            )
        else:
            out["note"] = (
                "No GitHub URL on the latest NuGet catalog entry "
                "(repository / projectUrl may point elsewhere)."
            )
        return out

    raise ValueError(
        f"Unsupported package_type {package_type!r}. Use npm, pypi, or nuget."
    )
