"""GitHub API and URL normalization."""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import unquote, urlparse

import httpx

from dependency_analysis_mcp.http_config import USER_AGENT
from dependency_analysis_mcp.utils.versioning import normalize_version_label, pick_latest_semver


def github_headers() -> dict[str, str]:
    h = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def github_https_from_text(text: str | None) -> str | None:
    """Normalize common npm/git/PyPI URL shapes to https://github.com/owner/repo."""
    if not text or not isinstance(text, str):
        return None
    raw = text.strip()
    if not raw:
        return None
    shorthand = raw.removeprefix("github:").split("#")[0].strip()
    if shorthand and "/" in shorthand and "://" not in shorthand:
        owner, _, rest = shorthand.partition("/")
        repo = rest.split("/")[0].removesuffix(".git")
        if owner and repo:
            return f"https://github.com/{owner}/{repo}"
    cleaned = raw.removeprefix("git+").strip()
    if cleaned.startswith("git@github.com:"):
        path = cleaned.split(":", 1)[1].removesuffix(".git").strip("/")
        parts = path.split("/")
        if len(parts) >= 2:
            return f"https://github.com/{parts[0]}/{parts[1]}"
    if "github.com" not in cleaned.lower():
        return None
    parsed = urlparse(cleaned if "://" in cleaned else f"https://{cleaned}")
    host = parsed.netloc.lower().split("@")[-1].removeprefix("www.")
    if host != "github.com":
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if owner and repo:
        return f"https://github.com/{owner}/{repo}"
    return None


def is_github_com_repository_url(repository_url: str) -> bool:
    """True if ``repository_url`` targets github.com (registry vs GitHub release sync)."""
    raw = repository_url.strip()
    if raw.startswith("git@github.com:"):
        return True
    p = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (p.netloc or "").lower().split("@")[-1]
    if host.startswith("www."):
        host = host[4:]
    return host == "github.com"


def parse_github_repo(repository_url: str) -> tuple[str, str]:
    """Return (owner, repo) for github.com URLs."""
    raw = repository_url.strip()
    if raw.startswith("git@github.com:"):
        path = raw.split(":", 1)[1]
    else:
        p = urlparse(raw)
        host = (p.netloc or "").lower().split("@")[-1]
        if host not in ("github.com", "www.github.com"):
            raise ValueError(
                "Repository URL must point to github.com (required for GitHub release/tag API)."
            )
        path = p.path.strip("/")
    path = path.removesuffix(".git")
    parts = [unquote(x) for x in path.split("/") if x]
    if len(parts) < 2:
        raise ValueError(f"Could not parse owner/repo from URL: {repository_url!r}")
    return parts[0], parts[1]


async def fetch_github_release_version(
    client: httpx.AsyncClient, owner: str, repo: str
) -> dict[str, Any]:
    headers = github_headers()
    out: dict[str, Any] = {"owner": owner, "repo": repo}
    latest_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
    r = await client.get(latest_url, headers=headers)
    if r.status_code == 200:
        tag = (r.json().get("tag_name") or "").strip()
        out["github_release_tag"] = tag
        out["github_version_hint"] = normalize_version_label(tag)
        out["source"] = "GitHub releases/latest"
        return out
    if r.status_code != 404:
        r.raise_for_status()

    tags_url = f"https://api.github.com/repos/{owner}/{repo}/tags"
    r2 = await client.get(tags_url, headers=headers, params={"per_page": 100})
    r2.raise_for_status()
    tags = [t.get("name", "") for t in r2.json() if t.get("name")]
    if not tags:
        out["github_release_tag"] = None
        out["note"] = "No releases and no tags found via GitHub API."
        return out
    best = pick_latest_semver(tags, prefer_stable=True)
    if not best:
        best = tags[0]
    out["github_release_tag"] = best
    out["github_version_hint"] = normalize_version_label(best)
    out["source"] = "GitHub tags (no latest release; picked best semver from first page)"
    return out
