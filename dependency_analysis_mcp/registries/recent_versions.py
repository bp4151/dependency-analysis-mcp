"""Resolve the N most recently published semver versions from npm, PyPI, or NuGet."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx
from packaging.version import InvalidVersion, Version

from dependency_analysis_mcp.registries.client import iter_nuget_catalog_entries
from dependency_analysis_mcp.utils.package_types import normalize_package_type


def _sort_versions_descending(versions: list[str]) -> list[str]:
    parsed: list[tuple[Version, str]] = []
    non_semver: list[str] = []
    for v in versions:
        if not v or not isinstance(v, str):
            continue
        try:
            parsed.append((Version(v), v))
        except InvalidVersion:
            non_semver.append(v)
    parsed.sort(key=lambda x: x[0], reverse=True)
    out = [s for _, s in parsed]
    non_semver.sort(reverse=True)
    return out + non_semver


async def fetch_recent_published_versions(
    client: httpx.AsyncClient,
    package_name: str,
    package_type: str,
    n: int,
) -> list[str]:
    """
    Return up to ``n`` newest published versions (semver-ordered when possible).

    PyPI yanked releases are excluded. npm and NuGet use registry/catalog data only.
    """
    if n < 1:
        return []
    pt = normalize_package_type(package_type)
    if pt == "npm":
        path = quote(package_name.strip(), safe="@")
        r = await client.get(f"https://registry.npmjs.org/{path}", follow_redirects=True)
        r.raise_for_status()
        data = r.json()
        vers = list((data.get("versions") or {}).keys())
        ordered = _sort_versions_descending(vers)
        return ordered[:n]

    if pt == "pypi":
        name = package_name.strip()
        r = await client.get(
            f"https://pypi.org/pypi/{quote(name)}/json", follow_redirects=True
        )
        r.raise_for_status()
        data = r.json()
        releases = data.get("releases") or {}
        candidates: list[str] = []
        for ver, files in releases.items():
            if not isinstance(files, list) or not files:
                candidates.append(ver)
                continue
            if any(isinstance(f, dict) and f.get("yanked") for f in files):
                continue
            candidates.append(ver)
        ordered = _sort_versions_descending(candidates)
        return ordered[:n]

    if pt == "nuget":
        entries = await iter_nuget_catalog_entries(client, package_name)
        seen: set[str] = set()
        for ce in entries:
            v = ce.get("version")
            if isinstance(v, str) and v.strip():
                seen.add(v.strip())
        ordered = _sort_versions_descending(list(seen))
        return ordered[:n]

    raise ValueError(
        f"Unsupported package_type {package_type!r}. Use npm, pypi (or pip), or nuget."
    )
