"""FastMCP server: release sync, Snyk public package pages, OpenSSF Scorecard, combined summary."""

from __future__ import annotations

import asyncio
import os

import httpx
from fastmcp import FastMCP
from fastmcp.server.context import Context
from fastmcp.server.elicitation import (
    AcceptedElicitation,
    CancelledElicitation,
    DeclinedElicitation,
)
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse

from dependency_analysis_mcp.http_config import DEFAULT_TIMEOUT, USER_AGENT
from dependency_analysis_mcp.osv import recent_critical_vulnerabilities_and_incidents
from dependency_analysis_mcp.pinning import scan_dependency_pinning
from dependency_analysis_mcp.registries import resolve_package_github_repository
from dependency_analysis_mcp.release_sync import check_release_sync
from dependency_analysis_mcp.scorecard import fetch_openssf_scorecard
from dependency_analysis_mcp.snyk import fetch_snyk_advisor_page
from dependency_analysis_mcp.snyk.version_vulnerabilities import (
    collect_snyk_vulnerabilities_for_recent_versions,
)
from dependency_analysis_mcp.summaries import dependency_health_summary

mcp = FastMCP(
    "Dependency Analysis",
    instructions=(
        "Tools compare package registry versions to GitHub releases, read Snyk Advisor-style "
        "signals from public security.snyk.io pages, query the OpenSSF Scorecard API (GitHub.com "
        "or GitLab.com repositories), "
        "check OSV for critical vulnerabilities and recent advisory activity (30-day window), "
        "list Snyk direct vulnerabilities for the N latest published versions (N from user elicitation; "
        "the combined summary embeds the same check with N from DEPENDENCY_SUMMARY_SNYK_RECENT_VERSIONS), "
        "attach OWASP third-party dependency guidance (Vulnerable Dependency Management, NPM Security) "
        "and Top 10 links in the summary, "
        "resolve GitHub URLs from package metadata, scan local manifests for loose/unpinned "
        "dependencies, and merge results into a short summary."
    ),
)

_READ_ONLY_OPEN_WORLD = ToolAnnotations(readOnlyHint=True, openWorldHint=True)
_READ_ONLY_LOCAL = ToolAnnotations(readOnlyHint=True, openWorldHint=False)


@mcp.custom_route("/health", methods=["GET"])
async def _health(_request: Request) -> JSONResponse:
    """Liveness probe for Fly.io and other load balancers."""
    return JSONResponse({"status": "ok"})


@mcp.tool(annotations=_READ_ONLY_OPEN_WORLD)
async def find_package_github_repository(
    package_name: str,
    package_type: str,
) -> dict:
    """
    Look up the GitHub repository URL declared for a package on npm, PyPI, or NuGet.

    The returned ``github_repository_url`` can be passed to ``check_package_release_sync``
    and ``check_openssf_scorecard`` when the user does not already know the repo link.

    Args:
        package_name: Published package name (e.g. lodash, requests, Newtonsoft.Json).
        package_type: npm, pypi/pip, or nuget.

    Returns:
        ``github_repository_url``, ``owner``, ``repo``, ``source_field`` (where the link was found),
        or ``note`` when no GitHub URL is present in registry metadata.
    """
    async with httpx.AsyncClient(
        timeout=DEFAULT_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        return await resolve_package_github_repository(client, package_name, package_type)


@mcp.tool(annotations=_READ_ONLY_OPEN_WORLD)
async def check_package_release_sync(
    package_name: str,
    package_type: str,
    repository_url: str,
) -> dict:
    """
    Compare the latest published version on the package manager (npm, PyPI, NuGet)
    with the latest GitHub release tag (or best-effort semver from tags).

    Args:
        package_name: Published name (e.g. lodash, requests, Newtonsoft.Json).
        package_type: One of: npm, pypi, nuget (aliases: pip -> pypi).
        repository_url: Source repository on **github.com** only, e.g. https://github.com/owner/repo

    Returns:
        Structured comparison plus raw registry/GitHub metadata.
    """
    async with httpx.AsyncClient(
        timeout=DEFAULT_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        return await check_release_sync(client, package_name, package_type, repository_url)


@mcp.tool(annotations=_READ_ONLY_OPEN_WORLD)
async def check_snyk_advisor_package(
    package_name: str,
    package_type: str,
) -> dict:
    """
    Load the public Snyk vulnerability / health page for a package and extract key fields.

    Data comes from security.snyk.io HTML (no API key). Supported ecosystems here: npm, pypi, nuget.

    Args:
        package_name: Registry package name.
        package_type: npm, pypi/pip, or nuget.

    Returns:
        Parsed health score, reported latest version, and coarse security flags when detectable.
    """
    async with httpx.AsyncClient(
        timeout=DEFAULT_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        return await fetch_snyk_advisor_page(client, package_name, package_type)


@mcp.tool(annotations=_READ_ONLY_OPEN_WORLD)
async def check_snyk_vulnerabilities_for_recent_versions(
    package_name: str,
    package_type: str,
    ctx: Context,
) -> dict:
    """
    List **direct** vulnerabilities from Snyk's public per-version pages for the latest
    **N** published versions (npm, PyPI, or NuGet).

    **N** is not a tool argument: the server asks the connected client for it using MCP
    **elicitation** (``ctx.elicit``). The client must support elicitation or the call fails.

    Args:
        package_name: Registry package name (e.g. ``lodash``, ``requests``, ``Newtonsoft.Json``).
        package_type: ``npm``, ``pypi`` / ``pip``, or ``nuget``.
        ctx: Injected MCP context (request ``N`` from the user via elicitation).

    Returns:
        ``versions`` resolved from the registry, per-version ``snyk_version_url`` and
        ``vulnerabilities`` (Snyk id, title, severity chip, vulnerable version ranges), plus
        ``elicitation`` status when the user declines or cancels.
    """
    elicit = await ctx.elicit(
        message=(
            f"How many recent published versions of {package_name!r} ({package_type}) "
            "should be checked on Snyk? Enter an integer from 1 to 50."
        ),
        response_type=int,
    )
    if isinstance(elicit, DeclinedElicitation):
        return {
            "status": "declined",
            "package_name": package_name,
            "package_type": package_type,
            "message": "User declined to provide the number of versions (N).",
        }
    if isinstance(elicit, CancelledElicitation):
        return {
            "status": "cancelled",
            "package_name": package_name,
            "package_type": package_type,
            "message": "User cancelled elicitation for N.",
        }
    if not isinstance(elicit, AcceptedElicitation):
        return {
            "status": "error",
            "package_name": package_name,
            "package_type": package_type,
            "message": "Unexpected elicitation result.",
        }
    n_raw = elicit.data
    if isinstance(n_raw, bool):
        return {
            "status": "invalid_input",
            "package_name": package_name,
            "package_type": package_type,
            "message": "N must be an integer between 1 and 50 (boolean is not allowed).",
            "received": n_raw,
        }
    if isinstance(n_raw, float):
        if not n_raw.is_integer():
            return {
                "status": "invalid_input",
                "package_name": package_name,
                "package_type": package_type,
                "message": "N must be a whole number.",
                "received": n_raw,
            }
        n = int(n_raw)
    elif isinstance(n_raw, int):
        n = n_raw
    else:
        return {
            "status": "invalid_input",
            "package_name": package_name,
            "package_type": package_type,
            "message": f"N must be an integer; got {type(n_raw).__name__}.",
            "received": n_raw,
        }
    if n < 1 or n > 50:
        return {
            "status": "invalid_input",
            "package_name": package_name,
            "package_type": package_type,
            "message": "N must be between 1 and 50 (inclusive).",
            "received": n,
        }

    async with httpx.AsyncClient(
        timeout=DEFAULT_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        return await collect_snyk_vulnerabilities_for_recent_versions(
            client, package_name, package_type, n
        )


@mcp.tool(annotations=_READ_ONLY_OPEN_WORLD)
async def check_recent_critical_vulnerabilities(
    package_name: str,
    package_type: str,
) -> dict:
    """
    List **critical** vulnerabilities for a package from the OSV database in the last 30 days.

    Includes: (1) advisories whose **published** date falls in the window, and
    (2) **incident-style** updates: critical issues whose **modified** date is in the window
    but were published earlier (e.g. advisory refresh).

    Critical is determined from GitHub severity labels and/or CVSS v3/v4 scores (see tool output ``note``).

    Args:
        package_name: Published package name on the registry.
        package_type: npm, pypi/pip, or nuget.

    Returns:
        Counts, capped lists of disclosures and activity rows, and OSV metadata.
    """
    async with httpx.AsyncClient(
        timeout=DEFAULT_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        return await recent_critical_vulnerabilities_and_incidents(
            client, package_name, package_type
        )


@mcp.tool(annotations=_READ_ONLY_OPEN_WORLD)
async def check_openssf_scorecard(
    repository_url: str,
) -> dict:
    """
    Fetch OpenSSF Scorecard results for a repository via the public REST API.

    Args:
        repository_url: ``https://github.com/org/repo`` or ``https://gitlab.com/group/project``
        (``gitlab.com`` URLs may include nested namespaces before the project name). SSH forms
        such as ``git@github.com:org/repo`` or ``git@gitlab.com:group/project`` are accepted.

    Returns:
        Aggregate score, analysis date, commit, a sample of check results, and
        ``scorecard_project_path`` (e.g. ``github.com/org/repo`` or ``gitlab.com/group/sub/repo``).
    """
    async with httpx.AsyncClient(
        timeout=DEFAULT_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        return await fetch_openssf_scorecard(client, repository_url)


@mcp.tool(annotations=_READ_ONLY_LOCAL)
async def check_dependency_version_pinning(
    search_root: str = ".",
    max_depth: int = 8,
) -> dict:
    """
    Scan the given folder tree for dependency manifests across major ecosystems and flag
    unpinned or loosely pinned entries.

    Discovers (non-exhaustive): ``package.json``, ``composer.json``, ``Cargo.toml``, ``Gemfile``,
    ``go.mod``, ``pom.xml``, ``build.gradle`` / ``build.gradle.kts``, ``*.csproj``,
    ``pubspec.yaml``, ``environment.yml`` / ``conda.yml``, ``mix.exs``, ``Package.swift``,
    ``Pipfile``, ``pyproject.toml`` (PEP 621, Poetry + groups, PDM, PEP 735 dependency-groups),
    ``requirements*.txt``, ``constraints.txt``. Skips ``node_modules``, ``.venv``, ``vendor``,
    ``target`` (Rust build), ``Pods``, ``.git``, etc.

    Args:
        search_root: Directory to scan. Relative paths are resolved from the server process
            current working directory (often the workspace root when using stdio MCP).
        max_depth: Maximum directory depth below ``search_root`` (default 8).

    Returns:
        Per-file ``reports`` with ``issues`` (dependency, specifier, reason). See ``summary``
        for ``supported_manifests`` and ecosystem-specific pinning rules (e.g. Go modules,
        SwiftPM ``from:``, Cargo default compatible releases).
    """
    return await asyncio.to_thread(scan_dependency_pinning, search_root, max_depth)


@mcp.tool(annotations=_READ_ONLY_OPEN_WORLD)
async def create_dependency_analysis_summary(
    package_name: str,
    package_type: str,
    repository_url: str,
) -> dict:
    """
    Run release sync, Snyk page parsing, OpenSSF Scorecard, and OSV critical 30-day security
    checks, then return markdown plus JSON sections.

    Args:
        package_name: Published package name.
        package_type: npm, pypi, or nuget.
        repository_url: Project URL on **github.com** or **gitlab.com**. Release comparison uses
            GitHub only; for GitLab URLs the summary still includes registry latest, Snyk, Scorecard,
            OSV, and OWASP sections.

    Returns:
        ``markdown`` narrative and structured ``release_sync``, ``snyk_advisor``,
        ``snyk_recent_version_vulnerabilities`` (same shape as ``check_snyk_vulnerabilities_for_recent_versions`` when successful),
        ``openssf_scorecard``, ``recent_critical_security``, and
        ``owasp_dependency_guidance`` (practices, OWASP cheat sheet + NPM Security + Top 10 A06 links, live excerpt when available).
    """
    return await dependency_health_summary(package_name, package_type, repository_url)


def main() -> None:
    """
    - Local MCP clients: run with stdio (default when ``PORT`` is unset).
    - Fly.io / container HTTP: set ``PORT`` (Fly injects this); binds ``0.0.0.0`` and uses
      ``streamable-http`` unless ``FASTMCP_TRANSPORT`` overrides it.
    """
    port_env = os.environ.get("PORT")
    transport = os.environ.get("FASTMCP_TRANSPORT", "").strip().lower()

    if port_env:
        port = int(port_env)
        host = os.environ.get("FASTMCP_HOST", "0.0.0.0")
        http_transport = transport or "streamable-http"
        if http_transport == "stdio":
            http_transport = "streamable-http"
        mcp.run(transport=http_transport, host=host, port=port)
        return

    if transport in {"http", "sse", "streamable-http"}:
        host = os.environ.get("FASTMCP_HOST", "127.0.0.1")
        port = int(os.environ.get("FASTMCP_PORT", "8000"))
        mcp.run(transport=transport, host=host, port=port)
        return

    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
