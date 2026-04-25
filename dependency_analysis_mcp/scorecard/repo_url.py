"""Parse GitHub and GitLab repository URLs for the OpenSSF Scorecard REST API."""

from __future__ import annotations

from urllib.parse import unquote, urlparse


def _normalize_netloc_host(netloc: str) -> str:
    h = netloc.lower().split("@")[-1]
    if h.startswith("www."):
        h = h[4:]
    return h


def _path_segments_before_gitlab_meta(path: str) -> list[str]:
    """Strip GitLab UI suffix (``/-/…``) then split the project path."""
    if "/-/" in path:
        path = path.split("/-/")[0]
    path = path.strip("/").removesuffix(".git")
    return [unquote(p) for p in path.split("/") if p]


def build_scorecard_api_project_path(repository_url: str) -> str:
    """
    Build the ``{platform}/…`` path used by ``GET /projects/{platform}/…`` on api.securityscorecards.dev.

    Returns strings such as ``github.com/ossf/scorecard`` or ``gitlab.com/gitlab-org/gitlab``.
    """
    raw = repository_url.strip()
    if not raw:
        raise ValueError("Repository URL is empty.")

    if raw.startswith("git@"):
        try:
            at = raw.index("@")
            colon = raw.index(":", at)
        except ValueError as e:
            raise ValueError(
                f"Could not parse git SSH URL (expected git@host:path): {repository_url!r}"
            ) from e
        host = _normalize_netloc_host(raw[at + 1 : colon])
        path_part = raw[colon + 1 :].split("#")[0]
        segments = [unquote(p) for p in path_part.strip("/").removesuffix(".git").split("/") if p]
    else:
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = _normalize_netloc_host(parsed.netloc or "")
        if not host:
            raise ValueError(f"Could not determine host from URL: {repository_url!r}")
        segments = _path_segments_before_gitlab_meta(parsed.path or "")

    if host == "github.com":
        if len(segments) < 2:
            raise ValueError(
                "GitHub Scorecard URLs need at least owner and repository "
                f"(e.g. https://github.com/org/repo): {repository_url!r}"
            )
        return f"github.com/{segments[0]}/{segments[1]}"

    if host == "gitlab.com":
        if len(segments) < 2:
            raise ValueError(
                "GitLab Scorecard URLs need a namespace and project name "
                f"(e.g. https://gitlab.com/group/project): {repository_url!r}"
            )
        return "gitlab.com/" + "/".join(segments)

    raise ValueError(
        f"Unsupported host {host!r} for OpenSSF Scorecard. "
        "Use a repository URL on github.com or gitlab.com."
    )
