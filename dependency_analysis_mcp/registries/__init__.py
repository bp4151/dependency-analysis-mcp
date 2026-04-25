"""npm, PyPI, and NuGet registry reads and GitHub URL resolution from metadata."""

from dependency_analysis_mcp.registries.client import (
    fetch_registry_latest,
    resolve_package_github_repository,
)

__all__ = [
    "fetch_registry_latest",
    "resolve_package_github_repository",
]
