"""Cross-cutting helpers (package naming, semver, text)."""

from dependency_analysis_mcp.utils.package_types import normalize_package_type
from dependency_analysis_mcp.utils.text import strip_html_to_text
from dependency_analysis_mcp.utils.versioning import (
    normalize_version_label,
    pick_latest_semver,
    versions_equivalent,
)

__all__ = [
    "normalize_package_type",
    "normalize_version_label",
    "pick_latest_semver",
    "strip_html_to_text",
    "versions_equivalent",
]
