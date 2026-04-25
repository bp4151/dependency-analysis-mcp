"""OWASP cheat sheet and third-party dependency guidance."""

from dependency_analysis_mcp.owasp.client import (
    OWASP_THIRD_PARTY_DEPENDENCY_FALLBACK_BULLETS,
    OWASP_TOP10_A06_VULNERABLE_COMPONENTS,
    OWASP_VULNERABLE_DEPENDENCY_CHEATSHEET_HTML,
    OWASP_VULNERABLE_DEPENDENCY_CHEATSHEET_RAW,
    fetch_owasp_third_party_dependency_guidance,
)

__all__ = [
    "OWASP_THIRD_PARTY_DEPENDENCY_FALLBACK_BULLETS",
    "OWASP_TOP10_A06_VULNERABLE_COMPONENTS",
    "OWASP_VULNERABLE_DEPENDENCY_CHEATSHEET_HTML",
    "OWASP_VULNERABLE_DEPENDENCY_CHEATSHEET_RAW",
    "fetch_owasp_third_party_dependency_guidance",
]
