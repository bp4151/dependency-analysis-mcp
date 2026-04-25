"""Fetch and parse OWASP Vulnerable Dependency Management cheat sheet (raw Markdown)."""

from __future__ import annotations

import re
from typing import Any

import httpx

OWASP_VULNERABLE_DEPENDENCY_CHEATSHEET_HTML = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Vulnerable_Dependency_Management_Cheat_Sheet.html"
)
OWASP_VULNERABLE_DEPENDENCY_CHEATSHEET_RAW = (
    "https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/"
    "Vulnerable_Dependency_Management_Cheat_Sheet.md"
)
OWASP_TOP10_A06_VULNERABLE_COMPONENTS = (
    "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"
)

# Distilled from OWASP Vulnerable Dependency Management Cheat Sheet (fallback if fetch fails).
OWASP_THIRD_PARTY_DEPENDENCY_FALLBACK_BULLETS: list[str] = [
    "Automate dependency and vulnerability analysis from the start of the project; deferring it creates remediation debt.",
    "Treat third-party code as part of your security posture: know what you import and from where.",
    "For transitive vulnerabilities, prefer acting on direct dependencies; fixing transitives directly can destabilize the app.",
    "Risk acceptance for a vulnerable library needs CRO/CISO (or CISO) sign-off with solid technical analysis and CVSS context.",
    "When a patch exists: upgrade in a test environment, run automated tests, then promote.",
    "When a fix is delayed: apply vendor workarounds, harden calls to risky APIs, document CVE-scoped suppressions—not blanket ignores.",
    "When the vendor will not fix: plan replacement, contribute upstream patches for OSS, or implement defensive controls from CVE details.",
    "Prefer scanners that use multiple advisory sources so full-disclosure issues without a CVE are not missed.",
]


def _markdown_to_plain_excerpt(md: str, max_chars: int = 1400) -> str:
    text = re.sub(r"```[\s\S]*?```", " ", md)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"^#+\s+", "", text, flags=re.M)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > max_chars:
        text = text[: max_chars - 1].rsplit(" ", 1)[0] + "…"
    return text


def _owasp_cheatsheet_h2_titles(md: str) -> list[str]:
    titles: list[str] = []
    for m in re.finditer(r"^##\s+(.+)$", md, re.M):
        t = m.group(1).strip()
        if t.lower() == "tools":
            continue
        titles.append(t)
    return titles[:14]


async def fetch_owasp_third_party_dependency_guidance(
    client: httpx.AsyncClient,
) -> dict[str, Any]:
    """
    Load OWASP third-party dependency handling guidance from the Cheat Sheet Series (raw Markdown),
    plus canonical links to the rendered cheat sheet and OWASP Top 10 A06 (outdated/vulnerable components).
    """
    out: dict[str, Any] = {
        "vulnerable_dependency_management_cheat_sheet_url": OWASP_VULNERABLE_DEPENDENCY_CHEATSHEET_HTML,
        "owasp_top_10_dependency_category_url": OWASP_TOP10_A06_VULNERABLE_COMPONENTS,
        "owasp_top_10_dependency_category_label": (
            "OWASP Top 10 (2021) A06:2021 – Vulnerable and Outdated Components"
        ),
        "source_raw_url": OWASP_VULNERABLE_DEPENDENCY_CHEATSHEET_RAW,
        "key_practices": list(OWASP_THIRD_PARTY_DEPENDENCY_FALLBACK_BULLETS),
        "cheat_sheet_section_titles": [],
        "excerpt": None,
        "fetch_ok": False,
        "fetch_error": None,
    }
    try:
        r = await client.get(
            OWASP_VULNERABLE_DEPENDENCY_CHEATSHEET_RAW, follow_redirects=True
        )
        r.raise_for_status()
        md = r.text
        out["fetch_ok"] = True
        out["cheat_sheet_section_titles"] = _owasp_cheatsheet_h2_titles(md)
        out["excerpt"] = _markdown_to_plain_excerpt(md)
    except (httpx.HTTPError, OSError, UnicodeError) as e:
        out["fetch_error"] = str(e)[:240]
    return out
