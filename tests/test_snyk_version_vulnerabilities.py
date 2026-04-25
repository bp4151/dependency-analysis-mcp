"""Unit tests for Snyk per-version vulnerability HTML parsing."""

from dependency_analysis_mcp.markdown_format import format_dependency_summary_snyk_recent_versions_lines
from dependency_analysis_mcp.snyk.version_vulnerabilities import (
    parse_snyk_version_vulnerabilities_html,
    snyk_package_version_page_url,
)


def test_snyk_package_version_page_url_encodes_version() -> None:
    url = snyk_package_version_page_url("npm", "lodash", "4.17.21")
    assert url.endswith("/lodash/4.17.21")
    assert url.startswith("https://security.snyk.io/package/npm/")


def test_parse_snyk_version_vulnerabilities_html_extracts_rows() -> None:
    html = """
    <html><body>
    <table class="table"><tbody>
    <tr class="table__row">
      <td>
        <ul class="severity--compact">
          <li class="severity__item--high severity__item">
            <abbr class="severity__text" title="high issue">H</abbr>
          </li>
        </ul>
        <a class="anchor" data-snyk-test="vuln table title" href="/vuln/SNYK-JS-FOO-1">
          Arbitrary Code Injection
        </a>
      </td>
      <td>
        <div class="vulnerable-versions">
          <span class="badge vulnerable-versions__chip">&lt;1.0.0</span>
        </div>
      </td>
    </tr>
    </tbody></table>
    </body></html>
    """
    rows = parse_snyk_version_vulnerabilities_html(html)
    assert len(rows) == 1
    assert rows[0]["snyk_id"] == "SNYK-JS-FOO-1"
    assert rows[0]["title"] == "Arbitrary Code Injection"
    assert rows[0]["severity"] == "H"
    assert rows[0]["vulnerable_ranges"] == ["<1.0.0"]
    assert "SNYK-JS-FOO-1" in rows[0]["vulnerability_url"]


def test_format_dependency_summary_snyk_recent_versions_lines_ok() -> None:
    data = {
        "status": "ok",
        "requested_versions": 2,
        "resolved_versions": ["2.0.0", "1.0.0"],
        "total_vulnerability_rows": 1,
        "summary_source_note": "N=2 for summary.",
        "per_version": [
            {
                "version": "2.0.0",
                "snyk_version_url": "https://security.snyk.io/package/npm/foo/2.0.0",
                "vulnerabilities": [
                    {
                        "snyk_id": "SNYK-JS-FOO-1",
                        "title": "Test",
                        "severity": "H",
                    }
                ],
                "vulnerability_count": 1,
                "http_status": 200,
            },
            {
                "version": "1.0.0",
                "snyk_version_url": "https://security.snyk.io/package/npm/foo/1.0.0",
                "vulnerabilities": [],
                "vulnerability_count": 0,
                "http_status": 200,
            },
        ],
        "note": "Parser note.",
    }
    lines = format_dependency_summary_snyk_recent_versions_lines(data)
    text = "\n".join(lines)
    assert "2.0.0" in text
    assert "SNYK-JS-FOO-1" in text
    assert "Total direct vulnerability rows" in text
    assert "N=2 for summary" in text
