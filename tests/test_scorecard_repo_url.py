"""URL parsing for OpenSSF Scorecard project paths."""

import unittest

from dependency_analysis_mcp.scorecard.repo_url import build_scorecard_api_project_path


class TestBuildScorecardApiProjectPath(unittest.TestCase):
    def test_github_https(self) -> None:
        self.assertEqual(
            build_scorecard_api_project_path("https://github.com/ossf/scorecard"),
            "github.com/ossf/scorecard",
        )

    def test_github_www(self) -> None:
        self.assertEqual(
            build_scorecard_api_project_path("https://www.github.com/foo/bar/tree/main"),
            "github.com/foo/bar",
        )

    def test_github_git_ssh(self) -> None:
        self.assertEqual(
            build_scorecard_api_project_path("git@github.com:org/repo.git"),
            "github.com/org/repo",
        )

    def test_gitlab_https(self) -> None:
        self.assertEqual(
            build_scorecard_api_project_path("https://gitlab.com/gitlab-org/gitlab"),
            "gitlab.com/gitlab-org/gitlab",
        )

    def test_gitlab_nested_path(self) -> None:
        self.assertEqual(
            build_scorecard_api_project_path(
                "https://gitlab.com/gitlab-org/ruby/gems/gitlab-triage/-/tree/main"
            ),
            "gitlab.com/gitlab-org/ruby/gems/gitlab-triage",
        )

    def test_gitlab_git_ssh(self) -> None:
        self.assertEqual(
            build_scorecard_api_project_path("git@gitlab.com:group/sub/repo.git"),
            "gitlab.com/group/sub/repo",
        )

    def test_rejects_unknown_host(self) -> None:
        with self.assertRaises(ValueError):
            build_scorecard_api_project_path("https://codeberg.org/foo/bar")


if __name__ == "__main__":
    unittest.main()
