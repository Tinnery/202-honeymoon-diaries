"""Extended Matrix Dev Gateway 测试套件。"""

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from extended_matrix_dev import (
    ALLOWED_EXTENDED_REPOS,
    TEST_PROFILES,
    checkout_repositories,
    run_tests,
    validate_issue_body,
)


class TestValidateIssueBody:
    """测试 Issue 请求验证。"""

    def test_valid_request(self):
        """测试有效的请求格式。"""
        issue_body = """
一些说明文字

```json
{
    "profile": "unit",
    "repositories": [
        {
            "name": "nooshare-extraction",
            "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
    ]
}
```

其他文字
"""
        request = validate_issue_body(issue_body)
        assert request["profile"] == "unit"
        assert len(request["repositories"]) == 1
        assert request["repositories"][0]["name"] == "nooshare-extraction"

    def test_missing_json_block(self):
        """测试缺少 JSON 代码块。"""
        issue_body = "没有 JSON 代码块"
        with pytest.raises(ValueError, match="must contain a JSON code block"):
            validate_issue_body(issue_body)

    def test_invalid_json(self):
        """测试无效的 JSON。"""
        issue_body = """
```json
{invalid json}
```
"""
        with pytest.raises(ValueError, match="Invalid JSON"):
            validate_issue_body(issue_body)

    def test_missing_required_fields(self):
        """测试缺少必需字段。"""
        issue_body = """
```json
{
    "profile": "unit"
}
```
"""
        with pytest.raises(ValueError, match="Missing required field: repositories"):
            validate_issue_body(issue_body)

    def test_unknown_profile(self):
        """测试未知的 profile。"""
        issue_body = f"""
```json
{{
    "profile": "unknown-profile",
    "repositories": [
        {{
            "name": "nooshare-extraction",
            "commit": "{'a' * 40}"
        }}
    ]
}}
```
"""
        with pytest.raises(ValueError, match="Unknown profile"):
            validate_issue_body(issue_body)

    def test_repo_not_in_allowlist(self):
        """测试仓库不在允许列表中。"""
        issue_body = f"""
```json
{{
    "profile": "unit",
    "repositories": [
        {{
            "name": "nooshare-core",
            "commit": "{'a' * 40}"
        }}
    ]
}}
```
"""
        with pytest.raises(ValueError, match="not in allowlist"):
            validate_issue_body(issue_body)

    def test_invalid_commit_sha(self):
        """测试无效的 commit SHA。"""
        issue_body = """
```json
{
    "profile": "unit",
    "repositories": [
        {
            "name": "nooshare-extraction",
            "commit": "short-sha"
        }
    ]
}
```
"""
        with pytest.raises(ValueError, match="Invalid commit SHA"):
            validate_issue_body(issue_body)

    def test_empty_repositories_list(self):
        """测试空的仓库列表。"""
        issue_body = """
```json
{
    "profile": "unit",
    "repositories": []
}
```
"""
        with pytest.raises(ValueError, match="non-empty list"):
            validate_issue_body(issue_body)

    def test_all_extended_repos_allowed(self):
        """测试所有扩展仓都在允许列表中。"""
        for repo_name in ALLOWED_EXTENDED_REPOS:
            issue_body = f"""
```json
{{
    "profile": "unit",
    "repositories": [
        {{
            "name": "{repo_name}",
            "commit": "{'a' * 40}"
        }}
    ]
}}
```
"""
            request = validate_issue_body(issue_body)
            assert request["repositories"][0]["name"] == repo_name


class TestTestProfiles:
    """测试 Profile 定义。"""

    def test_profile_definitions(self):
        """测试所有 profile 都有正确的定义。"""
        assert "unit" in TEST_PROFILES
        assert "db-integration" in TEST_PROFILES
        assert "full" in TEST_PROFILES

        for profile_name, profile_def in TEST_PROFILES.items():
            assert "description" in profile_def
            assert "requires_db" in profile_def
            assert isinstance(profile_def["requires_db"], bool)


class TestCheckoutRepositories:
    """测试仓库检出。"""

    @patch("extended_matrix_dev.subprocess.run")
    def test_checkout_success(self, mock_run):
        """测试成功的仓库检出。"""
        # 模拟 git 命令
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="file1.py\nfile2.py\n",
            stderr="",
        )

        request = {
            "profile": "unit",
            "repositories": [
                {
                    "name": "nooshare-extraction",
                    "commit": "a" * 40,
                }
            ],
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir)
            os.environ["MATRIX_REPO_READ_TOKEN"] = "test-token"

            manifest = checkout_repositories(request, target_dir)

            assert len(manifest["repositories"]) == 1
            assert manifest["repositories"][0]["repository"] == "nooshare-extraction"
            assert manifest["repositories"][0]["commit"] == "a" * 40
            assert manifest["repositories"][0]["tracked_file_count"] == 2
            assert len(manifest["source_lock_sha256"]) == 64

    def test_checkout_missing_token(self):
        """测试缺少 MATRIX_REPO_READ_TOKEN。"""
        request = {
            "profile": "unit",
            "repositories": [
                {
                    "name": "nooshare-extraction",
                    "commit": "a" * 40,
                }
            ],
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir)
            os.environ.pop("MATRIX_REPO_READ_TOKEN", None)

            with pytest.raises(RuntimeError, match="MATRIX_REPO_READ_TOKEN"):
                checkout_repositories(request, target_dir)


class TestRunTests:
    """测试运行。"""

    @patch("extended_matrix_dev.subprocess.run")
    def test_run_tests_success(self, mock_run):
        """测试成功的测试运行。"""
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="All tests passed",
            stderr="",
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir = Path(tmpdir)
            result = run_tests("nooshare-extraction", repo_dir, "unit")

            assert result["repository"] == "nooshare-extraction"
            assert result["status"] == "passed"

    @patch("extended_matrix_dev.subprocess.run")
    def test_run_tests_failure(self, mock_run):
        """测试失败的测试运行。"""
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="Some tests failed",
            stderr="Error output",
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir = Path(tmpdir)
            result = run_tests("nooshare-extraction", repo_dir, "unit")

            assert result["repository"] == "nooshare-extraction"
            assert result["status"] == "failed"

    def test_run_tests_not_configured(self):
        """测试未配置的仓库。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir = Path(tmpdir)
            result = run_tests("unknown-repo", repo_dir, "unit")

            assert result["repository"] == "unknown-repo"
            assert result["status"] == "not_configured"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
