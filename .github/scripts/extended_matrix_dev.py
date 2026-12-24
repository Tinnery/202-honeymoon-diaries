"""Extended Matrix Dev Gateway - 扩展仓矩阵开发网关

服务于七仓核心矩阵之外的扩展仓库（如 extraction、annual-semi、research 等）。
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

# 扩展仓允许列表（七仓之外）
ALLOWED_EXTENDED_REPOS = {
    "nooshare-extraction",
    "nooshare-annual-semi",
    "nooshare-research",
    "nooshare-dashboard",
    "nooshare-legacy",
    "nooshare-base",
    "nooshare-flows",
    "nooshare-radar",
    "nooshare-rag",
    "nooshare-orchestrator",
}

# 测试 Profile 定义
TEST_PROFILES = {
    "unit": {
        "description": "纯单元测试，不需要数据库",
        "requires_db": False,
    },
    "db-integration": {
        "description": "需要本地 PostgreSQL 的集成测试",
        "requires_db": True,
    },
    "full": {
        "description": "完整测试套件（单元 + 集成）",
        "requires_db": True,
    },
}

# 仓库测试命令映射
REPO_TEST_COMMANDS = {
    "nooshare-extraction": [
        {"cwd": ".", "cmd": ["uv", "run", "pytest", "tests/", "-v"]},
    ],
    "nooshare-annual-semi": [
        {"cwd": ".", "cmd": ["uv", "run", "pytest", "tests/", "-v"]},
    ],
    "nooshare-research": [
        {"cwd": ".", "cmd": ["uv", "run", "pytest", "tests/", "-v"]},
    ],
    "nooshare-dashboard": [
        {"cwd": ".", "cmd": ["npm", "test"]},
    ],
    "nooshare-base": [
        {"cwd": ".", "cmd": ["uv", "run", "pytest", "tests/", "-v"]},
    ],
    "nooshare-flows": [
        {"cwd": ".", "cmd": ["uv", "run", "pytest", "tests/", "-v"]},
    ],
    "nooshare-radar": [
        {"cwd": ".", "cmd": ["uv", "run", "pytest", "tests/", "-v"]},
    ],
    "nooshare-rag": [
        {"cwd": ".", "cmd": ["uv", "run", "pytest", "tests/", "-v"]},
    ],
    "nooshare-orchestrator": [
        {"cwd": ".", "cmd": ["uv", "run", "pytest", "tests/", "-v"]},
    ],
}


def validate_issue_body(issue_body: str) -> dict[str, Any]:
    """验证 Issue 请求体，返回解析后的请求。"""
    # 查找 JSON 代码块
    json_match = re.search(r"```json\s*\n(.*?)\n```", issue_body, re.DOTALL)
    if not json_match:
        raise ValueError("Issue body must contain a JSON code block")

    try:
        request = json.loads(json_match.group(1))
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {e}")

    # 验证必需字段
    required_fields = ["profile", "repositories"]
    for field in required_fields:
        if field not in request:
            raise ValueError(f"Missing required field: {field}")

    # 验证 profile
    profile = request["profile"]
    if profile not in TEST_PROFILES:
        raise ValueError(f"Unknown profile: {profile}. Allowed: {list(TEST_PROFILES.keys())}")

    # 验证 repositories
    repos = request["repositories"]
    if not isinstance(repos, list) or len(repos) == 0:
        raise ValueError("repositories must be a non-empty list")

    for repo in repos:
        if not isinstance(repo, dict):
            raise ValueError("Each repository must be an object")
        if "name" not in repo or "commit" not in repo:
            raise ValueError("Each repository must have 'name' and 'commit' fields")

        repo_name = repo["name"]
        if repo_name not in ALLOWED_EXTENDED_REPOS:
            raise ValueError(f"Repository not in allowlist: {repo_name}")

        # 验证 commit SHA（40 位十六进制）
        commit = repo["commit"]
        if not re.match(r"^[0-9a-f]{40}$", commit):
            raise ValueError(f"Invalid commit SHA for {repo_name}: {commit}")

    return request


def checkout_repositories(request: dict[str, Any], target_dir: Path) -> dict[str, Any]:
    """检出指定的仓库到目标目录。"""
    token = os.environ.get("MATRIX_REPO_READ_TOKEN")
    if not token:
        raise RuntimeError("MATRIX_REPO_READ_TOKEN environment variable not set")

    repos = request["repositories"]
    manifest = {
        "repositories": [],
        "source_lock_sha256": "",
    }

    for repo in repos:
        repo_name = repo["name"]
        commit = repo["commit"]
        repo_dir = target_dir / repo_name

        # 克隆仓库
        clone_url = f"https://x-access-token:{token}@github.com/Tinnery/{repo_name}.git"
        subprocess.run(
            ["git", "clone", "--quiet", clone_url, str(repo_dir)],
            check=True,
            capture_output=True,
        )

        # 检出指定 commit
        subprocess.run(
            ["git", "checkout", "--quiet", commit],
            cwd=repo_dir,
            check=True,
            capture_output=True,
        )

        # 统计文件数量
        tracked_files = subprocess.run(
            ["git", "ls-files"],
            cwd=repo_dir,
            check=True,
            capture_output=True,
            text=True,
        )
        tracked_count = len(tracked_files.stdout.strip().split("\n"))

        manifest["repositories"].append({
            "repository": repo_name,
            "commit": commit,
            "tracked_file_count": tracked_count,
            "fixture_paths": [],
        })

    # 计算 source lock SHA-256
    import hashlib
    lock_content = json.dumps(
        [(r["repository"], r["commit"]) for r in manifest["repositories"]],
        sort_keys=True,
    )
    manifest["source_lock_sha256"] = hashlib.sha256(lock_content.encode()).hexdigest()

    return manifest


def run_tests(repo_name: str, repo_dir: Path, profile: str) -> dict[str, Any]:
    """运行指定仓库的测试。"""
    if repo_name not in REPO_TEST_COMMANDS:
        return {
            "repository": repo_name,
            "status": "not_configured",
            "message": f"No test commands configured for {repo_name}",
        }

    commands = REPO_TEST_COMMANDS[repo_name]
    results = []

    for cmd_spec in commands:
        cwd = repo_dir / cmd_spec["cwd"]
        cmd = cmd_spec["cmd"]

        try:
            result = subprocess.run(
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=300,
            )
            results.append({
                "command": " ".join(cmd),
                "exit_code": result.returncode,
                "stdout": result.stdout[-2000:] if len(result.stdout) > 2000 else result.stdout,
                "stderr": result.stderr[-2000:] if len(result.stderr) > 2000 else result.stderr,
            })
        except subprocess.TimeoutExpired:
            results.append({
                "command": " ".join(cmd),
                "exit_code": -1,
                "stdout": "",
                "stderr": "Test execution timed out after 300 seconds",
            })
        except Exception as e:
            results.append({
                "command": " ".join(cmd),
                "exit_code": -1,
                "stdout": "",
                "stderr": str(e),
            })

    all_passed = all(r["exit_code"] == 0 for r in results)
    return {
        "repository": repo_name,
        "status": "passed" if all_passed else "failed",
        "results": results,
    }


def main():
    """主入口。"""
    if len(sys.argv) < 2:
        print("Usage: extended_matrix_dev.py <validate|checkout|test>", file=sys.stderr)
        sys.exit(1)

    action = sys.argv[1]

    if action == "validate":
        # 从环境变量读取 Issue body
        issue_body = os.environ.get("ISSUE_BODY", "")
        if not issue_body:
            print("ISSUE_BODY environment variable not set", file=sys.stderr)
            sys.exit(1)

        try:
            request = validate_issue_body(issue_body)
            # 输出到 GitHub Actions 输出
            github_output = os.environ.get("GITHUB_OUTPUT")
            if github_output:
                with open(github_output, "a") as f:
                    f.write(f"profile={request['profile']}\n")
                    f.write(f"repo_count={len(request['repositories'])}\n")
            print(json.dumps(request, indent=2))
        except ValueError as e:
            print(f"Validation failed: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "checkout":
        # 从环境变量读取请求
        request_json = os.environ.get("EXTENDED_MATRIX_DEV_REQUEST", "")
        if not request_json:
            print("EXTENDED_MATRIX_DEV_REQUEST environment variable not set", file=sys.stderr)
            sys.exit(1)

        request = json.loads(request_json)
        target_dir = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "extended-matrix-dev" / "repos"
        target_dir.mkdir(parents=True, exist_ok=True)

        try:
            manifest = checkout_repositories(request, target_dir)
            # 输出 manifest 到 GitHub Actions 输出
            github_output = os.environ.get("GITHUB_OUTPUT")
            if github_output:
                import base64
                manifest_b64 = base64.b64encode(json.dumps(manifest).encode()).decode()
                with open(github_output, "a") as f:
                    f.write(f"source_manifest_b64={manifest_b64}\n")
            print(json.dumps(manifest, indent=2))
        except Exception as e:
            print(f"Checkout failed: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "test":
        repo_name = os.environ.get("TEST_REPO_NAME", "")
        if not repo_name:
            print("TEST_REPO_NAME environment variable not set", file=sys.stderr)
            sys.exit(1)

        profile = os.environ.get("TEST_PROFILE", "unit")
        repo_dir = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "extended-matrix-dev" / "repos" / repo_name

        if not repo_dir.exists():
            print(f"Repository directory not found: {repo_dir}", file=sys.stderr)
            sys.exit(1)

        result = run_tests(repo_name, repo_dir, profile)
        print(json.dumps(result, indent=2))

        if result["status"] == "failed":
            sys.exit(1)

    else:
        print(f"Unknown action: {action}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
