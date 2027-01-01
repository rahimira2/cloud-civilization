from __future__ import annotations

import subprocess

import pytest


def run_git(cwd, *args: str, check: bool = True):
    result = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and result.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {result.stderr}\n{result.stdout}")
    return result


@pytest.fixture(autouse=True)
def isolated_memory_dir(tmp_path, monkeypatch):
    """Keep tests from touching the repository's real collective memory."""
    monkeypatch.setenv("CLOUD_CIVILIZATION_MEMORY_DIR", str(tmp_path / "memory"))
    monkeypatch.setenv("CLOUD_CIVILIZATION_STATE_DIR", str(tmp_path / "civilization-state"))
    for name in (
        "CLOUD_CIVILIZATION_NOTIFY_WEBHOOK",
        "CLOUD_CIVILIZATION_TELEGRAM_BOT_TOKEN",
        "CLOUD_CIVILIZATION_TELEGRAM_CHAT_ID",
        "CLOUD_CIVILIZATION_CONTAINER_ENGINE",
        "CLOUD_CIVILIZATION_WORKORDER_PUBKEY",
        "CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY",
        "CLOUD_CIVILIZATION_KEY_PASSPHRASE",
        "CLOUD_CIVILIZATION_HOME",
        "CLOUD_CIVILIZATION_SECURITY_POLICY",
        "CLOUD_CIVILIZATION_ACKNOWLEDGE_LEGACY_HOST",
        "CLOUD_CIVILIZATION_ENABLE_PLUGINS",
        "CLOUD_CIVILIZATION_PLUGIN_ALLOWLIST",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def make_repo(tmp_path):
    counter = {"n": 0}

    def _make(name=None, files=None, branch="main"):
        counter["n"] += 1
        repo = tmp_path / f"{name or 'repo'}-{counter['n']}"
        repo.mkdir(parents=True, exist_ok=True)
        run_git(repo, "init")
        run_git(repo, "checkout", "-B", branch)
        run_git(repo, "config", "user.email", "test@example.com")
        run_git(repo, "config", "user.name", "Test User")
        default_files = {
            "README.md": "# Test Repo\n\n" + "x" * 600 + "\n",
            "LICENSE": "MIT License\n",
            ".github/workflows/ci.yml": "name: CI\n",
            "src/__init__.py": "",
            "src/app.py": "def greet():\n    return 'hello'\n",
        }
        if files:
            default_files.update(files)
        for rel, content in default_files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="\n")
        run_git(repo, "add", "-A")
        run_git(repo, "commit", "-m", "initial commit")
        return repo

    return _make


@pytest.fixture
def workspace(tmp_path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    return ws
