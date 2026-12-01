"""The autotest watch loop must not re-run (and re-push) on its own report commits."""

import importlib.util
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def _load(monkeypatch, repo):
    spec = importlib.util.spec_from_file_location("autotest_mod", ROOT / "scripts/autotest/autotest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "REPO", repo)
    return mod


def _git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo, check=True,
                   capture_output=True)


@pytest.fixture
def repo(tmp_path):
    if subprocess.run(["git", "--version"], capture_output=True).returncode != 0:
        pytest.skip("git not available")
    _git(tmp_path, "init", "-q")
    (tmp_path / "code.py").write_text("x = 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "code")
    return tmp_path


def test_report_commit_does_not_change_watch_key(monkeypatch, repo):
    mod = _load(monkeypatch, repo)
    key_before = mod._last_code_commit()
    (repo / "testing-reports").mkdir()
    (repo / "testing-reports" / "GAPS.log").write_text("report\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "chore(autotest): report")
    assert mod._last_code_commit() == key_before

    (repo / "code.py").write_text("x = 2\n")
    _git(repo, "commit", "-q", "-am", "code change")
    assert mod._last_code_commit() != key_before
