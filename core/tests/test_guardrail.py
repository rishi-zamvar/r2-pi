import subprocess

import pytest

from r2core import guardrail

PATCH = """\
--- a/g.txt
+++ b/g.txt
@@ -1 +1 @@
-old
+new
"""


def git(root, *a):
    return subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    (root / "g.txt").write_text("old\n")
    git(root, "add", "-A")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    return root


@pytest.fixture
def run(repo, tmp_path):
    def go(patch_text=PATCH, ask=lambda a: True, tests_ok=True):
        p = tmp_path / "1-fix.patch"
        p.write_text(patch_text)
        calls = {"restart": 0, "asked": []}

        def _ask(a):
            calls["asked"].append(a)
            return ask(a)

        def _restart():
            calls["restart"] += 1

        rc = guardrail.apply(
            p, repo, ask=_ask, run_tests=lambda root: tests_ok, restart=_restart,
            applied_dir=tmp_path / "applied", now=lambda: 42,
        )
        return rc, calls

    return go


def test_denied_changes_nothing(run, repo):
    rc, calls = run(ask=lambda a: False)
    assert rc == 2 and (repo / "g.txt").read_text() == "old\n" and calls["restart"] == 0


def test_ask_error_is_deny(run, repo):
    def boom(a):
        raise KeyError("R2_NTFY_TOPIC")

    rc, _ = run(ask=boom)
    assert rc == 2 and (repo / "g.txt").read_text() == "old\n"


def test_applied_when_tests_pass(run, repo, tmp_path):
    rc, calls = run()
    assert rc == 0 and (repo / "g.txt").read_text() == "new\n" and calls["restart"] == 1
    assert git(repo, "status", "--porcelain") == ""
    assert (tmp_path / "applied" / "42-1-fix.patch").read_text() == PATCH


def test_rolled_back_when_tests_fail(run, repo, tmp_path):
    rc, calls = run(tests_ok=False)
    assert rc == 3 and (repo / "g.txt").read_text() == "old\n" and calls["restart"] == 0
    assert git(repo, "status", "--porcelain") == ""
    assert not (tmp_path / "applied").exists()


def test_bad_patch_returns_4(run):
    rc, calls = run(PATCH.replace("-old", "-nope"))
    assert rc == 4 and calls["asked"] == []


@pytest.mark.parametrize("path", ["/etc/passwd", "../x", ".git/hooks/pre-commit", "a/../../x"])
def test_paths_outside_repo_return_4(run, path):
    text = f"--- a/{path}\n+++ b/{path}\n@@ -0,0 +1 @@\n+x\n"
    assert run(text)[0] == 4


def test_symlink_patch_returns_4(run):
    text = "diff --git a/l b/l\nnew file mode 120000\n--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+/etc/passwd\n"
    assert run(text)[0] == 4


def test_ask_text_is_first_line_capped(run):
    long = "# " + "x" * 500 + "\n" + PATCH
    _, calls = run(long)
    assert len(calls["asked"][0]) <= len("Apply guardrail change: ") + 120
