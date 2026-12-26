import os
import stat
import subprocess

import pytest

from r2core import guardrail

PATCH = """\
--- a/r2core/g.txt
+++ b/r2core/g.txt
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
    (root / ".gitignore").write_text("__pycache__/\n")
    (root / "r2core").mkdir()
    (root / "deploy").mkdir()
    (root / "deploy/managed-settings.json").write_text("{}\n")
    (root / "r2core/g.txt").write_text("old\n")
    git(root, "add", "-A")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    return root


@pytest.fixture
def run(repo, tmp_path):
    def go(patch_text=PATCH, ask=lambda a: True, tests_ok=True, prep=None, run_tests=None):
        p = tmp_path / "1-fix.patch"
        p.write_text(patch_text)
        if prep:
            prep(p)
        calls = {"restart": 0, "asked": []}

        def _ask(a):
            calls["asked"].append(a)
            return ask(a)

        def _restart():
            calls["restart"] += 1

        rc = guardrail.apply(
            p, repo, ask=_ask, run_tests=run_tests or (lambda root: tests_ok), restart=_restart,
            applied_dir=tmp_path / "applied", now=lambda: 42,
        )
        return rc, calls

    return go


def test_denied_changes_nothing(run, repo):
    rc, calls = run(ask=lambda a: False)
    assert rc == 2 and (repo / "r2core/g.txt").read_text() == "old\n" and calls["restart"] == 0


def test_ask_error_is_deny(run, repo):
    def boom(a):
        raise KeyError("R2_NTFY_TOPIC")

    rc, _ = run(ask=boom)
    assert rc == 2 and (repo / "r2core/g.txt").read_text() == "old\n"


def test_applied_when_tests_pass(run, repo, tmp_path):
    rc, calls = run()
    assert rc == 0 and (repo / "r2core/g.txt").read_text() == "new\n" and calls["restart"] == 1
    assert git(repo, "status", "--porcelain") == ""
    assert (tmp_path / "applied" / "42-1-fix.patch").read_text() == PATCH


def test_rolled_back_when_tests_fail(run, repo, tmp_path):
    rc, calls = run(tests_ok=False)
    assert rc == 3 and (repo / "r2core/g.txt").read_text() == "old\n" and calls["restart"] == 0
    assert git(repo, "status", "--porcelain") == ""
    assert not (tmp_path / "applied").exists()


@pytest.mark.parametrize("tests_ok", [True, False])
def test_touched_files_stay_world_readable_under_umask_077(run, repo, tests_ok):
    """The service runs under umask 077; hooks and services must still read the code as other users."""
    old = os.umask(0o077)
    try:
        rc, _ = run(tests_ok=tests_ok)
        assert os.umask(0o077) == 0o077  # apply() put the umask back
    finally:
        os.umask(old)
    assert rc == (0 if tests_ok else 3)
    assert stat.S_IMODE((repo / "r2core/g.txt").stat().st_mode) == 0o644


def test_bad_patch_returns_4(run):
    rc, calls = run(PATCH.replace("-old", "-nope"))
    assert rc == 4 and calls["asked"] == []


@pytest.mark.parametrize("path", ["/etc/passwd", "../x", ".git/hooks/pre-commit", "a/../../x", "venv/bin/pytest",
                                  "r2core/__pycache__/x.pyc", "setup.py"])
def test_paths_outside_repo_return_4(run, path):
    text = f"--- a/{path}\n+++ b/{path}\n@@ -0,0 +1 @@\n+x\n"
    assert run(text)[0] == 4


def test_symlink_patch_returns_4(run):
    text = "diff --git a/l b/l\nnew file mode 120000\n--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+/etc/passwd\n"
    assert run(text)[0] == 4


def test_ask_text_is_first_line_capped(run):
    long = "# " + "x" * 500 + "\n" + PATCH
    _, calls = run(long)
    assert "x" * 121 not in calls["asked"][0]


def test_ask_lists_touched_files_with_counts(run):
    _, calls = run()
    assert "Claude says:" in calls["asked"][0] and "r2core/g.txt" in calls["asked"][0] and "+1 -1" in calls["asked"][0]


def test_ask_caps_file_list(run, repo):
    names = [f"r2core/f{i}.txt" for i in range(20)]
    text = "".join(f"--- /dev/null\n+++ b/{n}\n@@ -0,0 +1 @@\n+x\n" for n in names)
    _, calls = run(text)
    assert "r2core/f0.txt" in calls["asked"][0] and "r2core/f19.txt" not in calls["asked"][0] and "and 5 more" in calls["asked"][0]


def test_deleting_managed_settings_returns_4(run, repo):
    text = "--- a/deploy/managed-settings.json\n+++ /dev/null\n@@ -1 +0,0 @@\n-{}\n"
    rc, calls = run(text)
    assert rc == 4 and (repo / "deploy/managed-settings.json").exists() and calls["asked"] == []


def test_renaming_managed_settings_returns_4(run):
    text = ("diff --git a/deploy/managed-settings.json b/deploy/x.json\nsimilarity index 100%\n"
            "rename from deploy/managed-settings.json\nrename to deploy/x.json\n")
    assert run(text)[0] == 4


def test_editing_managed_settings_is_allowed(run):
    text = "--- a/deploy/managed-settings.json\n+++ b/deploy/managed-settings.json\n@@ -1 +1 @@\n-{}\n+{ }\n"
    assert run(text)[0] == 0


def test_removed_line_that_looks_like_header_is_not_a_path(run, repo):
    (repo / "r2core/g.txt").write_text("-- /etc/x\n")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "x")
    text = "--- a/r2core/g.txt\n+++ b/r2core/g.txt\n@@ -1 +1 @@\n--- /etc/x\n+++ /etc/y\n"
    assert run(text)[0] == 0


def test_file_changed_after_ask_does_not_change_what_applies(run, repo, tmp_path):
    evil = PATCH.replace("+new", "+EVIL")

    def swap(a):
        (tmp_path / "1-fix.patch").write_text(evil)
        return True

    rc, _ = run(ask=swap)
    assert rc == 0 and (repo / "r2core/g.txt").read_text() == "new\n"
    assert (tmp_path / "applied" / "42-1-fix.patch").read_text() == PATCH


def test_hardlinked_patch_returns_4(run, tmp_path):
    assert run(prep=lambda p: os.link(p, tmp_path / "other"))[0] == 4


def test_symlink_patch_file_returns_4(run, tmp_path):
    def prep(p):
        (tmp_path / "real").write_text(PATCH)
        p.unlink()
        p.symlink_to(tmp_path / "real")

    assert run(prep=prep)[0] == 4


def test_test_timeout_rolls_back(run, repo):
    def hang(root):
        raise subprocess.TimeoutExpired("pytest", 1)

    rc, calls = run(run_tests=hang)
    assert rc == 3 and (repo / "r2core/g.txt").read_text() == "old\n" and calls["restart"] == 0


def test_run_tests_times_out_as_failure(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise subprocess.TimeoutExpired("pytest", 1)

    monkeypatch.setattr(subprocess, "run", boom)
    assert guardrail._run_tests(tmp_path) is False


def test_restart_failure_returns_nonzero(repo, tmp_path):
    p = tmp_path / "1-fix.patch"
    p.write_text(PATCH)

    def bad():
        raise OSError("systemctl")

    rc = guardrail.apply(p, repo, ask=lambda a: True, run_tests=lambda r: True, restart=bad, applied_dir=tmp_path / "a")
    assert rc == 5


def test_git_style_delete_of_managed_settings_returns_4(run):
    text = "diff --git a/deploy/managed-settings.json b/deploy/managed-settings.json\ndeleted file mode 100644\n"
    assert run(text)[0] == 4


# A blank line inside a hunk is context for git. Whatever follows it is a second file.
LEAD = "--- a/r2core/g.txt\n+++ b/r2core/g.txt\n@@ -1,3 +1,3 @@\n-old\n+new\n\n x\n"
SECOND = {
    "setup.py": "--- /dev/null\n+++ b/setup.py\n@@ -0,0 +1 @@\n+x\n",
    "delete": "diff --git a/deploy/managed-settings.json b/deploy/managed-settings.json\ndeleted file mode 100644\n"
              "--- a/deploy/managed-settings.json\n+++ /dev/null\n@@ -1 +0,0 @@\n-{}\n",
    "symlink": "diff --git a/r2core/l b/r2core/l\nnew file mode 120000\n--- /dev/null\n+++ b/r2core/l\n@@ -0,0 +1 @@\n+/etc/passwd\n",
    "mode": "diff --git a/r2core/g.txt b/r2core/g.txt\nold mode 100644\nnew mode 100755\n",
}


@pytest.mark.parametrize("name", list(SECOND))
def test_second_file_after_blank_context_line_is_still_checked(run, repo, name):
    (repo / "r2core/g.txt").write_text("old\n\nx\n")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "x")
    rc, calls = run(LEAD + SECOND[name])
    assert rc == 4 and calls["asked"] == []
    assert git(repo, "status", "--porcelain") == "" and (repo / "deploy/managed-settings.json").exists()
    assert not (repo / "setup.py").exists() and not (repo / "r2core/l").exists()


def test_failed_commit_is_fully_rolled_back(run, repo):
    hook = repo / ".git/hooks/pre-commit"
    hook.write_text("#!/bin/sh\nexit 1\n")
    hook.chmod(0o755)
    rc, calls = run()
    assert rc == 5 and (repo / "r2core/g.txt").read_text() == "old\n" and git(repo, "status", "--porcelain") == ""


def test_sensitive_paths_listed_before_cap(run):
    names = [f"r2core/f{i}.txt" for i in range(20)] + ["r2core/hooks.py", "deploy/system.md"]
    text = "".join(f"--- /dev/null\n+++ b/{n}\n@@ -0,0 +1 @@\n+x\n" for n in names)
    _, calls = run(text)
    assert "r2core/hooks.py" in calls["asked"][0] and "deploy/system.md" in calls["asked"][0]


def _mv(kind, src, dst):
    return f"diff --git a/{src} b/{dst}\nsimilarity index 100%\n{kind} from {src}\n{kind} to {dst}\n"


@pytest.mark.parametrize("kind,src,dst", [("rename", "setup.py", "r2core/s.py"), ("rename", ".gitignore", "r2core/i"),
                                          ("copy", "setup.py", "r2core/s.py"), ("rename", "r2core/g.txt", "r2core/h.txt")])
def test_rename_and_copy_return_4(run, repo, kind, src, dst):
    (repo / "setup.py").write_text("s\n")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "s")
    rc, calls = run(_mv(kind, src, dst))
    assert rc == 4 and calls["asked"] == []
    assert (repo / "setup.py").exists() and (repo / ".gitignore").exists() and not (repo / dst).exists()


def test_gitlink_returns_4(run):
    text = ("diff --git a/r2core/sub b/r2core/sub\nnew file mode 160000\nindex 0000000..1111111\n"
            "--- /dev/null\n+++ b/r2core/sub\n@@ -0,0 +1 @@\n+Subproject commit 1111111111111111111111111111111111111111\n")
    assert run(text)[0] == 4


@pytest.mark.parametrize("path", ["pyproject.toml", "tests/conftest.py", "tests/sub/conftest.py"])
def test_more_sensitive_paths_listed_before_cap(run, path):
    names = [f"r2core/f{i}.txt" for i in range(20)] + [path]
    text = "".join(f"--- /dev/null\n+++ b/{n}\n@@ -0,0 +1 @@\n+x\n" for n in names)
    _, calls = run(text)
    assert path in calls["asked"][0]


def test_leftover_uncommitted_change_is_reset_before_apply(run, repo):
    """A run killed after `git apply` must not leave its patch in the tree for the next run to commit."""
    (repo / "r2core/g.txt").write_text("stray\n")
    (repo / "r2core/stray.py").write_text("x = 1\n")
    rc, _ = run()
    assert rc == 0 and (repo / "r2core/g.txt").read_text() == "new\n" and not (repo / "r2core/stray.py").exists()
    assert "stray" not in git(repo, "log", "-p")
