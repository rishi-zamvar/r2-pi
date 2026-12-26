"""Root updater: apply a patch to /opt/r2 only after the owner approves and the tests pass.

Run by r2-guardrail.service. Exit: 0 applied, 2 denied, 3 tests failed (rolled back), 4 patch refused,
5 commit or restart failed.
The patch file is read once; check, ask, apply and archive all use those bytes.
"""
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

from r2core import approvals

ROOT = Path("/opt/r2")
APPLIED = Path("/srv/r2/guardrail-applied")
UNITS = ["r2-vaultd", "r2-proxy", "r2-runner", "r2-gateway"]
MAX_ASK = 120
MAX_FILES = 15
TEST_TIMEOUT = 600
ALLOWED = ("r2core/", "tests/", "deploy/")
PROTECTED = "deploy/managed-settings.json"
HEADER = re.compile(r"(?:--- |\+\+\+ |diff --git |rename (?:from|to) |copy (?:from|to) )(.*)")
HUNK = re.compile(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def _git(root: Path, *args: str, data: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], input=data, capture_output=True)


def _read(patch: Path) -> bytes | None:
    """Read a plain single-link file once; never follow a symlink."""
    try:
        fd = os.open(patch, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        return f.read() if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 else None


def _clean(p: str) -> str:
    return p.split("\t")[0].removeprefix("a/").removeprefix("b/")


def _paths_ok(text: str) -> bool:
    """Header lines only (hunk bodies skipped). Paths must be allowlisted; no symlinks; managed settings
    may be edited but not deleted or renamed."""
    old = new = 0
    gone = None  # path named by the last "---" line
    for line in text.splitlines():
        if old > 0 or new > 0:
            if line.startswith(" "):
                old, new = old - 1, new - 1
            elif line.startswith("-"):
                old -= 1
            elif line.startswith("+"):
                new -= 1
            continue
        if "mode 120000" in line or (line.startswith("deleted file mode") and gone == PROTECTED):
            return False
        m = HEADER.match(line)
        if not m:
            h = HUNK.match(line)
            if h:
                old, new = int(h[1] or 1), int(h[2] or 1)
            continue
        paths = m[1].split(" ") if line.startswith("diff ") else [m[1]]
        for p in map(_clean, paths):
            if p == "/dev/null":
                continue
            if p.startswith("/") or ".." in p.split("/") or not (p.startswith(ALLOWED) or p == "pyproject.toml"):
                return False
        if line.startswith(("--- ", "diff ")):
            gone = _clean(paths[0])
        elif line.startswith("+++ ") and _clean(m[1]) == "/dev/null" and gone == PROTECTED:
            return False
        if line.startswith(("rename from ", "copy from ")) and _clean(m[1]) == PROTECTED:
            return False
    return True


def _run_tests(root: Path) -> bool:
    cmd = [str(root / "venv/bin/pytest"), "-q", "-m", "not pi", "-p", "no:cacheprovider", str(root / "tests")]
    try:
        return subprocess.run(cmd, cwd=root, timeout=TEST_TIMEOUT).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _restart() -> None:
    subprocess.run(["systemctl", "restart", *UNITS], check=True)


def _summary(data: bytes, numstat: str) -> str:
    first = (data.decode(errors="replace").splitlines() or [""])[0][:MAX_ASK]
    rows = [r.split("\t", 2) for r in numstat.splitlines() if r.count("\t") == 2]
    lines = [f"+{a} -{d} {p}" for a, d, p in rows[:MAX_FILES]]
    if len(rows) > MAX_FILES:
        lines.append(f"and {len(rows) - MAX_FILES} more")
    return f"Claude says: {first}\n" + "\n".join(lines)


def _rollback(root: Path) -> None:
    _git(root, "checkout", "--", ".")
    _git(root, "clean", "-fdq")


def apply(patch: Path, root: Path = ROOT, ask=approvals.ask, run_tests=_run_tests, restart=_restart,
          applied_dir: Path = APPLIED, now=time.time) -> int:
    data = _read(patch)
    if data is None or not _paths_ok(data.decode(errors="replace")):
        return 4
    stat_ = _git(root, "apply", "--numstat", "-", data=data)
    if stat_.returncode != 0 or _git(root, "apply", "--check", "-", data=data).returncode != 0:
        return 4
    out = stat_.stdout.decode(errors="replace")
    paths = [r.split("\t", 2)[2] for r in out.splitlines() if r.count("\t") == 2]
    if paths and _git(root, "check-ignore", "-q", "--stdin", data="\n".join(paths).encode()).returncode == 0:
        return 4
    try:
        ok = ask(_summary(data, out))
    except Exception:  # no topic, no network: deny
        return 2
    if not ok:
        return 2
    if _git(root, "apply", "-", data=data).returncode != 0:
        return 4
    try:
        passed = run_tests(root)
    except Exception:  # a hung or crashed test run counts as a failure
        passed = False
    if not passed:
        _rollback(root)
        return 3
    first = (data.decode(errors="replace").splitlines() or [""])[0][:MAX_ASK]
    _git(root, "add", "-A")
    c = _git(root, "-c", "user.name=r2-guardrail", "-c", "user.email=r2-guardrail@localhost", "commit", "-qm", f"guardrail: {first}")
    if c.returncode != 0:
        _rollback(root)
        return 5
    # Durable copy of exactly what was applied: install.sh re-applies these after it re-syncs the code.
    applied_dir.mkdir(parents=True, exist_ok=True)
    (applied_dir / f"{int(now())}-{patch.stem}.patch").write_bytes(data)
    try:
        restart()
    except Exception:
        return 5
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "apply":
        sys.exit("usage: python -m r2core.guardrail apply <patch>")
    sys.exit(apply(Path(sys.argv[2])))
