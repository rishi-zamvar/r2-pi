"""Root updater: apply a patch to /opt/r2 only after the owner approves and the tests pass.

Run by r2-guardrail.service. Exit: 0 applied, 2 denied, 3 tests failed (rolled back), 4 patch refused,
5 commit or restart failed.
The patch file is read once; check, ask, apply and archive all use those bytes.
"""
import os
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
SENSITIVE = ("r2core/guardrail.py", "r2core/hooks.py", "r2core/proxy.py", "pyproject.toml")


def _sensitive(p: str) -> bool:
    return p in SENSITIVE or p.startswith("deploy/") or p.startswith("tests/") and p.endswith("conftest.py")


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


def _numstat(root: Path, data: bytes) -> list[tuple[str, str, str]] | None:
    """(added, deleted, path) for every path git lists. Renames and copies never get here (refused earlier)."""
    r = _git(root, "apply", "--numstat", "-z", "-", data=data)
    if r.returncode != 0:
        return None
    toks = r.stdout.decode(errors="replace").split("\0")
    rows, i = [], 0
    while i < len(toks) and toks[i]:
        a, d, p = toks[i].split("\t", 2)
        rows.append((a, d, p))
        i += 1
    return rows


def _allowed(p: str) -> bool:
    return not p.startswith("/") and ".." not in p.split("/") and (p.startswith(ALLOWED) or p == "pyproject.toml")


def _summary_ok(root: Path, data: bytes) -> bool:
    """No symlinks, gitlinks, mode changes, renames, copies, or deleting the managed settings."""
    r = _git(root, "apply", "--summary", "-", data=data)
    for line in r.stdout.decode(errors="replace").splitlines():
        # git hides the old path of a rename or copy, so those are refused: send delete + create.
        if "mode 120000" in line or "mode 160000" in line or line.startswith((" mode change", " rename ", " copy ")):
            return False
        if line.startswith(" delete ") and "managed-settings.json" in line:
            return False
    return r.returncode == 0


def _run_tests(root: Path) -> bool:
    cmd = [str(root / "venv/bin/pytest"), "-q", "-m", "not pi", "-p", "no:cacheprovider", str(root / "tests")]
    try:
        return subprocess.run(cmd, cwd=root, timeout=TEST_TIMEOUT).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _restart() -> None:
    subprocess.run(["systemctl", "restart", *UNITS], check=True)


def _summary(data: bytes, rows: list[tuple[str, str, str]]) -> str:
    first = (data.decode(errors="replace").splitlines() or [""])[0][:MAX_ASK]
    # Sensitive paths first, so the cap can never hide them.
    rows = sorted(rows, key=lambda r: not _sensitive(r[2]))
    lines = [f"+{a} -{d} {p}" for a, d, p in rows[:max(MAX_FILES, sum(_sensitive(r[2]) for r in rows))]]
    if len(rows) > len(lines):
        lines.append(f"and {len(rows) - len(lines)} more")
    return f"Claude says: {first}\n" + "\n".join(lines)


def _rollback(root: Path) -> None:
    _git(root, "reset", "-q", "--hard", "HEAD")
    _git(root, "clean", "-fdq")


def apply(patch: Path, root: Path = ROOT, ask=approvals.ask, run_tests=_run_tests, restart=_restart,
          applied_dir: Path = APPLIED, now=time.time) -> int:
    # git writes files under our umask; code in /opt/r2 must stay readable by claude and the services.
    old = os.umask(0o022)
    try:
        return _apply(patch, root, ask, run_tests, restart, applied_dir, now)
    finally:
        os.umask(old)


def _apply(patch, root, ask, run_tests, restart, applied_dir, now) -> int:
    _rollback(root)  # an earlier run killed mid-way may have left its patch applied but not committed
    data = _read(patch)
    if data is None or not _summary_ok(root, data) or _git(root, "apply", "--check", "-", data=data).returncode != 0:
        return 4
    rows = _numstat(root, data)
    if not rows or not all(_allowed(p) for _, _, p in rows):
        return 4
    ignored = _git(root, "check-ignore", "-q", "--stdin", "-z", data="\0".join(p for _, _, p in rows).encode())
    if ignored.returncode != 1:  # 0 = some path ignored; anything else = git failed: refuse both
        return 4
    try:
        ok = ask(_summary(data, rows))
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
