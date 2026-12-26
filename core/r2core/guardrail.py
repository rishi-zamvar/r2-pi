"""Root updater: apply a patch to /opt/r2 only after the owner approves and the tests pass.

Run by r2-guardrail.service. Exit: 0 applied, 2 denied, 3 tests failed (rolled back), 4 patch refused.
"""
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from r2core import approvals

ROOT = Path("/opt/r2")
APPLIED = Path("/srv/r2/guardrail-applied")
UNITS = ["r2-vaultd", "r2-proxy", "r2-runner", "r2-gateway"]
MAX_ASK = 120


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)


def _paths_ok(text: str) -> bool:
    """Every path stays inside the repo and outside .git; no symlinks."""
    for line in text.splitlines():
        if "mode 120000" in line:
            return False
        m = re.match(r"(?:--- |\+\+\+ |diff --git |rename (?:from|to) |copy (?:from|to) )(.*)", line)
        if not m:
            continue
        for p in m.group(1).split("\t")[0].split(" "):
            p = p.removeprefix("a/").removeprefix("b/")
            parts = p.split("/")
            if p != "/dev/null" and (p.startswith("/") or ".." in parts or ".git" in parts):
                return False
    return True


def _run_tests(root: Path) -> bool:
    cmd = [str(root / "venv/bin/pytest"), "-q", "-m", "not pi", "-p", "no:cacheprovider", str(root / "tests")]
    return subprocess.run(cmd, cwd=root).returncode == 0


def _restart() -> None:
    subprocess.run(["systemctl", "restart", *UNITS])


def apply(patch: Path, root: Path = ROOT, ask=approvals.ask, run_tests=_run_tests, restart=_restart,
          applied_dir: Path = APPLIED, now=time.time) -> int:
    text = patch.read_text(errors="replace")
    if not _paths_ok(text) or _git(root, "apply", "--check", str(patch)).returncode != 0:
        return 4
    first = (text.splitlines() or [""])[0][:MAX_ASK]
    try:
        ok = ask(f"Apply guardrail change: {first}")
    except Exception:  # no topic, no network: deny
        return 2
    if not ok:
        return 2
    if _git(root, "apply", str(patch)).returncode != 0:
        return 4
    if not run_tests(root):
        _git(root, "checkout", "--", ".")
        _git(root, "clean", "-fdq")
        return 3
    _git(root, "add", "-A")
    _git(root, "-c", "user.name=r2-guardrail", "-c", "user.email=r2-guardrail@localhost", "commit", "-qm", f"guardrail: {first}")
    # Durable copy: install.sh re-applies these after it re-syncs the code.
    applied_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(patch, applied_dir / f"{int(now())}-{patch.stem}.patch")
    restart()
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "apply":
        sys.exit("usage: python -m r2core.guardrail apply <patch>")
    sys.exit(apply(Path(sys.argv[2])))
