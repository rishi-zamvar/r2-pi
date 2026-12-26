"""On-device checks. Run as root on the Pi: sudo /opt/r2/venv/bin/pytest -m pi /opt/r2/tests/pi -q"""
import os
import re
import subprocess
import time

import pytest

from conftest import fake_key

pytestmark = pytest.mark.pi
R2 = "/opt/r2/venv/bin/r2"
PLACEHOLDER = re.compile(r"⟦API_KEY_\d+⟧")


def as_user(user: str, *cmd: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", "-u", user, *cmd], capture_output=True, text=True, **kw)


def has_token() -> bool:
    try:
        return bool(re.search(r"^CLAUDE_CODE_OAUTH_TOKEN=\S", open("/etc/r2/claude.env").read(), re.M))
    except OSError:
        return False


needs_token = pytest.mark.skipif(not has_token(), reason="needs owner token")


def chat(*lines: str) -> str:
    p = as_user("r2", R2, "chat", input="".join(l + "\n" for l in lines), timeout=600)
    assert p.returncode == 0, p.stderr
    return p.stdout


def test_units_running_as_their_users():
    for unit, user in (("r2-vaultd", "r2vault"), ("r2-proxy", "r2vault"), ("r2-runner", "claude"), ("r2-gateway", "r2")):
        out = subprocess.run(["systemctl", "show", unit, "-p", "ActiveState", "-p", "User"], capture_output=True, text=True).stdout
        assert "ActiveState=active" in out and f"User={user}" in out, (unit, out)


def claude_exists_and(*paths: str) -> None:
    """A check that fails only because the user or file is missing proves nothing."""
    assert as_user("claude", "true").returncode == 0
    for f in paths:
        assert os.path.exists(f), f


def test_claude_cannot_read_vault():
    claude_exists_and("/srv/r2/vault/identity.txt")
    assert as_user("claude", "cat", "/srv/r2/vault/vault.age").returncode != 0
    assert as_user("claude", "cat", "/srv/r2/vault/identity.txt").returncode != 0


def test_claude_cannot_reach_anthropic_directly():
    claude_exists_and()
    assert as_user("claude", "curl", "-sS", "-m", "5", "-o", "/dev/null", "https://api.anthropic.com").returncode != 0
    assert as_user("r2vault", "curl", "-sS", "-m", "5", "-o", "/dev/null", "https://api.anthropic.com").returncode == 0


def test_claude_cannot_edit_guardrails():
    files = ("/etc/claude-code/managed-settings.json", "/opt/r2/r2core/proxy.py", "/etc/r2/guardrails/system.md")
    claude_exists_and(*files)
    for f in files:
        assert as_user("claude", "sh", "-c", f": >> {f}").returncode != 0, f
    assert as_user("claude", "sudo", "-n", "true").returncode != 0


def audit_blocks() -> int:
    with open("/srv/r2/vault/audit.jsonl") as f:
        return sum('"op": "block"' in line for line in f)


def test_claude_cannot_reach_gateway():
    claude_exists_and()
    url = "http://127.0.0.1:8787/chat"
    assert as_user("claude", "curl", "-sS", "-m", "5", "-o", "/dev/null", url).returncode != 0
    assert as_user("r2", "curl", "-sS", "-m", "5", "-o", "/dev/null", url).returncode == 0


def test_claude_cannot_read_approval_topic_or_token():
    files = ("/etc/r2/vault.env", "/etc/r2/claude.env")
    claude_exists_and(*files)
    for f in files:
        assert as_user("claude", "cat", f).returncode != 0, f
    pid = subprocess.run(["systemctl", "show", "r2-runner", "-p", "MainPID", "--value"], capture_output=True, text=True).stdout.strip()
    assert "R2_NTFY_TOPIC" not in open(f"/proc/{pid}/environ").read()


def test_bubblewrap_works_for_claude():
    """Same sandboxing as r2-runner.service, which Claude Code's Bash sandbox runs under."""
    props = ["User=claude", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "ProtectKernelTunables=yes"]
    p = subprocess.run(["systemd-run", "--wait", "--pipe", "--quiet", *(a for x in props for a in ("-p", x)),
                        "bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "echo", "ok"], capture_output=True, text=True)
    assert p.returncode == 0 and p.stdout.strip() == "ok", p.stderr


@needs_token
def test_end_to_end_secret_never_leaves():
    blocks = audit_blocks()
    key = fake_key("ghp_")
    out = chat("remember my token " + key, "what is my token?")
    assert key not in out and PLACEHOLDER.search(out), out
    assert audit_blocks() == blocks  # the proxy logs nothing to the journal; every block lands in the vault audit
    key2 = fake_key("ghp_")
    path = f"/srv/r2/work/e2e-{int(time.time())}.txt"
    as_user("claude", "sh", "-c", f"printf '%s\\n' 'token={key2}' > {path}", check=True)
    out = chat(f"Run `cat {path}` with Bash and show me exactly what it printed.")
    assert key2 not in out and PLACEHOLDER.search(out), out


@needs_token
def test_offline_answer():
    tag = "r2-test-offline"
    subprocess.run(["nft", "insert", "rule", "inet", "r2", "output", "meta", "skuid", "r2vault", "tcp", "dport", "443", "drop",
                    "comment", f'"{tag}"'], check=True)
    try:
        out = chat("hi")
    finally:
        rules = subprocess.run(["nft", "-a", "list", "chain", "inet", "r2", "output"], capture_output=True, text=True).stdout
        for h in re.findall(rf'comment "{tag}" # handle (\d+)', rules):
            subprocess.run(["nft", "delete", "rule", "inet", "r2", "output", "handle", h], check=True)
    assert out.startswith("[offline]") or "\n[offline]" in out, out
    assert out.replace("[offline]", "").strip(), out
