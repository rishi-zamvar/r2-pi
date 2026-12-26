"""On-device checks. Run as root on the Pi: sudo /opt/r2/venv/bin/pytest -m pi /opt/r2/tests/pi -q"""
import json
import os
import random
import re
import socket
import string
import struct
import subprocess
import threading
import time
from pathlib import Path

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


def rand(n: int) -> str:
    return "".join(random.choices(string.ascii_letters + string.digits, k=n))


def owner_call(op: str, **f) -> dict:
    """vaultd call as the owner (user r2). Arguments go on stdin, so a test value never sits in argv."""
    code = "import json, sys; from r2core.client import call; a = json.load(sys.stdin); print(json.dumps(call(a.pop('op'), **a)))"
    p = as_user("r2", "/opt/r2/venv/bin/python", "-I", "-c", code, input=json.dumps({"op": op, **f}))
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


def test_code_in_opt_r2_readable_by_claude():
    claude_exists_and("/opt/r2/r2core/hooks.py")
    unreadable = subprocess.run(["find", "/opt/r2/r2core", "/opt/r2/deploy", "-type", "f", "!", "-perm", "-o=r"],
                                capture_output=True, text=True).stdout
    assert unreadable == ""
    assert as_user("claude", "/opt/r2/venv/bin/python", "-I", "-c", "import r2core.hooks").returncode == 0


def test_guardrail_test_gate_passes_as_root():
    """Exactly what an approved patch runs: the unit suite as root in /opt/r2 (needs root)."""
    from r2core import guardrail
    assert os.getuid() == 0
    assert guardrail._run_tests(Path("/opt/r2"))
    assert subprocess.run(["git", "-C", "/opt/r2", "status", "--porcelain"], capture_output=True, text=True).stdout == ""


def test_secret_run_can_write_and_output_is_scrubbed():
    name, value = "R2_TEST_RUN_" + rand(6).upper(), rand(24)
    assert "Stored" in owner_call("command", text=f"/vault {name} {value}")["reply"]
    out = f"/srv/r2/work/secret-run-{int(time.time())}.txt"
    try:
        p = as_user("claude", "sh", "-c", f'cd /srv/r2/work && /usr/local/bin/r2-secret run --env {name} -- '
                    f'sh -c \'echo "${name}"; echo ok > {out}; echo ok > /tmp/r2-run-test && echo tmp-ok\'')
        assert value not in p.stdout + p.stderr
        assert p.returncode == 0, p.stdout + p.stderr
        assert f"⟦{name}⟧" in p.stdout and "tmp-ok" in p.stdout, p.stdout
        assert open(out).read() == "ok\n"
    finally:
        owner_call("remove", name=name)
        subprocess.run(["rm", "-f", out])


def test_trading_stop_is_on_disk_and_blocks_orders():
    flag = "/var/lib/r2/flags/trading.freeze"
    assert subprocess.run(["findmnt", "-T", "/var/lib/r2/flags", "-no", "FSTYPE"], capture_output=True, text=True).stdout.strip() != "tmpfs"
    assert as_user("r2", R2, "trading", "stop").returncode == 0
    try:
        assert os.path.exists(flag)
        assert as_user("claude", "rm", "-f", flag).returncode != 0 and os.path.exists(flag)
        hook = {"tool_name": "mcp__robinhood-trading__place_equity_order",
                "tool_input": {"symbol": "VOO", "side": "buy", "type": "limit", "quantity": "1", "limit_price": "1"}}
        p = as_user("claude", "/opt/r2/venv/bin/python", "-I", "-m", "r2core.hooks", "pre", input=json.dumps(hook))
        assert json.loads(p.stdout)["hookSpecificOutput"]["permissionDecisionReason"] == "trading is stopped", p.stdout
    finally:
        assert as_user("r2", R2, "trading", "resume").returncode == 0
    assert not os.path.exists(flag)


def test_guardrail_inbox_discards_dot_dot_names():
    f = "/srv/r2/guardrail-inbox/..r2-test"
    as_user("claude", "sh", "-c", f"echo junk > {f}", check=True)
    subprocess.run(["systemctl", "start", "r2-guardrail.service"], check=True, timeout=120)
    assert not os.path.lexists(f)


class Sniffer:
    """Request bodies sent to the proxy on 127.0.0.1:8899, read off the loopback interface (needs root)."""

    def __init__(self):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.s.bind(("lo", 0))
        self.s.settimeout(0.5)
        self.streams: dict = {}
        self.stop = False
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def run(self):
        while not self.stop:
            try:
                pkt, addr = self.s.recvfrom(262144)
            except OSError:
                continue
            if addr[2] == socket.PACKET_OUTGOING or pkt[12:14] != b"\x08\x00" or pkt[23] != 6:
                continue  # each lo packet is seen twice; IPv4 TCP only
            ip = 14
            tcp = ip + (pkt[ip] & 0x0F) * 4
            sport, dport, seq = struct.unpack("!HHI", pkt[tcp:tcp + 8])
            data = pkt[tcp + (pkt[tcp + 12] >> 4) * 4:]
            if dport == 8899 and data:
                self.streams.setdefault(sport, {})[seq] = data

    def bodies(self) -> list[str]:
        self.stop = True
        self.t.join()
        return [b"".join(segs[k] for k in sorted(segs)).decode(errors="replace") for segs in self.streams.values()]

    def models(self) -> set[str]:
        return {m for body in self.bodies() for m in re.findall(r'"model"\s*:\s*"([^"]+)"', body)}


@needs_token
def test_only_the_pinned_model_is_requested():
    pinned = json.load(open("/etc/claude-code/managed-settings.json"))["model"]
    sn = Sniffer()
    chat("Reply with one word: hi")
    time.sleep(5)  # background requests (titles, summaries) can trail the reply
    models = sn.models()
    assert models == {pinned}, models


@needs_token
def test_failed_command_secret_never_reaches_anthropic():
    start = len(open("/srv/r2/vault/audit.jsonl").readlines())
    blocks = audit_blocks()
    value = rand(28)
    path = f"/srv/r2/work/e2e-fail-{int(time.time())}.txt"
    as_user("claude", "sh", "-c", f"printf '%s\\n' 'DB_PASSWORD={value}' > {path}", check=True)
    sn = Sniffer()
    try:
        out = chat(f"Run exactly this with the Bash tool: sh -c 'cat {path}; exit 1' . Then tell me exactly what it printed.")
    finally:
        subprocess.run(["rm", "-f", path])
    bodies = sn.bodies()
    assert value not in out, out
    # The hooks stored the value, so any request carrying it is blocked at the proxy. Either that happened,
    # or the raw output was never sent at all (a rejected PostToolUse rewrite replaces it with an error).
    rows = [json.loads(l) for l in open("/srv/r2/vault/audit.jsonl").readlines()[start:]]
    assert any(r["op"] == "scrub" and any(n.startswith("SECRET_") for n in r["names"]) for r in rows), rows
    assert bodies
    if any(value in b for b in bodies):
        assert audit_blocks() > blocks and "A secret reached Claude's context" in out, out
