import io
import json

import pytest

from r2core import hooks
from r2core.client import VaultUnavailable

SAVED = "Saved by R2 with secrets restored. Do not retry."
HIDDEN = "[R2: output hidden, vault unavailable]"
REAL = "ghp_" + "a" * 36


@pytest.fixture
def vault(monkeypatch):
    """Fake vaultd: scrub swaps REAL for a placeholder, restore swaps it back."""
    calls = []

    def call(op, **f):
        calls.append((op, f))
        t = f["text"]
        if op == "scrub":
            return {"text": t.replace(REAL, "⟦API_KEY_1⟧"), "names": []}
        return {"text": t.replace("⟦API_KEY_1⟧", REAL)}

    monkeypatch.setattr(hooks, "call", call)
    return calls


@pytest.fixture
def down(monkeypatch):
    def call(op, **f):
        raise VaultUnavailable("down")

    monkeypatch.setattr(hooks, "call", call)


@pytest.fixture
def asked(monkeypatch):
    log = {"answer": True, "actions": []}

    def ask(action):
        log["actions"].append(action)
        if log["answer"] is None:
            raise OSError("ntfy down")
        return log["answer"]

    monkeypatch.setattr(hooks, "ask", ask)
    return log


def post(**d):
    return hooks.post({"hook_event_name": "PostToolUse", **d})


def test_post_replaces_output(vault):
    out = post(tool_name="Bash", tool_input={}, tool_response={"stdout": f"token {REAL}", "interrupted": False})
    assert out["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
    assert out["hookSpecificOutput"]["updatedToolOutput"] == {"stdout": "token ⟦API_KEY_1⟧", "interrupted": False}
    assert vault[0][1]["autostore"] is True and vault[0][1]["source"] == "Bash"


def test_post_string_output(vault):
    out = post(tool_name="mcp__x__y", tool_input={}, tool_response=f"token {REAL}")
    assert out["hookSpecificOutput"]["updatedToolOutput"] == "token ⟦API_KEY_1⟧"


def test_post_exempt_path_untouched(vault, monkeypatch):
    monkeypatch.setenv("R2_SCRUB_EXEMPT", "/x/fixtures:/y")
    assert post(tool_name="Read", tool_input={"file_path": "/x/fixtures/a.txt"}, tool_response=REAL) is None
    assert vault == []


def test_post_exempt_only_for_read_tools(vault, monkeypatch):
    monkeypatch.setenv("R2_SCRUB_EXEMPT", "/x/fixtures")
    assert post(tool_name="Bash", tool_input={"file_path": "/x/fixtures/a"}, tool_response=REAL)


def test_post_clean_output_not_replaced(vault):
    assert post(tool_name="Bash", tool_input={}, tool_response={"stdout": "hello"}) is None


def test_post_vault_down_blocks(down):
    out = post(tool_name="Bash", tool_input={}, tool_response=f"token {REAL}")
    assert out["hookSpecificOutput"]["updatedToolOutput"] == HIDDEN
    out = post(tool_name="Bash", tool_input={}, tool_response={"stdout": REAL, "interrupted": False})
    assert out["hookSpecificOutput"]["updatedToolOutput"] == {"stdout": HIDDEN, "interrupted": False}


def pre(**d):
    return hooks.pre({"hook_event_name": "PreToolUse", **d})


def decision(out):
    h = out["hookSpecificOutput"]
    return h["permissionDecision"], h.get("permissionDecisionReason")


def test_pre_write_restores_on_disk(vault, tmp_path):
    f = tmp_path / "a.env"
    out = pre(tool_name="Write", tool_input={"file_path": str(f), "content": "T=⟦API_KEY_1⟧"})
    assert decision(out) == ("deny", SAVED)
    assert f.read_text() == f"T={REAL}"
    assert REAL not in json.dumps(out)


def test_pre_write_without_placeholder_passes(vault, tmp_path):
    assert pre(tool_name="Write", tool_input={"file_path": str(tmp_path / "a"), "content": "hi"}) is None


def test_pre_edit_restores_on_disk(vault, tmp_path):
    f = tmp_path / "a.env"
    f.write_text(f"T={REAL}\n")
    out = pre(tool_name="Edit", tool_input={"file_path": str(f), "old_string": "T=⟦API_KEY_1⟧", "new_string": "K=⟦API_KEY_1⟧"})
    assert decision(out) == ("deny", SAVED)
    assert f.read_text() == f"K={REAL}\n"


def test_pre_edit_not_found_denies_without_leak(vault, tmp_path):
    f = tmp_path / "a.env"
    f.write_text("nothing\n")
    out = pre(tool_name="Edit", tool_input={"file_path": str(f), "old_string": "T=⟦API_KEY_1⟧", "new_string": "x"})
    assert decision(out)[0] == "deny" and REAL not in json.dumps(out)
    assert f.read_text() == "nothing\n"


def test_pre_write_vault_down_denies(down, tmp_path):
    f = tmp_path / "a"
    out = pre(tool_name="Write", tool_input={"file_path": str(f), "content": "⟦API_KEY_1⟧"})
    assert decision(out)[0] == "deny"
    assert not f.exists()


@pytest.mark.parametrize("cmd", ["git push origin main", "cd x && rm -rf /etc/foo", "rm a ../b", "pip install requests", "sudo apt-get install x", "npm uninstall y"])
def test_pre_side_effect_asks(asked, cmd):
    asked["answer"] = True
    assert decision(pre(tool_name="Bash", tool_input={"command": cmd}, cwd="/srv/r2/work"))[0] == "allow"
    asked["answer"] = False
    assert decision(pre(tool_name="Bash", tool_input={"command": cmd}, cwd="/srv/r2/work"))[0] == "deny"
    assert len(asked["actions"]) == 2


def test_pre_mcp_side_effect_asks(asked):
    asked["answer"] = False
    assert decision(pre(tool_name="mcp__robinhood__place_order", tool_input={}))[0] == "deny"
    assert len(asked["actions"]) == 1


def test_pre_ask_error_denies(asked):
    asked["answer"] = None
    assert decision(pre(tool_name="Bash", tool_input={"command": "git push"}))[0] == "deny"


@pytest.mark.parametrize("cmd", ["ls -la", "rm /srv/r2/work/tmp/x", "rm -f out.txt", "git status", "pip list"])
def test_pre_plain_command_allowed_without_ask(asked, cmd):
    assert pre(tool_name="Bash", tool_input={"command": cmd}, cwd="/srv/r2/work") is None
    assert asked["actions"] == []


def test_main_reads_stdin_writes_stdout(vault, monkeypatch, capsys):
    d = {"tool_name": "Bash", "tool_input": {}, "tool_response": REAL}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(d)))
    hooks.main(["post"])
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["updatedToolOutput"] == "⟦API_KEY_1⟧"


def test_main_pre_crash_denies(vault, monkeypatch, capsys, tmp_path):
    d = {"tool_name": "Edit", "tool_input": {"file_path": str(tmp_path / "missing"), "old_string": "⟦API_KEY_1⟧", "new_string": "x"}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(d)))
    hooks.main(["pre"])
    assert decision(json.loads(capsys.readouterr().out))[0] == "deny"
