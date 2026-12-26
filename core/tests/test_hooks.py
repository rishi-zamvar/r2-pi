import io
import json
import os
import stat
import subprocess
import sys

import pytest

from r2core import hooks
from r2core.client import VaultUnavailable

SAVED = "Saved by R2 with secrets restored. Do not retry."
HIDDEN = "[R2: output hidden, vault unavailable]"
REAL = "ghp_" + "a" * 36


@pytest.fixture
def work(tmp_path, monkeypatch):
    """Stand-in for /srv/r2/work."""
    d = tmp_path.resolve() / "w"
    d.mkdir()
    monkeypatch.setattr(hooks, "WORK", str(d))
    return d


@pytest.fixture
def vault(monkeypatch):
    """Fake vaultd: scrub swaps REAL for a placeholder, restore swaps it back."""
    calls = []

    def call(op, **f):
        calls.append((op, f))
        if op == "trade_record":
            return {}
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


def test_pre_write_restores_on_disk(vault, work):
    f = work / "a.env"
    out = pre(tool_name="Write", tool_input={"file_path": str(f), "content": "T=⟦API_KEY_1⟧"})
    assert decision(out) == ("deny", SAVED)
    assert f.read_text() == f"T={REAL}"
    assert REAL not in json.dumps(out)


def test_pre_write_without_placeholder_passes(vault, work):
    assert pre(tool_name="Write", tool_input={"file_path": str(work / "a"), "content": "hi"}) is None


def test_pre_edit_restores_on_disk(vault, work):
    f = work / "a.env"
    f.write_text(f"T={REAL}\n")
    out = pre(tool_name="Edit", tool_input={"file_path": str(f), "old_string": "T=⟦API_KEY_1⟧", "new_string": "K=⟦API_KEY_1⟧"})
    assert decision(out) == ("deny", SAVED)
    assert f.read_text() == f"K={REAL}\n"


def test_pre_edit_not_found_denies_without_leak(vault, work):
    f = work / "a.env"
    f.write_text("nothing\n")
    out = pre(tool_name="Edit", tool_input={"file_path": str(f), "old_string": "T=⟦API_KEY_1⟧", "new_string": "x"})
    assert decision(out)[0] == "deny" and REAL not in json.dumps(out)
    assert f.read_text() == "nothing\n"


def test_pre_write_vault_down_denies(down, work):
    f = work / "a"
    out = pre(tool_name="Write", tool_input={"file_path": str(f), "content": "⟦API_KEY_1⟧"})
    assert decision(out)[0] == "deny"
    assert not f.exists()


@pytest.mark.parametrize("cmd", ["git push origin main", "cd x && rm -rf /etc/foo", "rm a ../b", "pip install requests", "sudo apt-get install x", "npm uninstall y",
    "rm -rf ~", 'rm -rf "/etc"', "rm -rf '/home/claude'", "rm -rf $HOME", "echo /etc | xargs rm -rf", "find / -delete",
    "pip3 install x", "npm i x", "npm add x", "yarn add x", "apt purge x", "git -C /x push", "python -m pip install x", "rm 'unterminated",
    "cd /tmp && rm -rf foo", "cd .. && rm -rf work", "cd $X && rm a", "cd - && rm a", "cd ~bob && rm a", "pushd /tmp; rm a", "rm -rf .",
    "sh -c 'rm -rf /etc'", 'bash -c "cd / && rm -rf x"', "(rm -rf /etc)", "{ rm -rf /etc; }", "echo $(rm -rf /etc)",
    "cd /tmp; find . -delete", "(cd /tmp && rm a)", "uv pip install x",
    "if cd /tmp; then rm -rf foo; fi", "for d in /tmp; do cd $d; rm a; done", "command cd /tmp && rm -rf foo", "builtin cd /tmp && rm a",
    "timeout 60 git push", "timeout 300 npm install x", "nice -n 5 pip install x", "echo x | xargs pip install", "bash -lc 'rm -rf /etc'",
    "bash -ec 'git push'", "sh -xc 'rm -rf /etc'", "eval 'rm -rf /etc'", "git clean -fdx", "git -C /home/claude clean -fdx",
    "find / -exec sh -c 'rm -rf $1' _ {} \\;", "sudo -u x apt install y", "cd /tmp 2>/dev/null && rm a", "cd /tmp\nrm a", "! cd /tmp; rm a",
    "time cd /tmp; rm a", "git log --grep push"])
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


@pytest.mark.parametrize("cmd", ["ls -la", "rm /srv/r2/work/tmp/x", "rm -f out.txt", "git status", "pip list", "pip list | grep i",
    "npm test && echo install", "(cd /srv/r2/work) && rm a", 'git commit -m "use pip to install deps"', "cd /srv/r2/work/sub && rm -rf x",
    "cd sub && rm x", 'echo "a; rm -rf /etc"'])
def test_pre_plain_command_allowed_without_ask(asked, cmd):
    assert pre(tool_name="Bash", tool_input={"command": cmd}, cwd="/srv/r2/work") is None
    assert asked["actions"] == []


def test_main_reads_stdin_writes_stdout(vault, monkeypatch, capsys):
    d = {"tool_name": "Bash", "tool_input": {}, "tool_response": REAL}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(d)))
    hooks.main(["post"])
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["updatedToolOutput"] == "⟦API_KEY_1⟧"


def test_main_pre_crash_denies(vault, monkeypatch, capsys, work):
    d = {"tool_name": "Edit", "tool_input": {"file_path": str(work / "missing"), "old_string": "⟦API_KEY_1⟧", "new_string": "x"}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(d)))
    hooks.main(["pre"])
    assert decision(json.loads(capsys.readouterr().out))[0] == "deny"


# C1: failure paths keep the tool's output shape
SHAPES = [
    ("Read", {"type": "text", "file": {"filePath": "/a/b", "content": REAL, "numLines": 1}},
     {"type": "text", "file": {"filePath": "/a/b", "content": HIDDEN, "numLines": 1}}),
    ("Bash", {"stdout": REAL, "stderr": REAL, "interrupted": False, "isImage": False},
     {"stdout": HIDDEN, "stderr": HIDDEN, "interrupted": False, "isImage": False}),
    ("Grep", {"mode": "content", "numFiles": 1, "filenames": [REAL], "content": REAL},
     {"mode": "content", "numFiles": 1, "filenames": [HIDDEN], "content": HIDDEN}),
    ("Glob", {"filenames": [REAL, REAL], "durationMs": 3, "numFiles": 2, "truncated": False},
     {"filenames": [HIDDEN, HIDDEN], "durationMs": 3, "numFiles": 2, "truncated": False}),
    ("WebFetch", {"bytes": 5, "code": 200, "url": "http://x", "result": REAL},
     {"bytes": 5, "code": 200, "url": "http://x", "result": HIDDEN}),
    ("mcp__a__b", [{"type": "text", "text": REAL}], [{"type": "text", "text": HIDDEN}]),
]


@pytest.mark.parametrize("tool,resp,hidden", SHAPES)
def test_post_vault_down_keeps_shape(down, tool, resp, hidden):
    assert post(tool_name=tool, tool_input={}, tool_response=resp)["hookSpecificOutput"]["updatedToolOutput"] == hidden


@pytest.mark.parametrize("tool,resp,hidden", SHAPES)
def test_post_crash_keeps_shape(monkeypatch, tool, resp, hidden):
    def boom(op, **f):
        raise RuntimeError("x")

    monkeypatch.setattr(hooks, "call", boom)
    assert post(tool_name=tool, tool_input={}, tool_response=resp)["hookSpecificOutput"]["updatedToolOutput"] == hidden


# C2: main never exits non-zero
def run(mode, stdin):
    args = [sys.executable, "-m", "r2core.hooks"] + ([mode] if mode else [])
    return subprocess.run(args, input=stdin, capture_output=True, text=True)


def test_main_garbage_stdin_pre_denies():
    r = run("pre", "not json")
    assert r.returncode == 0 and decision(json.loads(r.stdout))[0] == "deny"


def test_main_garbage_stdin_post_exit_zero():
    r = run("post", "not json")
    assert r.returncode == 0 and REAL not in r.stdout


def test_main_no_argv_exit_zero():
    r = run(None, "not json")
    assert r.returncode == 0 and decision(json.loads(r.stdout))[0] == "deny"


# I5: only files under WORK, real path
def test_pre_write_outside_work_denies(vault, work, tmp_path):
    out = pre(tool_name="Write", tool_input={"file_path": str(tmp_path / "x.env"), "content": "⟦API_KEY_1⟧"})
    assert decision(out)[0] == "deny" and decision(out)[1] != SAVED
    assert not (tmp_path / "x.env").exists()


def test_pre_write_symlink_escape_denies(vault, work, tmp_path):
    (tmp_path / "out").mkdir()
    os.symlink(tmp_path / "out", work / "link")
    out = pre(tool_name="Write", tool_input={"file_path": str(work / "link" / "f"), "content": "⟦API_KEY_1⟧"})
    assert decision(out)[0] == "deny" and decision(out)[1] != SAVED
    assert not (tmp_path / "out" / "f").exists()


def test_pre_edit_symlink_file_escape_denies(vault, work, tmp_path):
    (tmp_path / "t").write_text(f"T={REAL}")
    os.symlink(tmp_path / "t", work / "f")
    out = pre(tool_name="Edit", tool_input={"file_path": str(work / "f"), "old_string": "⟦API_KEY_1⟧", "new_string": "y"})
    assert decision(out)[1] != SAVED
    assert (tmp_path / "t").read_text() == f"T={REAL}"


# I6: other tools with placeholders
@pytest.mark.parametrize("tool,inp", [("NotebookEdit", {"new_source": "⟦API_KEY_1⟧"}), ("MultiEdit", {"edits": [{"new_string": "⟦API_KEY_1⟧"}]}), ("mcp__a__b", {"x": "⟦API_KEY_1⟧"})])
def test_pre_other_tool_placeholder_denies(vault, tool, inp):
    assert decision(pre(tool_name=tool, tool_input=inp)) == ("deny", "Use Write or Edit for files with secrets.")


def test_pre_bash_placeholder_not_denied(vault):
    assert pre(tool_name="Bash", tool_input={"command": "echo ⟦API_KEY_1⟧"}) is None


# minors
def test_write_new_file_0600_existing_keeps_mode(vault, work):
    new, old = work / "n", work / "o"
    old.write_text("x")
    old.chmod(0o640)
    pre(tool_name="Write", tool_input={"file_path": str(new), "content": "⟦API_KEY_1⟧"})
    pre(tool_name="Write", tool_input={"file_path": str(old), "content": "⟦API_KEY_1⟧"})
    assert stat.S_IMODE(new.stat().st_mode) == 0o600
    assert stat.S_IMODE(old.stat().st_mode) == 0o640 and old.read_text() == REAL
    assert sorted(p.name for p in work.iterdir()) == ["n", "o"]  # no temp files left


def test_edit_multiple_matches_denies(vault, work):
    f = work / "a"
    f.write_text(f"{REAL} {REAL}")
    inp = {"file_path": str(f), "old_string": "⟦API_KEY_1⟧", "new_string": "z"}
    assert decision(pre(tool_name="Edit", tool_input=inp))[1] != SAVED
    assert f.read_text() == f"{REAL} {REAL}"
    out = pre(tool_name="Edit", tool_input={**inp, "replace_all": True})
    assert decision(out) == ("deny", SAVED) and f.read_text() == "z z"


@pytest.mark.parametrize("path,exempt", [("/x/fixtures/a", True), ("/x/fixtures", True), ("/x/fixtures-evil/a", False), ("/x/fixtures/../secret", False)])
def test_exempt_boundary(vault, monkeypatch, path, exempt):
    monkeypatch.setenv("R2_SCRUB_EXEMPT", "/x/fixtures")
    out = post(tool_name="Read", tool_input={"file_path": path}, tool_response=REAL)
    assert (out is None) == exempt


# re-review fixes
def test_post_crash_in_main_still_hides():
    for tin in ({"file_path": 5}, "x"):
        d = {"tool_name": "Read", "tool_input": tin, "tool_response": {"type": "text", "file": {"filePath": "/a", "content": REAL}}}
        r = run("post", json.dumps(d))
        assert r.returncode == 0
        assert json.loads(r.stdout)["hookSpecificOutput"]["updatedToolOutput"] == {"type": "text", "file": {"filePath": "/a", "content": HIDDEN}}


def test_hide_keeps_type_tags():
    blocks = [{"type": "text", "text": REAL}]
    assert hooks._hide({"content": blocks, "structuredContent": {"a": REAL, "type": "x"}, "isError": False}) == {
        "content": [{"type": "text", "text": HIDDEN}], "structuredContent": {"a": HIDDEN, "type": "x"}, "isError": False}
    assert hooks._hide({"status": "completed", "content": blocks, "totalTokens": 3}) == {
        "status": "completed", "content": [{"type": "text", "text": HIDDEN}], "totalTokens": 3}
    img = {"content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": REAL}}]}
    assert hooks._hide(img)["content"][0]["source"] == {"type": "base64", "media_type": "image/png", "data": HIDDEN}


def test_hide_more_content_keys():
    assert hooks._hide({"results": [REAL], "returnCodeInterpretation": REAL, "durationMs": 1}) == {
        "results": [HIDDEN], "returnCodeInterpretation": HIDDEN, "durationMs": 1}


def broken_import(mode, stdin):
    code = "import sys, runpy; sys.modules['r2core.client'] = None; runpy.run_module('r2core.hooks', run_name='__main__')"
    return subprocess.run([sys.executable, "-c", code, mode], input=stdin, capture_output=True, text=True)


def test_broken_import_pre_denies_post_exits_zero():
    r = broken_import("pre", "{}")
    assert r.returncode == 0 and decision(json.loads(r.stdout))[0] == "deny"
    assert broken_import("post", json.dumps({"tool_name": "Bash", "tool_response": REAL})).returncode == 0


def test_non_ascii_file_roundtrip(vault, work):
    f = work / "u"
    f.write_text("héllo ⟦x⟧ " + REAL, encoding="utf-8")
    out = pre(tool_name="Edit", tool_input={"file_path": str(f), "old_string": "héllo", "new_string": "⟦API_KEY_1⟧"})
    assert decision(out) == ("deny", SAVED) and f.read_text(encoding="utf-8") == REAL + " ⟦x⟧ " + REAL


def test_hide_type_keys_only_short_strings_kept():
    long = "S" * 64
    got = hooks._hide({"structuredContent": {"type": {"apiKey": REAL}, "key_type": long, "mimeType": "text/plain"}})
    assert got == {"structuredContent": {"type": {"apiKey": HIDDEN}, "key_type": HIDDEN, "mimeType": "text/plain"}}


def test_ask_goes_through_vaultd(monkeypatch):
    """The ntfy topic lives only with vaultd; the hook (user claude) asks over the socket."""
    seen = []

    def call(op, **f):
        seen.append((op, f))
        return {"ok": True, "approved": True}

    monkeypatch.setattr(hooks, "call", call)
    assert decision(pre(tool_name="Bash", tool_input={"command": "git push"}))[0] == "allow"
    assert seen[0][0] == "ask" and "git push" in seen[0][1]["action"] and seen[0][1]["timeout"] >= 660


@pytest.mark.parametrize("reply", [{"ok": True, "approved": False}, {"ok": True}, VaultUnavailable("not allowed")])
def test_ask_denied_or_vaultd_down_denies(monkeypatch, reply):
    def call(op, **f):
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(hooks, "call", call)
    assert decision(pre(tool_name="Bash", tool_input={"command": "git push"}))[0] == "deny"


RH = "mcp__robinhood-trading__"


def test_robinhood_place_routes_to_trade_check(monkeypatch, asked):
    reply = {}
    seen = []
    monkeypatch.setattr(hooks, "call", lambda op, **f: seen.append((op, f)) or reply)
    inp = {"symbol": "VOO", "side": "buy", "type": "limit", "quantity": "6", "limit_price": "100"}
    reply.update(decision="allow", reason="within limits")
    assert decision(pre(tool_name=RH + "place_equity_order", tool_input=inp))[0] == "allow"
    assert seen[0] == ("trade_check", {"tool": RH + "place_equity_order", "input": inp}) and asked["actions"] == []
    reply.update(decision="ask", reason="over $500")
    assert decision(pre(tool_name=RH + "place_equity_order", tool_input=inp))[0] == "allow"
    assert asked["actions"] == ["Riolu wants to buy 6 VOO at $100.00 ($600)"]
    asked["answer"] = False
    assert decision(pre(tool_name=RH + "place_equity_order", tool_input=inp))[0] == "deny"
    reply.update(decision="deny", reason="review first")
    assert decision(pre(tool_name=RH + "place_equity_order", tool_input=inp)) == ("deny", "review first")
    assert len(asked["actions"]) == 2


def test_robinhood_trade_check_down_denies(down, asked):
    assert decision(pre(tool_name=RH + "cancel_equity_order", tool_input={"order_id": "x"}))[0] == "deny"
    assert asked["actions"] == []


def test_robinhood_reads_and_reviews_pass(monkeypatch, asked):
    monkeypatch.setattr(hooks, "call", lambda op, **f: pytest.fail("no vaultd call"))
    for t in ("get_equity_quotes", "review_equity_order", "decline_trade_approval"):
        assert pre(tool_name=RH + t, tool_input={"symbol": "VOO"}) is None
    assert asked["actions"] == []


@pytest.mark.parametrize("tool", ["review_equity_order", "preview_crypto_order", "place_equity_order"])
def test_robinhood_review_recorded_by_post_hook(vault, tool):
    inp, resp = {"symbol": "VOO", "quantity": "2"}, {"quote": {"ask_price": "100"}}
    post(tool_name=RH + tool, tool_input=inp, tool_response=resp)
    assert ("trade_record", {"tool": RH + tool, "input": inp, "result": resp}) in vault


def test_robinhood_record_failure_still_scrubs(monkeypatch):
    def call(op, **f):
        if op == "trade_record":
            raise VaultUnavailable("down")
        return {"text": f["text"].replace(REAL, "⟦API_KEY_1⟧")}

    monkeypatch.setattr(hooks, "call", call)
    out = post(tool_name=RH + "review_equity_order", tool_input={}, tool_response={"text": REAL})
    assert out["hookSpecificOutput"]["updatedToolOutput"] == {"text": "⟦API_KEY_1⟧"}


# A failed tool's error text can't be rewritten (Claude Code has no output field for PostToolUseFailure),
# so the hook stores what it finds; the proxy then blocks the stored value on its way out.
def test_failure_scrubs_error_with_autostore(vault):
    err = f"Exit code 1\ntoken {REAL}"
    out = hooks.failure({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_input": {}, "error": err})
    assert out is None
    assert vault == [("scrub", {"text": err, "source": "Bash", "autostore": True})]


def test_failure_without_error_text_calls_nothing(vault):
    assert hooks.failure({"tool_name": "Bash", "error": ""}) is None and vault == []


def test_main_fail_mode_prints_nothing_even_when_vault_down(down, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"tool_name": "Bash", "error": REAL})))
    hooks.main(["fail"])
    assert capsys.readouterr().out == ""


def test_main_garbage_stdin_fail_exit_zero():
    r = run("fail", "not json")
    assert r.returncode == 0 and r.stdout == ""


def test_failure_hook_registered_in_managed_settings():
    from conftest import DEPLOY
    hooks_cfg = json.loads((DEPLOY / "managed-settings.json").read_text())["hooks"]
    cmds = [h["command"] for m in hooks_cfg["PostToolUseFailure"] for h in m["hooks"] if m["matcher"] == "*"]
    assert cmds == ["/opt/r2/venv/bin/python -I -m r2core.hooks fail"]


def test_managed_settings_pin_every_model_alias_to_one_opus():
    """Background and alias models (haiku, sonnet, fable) must not route anywhere but the pinned Opus."""
    from conftest import DEPLOY
    s = json.loads((DEPLOY / "managed-settings.json").read_text())
    keys = ["ANTHROPIC_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
            "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_FABLE_MODEL"]
    assert {s["env"].get(k) for k in keys} == {s["model"]} and s["model"].startswith("claude-opus-")
