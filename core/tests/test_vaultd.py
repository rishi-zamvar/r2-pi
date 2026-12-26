import asyncio
import json
import os
import tempfile
import threading
from pathlib import Path

import pytest
from pyrage import x25519

from conftest import DEPLOY, fake_card, fake_key
from r2core import client, vaultd
from r2core.vault import Vault


@pytest.fixture
def srv(tmp_path, monkeypatch):
    ident = x25519.Identity.generate()
    idfile = tmp_path / "identity.txt"
    idfile.write_text(str(ident))
    vdir = tmp_path / "vault"
    vdir.mkdir()
    vault = Vault(vdir, idfile)
    short = tempfile.mkdtemp(dir="/tmp")  # unix socket paths must stay short
    sock = os.path.join(short, "v.sock")
    monkeypatch.setenv("R2_VAULT_SOCK", sock)
    monkeypatch.setenv("R2_FILL_UIDS", str(os.getuid()))
    monkeypatch.setenv("R2_OWNER_UIDS", str(os.getuid()))
    monkeypatch.setenv("R2_RUN_AS", "[]")
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    async def main():
        server = await vaultd.serve(vault, sock, vdir / "audit.jsonl")
        ready.set()
        async with server:
            await server.serve_forever()

    task = loop.create_task(main())

    def run():
        try:
            loop.run_until_complete(task)
        except asyncio.CancelledError:
            pass

    threading.Thread(target=run, daemon=True).start()
    ready.wait(5)
    yield vault, vdir / "audit.jsonl"
    loop.call_soon_threadsafe(task.cancel)


def test_scrub_roundtrip_over_socket(srv):
    card = fake_card()
    r = client.call("scrub", text=f"pay with {card}", source="chat", autostore=True)
    assert card not in r["text"] and r["names"] == ["CARD_1"]
    assert "⟦CARD_1⟧" in r["text"]
    assert client.call("restore", text=r["text"])["text"] == f"pay with {card}"
    assert client.call("list")["entries"] == [["CARD_1", "card"]]
    assert client.call("check", text=card)["names"] == ["CARD_1"]
    assert client.call("command", text="hello")["reply"] is None


def test_run_injects_env_and_scrubs_output(srv, tmp_path):
    srv[0].add("api_key", fake_key("sk-"), "chat")
    r = client.call("run", env=["API_KEY_1"], argv=["sh", "-c", "echo $API_KEY_1"], cwd=str(tmp_path))
    assert r["output"] == "⟦API_KEY_1⟧\n" and r["code"] == 0


def test_run_unknown_name_refused(srv, tmp_path):
    with pytest.raises(client.VaultUnavailable):
        client.call("run", env=["NOPE"], argv=["true"], cwd=str(tmp_path))


def test_fill_allowed_and_refused(srv, monkeypatch):
    key = fake_key("sk-")
    srv[0].add("api_key", key, "chat")
    assert client.call("fill", name="API_KEY_1")["value"] == key
    monkeypatch.setenv("R2_FILL_UIDS", str(os.getuid() + 1))
    with pytest.raises(client.VaultUnavailable):
        client.call("fill", name="API_KEY_1")


def test_unknown_op_and_bad_json(srv):
    with pytest.raises(client.VaultUnavailable):
        client.call("nope")


def test_audit_has_no_values(srv, tmp_path, monkeypatch):
    vault, audit = srv
    card, key = fake_card(), fake_key("sk-")
    client.call("scrub", text=card, source="chat", autostore=True)
    vault.add("api_key", key, "chat")
    client.call("run", env=["API_KEY_1"], argv=["sh", "-c", "echo $API_KEY_1"], cwd=str(tmp_path))
    client.call("fill", name="API_KEY_1")
    client.call("block", names=["CARD_1"], detectors=["card"])
    monkeypatch.setenv("R2_FILL_UIDS", "")
    with pytest.raises(client.VaultUnavailable):
        client.call("fill", name="CARD_1")
    text = audit.read_text()
    assert card not in text and key not in text
    rows = [json.loads(l) for l in text.splitlines()]
    assert {r["op"] for r in rows} >= {"scrub", "run", "fill", "block"}
    assert all({"t", "op", "names", "detectors", "peer_uid"} <= r.keys() for r in rows)
    assert all(r["peer_uid"] == os.getuid() for r in rows)
    assert any("CARD_1" in r["names"] for r in rows) and any("API_KEY_1" in r["names"] for r in rows)
    assert any(r["op"] == "block" and r["detectors"] == ["card"] for r in rows)


def test_client_raises_when_down(tmp_path, monkeypatch):
    monkeypatch.setenv("R2_VAULT_SOCK", str(tmp_path / "missing.sock"))
    with pytest.raises(client.VaultUnavailable):
        client.call("list")


def test_run_does_not_block_other_requests(srv, tmp_path):
    import time
    t = threading.Thread(target=lambda: client.call("run", env=[], argv=["sleep", "2"], cwd=str(tmp_path)))
    t.start()
    time.sleep(0.3)
    start = time.time()
    client.call("check", text="hello")
    assert time.time() - start < 1
    t.join()


def test_restore_is_audited(srv):
    vault, audit = srv
    key = fake_key("sk-")
    vault.add("api_key", key, "chat")
    client.call("restore", text="a ⟦API_KEY_1⟧ b ⟦NOT_STORED⟧")
    rows = [json.loads(l) for l in audit.read_text().splitlines()]
    r = [r for r in rows if r["op"] == "restore"]
    assert r and r[0]["names"] == ["API_KEY_1"] and r[0]["peer_uid"] == os.getuid()
    assert key not in audit.read_text()


def test_large_request_ok(srv):
    big = "word " * 40000  # ~200 KiB
    assert client.call("scrub", text=big, source="chat", autostore=True)["text"] == big


def test_audit_drops_untrusted_labels(srv, monkeypatch):
    _, audit = srv
    client.call("block", names=["⟦X⟧ hunter2secret", "GOOD_1"], detectors=["card", "bad kind 9"])
    monkeypatch.setenv("R2_FILL_UIDS", "")
    with pytest.raises(client.VaultUnavailable):
        client.call("fill", name="⟦X⟧ hunter2secret")
    text = audit.read_text()
    assert "hunter2secret" not in text and "bad kind" not in text
    assert '"GOOD_1"' in text and '"card"' in text


def test_run_prefix(monkeypatch):
    monkeypatch.delenv("R2_RUN_AS", raising=False)
    assert vaultd.run_prefix(["A_1", "B_2"]) == ["sudo", "-u", "claude", "--preserve-env=A_1,B_2", "--"]
    monkeypatch.setenv("R2_RUN_AS", "[]")
    assert vaultd.run_prefix(["A_1"]) == []


def test_rename_and_remove_ops(srv):
    client.call("command", text="/vault OLD_ONE abc123xyz789")
    client.call("rename", old="OLD_ONE", new="NEW_ONE")
    assert client.call("list")["entries"] == [["NEW_ONE", "secret"]]
    with pytest.raises(client.VaultUnavailable):
        client.call("rename", old="MISSING", new="NEW_ONE")  # never overwrite
    client.call("remove", name="NEW_ONE")
    assert client.call("list")["entries"] == []


def test_rename_refuses_value_like_new_name(srv):
    client.call("command", text="/vault OLD_ONE abc123xyz789")
    with pytest.raises(client.VaultUnavailable):
        client.call("rename", old="OLD_ONE", new="hunter2 secret")
    assert client.call("list")["entries"] == [["OLD_ONE", "secret"]]


@pytest.mark.parametrize("uid_env", ["", "0"])
def test_owner_ops_denied_for_other_uids(srv, monkeypatch, uid_env):
    if uid_env == "0" and os.getuid() == 0:
        pytest.skip("as root, uid 0 is the caller (the guardrail gate runs the suite as root)")
    client.call("command", text="/vault KEEP_ME abc123xyz789")
    monkeypatch.setenv("R2_OWNER_UIDS", uid_env)  # empty = deny; 0 is not us
    for op, f in [("rename", {"old": "KEEP_ME", "new": "OTHER"}), ("remove", {"name": "KEEP_ME"}),
                  ("command", {"text": "/notsecret KEEP_ME"})]:
        with pytest.raises(client.VaultUnavailable):
            client.call(op, **f)
    monkeypatch.setenv("R2_OWNER_UIDS", str(os.getuid()))
    assert client.call("list")["entries"] == [["KEEP_ME", "secret"]]


def test_ask_scrubs_action_and_audits(srv, monkeypatch):
    vault, audit = srv
    key = fake_key("ghp_")
    sent = []
    monkeypatch.setattr(vaultd.approvals, "ask", lambda action: sent.append(action) or True)
    assert client.call("ask", action="Run: curl -H 'token " + key + "' x")["approved"] is True
    assert key not in sent[0] and "⟦API_KEY_1⟧" in sent[0]
    rows = [json.loads(l) for l in audit.read_text().splitlines()]
    assert any(r["op"] == "ask" for r in rows) and key not in audit.read_text() and "curl" not in audit.read_text()


def test_ask_failure_is_refused(srv, monkeypatch):
    def boom(action):
        raise KeyError("R2_NTFY_TOPIC")

    monkeypatch.setattr(vaultd.approvals, "ask", boom)
    with pytest.raises(client.VaultUnavailable):
        client.call("ask", action="git push")


def test_ask_does_not_block_other_requests(srv, monkeypatch):
    import time
    monkeypatch.setattr(vaultd.approvals, "ask", lambda action: time.sleep(2) or False)
    t = threading.Thread(target=lambda: client.call("ask", action="git push"))
    t.start()
    time.sleep(0.3)
    start = time.time()
    client.call("check", text="hello")
    assert time.time() - start < 1
    t.join()


def test_ask_concurrency_capped(srv, monkeypatch):
    import threading
    import time
    monkeypatch.setattr(vaultd.approvals, "ask", lambda action: time.sleep(1.5) or True)
    out = []
    ts = [threading.Thread(target=lambda: out.append(client.call("ask", action="x")["approved"])) for _ in range(3)]
    for t in ts:
        t.start()
        time.sleep(0.2)
    for t in ts:
        t.join()
    assert sorted(out) == [False, True, True]


RH = "mcp__robinhood-trading__"
BUY = {"symbol": "VOO", "side": "buy", "type": "limit", "quantity": "2", "limit_price": "100"}


@pytest.fixture
def trade(srv, tmp_path, monkeypatch):
    monkeypatch.setenv("R2_TRADING_TOML", str(DEPLOY / "trading.toml"))
    monkeypatch.setenv("R2_TRADING_FREEZE", str(tmp_path / "trading.freeze"))
    monkeypatch.setattr(vaultd.trading, "_regular_hours", lambda now: True)  # tests run at any hour
    sent = []
    monkeypatch.setattr(vaultd.approvals, "notify", lambda title, body: sent.append(body))
    return srv[1].parent / "trading.jsonl", tmp_path / "trading.freeze", sent


def rows(ledger):
    return [json.loads(l) for l in ledger.read_text().splitlines()]


def test_trade_check_needs_review_then_allows(trade):
    ledger, _, _ = trade
    assert client.call("trade_check", tool=RH + "place_equity_order", input=BUY) == {"ok": True, "decision": "deny", "reason": "review first"}
    client.call("trade_record", tool=RH + "review_equity_order", input=BUY, result={"quote": {}})
    assert client.call("trade_check", tool=RH + "place_equity_order", input=BUY)["decision"] == "allow"
    assert [r["kind"] for r in rows(ledger)] == ["review", "allow"]


def test_trade_check_frozen_denies(trade):
    _, freeze, _ = trade
    client.call("trade_record", tool=RH + "review_equity_order", input=BUY, result={})
    freeze.touch()
    assert client.call("trade_check", tool=RH + "place_equity_order", input=BUY)["decision"] == "deny"


def test_trade_check_missing_config_fails_closed(trade, monkeypatch, tmp_path):
    monkeypatch.setenv("R2_TRADING_TOML", str(tmp_path / "none.toml"))
    with pytest.raises(client.VaultUnavailable):
        client.call("trade_check", tool=RH + "place_equity_order", input=BUY)


def test_trade_record_place_auto_set_by_vaultd(trade):
    ledger, _, sent = trade
    client.call("trade_record", tool=RH + "review_equity_order", input=BUY, result={})
    client.call("trade_record", tool=RH + "place_equity_order", input=BUY, result={}, auto=True)  # client can't claim auto
    assert rows(ledger)[-1]["auto"] is False and sent == []
    client.call("trade_check", tool=RH + "place_equity_order", input=BUY)
    client.call("trade_record", tool=RH + "place_equity_order", input=BUY, result={})
    assert rows(ledger)[-1]["auto"] is True
    assert sent == ["Riolu bought 2 VOO at $100.00 ($200)"]


def test_trade_record_only_trading_tools(trade):
    with pytest.raises(client.VaultUnavailable):
        client.call("trade_record", tool="Bash", input={}, result={})


def test_truncated_ledger_line_skipped_and_audited(trade):
    ledger, _, _ = trade
    client.call("trade_record", tool=RH + "review_equity_order", input=BUY, result={})
    with open(ledger, "a") as f:
        f.write('{"ts": 1, "kind": "rev')  # power loss mid-write
    assert client.call("trade_check", tool=RH + "place_equity_order", input=BUY)["decision"] == "allow"
    audit = ledger.parent / "audit.jsonl"
    assert any(json.loads(l)["op"] == "ledger_bad_line" for l in audit.read_text().splitlines())


def test_append_after_truncated_tail_starts_a_new_line(trade):
    ledger, _, _ = trade
    client.call("trade_record", tool=RH + "review_equity_order", input=BUY, result={})
    with open(ledger, "a") as f:
        f.write('{"ts": 1, "kind": "rev')  # power loss mid-write
    assert client.call("trade_check", tool=RH + "place_equity_order", input=BUY)["decision"] == "allow"
    lines = ledger.read_text().splitlines()
    assert lines[-2] == '{"ts": 1, "kind": "rev' and json.loads(lines[-1])["kind"] == "allow"
