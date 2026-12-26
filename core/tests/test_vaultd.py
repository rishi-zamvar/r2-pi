import asyncio
import json
import os
import tempfile
import threading
from pathlib import Path

import pytest
from pyrage import x25519

from conftest import fake_card, fake_key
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
