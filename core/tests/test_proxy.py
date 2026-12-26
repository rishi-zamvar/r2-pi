import json

import pytest
from aiohttp import web
from pyrage import x25519

from conftest import fake_key
from r2core import client, proxy
from r2core.vault import Vault, VaultError


@pytest.fixture
def vault(tmp_path):
    idfile = tmp_path / "identity.txt"
    idfile.write_text(str(x25519.Identity.generate()))
    (tmp_path / "v").mkdir()
    return Vault(tmp_path / "v", idfile)


@pytest.fixture
async def rig(aiohttp_client, aiohttp_server, vault, monkeypatch):
    seen = []

    async def upstream(request):
        seen.append((await request.read(), {k.lower(): v for k, v in request.headers.items()}))
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(request)
        await resp.write(b"data: one\n\n")
        await resp.write(b"data: two\n\n")
        return resp

    up = web.Application()
    up.router.add_post("/v1/messages", upstream)
    up_srv = await aiohttp_server(up)
    notes, audits = [], []
    monkeypatch.setattr(proxy.approvals, "notify", lambda t, b: notes.append((t, b)))
    monkeypatch.setattr(proxy.client, "call", lambda op, **f: audits.append((op, f)) or {})
    app = proxy.make_app(lambda: vault, upstream=str(up_srv.make_url("")).rstrip("/"))
    return await aiohttp_client(app), seen, notes, audits


def body(*texts):
    return json.dumps({"messages": [{"role": "user", "content": [{"type": "text", "text": t} for t in texts]}]}).encode()


async def test_clean_request_forwarded_byte_for_byte(rig):
    cli, seen, _, _ = rig
    raw = body("hello there")
    r = await cli.post("/v1/messages", data=raw, headers={"authorization": "Bearer x", "anthropic-beta": "b1"})
    assert r.status == 200 and await r.read() == b"data: one\n\ndata: two\n\n"
    got, headers = seen[0]
    assert got == raw and headers["authorization"] == "Bearer x" and headers["anthropic-beta"] == "b1"


async def test_secret_blocked(rig, vault):
    cli, seen, notes, audits = rig
    value = fake_key("sk-")
    vault.add("api_key", value, "t")
    r = await cli.post("/v1/messages", data=body(f"use {value} now"))
    assert r.status == 403 and await r.json() == {"error": "blocked", "names": ["API_KEY_1"]}
    assert not seen
    assert "API_KEY_1" in notes[0][1] and value not in repr(notes) and value not in repr(audits)
    assert audits[0][0] == "block" and audits[0][1]["names"] == ["API_KEY_1"]


async def test_escaped_json_secret_blocked(rig, vault):
    cli, seen, _, _ = rig
    value = fake_key("sk-")
    vault.add("api_key", value, "t")
    half = len(value) // 2
    esc = lambda s: "".join(f"\\u{ord(c):04x}" for c in s)
    raw = ('{"messages":[{"role":"user","content":[{"type":"text","text":"%s"},{"type":"text","text":"%s"}]}]}'
           % (esc(value[:half]), esc(value[half:]))).encode()
    assert value not in raw.decode()
    r = await cli.post("/v1/messages", data=raw)
    assert r.status == 403 and not seen


async def test_unstored_pattern_blocked_with_empty_names(rig):
    cli, seen, _, audits = rig
    r = await cli.post("/v1/messages", data=body("key is " + fake_key("sk-ant-")))
    assert r.status == 403 and (await r.json())["error"] == "blocked" and not seen
    assert audits[0][1]["names"] == [] and audits[0][1]["detectors"]


async def test_audit_failure_does_not_unblock(rig, vault, monkeypatch):
    cli, seen, _, _ = rig
    value = fake_key("sk-")
    vault.add("api_key", value, "t")

    def down(op, **f):
        raise client.VaultUnavailable("down")

    monkeypatch.setattr(proxy.client, "call", down)
    assert (await cli.post("/v1/messages", data=body(value))).status == 403 and not seen


async def test_image_blocks_skipped(rig):
    cli, seen, _, _ = rig
    img = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo" * 50}}
    raw = json.dumps({"messages": [{"role": "user", "content": [img, {"type": "text", "text": "hi"}]}]}).encode()
    assert (await cli.post("/v1/messages", data=raw)).status == 200 and seen[0][0] == raw


async def test_vault_unreadable_blocks(aiohttp_client, monkeypatch):

    def bad():
        raise VaultError("no")

    monkeypatch.setattr(proxy.approvals, "notify", lambda t, b: None)
    app = proxy.make_app(bad, upstream="http://127.0.0.1:1")
    cli = await aiohttp_client(app)
    r = await cli.post("/v1/messages", data=body("hi"))
    assert r.status == 403 and await r.json() == {"error": "vault unavailable"}
