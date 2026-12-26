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
    assert r.status == 403 and await r.json() == {"error": "blocked", "r2": "blocked_secret", "names": ["API_KEY_1"]}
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
    assert r.status == 403 and await r.json() == {"error": "vault unavailable", "r2": "refused", "reason": "vault unavailable"}


def msg(content, **extra):
    return json.dumps({"messages": [{"role": "user", "content": content}], **extra}).encode()


@pytest.fixture
def secret(vault):
    value = fake_key("sk-")
    vault.add("api_key", value, "t")
    return value


async def test_text_document_source_scanned(rig, secret):
    cli, seen, _, _ = rig
    doc = {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "key " + secret}}
    assert (await cli.post("/v1/messages", data=msg([doc]))).status == 403 and not seen


async def test_content_document_source_scanned(rig, secret):
    cli, seen, _, _ = rig
    doc = {"type": "document", "source": {"type": "content", "content": [{"type": "text", "text": secret}]}}
    assert (await cli.post("/v1/messages", data=msg([doc]))).status == 403 and not seen


async def test_fake_image_shape_scanned(rig, secret):
    cli, seen, _, _ = rig
    raw = msg("hi", metadata={"type": "image", "source": secret})
    assert (await cli.post("/v1/messages", data=raw)).status == 403 and not seen


async def test_dict_key_scanned(rig, secret):
    cli, seen, _, _ = rig
    use = {"type": "tool_use", "id": "x", "name": "n", "input": {secret: "1"}}
    assert (await cli.post("/v1/messages", data=msg([use]))).status == 403 and not seen


async def test_duplicate_key_scanned(rig, secret):
    cli, seen, _, _ = rig
    raw = ('{"messages":[{"role":"user","content":"%s"}],"messages":[{"role":"user","content":"hi"}]}' % secret).encode()
    assert (await cli.post("/v1/messages", data=raw)).status == 403 and not seen


async def test_query_and_header_scanned(rig, secret):
    cli, seen, _, _ = rig
    assert (await cli.post("/v1/messages?k=" + secret, data=msg("hi"))).status == 403
    assert (await cli.post("/v1/messages", data=msg("hi"), headers={"X-Leak": secret})).status == 403
    assert not seen


async def test_authorization_header_not_scanned(rig, secret):
    cli, seen, _, _ = rig
    r = await cli.post("/v1/messages", data=msg("hi"), headers={"authorization": secret, "x-api-key": secret})
    assert r.status == 200 and seen


async def test_vault_decrypted_once_per_request(rig, vault, monkeypatch):
    cli, seen, _, _ = rig
    calls = []
    real = Vault._load
    monkeypatch.setattr(Vault, "_load", lambda self: calls.append(1) or real(self))
    tools = [{"name": f"t{i}", "description": "d" * 20} for i in range(100)]
    assert (await cli.post("/v1/messages", data=msg("hi", tools=tools))).status == 200
    assert len(calls) <= 2


async def test_upstream_timeout_not_total(rig, monkeypatch):
    cli, _, _, _ = rig
    got = {}
    real = proxy.aiohttp.ClientSession
    monkeypatch.setattr(proxy.aiohttp, "ClientSession", lambda **kw: got.update(kw) or real(**kw))
    await cli.post("/v1/messages", data=msg("hi"))
    assert got["timeout"].total is None and got["timeout"].sock_connect == 30


async def test_hung_audit_does_not_delay_block(rig, secret, monkeypatch):
    import time
    cli, _, _, _ = rig
    monkeypatch.setattr(proxy, "AUDIT_TIMEOUT", 0.2)
    monkeypatch.setattr(proxy.client, "call", lambda op, **f: time.sleep(1))
    t = time.monotonic()
    assert (await cli.post("/v1/messages", data=msg(secret))).status == 403
    assert time.monotonic() - t < 0.9


async def test_headerless_gzip_body_blocked(rig, secret):
    import gzip
    cli, seen, _, _ = rig
    r = await cli.post("/v1/messages", data=gzip.compress(msg(secret)))
    assert r.status == 403 and await r.json() == {"error": "unreadable body", "r2": "refused", "reason": "unreadable body"} and not seen


async def test_utf16_text_body_blocked(rig, secret):
    cli, seen, _, _ = rig
    r = await cli.post("/v1/messages", data=("key=" + secret).encode("utf-16"))
    assert r.status == 403 and not seen


async def test_raw_secret_in_fake_image_data_blocked(rig, secret):
    cli, seen, _, _ = rig
    use = {"type": "tool_use", "id": "x", "name": "n", "input": {"type": "image", "source": {"type": "base64", "data": secret}}}
    assert (await cli.post("/v1/messages", data=msg([use]))).status == 403 and not seen


async def test_clean_gzip_request_forwarded(rig):
    import gzip
    cli, seen, _, _ = rig
    r = await cli.post("/v1/messages", data=gzip.compress(msg("hi")), headers={"Content-Encoding": "gzip"})
    assert r.status == 200 and seen[0][0] == msg("hi") and "content-encoding" not in seen[0][1]


def test_client_call_timeout_kwarg(monkeypatch):
    import shutil, socket, tempfile
    from r2core import client
    d = tempfile.mkdtemp(dir="/tmp")  # unix socket paths must stay short
    srv = socket.socket(socket.AF_UNIX)
    try:
        srv.bind(d + "/s")
        srv.listen()
        monkeypatch.setenv("R2_VAULT_SOCK", d + "/s")
        with pytest.raises(client.VaultUnavailable):  # server never answers
            client.call("block", timeout=0.2)
    finally:
        srv.close()
        shutil.rmtree(d)


AWS = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # 40 chars, valid base64


def _fake_image(data, media="image/png"):
    return {"type": "image", "source": {"type": "base64", "media_type": media, "data": data}}


async def test_base64_looking_key_in_fake_image_blocked(rig, vault):
    cli, seen, _, _ = rig
    vault.add("api_key", AWS, "t")
    use = {"type": "tool_use", "id": "x", "name": "n", "input": _fake_image(AWS)}
    assert (await cli.post("/v1/messages", data=msg([use]))).status == 403
    assert (await cli.post("/v1/messages", data=msg("hi", metadata=_fake_image(AWS)))).status == 403
    assert not seen


async def test_real_png_still_forwarded(rig, vault):
    import base64
    cli, seen, _, _ = rig
    vault.add("api_key", AWS, "t")
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(64))).decode()
    assert (await cli.post("/v1/messages", data=msg([_fake_image(png)]))).status == 200 and seen


async def test_claude_code_system_prompt_forwarded(rig):
    cli, seen, _, _ = rig
    r = await cli.post("/v1/messages", data=body(
        "x-anthropic-billing-header: cc_version=2.1.358.79a; cc_entrypoint=sdk-cli;\n"
        "name: <short-kebab-case-slug>\n"
        "https://json-schema.org/draft/2020-12/schema\n"
        "Claude Code version 2026 release code"))
    assert r.status == 200 and seen


async def test_context_only_unstored_value_forwarded(rig):
    cli, seen, _, _ = rig
    r = await cli.post("/v1/messages", data=body("password: Xk9#mQ2$vL7pZ4wR"))
    assert r.status == 200 and seen


async def test_unstored_webhook_blocked(rig):
    cli, seen, _, _ = rig
    r = await cli.post("/v1/messages", data=body("https://hooks.slack.com/services/" + "T0ABCDEF1/B0ABCDEF2/" + "Xk9mQ2vL7pZ4" + "wR8nT3hYb5Cd"))
    assert r.status == 403 and not seen
