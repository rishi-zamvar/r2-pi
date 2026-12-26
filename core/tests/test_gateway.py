import json

import pytest
from aiohttp import web

from conftest import fake_key
from r2core import gateway
from r2core.client import VaultUnavailable


@pytest.fixture
def vault(monkeypatch):
    """Fake vaultd: swaps a known key for a placeholder, answers /vault."""
    key = fake_key("sk-")

    def call(op, **f):
        if op == "command":
            return {"reply": "Stored as ⟦X⟧." if f["text"].startswith("/vault ") else None}
        return {"text": f["text"].replace(key, "⟦API_KEY_1⟧"), "names": ["API_KEY_1"] if key in f["text"] else []}

    monkeypatch.setattr(gateway, "call", call)
    return key


@pytest.fixture
async def ollama(aiohttp_server):
    seen = []

    async def chat(req):
        seen.append(await req.json())
        return web.json_response({"message": {"role": "assistant", "content": "offline hi"}})

    app = web.Application()
    app.router.add_post("/api/chat", chat)
    srv = await aiohttp_server(app)
    return seen, str(srv.make_url("")).rstrip("/")


async def events(resp):
    out, name = [], None
    async for raw in resp.content:
        line = raw.decode().strip()
        if line.startswith("event:"):
            name = line[6:].strip()
        elif line.startswith("data:"):
            out.append((name, json.loads(line[5:])))
    return out


async def test_message_scrubbed_before_runner(aiohttp_client, vault):
    got = []

    async def runner(text):
        got.append(text)
        yield {"type": "text", "data": "ok"}
        yield {"type": "done", "data": None}

    c = await aiohttp_client(gateway.make_app(runner))
    ev = await events(await c.post("/chat", json={"text": f"use {vault}"}))
    assert got == ["use ⟦API_KEY_1⟧"] and vault not in got[0]
    assert ev[0] == ("scrubbed", ["API_KEY_1"])
    assert [n for n, _ in ev] == ["scrubbed", "text", "done"]


async def test_command_answered_locally(aiohttp_client, vault):
    async def runner(text):
        raise AssertionError("runner must not be called")
        yield

    c = await aiohttp_client(gateway.make_app(runner))
    ev = await events(await c.post("/chat", json={"text": "/vault X abc123xyz789"}))
    assert ev == [("text", "Stored as ⟦X⟧."), ("done", None)]


async def test_offline_fallback(aiohttp_client, vault, ollama):
    seen, url = ollama
    mode = {"down": True}

    async def runner(text):
        if mode["down"]:
            raise ConnectionRefusedError
        yield {"type": "text", "data": "online"}
        yield {"type": "done", "data": None}

    c = await aiohttp_client(gateway.make_app(runner, ollama_url=url))
    for i in range(12):  # 24 turns of history, only 20 may go out
        await events(await c.post("/chat", json={"text": f"m{i}"}))
    last = seen[-1]
    assert last["model"] == "gemma4:e2b" and len(last["messages"]) == 20
    assert last["messages"][-1] == {"role": "user", "content": "m11"}
    ev = await events(await c.post("/chat", json={"text": f"key {vault}"}))
    assert [n for n, _ in ev] == ["scrubbed", "offline", "text", "done"]
    assert vault not in json.dumps(seen[-1])  # scrubbed text only
    mode["down"] = False
    ev = await events(await c.post("/chat", json={"text": "back"}))
    assert "offline" not in [n for n, _ in ev] and ("text", "online") in ev


async def test_vault_down_blocks_message(aiohttp_client, monkeypatch):
    def call(op, **f):
        raise VaultUnavailable

    monkeypatch.setattr(gateway, "call", call)

    async def runner(text):
        raise AssertionError("runner must not be called")
        yield

    c = await aiohttp_client(gateway.make_app(runner))
    ev = await events(await c.post("/chat", json={"text": "hi"}))
    assert ev[0][0] == "error" and ev[-1][0] == "done"
