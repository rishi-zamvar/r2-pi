"""Owner-facing HTTP API: scrub the message, hand it to the runner, stream the answer as SSE."""
import asyncio
import json
import os

import aiohttp
from aiohttp import web

from .client import VaultUnavailable, call

OLLAMA_MODEL = "gemma4:e2b"
HISTORY_TURNS = 20


async def runner_call(text: str):
    """Send one message to the runner socket and yield its JSON-line events."""
    r, w = await asyncio.open_unix_connection(os.environ.get("R2_RUNNER_SOCK", "/run/r2/runner.sock"))
    try:
        w.write(json.dumps({"text": text}).encode() + b"\n")
        await w.drain()
        while line := await r.readline():
            yield json.loads(line)
    finally:
        w.close()


def make_app(runner_call=runner_call, ollama_url="http://127.0.0.1:11434") -> web.Application:
    history: list[dict] = []  # scrubbed text only, never restored values

    async def ask_ollama() -> str:
        async with aiohttp.ClientSession() as s:
            async with s.post(f"{ollama_url}/api/chat", json={
                "model": OLLAMA_MODEL, "stream": False, "messages": history[-HISTORY_TURNS:]}) as r:
                r.raise_for_status()
                return (await r.json())["message"]["content"]

    async def chat(req: web.Request) -> web.StreamResponse:
        text = (await req.json())["text"]
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"})
        await resp.prepare(req)

        async def send(event: str, data=None):
            await resp.write(f"event: {event}\ndata: {json.dumps(data)}\n\n".encode())

        try:
            reply = (await asyncio.to_thread(call, "command", text=text))["reply"]
            if reply is not None:
                await send("text", reply)
            else:
                await turn(text, send)
        except VaultUnavailable:
            await send("error", "Vault unavailable; message not sent.")
        await send("done")
        return resp

    async def turn(text: str, send):
        if text.strip() == "/new":
            history.clear()
            async for ev in runner_call("/new"):
                if ev["type"] != "done":
                    await send(ev["type"], ev["data"])
            return
        r = await asyncio.to_thread(call, "scrub", text=text, source="owner", autostore=True)
        await send("scrubbed", r["names"])
        history.append({"role": "user", "content": r["text"]})
        said = []
        try:
            async for ev in runner_call(r["text"]):
                if ev["type"] == "done":
                    break
                if ev["type"] == "text":
                    said.append(ev["data"])
                await send(ev["type"], ev["data"])
        except OSError:  # runner or Claude unreachable
            await send("offline")
            try:
                said = [await ask_ollama()]
            except (aiohttp.ClientError, KeyError, ValueError):
                history.pop()
                await send("error", "Claude and the local model are both unreachable.")
                return
            await send("text", said[0])
        if said:
            history.append({"role": "assistant", "content": "".join(said)})

    app = web.Application()
    app.router.add_post("/chat", chat)
    return app


async def _main():
    runner = web.AppRunner(make_app())
    await runner.setup()
    for host in dict.fromkeys(["127.0.0.1", os.environ.get("R2_BIND", "")]):
        if host:
            await web.TCPSite(runner, host, 8787).start()
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(_main())
