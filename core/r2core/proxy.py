"""Egress proxy: forward Claude's requests to Anthropic unchanged, or refuse with 403 if a secret is in them."""
import asyncio
import json
from typing import Callable

import aiohttp
from aiohttp import web

from . import approvals, client
from .scrubber import contains_secret
from .vault import Vault, VaultError

_DROP_REQ = {"host", "content-length", "connection", "transfer-encoding"}
_DROP_RESP = {"content-length", "connection", "transfer-encoding"}


def _strings(node, out: list[str]) -> None:
    """Collect every decoded string; image/document data is skipped. Text blocks of one list are also joined."""
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, list):
        out.append("".join(b["text"] for b in node if isinstance(b, dict) and isinstance(b.get("text"), str)))
        for x in node:
            _strings(x, out)
    elif isinstance(node, dict):
        skip = node.get("type") in ("image", "document")
        for k, v in node.items():
            if not (skip and k == "source"):
                _strings(v, out)


def _found(raw: bytes, vault: Vault) -> list[str]:
    try:
        texts: list[str] = []
        _strings(json.loads(raw), texts)
    except ValueError:  # not JSON: check it as text
        texts = [raw.decode("utf-8", "replace")]
    labels: list[str] = []
    for t in texts:
        if t:
            labels += [l for l in contains_secret(t, vault) if l not in labels]
    return labels


def _audit(names: list[str], kinds: list[str]) -> None:
    try:
        client.call("block", names=names, detectors=kinds)
    except client.VaultUnavailable:
        pass  # the audit line is best effort; the block stands


def make_app(vault_loader: Callable[[], Vault], upstream: str = "https://api.anthropic.com") -> web.Application:
    async def handle(request: web.Request) -> web.StreamResponse:
        raw = await request.read()
        try:
            labels = _found(raw, vault_loader())
        except VaultError:
            return web.json_response({"error": "vault unavailable"}, status=403)
        if labels:
            # stored names are capitals; anything else is a detector kind
            names = [l for l in labels if l.isupper()]
            kinds = [l for l in labels if not l.isupper()]
            await asyncio.to_thread(_audit, names, kinds)
            try:
                await asyncio.to_thread(approvals.notify, "R2 blocked a request", "Secret in request: " + ", ".join(labels))
            except Exception:
                pass  # a failed alert must not change the block
            return web.json_response({"error": "blocked", "names": names}, status=403)
        headers = {k: v for k, v in request.headers.items() if k.lower() not in _DROP_REQ}
        async with aiohttp.ClientSession(auto_decompress=False) as s:
            async with s.request(request.method, upstream + request.path_qs, data=raw, headers=headers) as up:
                resp = web.StreamResponse(
                    status=up.status, headers={k: v for k, v in up.headers.items() if k.lower() not in _DROP_RESP}
                )
                await resp.prepare(request)
                async for chunk in up.content.iter_any():
                    await resp.write(chunk)
                await resp.write_eof()
                return resp

    app = web.Application(client_max_size=64 * 1024 * 1024)
    app.router.add_route("*", "/{tail:.*}", handle)
    return app


def main() -> None:  # pragma: no cover
    import os
    from pathlib import Path

    d = Path(os.environ.get("R2_VAULT_DIR", "/srv/r2/vault"))
    ident = Path(os.environ.get("R2_VAULT_IDENTITY", d.parent / "identity.txt"))
    web.run_app(make_app(lambda: Vault(d, ident)), host="127.0.0.1", port=8899)


if __name__ == "__main__":  # pragma: no cover
    main()
