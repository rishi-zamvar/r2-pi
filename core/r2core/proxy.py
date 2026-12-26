"""Egress proxy: forward Claude's requests to Anthropic unchanged, or refuse with 403 if a secret is in them."""
import asyncio
import base64
import hashlib
import json
from typing import Callable
from urllib.parse import unquote

import aiohttp
from aiohttp import web

from . import approvals, client
from .scrubber import contains_secret
from .vault import Vault, VaultError

_DROP_REQ = {"host", "content-encoding", "content-length", "connection", "transfer-encoding"}
_NOT_SCANNED = {"authorization", "x-api-key"}  # Claude Code's own credentials
AUDIT_TIMEOUT = 2
_DROP_RESP = {"content-length", "connection", "transfer-encoding"}


class _Unreadable(Exception):
    pass


class _Snapshot:
    """The vault read once for one request, so a long history is not decrypted per string."""

    def __init__(self, vault: Vault):
        data = vault._load()
        self._items = {n: e["value"] for n, e in data["entries"].items()}
        self._allow = set(data["allow"])

    def items(self) -> dict[str, str]:
        return self._items

    def allowed(self, value: str) -> bool:
        return hashlib.sha256(value.encode()).hexdigest() in self._allow


_MAGIC = {
    "image/png": lambda d: d.startswith(b"\x89PNG\r\n\x1a\n"),
    "image/jpeg": lambda d: d.startswith(b"\xff\xd8\xff"),
    "image/gif": lambda d: d.startswith(b"GIF8"),
    "image/webp": lambda d: d[:4] == b"RIFF" and d[8:12] == b"WEBP",
    "application/pdf": lambda d: d.startswith(b"%PDF-"),
}


def _is_binary_file(src: dict) -> bool:
    """True only for real base64 file data: it must decode and start with its media type's magic number."""
    check = _MAGIC.get(src.get("media_type"))
    try:
        return bool(check and isinstance(src.get("data"), str) and check(base64.b64decode(src["data"], validate=True)))
    except ValueError:
        return False


def _strings(node, out: list[str]) -> None:
    """Collect every decoded string and key. Only base64 image/document data is skipped."""
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, list):
        out.append("".join(b["text"] for b in node if isinstance(b, dict) and isinstance(b.get("text"), str)))
        for x in node:
            _strings(x, out)
    elif isinstance(node, dict):
        t = node.get("type")
        for k, v in node.items():
            out.append(k)
            b64 = k == "source" and t in ("image", "document") and isinstance(v, dict) and v.get("type") == "base64" and _is_binary_file(v)
            if b64:  # a known gap: binary data is not scanned, the rest of the block is
                _strings({a: b for a, b in v.items() if a != "data"}, out)
            else:
                _strings(v, out)


# format-anchored kinds only; context-gated ones are autostored upstream, so they block as stored values
_BLOCK_KINDS = {"api_key", "private_key", "card", "ssn", "iban"}


def _found(request: web.Request, raw: bytes, vault: Vault) -> list[str]:
    snap = _Snapshot(vault)
    texts = [request.path_qs, unquote(request.path_qs)]
    texts += [v for k, v in request.headers.items() if k.lower() not in _NOT_SCANNED]
    dupes: list = []

    def pairs(items):
        d = {}
        for k, v in items:
            if k in d:
                dupes.append(d[k])  # json.loads keeps the last value; walk the one it drops too
            d[k] = v
        return d

    if raw:
        try:
            _strings(json.loads(raw, object_pairs_hook=pairs), texts)
        except ValueError:  # compressed or odd-encoded bodies can't be scanned, so they don't pass
            raise _Unreadable
        _strings(dupes, texts)
    labels: list[str] = []
    for t in texts:
        if t:
            labels += [l for l in contains_secret(t, snap, _BLOCK_KINDS) if l not in labels]
    return labels


def _audit(names: list[str], kinds: list[str]) -> None:
    try:
        client.call("block", timeout=AUDIT_TIMEOUT, names=names, detectors=kinds)
    except client.VaultUnavailable:
        pass  # the audit line is best effort; the block stands


def _refused(reason: str) -> web.Response:
    """A 403 that is not a secret: the runner keeps the session and shows the reason."""
    return web.json_response({"error": reason, "r2": "refused", "reason": reason}, status=403)


def make_app(vault_loader: Callable[[], Vault], upstream: str = "https://api.anthropic.com") -> web.Application:
    async def handle(request: web.Request) -> web.StreamResponse:
        raw = await request.read()
        try:
            labels = _found(request, raw, vault_loader())
        except VaultError:
            return _refused("vault unavailable")
        except _Unreadable:
            return _refused("unreadable body")
        if labels:
            # stored names are capitals; anything else is a detector kind
            names = [l for l in labels if l.isupper()]
            kinds = [l for l in labels if not l.isupper()]
            try:
                await asyncio.wait_for(asyncio.to_thread(_audit, names, kinds), AUDIT_TIMEOUT)
            except asyncio.TimeoutError:
                pass  # a hung vaultd must not delay the 403
            try:
                await asyncio.to_thread(approvals.notify, "R2 blocked a request", "Secret in request: " + ", ".join(labels))
            except Exception:
                pass  # a failed alert must not change the block
            return web.json_response({"error": "blocked", "r2": "blocked_secret", "names": names}, status=403)
        headers = {k: v for k, v in request.headers.items() if k.lower() not in _DROP_REQ}
        async with aiohttp.ClientSession(auto_decompress=False, timeout=aiohttp.ClientTimeout(total=None, sock_connect=30)) as s:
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
