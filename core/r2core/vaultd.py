"""vaultd: the only process that holds the vault. JSON lines over a Unix socket.

Replies carry a fixed error message on failure, never a secret value.
"""
import asyncio
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from .scrubber import contains_secret, handle_command, restore, scrub
from .vault import Vault

_NAME = re.compile(r"[A-Z][A-Z0-9_]*")


def peer_uid(sock: socket.socket) -> int:
    if hasattr(socket, "SO_PEERCRED"):  # Linux: pid, uid, gid
        return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    return struct.unpack("2I", sock.getsockopt(0, 0x001, 76)[:8])[1]  # macOS LOCAL_PEERCRED: xucred version, uid


def _split(labels: list[str]) -> tuple[list[str], list[str]]:
    """Labels are stored names or detector kinds; names are capitals."""
    return [l for l in labels if _NAME.fullmatch(l)], [l for l in labels if not _NAME.fullmatch(l)]


class Daemon:
    def __init__(self, vault: Vault, audit: Path):
        self.vault, self.audit = vault, Path(audit)

    def log(self, op: str, uid: int, names=(), detectors=()) -> None:
        row = {"t": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "op": op, "names": list(names),
               "detectors": list(detectors), "peer_uid": uid}
        with open(self.audit, "a") as f:
            f.write(json.dumps(row) + "\n")

    def handle(self, req: dict, uid: int) -> dict:
        v, op = self.vault, req.get("op")
        if op == "scrub":
            text, names = scrub(req["text"], v, req.get("source", ""), req.get("autostore", True))
            if names:
                self.log(op, uid, names)
            return {"text": text, "names": names}
        if op == "restore":
            return {"text": restore(req["text"], v)}
        if op == "check":
            names, kinds = _split(contains_secret(req["text"], v))
            if names or kinds:
                self.log(op, uid, names, kinds)
            return {"names": names + kinds}
        if op == "command":
            return {"reply": handle_command(req["text"], v)}
        if op == "list":
            return {"entries": [list(e) for e in v.names()]}
        if op == "block":
            self.log(op, uid, req.get("names", []), req.get("detectors", []))
            return {}
        if op == "fill":
            allowed = [int(u) for u in os.environ.get("R2_FILL_UIDS", "").split(",") if u.strip()]
            if uid not in allowed:
                self.log("fill_denied", uid, [req["name"]])
                raise PermissionError
            self.log(op, uid, [req["name"]])
            return {"value": v.get(req["name"])}
        if op == "run":
            env = {n: v.get(n) for n in req["env"]}
            self.log(op, uid, req["env"])
            prefix = json.loads(os.environ.get("R2_RUN_AS", '["sudo","-u","claude","--"]'))
            p = subprocess.run(prefix + req["argv"], env={"PATH": os.environ.get("PATH", ""), **env},
                               cwd=req["cwd"], capture_output=True, timeout=300)
            out = (p.stdout + p.stderr).decode(errors="replace")
            text, names = scrub(out, v, "run", autostore=True)
            if names:
                self.log("scrub", uid, names)
            return {"code": p.returncode, "output": text}
        raise ValueError("unknown op")

    async def connection(self, reader, writer):
        try:
            uid = peer_uid(writer.get_extra_info("socket"))
            req = json.loads(await reader.readline())
            reply = {"ok": True, **self.handle(req, uid)}
        except PermissionError:
            reply = {"ok": False, "error": "not allowed"}
        except Exception:  # fixed text: exceptions may carry values
            reply = {"ok": False, "error": "request failed"}
        writer.write(json.dumps(reply).encode() + b"\n")
        await writer.drain()
        writer.close()


async def serve(vault: Vault, sock: str, audit: Path):
    # ponytail: handlers run inline, so a 300 s `run` blocks other requests; offload to a thread if that bites
    Path(sock).unlink(missing_ok=True)
    server = await asyncio.start_unix_server(Daemon(vault, audit).connection, sock)
    os.chmod(sock, 0o660)
    return server


async def _main():
    vdir = Path(os.environ.get("R2_VAULT_DIR", "/srv/r2/vault"))
    vault = Vault(vdir, Path(os.environ.get("R2_VAULT_IDENTITY", str(vdir / "identity.txt"))))
    server = await serve(vault, os.environ.get("R2_VAULT_SOCK", "/run/r2/vault.sock"), vdir / "audit.jsonl")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())
