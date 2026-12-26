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

from . import approvals
from .scrubber import NAME, PLACEHOLDER, contains_secret, handle_command, restore, scrub
from .vault import Vault

_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
_KIND = re.compile(r"[a-z_]+")


def peer_uid(sock: socket.socket) -> int:
    if hasattr(socket, "SO_PEERCRED"):  # Linux: pid, uid, gid
        return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    return struct.unpack("2I", sock.getsockopt(0, 0x001, 76)[:8])[1]  # macOS LOCAL_PEERCRED: xucred version, uid


def run_prefix(names: list[str]) -> list[str]:
    if "R2_RUN_AS" in os.environ:
        return json.loads(os.environ["R2_RUN_AS"])
    return ["sudo", "-u", "claude", f"--preserve-env={','.join(names)}", "--"]  # sudo drops env otherwise


def _split(labels: list[str]) -> tuple[list[str], list[str]]:
    """Labels are stored names or detector kinds; names are capitals."""
    return [l for l in labels if _NAME.fullmatch(l)], [l for l in labels if not _NAME.fullmatch(l)]


class Daemon:
    def __init__(self, vault: Vault, audit: Path):
        self.vault, self.audit = vault, Path(audit)
        self.asks = asyncio.Semaphore(2)  # claude can't starve other ops or flood the phone

    def log(self, op: str, uid: int, names=(), detectors=()) -> None:
        names = [n for n in names if isinstance(n, str) and _NAME.fullmatch(n)]  # clients can send anything
        detectors = [d for d in detectors if isinstance(d, str) and _KIND.fullmatch(d)]
        row = {"t": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "op": op, "names": list(names),
               "detectors": list(detectors), "peer_uid": uid}
        with open(self.audit, "a") as f:
            f.write(json.dumps(row) + "\n")

    async def handle(self, req: dict, uid: int) -> dict:
        v, op = self.vault, req.get("op")
        if op in ("rename", "remove", "command"):  # only the owner edits the vault
            owners = [int(u) for u in os.environ.get("R2_OWNER_UIDS", "").split(",") if u.strip()]
            if uid not in owners:
                self.log(op + "_denied", uid)
                raise PermissionError
        if op == "scrub":
            text, names = scrub(req["text"], v, req.get("source", ""), req.get("autostore", True))
            if names:
                self.log(op, uid, names)
            return {"text": text, "names": names}
        if op == "restore":
            used = [n for n in dict.fromkeys(PLACEHOLDER.findall(req["text"])) if n in v.items()]
            if used:
                self.log(op, uid, used)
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
        if op == "rename":
            if not NAME.fullmatch(req["new"]) or req["old"] not in v.items() or req["new"] in v.items():
                raise ValueError("bad rename")
            v.rename(req["old"], req["new"])
            self.log(op, uid, [req["old"], req["new"]])
            return {}
        if op == "remove":
            v.remove(req["name"])
            self.log(op, uid, [req["name"]])
            return {}
        if op == "block":
            self.log(op, uid, req.get("names", []), req.get("detectors", []))
            return {}
        if op == "ask":  # vaultd alone holds the ntfy topic, so Claude can't answer its own approvals
            text, names = scrub(str(req["action"])[:1000], v, "ask", autostore=True)  # the action goes off the Pi
            self.log(op, uid, names)
            if self.asks.locked():
                return {"approved": False}  # too many pending: deny now rather than queue
            async with self.asks:
                return {"approved": await asyncio.to_thread(approvals.ask, text) is True}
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
            p = await asyncio.to_thread(
                subprocess.run, run_prefix(req["env"]) + req["argv"],
                env={"PATH": os.environ.get("PATH", ""), **env}, cwd=req["cwd"], capture_output=True, timeout=300)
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
            reply = {"ok": True, **await self.handle(req, uid)}
        except PermissionError:
            reply = {"ok": False, "error": "not allowed"}
        except Exception:  # fixed text: exceptions may carry values
            reply = {"ok": False, "error": "request failed"}
        writer.write(json.dumps(reply).encode() + b"\n")
        await writer.drain()
        writer.close()


async def serve(vault: Vault, sock: str, audit: Path):
    Path(sock).unlink(missing_ok=True)
    old = os.umask(0o117)  # socket is never briefly more open than 0660
    try:
        server = await asyncio.start_unix_server(Daemon(vault, audit).connection, sock, limit=16 * 1024 * 1024)
    finally:
        os.umask(old)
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
