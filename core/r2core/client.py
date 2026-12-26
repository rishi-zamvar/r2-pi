"""Talk to vaultd: one JSON line out, one back."""
import json
import os
import socket


class VaultUnavailable(Exception):
    pass


def call(op: str, *, timeout: float = 330, **fields) -> dict:
    path = os.environ.get("R2_VAULT_SOCK", "/run/r2/vault.sock")
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(timeout)  # default 330: a run can take 300 s
            s.connect(path)
            s.sendall(json.dumps({"op": op, **fields}).encode() + b"\n")
            with s.makefile("rb") as f:
                reply = json.loads(f.readline())
    except (OSError, ValueError) as e:
        raise VaultUnavailable("vaultd unreachable") from e
    if not reply.get("ok"):
        raise VaultUnavailable(reply.get("error", "vaultd refused"))
    return reply
