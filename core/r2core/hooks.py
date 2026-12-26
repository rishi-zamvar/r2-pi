"""Claude Code hooks. `post` scrubs tool output; `pre` puts secrets back into files and asks the owner before side effects.

Restored values are only written to disk. They never go to stdout, stderr or logs.
"""
import json
import os
import re
import sys

from .approvals import ask
from .client import VaultUnavailable, call

WORK = "/srv/r2/work"
HIDDEN = "[R2: output hidden, vault unavailable]"
SAVED = "Saved by R2 with secrets restored. Do not retry."
READ_TOOLS = {"Read", "Grep", "Glob"}
MCP_SIDE_EFFECT = re.compile(r"mcp__.*__(send|buy|purchase|place|order|delete|cancel|post).*")
PKG = re.compile(r"\b(apt|apt-get|pip|npm)\s+(install|remove|uninstall)\b")
GIT_PUSH = re.compile(r"\bgit\s+push\b")
RM = re.compile(r"\brm\s+([^;&|]*)")


def _exempt(data: dict) -> bool:
    if data.get("tool_name") not in READ_TOOLS:
        return False
    ti = data.get("tool_input") or {}
    path = ti.get("file_path") or ti.get("path") or ""
    return any(p and path.startswith(p) for p in os.environ.get("R2_SCRUB_EXEMPT", "").split(":"))


def _map_strings(x, f):
    """Apply f to every string inside x, keeping its shape (Claude Code needs the tool's own output shape)."""
    if isinstance(x, str):
        return f(x) if x else x
    if isinstance(x, list):
        return [_map_strings(i, f) for i in x]
    if isinstance(x, dict):
        return {k: _map_strings(v, f) for k, v in x.items()}
    return x


def post(data: dict) -> dict | None:
    if _exempt(data):
        return None
    resp = data.get("tool_response")
    ti = data.get("tool_input") or {}
    source = data.get("tool_name", "")
    if ti.get("file_path"):
        source += f" {ti['file_path']}"

    def scrub(t: str) -> str:
        return call("scrub", text=t, source=source, autostore=True)["text"]

    try:
        new = _map_strings(resp, scrub)
    except VaultUnavailable:
        new = _map_strings(resp, lambda _: HIDDEN)  # fail closed: never pass text through
    if new == resp:
        return None
    return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": new}}


def _decide(decision: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason}}


def _is_side_effect(data: dict) -> str | None:
    name, ti = data.get("tool_name", ""), data.get("tool_input") or {}
    if MCP_SIDE_EFFECT.fullmatch(name):
        return f"Run {name}"
    cmd = ti.get("command", "") if name == "Bash" else ""
    if GIT_PUSH.search(cmd) or PKG.search(cmd):
        return f"Run: {cmd}"
    cwd = data.get("cwd") or WORK
    for args in RM.findall(cmd):
        for a in args.split():
            if a.startswith("-"):
                continue
            p = os.path.normpath(os.path.join(cwd, a))
            if p != WORK and not p.startswith(WORK + "/"):
                return f"Run: {cmd}"
    return None


def _restore_to_disk(data: dict) -> dict | None:
    name, ti = data["tool_name"], data["tool_input"]
    path = ti.get("file_path", "")
    texts = [ti.get("content", "")] if name == "Write" else [ti.get("old_string", ""), ti.get("new_string", "")]
    if not any("⟦" in t for t in texts):
        return None
    try:
        old, new = [call("restore", text=t)["text"] for t in texts] if name == "Edit" else (None, call("restore", text=texts[0])["text"])
    except VaultUnavailable:
        return _decide("deny", "R2 vault unavailable: not writing placeholders to disk.")
    if name == "Write":
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            f.write(new)
    else:
        with open(path) as f:
            body = f.read()
        if old not in body:
            return _decide("deny", "Edit failed: old_string not found.")
        body = body.replace(old, new) if ti.get("replace_all") else body.replace(old, new, 1)
        with open(path, "w") as f:
            f.write(body)
    return _decide("deny", SAVED)


def pre(data: dict) -> dict | None:
    if data.get("tool_name") in ("Write", "Edit"):
        return _restore_to_disk(data)
    action = _is_side_effect(data)
    if action is None:
        return None
    try:
        ok = ask(action)
    except Exception:
        ok = False  # ask failed: deny
    return _decide("allow", "Approved by owner.") if ok else _decide("deny", "Not approved by owner.")


def main(argv: list[str]) -> None:
    data = json.load(sys.stdin)
    try:
        out = {"post": post, "pre": pre}[argv[0]](data)
    except Exception:
        if argv[0] == "pre":  # a crashing hook must not let the call through
            out = _decide("deny", "R2 hook error.")
        else:
            out = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": HIDDEN}}
    if out is not None:
        print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1:])
