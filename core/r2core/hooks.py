"""Claude Code hooks. `post` scrubs tool output; `pre` puts secrets back into files and asks the owner before side effects.

Restored values are only written to disk. They never go to stdout, stderr or logs.
"""
import json
import os
import re
import shlex
import stat
import sys
import tempfile

from .approvals import ask
from .client import VaultUnavailable, call

WORK = "/srv/r2/work"
HIDDEN = "[R2: output hidden, vault unavailable]"
SAVED = "Saved by R2 with secrets restored. Do not retry."
USE_EDIT = "Use Write or Edit for files with secrets."
READ_TOOLS = {"Read", "Grep", "Glob"}
# Fields that carry content. On a failure these are hidden; every other field keeps its value so the shape stays valid.
CONTENT_KEYS = {"stdout", "stderr", "content", "text", "filenames", "output", "result", "matches", "lines", "diff", "patch",
                "error", "message", "originalFile", "oldString", "newString", "source", "new_source", "data"}
MCP_SIDE_EFFECT = re.compile(r"mcp__.*__(send|buy|purchase|place|order|delete|cancel|post).*")
PKG = re.compile(r"\b(apt|apt-get|pip3?|npm|yarn|pnpm)\s+(\S+\s+)*?(install|i|add|ci|remove|purge|uninstall)\b")
GIT_PUSH = re.compile(r"\bgit\b[^;&|\n]*\bpush\b")
SEGMENT = re.compile(r"[;&|\n]+")


def _exempt(data: dict) -> bool:
    if data.get("tool_name") not in READ_TOOLS:
        return False
    ti = data.get("tool_input") or {}
    path = os.path.normpath(ti.get("file_path") or ti.get("path") or "/")
    for p in os.environ.get("R2_SCRUB_EXEMPT", "").split(":"):
        p = os.path.normpath(p) if p else ""
        if p and (path == p or path.startswith(p.rstrip("/") + "/")):
            return True
    return False


def _map_strings(x, f):
    """Apply f to every string inside x, keeping its shape (Claude Code needs the tool's own output shape)."""
    if isinstance(x, str):
        return f(x) if x else x
    if isinstance(x, list):
        return [_map_strings(i, f) for i in x]
    if isinstance(x, dict):
        return {k: _map_strings(v, f) for k, v in x.items()}
    return x


def _hide(x, under=False):
    """Replace content fields with HIDDEN, keep the rest."""
    if isinstance(x, str):
        return HIDDEN if under and x else x
    if isinstance(x, list):
        return [_hide(i, under) for i in x]
    if isinstance(x, dict):
        return {k: _hide(v, under or k in CONTENT_KEYS) for k, v in x.items()}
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
    except Exception:  # vault down or any crash: fail closed
        new = _hide(resp, isinstance(resp, str))
    if new == resp:
        return None
    return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": new}}


def _decide(decision: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason}}


def _outside_work(arg: str, cwd: str) -> bool:
    if "$" in arg or "`" in arg:
        return True
    p = os.path.normpath(os.path.join(cwd, os.path.expanduser(arg)))
    return p != WORK and not p.startswith(WORK + "/")


def _risky_segment(seg: str, cwd: str) -> bool:
    if not re.search(r"\b(rm|find)\b", seg):
        return False
    try:
        toks = shlex.split(seg)
    except ValueError:
        return True
    names = [os.path.basename(t) for t in toks]
    if "rm" in names:
        if "xargs" in names:
            return True  # paths come from stdin
        return any(_outside_work(a, cwd) for a in toks[names.index("rm") + 1:] if not a.startswith("-"))
    if "find" in names and "-delete" in toks:
        rest = toks[names.index("find") + 1:]
        starts = []
        for t in rest:
            if t.startswith(("-", "(", "!")):
                break
            starts.append(t)
        return any(_outside_work(a, cwd) for a in starts or ["."])
    return False


def _is_side_effect(data: dict) -> str | None:
    name, ti = data.get("tool_name", ""), data.get("tool_input") or {}
    if MCP_SIDE_EFFECT.fullmatch(name):
        return f"Run {name}"
    cmd = ti.get("command", "") if name == "Bash" else ""
    cwd = data.get("cwd") or WORK
    if GIT_PUSH.search(cmd) or PKG.search(cmd) or re.search(r"(\$\(|`)[^)`]*\brm\b", cmd) or any(_risky_segment(s, cwd) for s in SEGMENT.split(cmd)):
        return f"Run: {cmd}"
    return None


def _has_placeholder(x) -> bool:
    if isinstance(x, str):
        return "⟦" in x
    if isinstance(x, list):
        return any(_has_placeholder(i) for i in x)
    if isinstance(x, dict):
        return any(_has_placeholder(i) for i in x.values())
    return False


def _write(path: str, text: str) -> None:
    """Atomic write. New files are 0600; existing files keep their mode."""
    mode = stat.S_IMODE(os.stat(path).st_mode) if os.path.exists(path) else 0o600
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _restore_to_disk(data: dict) -> dict | None:
    name, ti = data["tool_name"], data["tool_input"]
    texts = [ti.get("content", "")] if name == "Write" else [ti.get("old_string", ""), ti.get("new_string", "")]
    if not any("⟦" in t for t in texts):
        return None
    path = os.path.realpath(os.path.join(data.get("cwd") or WORK, ti.get("file_path", "")))
    if not path.startswith(os.path.realpath(WORK) + "/"):
        return _decide("deny", "R2 only saves files with secrets under its work folder.")
    try:
        old, new = [call("restore", text=t)["text"] for t in texts] if name == "Edit" else (None, call("restore", text=texts[0])["text"])
    except VaultUnavailable:
        return _decide("deny", "R2 vault unavailable: not writing placeholders to disk.")
    if name == "Write":
        os.makedirs(os.path.dirname(path), exist_ok=True)
        _write(path, new)
    else:
        with open(path) as f:
            body = f.read()
        if old not in body:
            return _decide("deny", "Edit failed: old_string not found.")
        if body.count(old) > 1 and not ti.get("replace_all"):
            return _decide("deny", "Edit failed: old_string matches more than once.")
        _write(path, body.replace(old, new))
    return _decide("deny", SAVED)


def pre(data: dict) -> dict | None:
    name = data.get("tool_name")
    if name in ("Write", "Edit"):
        return _restore_to_disk(data)
    if name != "Bash" and _has_placeholder(data.get("tool_input")):
        return _decide("deny", USE_EDIT)
    action = _is_side_effect(data)
    if action is None:
        return None
    try:
        ok = ask(action)
    except Exception:
        ok = False  # ask failed: deny
    return _decide("allow", "Approved by owner.") if ok else _decide("deny", "Not approved by owner.")


def main(argv: list[str]) -> None:
    """Never exit non-zero: exit 1 would let the tool call go ahead."""
    mode = argv[0] if argv else "pre"
    try:
        out = {"post": post, "pre": pre}[mode](json.load(sys.stdin))
    except Exception:
        out = _decide("deny", "R2 hook error.") if mode != "post" else None
    if out is not None:
        print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1:])
