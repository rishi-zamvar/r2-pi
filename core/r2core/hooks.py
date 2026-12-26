"""Claude Code hooks. `post` scrubs tool output; `fail` stores secrets seen in a failed tool's error;
`pre` puts secrets back into files and asks the owner before side effects.

Restored values are only written to disk. They never go to stdout, stderr or logs.
"""
import json
import os
import re
import shlex
import stat
import sys
import tempfile

try:
    from . import trading
    from .client import VaultUnavailable, call
    _BROKEN = False
except Exception:  # main() then denies every pre call
    call = None
    VaultUnavailable = Exception
    _BROKEN = True

WORK = "/srv/r2/work"
HIDDEN = "[R2: output hidden, vault unavailable]"
SAVED = "Saved by R2 with secrets restored. Do not retry."
USE_EDIT = "Use Write or Edit for files with secrets."
READ_TOOLS = {"Read", "Grep", "Glob"}
# Fields that carry content. On a failure these are hidden; every other field keeps its value so the shape stays valid.
CONTENT_KEYS = {"stdout", "stderr", "content", "text", "filenames", "output", "result", "matches", "lines", "diff", "patch",
                "error", "message", "originalFile", "oldString", "newString", "source", "new_source", "data", "structuredContent",
                "results", "returnCodeInterpretation"}
MCP_SIDE_EFFECT = re.compile(r"mcp__.*__(send|buy|purchase|place|order|delete|cancel|post).*")
PKG_MANAGERS = {"apt", "apt-get", "pip", "pip3", "npm", "yarn", "pnpm", "uv"}  # `python -m pip` has a pip token
PKG_VERBS = {"install", "i", "add", "ci", "remove", "purge", "uninstall"}
SHELLS = {"sh", "bash", "zsh", "dash"}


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
    """Replace content fields with HIDDEN, keep the rest. Values of keys ending in "type" stay if they are short strings."""
    if isinstance(x, str):
        return HIDDEN if under and x else x
    if isinstance(x, list):
        return [_hide(i, under) for i in x]
    if isinstance(x, dict):
        return {k: x[k] if k.lower().endswith("type") and isinstance(x[k], str) and len(x[k]) < 64 else _hide(x[k], under or k in CONTENT_KEYS) for k in x}
    return x


def post(data: dict) -> dict | None:
    if _exempt(data):
        return None
    resp = data.get("tool_response")
    ti = data.get("tool_input") or {}
    source = data.get("tool_name", "")
    if trading.recorded(source):
        try:
            call("trade_record", tool=source, input=ti, result=resp)
        except Exception:
            pass  # a missing review only makes the next place deny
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


def failure(data: dict) -> None:
    """PostToolUseFailure: Claude Code offers no field to rewrite the error text (checked against the bundled CLI),
    so the error goes to Claude as is. Scrubbing it with autostore stores any secret in it; the proxy then blocks
    the request carrying it and the runner starts a new session."""
    err = data.get("error")
    if isinstance(err, str) and err:
        call("scrub", text=err, source=data.get("tool_name", ""), autostore=True)
    return None


def _decide(decision: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason}}


def _outside_work(arg: str, cwd: str | None) -> bool:
    """True if arg is not strictly inside the work folder (or cwd is unknown)."""
    if cwd is None or "$" in arg or "`" in arg:
        return True
    return not os.path.normpath(os.path.join(cwd, os.path.expanduser(arg))).startswith(WORK + "/")


def _segments(cmd: str) -> list[list[str]]:
    """Split a command into token lists at ; & | ( ) < > and newlines. Quotes are respected. Raises ValueError."""
    lex = shlex.shlex(cmd.replace("\n", ";"), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    segs, cur = [], []
    for t in lex:
        if all(c in ";&|()<>" for c in t):
            segs.append(cur)
            cur = []
        else:
            cur.append(t)
    return segs + [cur]


def _new_cwd(toks: list[str], cwd: str | None) -> str | None:
    """Directory after a cd/pushd segment; None if it can't be worked out."""
    arg = toks[1] if len(toks) > 1 else "~"
    if cwd is None or arg.startswith("-") or "$" in arg or "`" in arg or (arg.startswith("~") and not arg.startswith(("~/",)) and arg != "~"):
        return None
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(arg)))


def _risky(cmd: str, cwd: str | None) -> bool:
    """Conservative: any matching token anywhere in a segment asks. Asking too often is safe."""
    try:
        segs = _segments(cmd)
    except ValueError:
        return True
    for toks in segs:
        toks = [t for t in toks if t != "{"]
        names = [os.path.basename(t) for t in toks]
        if not toks:
            continue
        if {"cd", "pushd", "popd"} & set(names):
            # exact only for a plain leading `cd /path`; anywhere else the directory is unknown
            cwd = _new_cwd(toks, cwd) if names[0] in ("cd", "pushd") and names.count("cd") + names.count("pushd") == 1 else None
        if "git" in names and {"push", "clean"} & set(toks):
            return True
        for i, n in enumerate(names):
            if n in PKG_MANAGERS and PKG_VERBS & set(toks[i + 1:]):
                return True
        for i, t in enumerate(toks):
            if names[i] in SHELLS or names[i] == "eval":
                continue
            if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", t) and any(n in SHELLS for n in names[:i]) and i + 1 < len(toks) and _risky(toks[i + 1], cwd):
                return True
        if "eval" in names and _risky(" ".join(toks[names.index("eval") + 1:]), cwd):
            return True
        if "rm" in names:
            if "xargs" in names or "find" in names:
                return True  # paths come from stdin or -exec
            if any(_outside_work(a, cwd) for a in toks[names.index("rm") + 1:] if not a.startswith("-")):
                return True
        elif "find" in names and "-delete" in toks:
            starts = []
            for t in toks[names.index("find") + 1:]:
                if t.startswith(("-", "(", "!")):
                    break
                starts.append(t)
            if any(_outside_work(a, cwd) for a in starts or ["."]):
                return True
    return False


def _is_side_effect(data: dict) -> str | None:
    name, ti = data.get("tool_name", ""), data.get("tool_input") or {}
    if MCP_SIDE_EFFECT.fullmatch(name):
        return f"Run {name}"
    cmd = ti.get("command", "") if name == "Bash" else ""
    if re.search(r"`[^`]*\brm\b", cmd) or _risky(cmd, data.get("cwd") or WORK):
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
        with os.fdopen(fd, "w", encoding="utf-8") as f:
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
        with open(path, encoding="utf-8") as f:
            body = f.read()
        if old not in body:
            return _decide("deny", "Edit failed: old_string not found.")
        if body.count(old) > 1 and not ti.get("replace_all"):
            return _decide("deny", "Edit failed: old_string matches more than once.")
        _write(path, body.replace(old, new))
    return _decide("deny", SAVED)


def ask(action: str) -> bool:
    """vaultd asks the owner; its 600 s approval timeout fits inside this one."""
    return call("ask", action=action, timeout=700).get("approved") is True


def _trade(name: str, ti: dict) -> dict:
    """Robinhood order tools: vaultd's trading guard decides; asks go to the owner; vault down denies."""
    try:
        r = call("trade_check", tool=name, input=ti)
    except Exception:
        return _decide("deny", "R2 vault unavailable: trading blocked.")
    if r.get("decision") == "allow":
        return _decide("allow", r.get("reason") or "Within trading limits.")
    if r.get("decision") != "ask":
        return _decide("deny", r.get("reason") or "Trading guard denied.")
    try:
        ok = ask(trading.describe(name, ti))
    except Exception:
        ok = False
    return _decide("allow", "Approved by owner.") if ok else _decide("deny", "Not approved by owner.")


def pre(data: dict) -> dict | None:
    name = data.get("tool_name")
    if name in ("Write", "Edit"):
        return _restore_to_disk(data)
    if name != "Bash" and _has_placeholder(data.get("tool_input")):
        return _decide("deny", USE_EDIT)
    if trading.guarded(name or ""):
        return _trade(name, data.get("tool_input") or {})
    action = _is_side_effect(data)
    if action is None:
        return None
    try:
        ok = ask(action)
    except Exception:
        ok = False  # ask failed: deny
    return _decide("allow", "Approved by owner.") if ok else _decide("deny", "Not approved by owner.")


def _crash_hide(data) -> dict | None:
    try:
        resp = data["tool_response"]
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": _hide(resp, isinstance(resp, str))}}
    except Exception:
        return None


def main(argv: list[str]) -> None:
    """Never exit non-zero: exit 1 would let the tool call go ahead."""
    mode = argv[0] if argv else "pre"
    data = None
    try:
        data = json.load(sys.stdin)
        if _BROKEN and mode == "pre":
            raise RuntimeError("broken import")
        out = {"post": post, "pre": pre, "fail": failure}[mode](data)
    except Exception:  # fail: nothing to rewrite or deny, the tool already ran
        out = _crash_hide(data) if mode == "post" else None if mode == "fail" else _decide("deny", "R2 hook error.")
    if out is not None:
        print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1:])
