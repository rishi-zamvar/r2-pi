"""Claude session as user claude, on /run/r2/runner.sock. Thin glue around the Agent SDK."""
import asyncio
import json
import os

SESSION = "/srv/r2/work/.r2-session"
SYSTEM = "/etc/r2/guardrails/system.md"
WORK = "/srv/r2/work"
BLOCKED = "A secret reached Claude's context"  # the gateway matches this prefix: no local-model fallback


def _proxy_body(msg) -> dict | None:
    """The proxy's 403 JSON. Claude Code reports it as `API Error: 403 {...}` in ResultMessage.result."""
    text = getattr(msg, "result", None)
    if getattr(msg, "api_error_status", None) != 403 or not isinstance(text, str) or "{" not in text:
        return None
    try:
        body = json.JSONDecoder().raw_decode(text[text.index("{"):])[0]
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def blocked_names(msg) -> list[str] | None:
    """Entry names (never values) if the proxy refused a request for carrying a secret, else None."""
    body = _proxy_body(msg)
    if not body or body.get("r2") != "blocked_secret":
        return None
    return [n for n in body.get("names", []) if isinstance(n, str)]


def refused_reason(msg) -> str | None:
    """Why the proxy refused a request for a reason other than a secret (vault unavailable, unreadable body)."""
    body = _proxy_body(msg)
    return str(body.get("reason")) if body and body.get("r2") == "refused" else None


def blocked_text(names: list[str]) -> str:
    which = f" ({', '.join(names)})" if names else ""
    return f"{BLOCKED}{which}. Start a new session with /new."


def forget_session() -> None:
    try:
        os.remove(SESSION)
    except FileNotFoundError:
        pass


def _read(path: str):
    try:
        return open(path).read().strip() or None
    except FileNotFoundError:
        return None


def options_kwargs() -> dict:
    """ClaudeAgentOptions fields. Raises FileNotFoundError if system.md is missing."""
    with open(SYSTEM) as f:
        system = f.read()
    return dict(
        cwd=WORK,
        system_prompt={"type": "preset", "preset": "claude_code", "append": system},
        resume=_read(SESSION),
        env={"ANTHROPIC_BASE_URL": os.environ.get("R2_PROXY_URL", "http://127.0.0.1:8899")},
        setting_sources=[],  # writable project/local settings must not override the proxy URL
        permission_mode="bypassPermissions")  # gating is the root-owned hooks and managed deny rules


async def run_turn(text: str):
    """Yield {"type","data"} events for one message."""
    if text == "/new":
        forget_session()
        yield {"type": "text", "data": "New session started."}
        yield {"type": "done", "data": None}
        return
    try:
        kw = options_kwargs()
    except OSError:  # no standing instructions: refuse the turn
        yield {"type": "error", "data": "Standing instructions missing; turn refused."}
        yield {"type": "done", "data": None}
        return
    # imported here so the gateway and CLI don't need the SDK
    from claude_agent_sdk import (AssistantMessage, ClaudeAgentOptions, ClaudeSDKClient, ResultMessage, TextBlock,
                                  ToolUseBlock)
    opts = ClaudeAgentOptions(**kw)
    async with ClaudeSDKClient(options=opts) as c:
        await c.query(text)
        async for m in c.receive_response():
            if isinstance(m, AssistantMessage):
                for b in m.content:
                    if isinstance(b, TextBlock):
                        yield {"type": "text", "data": b.text}
                    elif isinstance(b, ToolUseBlock):
                        yield {"type": "tool", "data": b.name}
            elif isinstance(m, ResultMessage):
                names = blocked_names(m)
                if names is not None:  # no retry: the next message starts fresh
                    forget_session()
                    yield {"type": "error", "data": blocked_text(names)}
                else:
                    with open(SESSION, "w") as f:
                        f.write(m.session_id)
                    reason = refused_reason(m)
                    if reason:
                        yield {"type": "error", "data": f"The R2 proxy refused the request: {reason}."}
                    elif m.is_error:
                        yield {"type": "error", "data": "Claude returned an error."}
    yield {"type": "done", "data": None}


async def connection(reader, writer):
    lock = connection.lock
    try:
        text = json.loads(await reader.readline())["text"]
        async with lock:  # one session, one turn at a time
            async for ev in run_turn(text):
                writer.write(json.dumps(ev).encode() + b"\n")
                await writer.drain()
    except Exception:
        writer.write(json.dumps({"type": "error", "data": "runner failed"}).encode() + b"\n")
        writer.write(json.dumps({"type": "done", "data": None}).encode() + b"\n")
    finally:
        writer.close()


async def _main():
    connection.lock = asyncio.Lock()
    path = os.environ.get("R2_RUNNER_SOCK", "/run/r2/runner.sock")
    if os.path.exists(path):
        os.remove(path)
    old = os.umask(0o117)  # socket is never briefly more open than 0660
    try:
        server = await asyncio.start_unix_server(connection, path)
    finally:
        os.umask(old)
    os.chmod(path, 0o660)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())
