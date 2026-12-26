from types import SimpleNamespace as NS

from r2core import runner


def res(status, result=""):
    return NS(api_error_status=status, result=result)


def test_only_a_blocked_secret_403_wipes_the_session():
    """Claude Code reports the proxy's body as `API Error: 403 {...}` in ResultMessage.result."""
    body = 'API Error: 403 {"error":"blocked","r2":"blocked_secret","names":["DB_PASSWORD","API_KEY_2"]}'
    assert runner.blocked_names(res(403, body)) == ["DB_PASSWORD", "API_KEY_2"]
    assert runner.blocked_names(res(403, 'API Error: 403 {"error":"blocked","r2":"blocked_secret","names":[]}')) == []
    refused = 'API Error: 403 {"error":"vault unavailable","r2":"refused","reason":"vault unavailable"}'
    for m in (res(403, refused), res(403, "API Error: 403 Forbidden"), res(500, body), res(None), NS()):
        assert runner.blocked_names(m) is None


def test_blocked_message_names_entries_and_refusal_keeps_reason():
    assert "DB_PASSWORD" in runner.blocked_text(["DB_PASSWORD"]) and "/new" in runner.blocked_text([])
    refused = 'API Error: 403 {"error":"vault unavailable","r2":"refused","reason":"vault unavailable"}'
    assert runner.refused_reason(res(403, refused)) == "vault unavailable"
    assert runner.refused_reason(res(403, "API Error: 403 Forbidden")) is None


def test_new_session_deletes_session_file(tmp_path, monkeypatch):
    f = tmp_path / ".r2-session"
    f.write_text("abc")
    monkeypatch.setattr(runner, "SESSION", str(f))
    runner.forget_session()
    runner.forget_session()  # already gone: fine
    assert not f.exists()


async def test_missing_system_prompt_refuses_turn(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "SYSTEM", str(tmp_path / "nope.md"))
    evs = [e async for e in runner.run_turn("hi")]
    assert [e["type"] for e in evs] == ["error", "done"]


def test_options_route_through_proxy_and_ignore_project_settings(tmp_path, monkeypatch):
    sysf = tmp_path / "system.md"
    sysf.write_text("be careful")
    monkeypatch.setattr(runner, "SYSTEM", str(sysf))
    monkeypatch.setattr(runner, "SESSION", str(tmp_path / "none"))
    monkeypatch.setenv("R2_PROXY_URL", "http://127.0.0.1:9")
    o = runner.options_kwargs()
    assert o["env"]["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:9"
    assert o["setting_sources"] == [] and o["permission_mode"] == "bypassPermissions"
    assert o["system_prompt"]["append"] == "be careful" and o["resume"] is None
