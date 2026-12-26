from types import SimpleNamespace as NS

from r2core import runner


def test_proxy_403_means_secret_blocked():
    assert runner.secret_blocked(NS(api_error_status=403))
    assert not runner.secret_blocked(NS(api_error_status=500))
    assert not runner.secret_blocked(NS(api_error_status=None))
    assert not runner.secret_blocked(NS())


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
