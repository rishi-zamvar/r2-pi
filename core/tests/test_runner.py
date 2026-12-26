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
