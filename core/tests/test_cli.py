import pytest

from r2core import cli


def test_cli_vault_list_shows_no_values(monkeypatch, capsys):
    monkeypatch.setattr(cli, "call", lambda op, **f: {"entries": [["API_KEY_1", "api_key"]]})
    cli.main(["vault", "list"])
    out = capsys.readouterr().out
    assert "API_KEY_1" in out and "api_key" in out


def test_vault_add_reads_value_without_argv(monkeypatch, capsys):
    sent = []
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "abc123xyz789")
    monkeypatch.setattr(cli, "call", lambda op, **f: sent.append((op, f)) or {"reply": "Stored as ⟦X⟧."})
    cli.main(["vault", "add", "X"])
    assert sent == [("command", {"text": "/vault X abc123xyz789"})]
    assert "abc123xyz789" not in capsys.readouterr().out


def test_vault_rename_and_rm(monkeypatch):
    sent = []
    monkeypatch.setattr(cli, "call", lambda op, **f: sent.append((op, f)) or {})
    cli.main(["vault", "rename", "A", "B"])
    cli.main(["vault", "rm", "B"])
    assert sent == [("rename", {"old": "A", "new": "B"}), ("remove", {"name": "B"})]


def test_secret_run_sends_env_names_and_prints_scrubbed_output(monkeypatch, capsys):
    sent = []
    monkeypatch.setattr(cli, "call", lambda op, **f: sent.append((op, f)) or {"code": 3, "output": "done ⟦X⟧\n"})
    with pytest.raises(SystemExit) as e:
        cli.secret_run(["--env", "X", "--env", "Y", "--", "echo", "hi"])
    assert e.value.code == 3
    assert sent[0][0] == "run" and sent[0][1]["env"] == ["X", "Y"] and sent[0][1]["argv"] == ["echo", "hi"]
    assert capsys.readouterr().out == "done ⟦X⟧\n"


def test_vault_add_refuses_without_tty(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(cli, "call", lambda *a, **f: pytest.fail("must not send"))
    with pytest.raises(SystemExit):
        cli.main(["vault", "add", "X"])


def test_trading_stop_and_resume(tmp_path, monkeypatch):
    flag = tmp_path / "trading.freeze"
    monkeypatch.setenv("R2_TRADING_FREEZE", str(flag))
    cli.main(["trading", "stop"])
    assert flag.exists()
    cli.main(["trading", "stop"])
    cli.main(["trading", "resume"])
    assert not flag.exists()
    cli.main(["trading", "resume"])


def test_trading_resume_cannot_remove_flag(monkeypatch, capsys):
    monkeypatch.setenv("R2_TRADING_FREEZE", "/x/trading.freeze")

    def denied(self, missing_ok=False):
        raise PermissionError

    monkeypatch.setattr(cli.Path, "unlink", denied)
    with pytest.raises(SystemExit) as e:
        cli.main(["trading", "resume"])
    assert e.value.code != 0 and "root must remove /x/trading.freeze" in str(e.value.code) + capsys.readouterr().err
