import json
from datetime import datetime
from zoneinfo import ZoneInfo

from r2core import cli, strategy

ET = ZoneInfo("America/New_York")


def make(root, name, toml='enabled = true\nrun_at = ["09:45", "15:30"]\nbudget_usd = 1000\n'):
    d = root / name
    d.mkdir(parents=True)
    (d / "strategy.toml").write_text(toml)
    return d


def at(day, hm):  # 2026-12-21 is a Monday
    h, m = map(int, hm.split(":"))
    return datetime(2026, 12, day, h, m, tzinfo=ET)


def test_due_at_run_time(tmp_path):
    d = make(tmp_path, "a")
    assert strategy.due([d], at(21, "09:45"), {}) == ["a"]
    assert strategy.due([d], at(21, "09:44"), {}) == []


def test_not_due_twice_same_slot(tmp_path):
    d = make(tmp_path, "a")
    last = {"a": at(21, "09:46").isoformat()}
    assert strategy.due([d], at(21, "09:50"), last) == []
    assert strategy.due([d], at(21, "15:30"), last) == ["a"]


def test_disabled_skipped(tmp_path):
    d = make(tmp_path, "a", 'enabled = false\nrun_at = ["09:45"]\n')
    assert strategy.due([d], at(21, "10:00"), {}) == []


def test_weekend_skipped(tmp_path):
    d = make(tmp_path, "a")
    assert strategy.due([d], at(19, "10:00"), {}) == []  # Saturday


def test_missed_slot_after_downtime_runs_once(tmp_path):
    d = make(tmp_path, "a", 'enabled = true\nrun_at = ["15:20", "15:30"]\n')
    now = at(21, "15:40")  # both slots missed, both inside the window
    assert strategy.due([d], now, {}) == ["a"]
    assert strategy.due([d], now, {"a": now.isoformat()}) == []


def test_slot_over_30_minutes_late_is_skipped(tmp_path):
    d = make(tmp_path, "a")
    assert strategy.due([d], at(21, "16:01"), {}) == []


def test_naive_last_run_treated_as_missing(tmp_path):
    d = make(tmp_path, "a")
    assert strategy.due([d], at(21, "09:45"), {"a": "2026-12-20T09:45:00"}) == ["a"]


def test_runner_exception_returns_1_and_next_strategy_still_runs(monkeypatch, tmp_path):
    import r2core.gateway as gw
    async def boom(text):
        raise RuntimeError("bad")
        yield
    monkeypatch.setattr(gw, "runner_call", boom)
    assert strategy.send_to_runner("x") == 1
    make(tmp_path, "a")
    make(tmp_path, "b")
    sent = []
    code = strategy.tick(tmp_path, at(21, "09:45"), "R", lambda t: sent.append(t) or 1)
    assert len(sent) == 2 and code == 1


def test_utc_now_is_converted_to_et(tmp_path):
    d = make(tmp_path, "a")
    assert strategy.due([d], at(21, "09:45").astimezone(ZoneInfo("UTC")), {}) == ["a"]


def test_run_prompt_includes_rules():
    p = strategy.run_prompt("smoke", "never sell at a loss")
    assert p.startswith("Run strategy smoke. Read strategies/smoke/strategy.md")
    assert "Follow these owner rules: never sell at a loss." in p


def test_tick_sends_one_turn_per_due_strategy(tmp_path):
    make(tmp_path, "a")
    make(tmp_path, "b")
    make(tmp_path, "off", "enabled = false\n")
    sent = []
    strategy.tick(tmp_path, at(21, "09:45"), "R", sent.append)
    assert sorted(sent) == [
        f"[strategy:{n}] {strategy.run_prompt(n, 'R')}" for n in ("a", "b")]
    strategy.tick(tmp_path, at(21, "09:50"), "R", sent.append)
    assert len(sent) == 2  # same slot: not again
    assert set(json.loads((tmp_path / ".last_runs.json").read_text())) == {"a", "b"}
    assert not list(tmp_path.glob("*.tmp"))


def test_failed_turn_still_counts_as_run(tmp_path):
    make(tmp_path, "a")
    def boom(_):
        raise OSError
    try:
        strategy.tick(tmp_path, at(21, "09:45"), "R", boom)
    except OSError:
        pass
    assert "a" in json.loads((tmp_path / ".last_runs.json").read_text())


def test_new_makes_template_disabled(tmp_path):
    strategy.new(tmp_path, "mine")
    d = tmp_path / "mine"
    assert "enabled = false" in (d / "strategy.toml").read_text()
    assert "## Thesis" in (d / "strategy.md").read_text()
    assert (d / "journal.md").read_text() == ""
    import pytest
    with pytest.raises(FileExistsError):
        strategy.new(tmp_path, "mine")


def test_bad_run_at_does_not_stop_others(tmp_path):
    bad = [make(tmp_path, "b1", "enabled = true\nrun_at = 945\n"),
           make(tmp_path, "b2", "enabled = true\nrun_at = [945]\n"),
           make(tmp_path, "b3", 'enabled = true\nrun_at = ["xx"]\n')]
    good = make(tmp_path, "good")
    assert strategy.due(bad + [good], at(21, "09:45"), {}) == ["good"]


def test_bad_last_run_value_is_ignored(tmp_path):
    d = make(tmp_path, "a")
    assert strategy.due([d], at(21, "09:45"), {"a": 5}) == ["a"]
    (tmp_path / ".last_runs.json").write_text("[1]")
    sent = []
    strategy.tick(tmp_path, at(21, "09:45"), "R", sent.append)
    assert len(sent) == 1


def test_enabled_must_be_true_boolean(tmp_path):
    d = make(tmp_path, "a", 'enabled = "false"\nrun_at = ["09:45"]\n')
    assert strategy.due([d], at(21, "09:45"), {}) == []


def test_stale_slot_not_fired(tmp_path):
    d = make(tmp_path, "a")
    assert strategy.due([d], at(21, "10:15"), {}) == ["a"]
    assert strategy.due([d], at(21, "10:16"), {}) == []
    assert strategy.due([d], at(21, "20:00"), {}) == []


def test_names_validated(tmp_path):
    import pytest
    for bad in ("../x", "a b", "a\nb", "A", "-a", ""):
        with pytest.raises(ValueError):
            strategy.new(tmp_path, bad)
    assert not (tmp_path.parent / "x").exists()
    (tmp_path / "Bad Name").mkdir()
    make(tmp_path, "ok")
    assert [d.name for d in strategy.folders(tmp_path)] == ["ok"]


def test_cli_run_rejects_traversal(tmp_path, monkeypatch):
    import pytest
    monkeypatch.setenv("R2_STRATEGIES", str(tmp_path / "s"))
    (tmp_path / "s").mkdir()
    rules = tmp_path / "rules.md"
    rules.write_text("R")
    monkeypatch.setenv("R2_TRADING_RULES", str(rules))
    monkeypatch.setattr(strategy, "send_to_runner", lambda t: pytest.fail("sent"))
    with pytest.raises(SystemExit):
        cli.main(["strategy", "run", "../.."])


def test_missing_or_empty_rules_send_nothing(tmp_path, monkeypatch):
    import pytest
    make(tmp_path, "a")
    monkeypatch.setenv("R2_STRATEGIES", str(tmp_path))
    monkeypatch.setattr(strategy, "send_to_runner", lambda t: pytest.fail("sent"))
    for rules in (tmp_path / "nope.md", tmp_path / "empty.md"):
        (tmp_path / "empty.md").write_text("  \n")
        monkeypatch.setenv("R2_TRADING_RULES", str(rules))
        for cmd in (["run", "a"], ["tick"]):
            with pytest.raises(SystemExit) as e:
                cli.main(["strategy", *cmd])
            assert e.value.code not in (0, None)


def test_run_records_last_run_so_tick_skips(tmp_path, monkeypatch):
    import pytest
    make(tmp_path, "a")
    rules = tmp_path / "rules.md"
    rules.write_text("R")
    monkeypatch.setenv("R2_STRATEGIES", str(tmp_path))
    monkeypatch.setenv("R2_TRADING_RULES", str(rules))
    sent = []
    monkeypatch.setattr(strategy, "send_to_runner", lambda t: sent.append(t) or 0)
    with pytest.raises(SystemExit) as e:
        cli.main(["strategy", "run", "a"])
    assert e.value.code == 0 and len(sent) == 1
    assert "a" in json.loads((tmp_path / ".last_runs.json").read_text())


def test_send_to_runner_nonzero_without_done(monkeypatch):
    import r2core.gateway as gw
    def stream(events):
        async def rc(text):
            for e in events:
                yield e
        return rc
    monkeypatch.setattr(gw, "runner_call", stream([{"type": "text", "data": "hi"}]))
    assert strategy.send_to_runner("x") == 1
    monkeypatch.setattr(gw, "runner_call", stream([{"type": "text", "data": "hi"}, {"type": "done", "data": None}]))
    assert strategy.send_to_runner("x") == 0
    monkeypatch.setattr(gw, "runner_call", stream([{"type": "error", "data": "e"}, {"type": "done", "data": None}]))
    assert strategy.send_to_runner("x") == 1


def test_list_survives_bad_run_at(tmp_path, monkeypatch, capsys):
    make(tmp_path, "a", "enabled = true\nrun_at = 945\n")
    monkeypatch.setenv("R2_STRATEGIES", str(tmp_path))
    cli.main(["strategy", "list"])
    assert "a\ton\tbad run_at" in capsys.readouterr().out


def test_cli_strategy_list(tmp_path, monkeypatch, capsys):
    make(tmp_path, "a")
    make(tmp_path, "b", "enabled = false\n")
    monkeypatch.setenv("R2_STRATEGIES", str(tmp_path))
    cli.main(["strategy", "list"])
    out = capsys.readouterr().out
    assert "a\ton" in out and "b\toff" in out
