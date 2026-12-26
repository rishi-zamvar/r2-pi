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
    d = make(tmp_path, "a")
    now = at(21, "16:00")  # both slots missed
    assert strategy.due([d], now, {}) == ["a"]
    assert strategy.due([d], now, {"a": now.isoformat()}) == []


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


def test_cli_strategy_list(tmp_path, monkeypatch, capsys):
    make(tmp_path, "a")
    make(tmp_path, "b", "enabled = false\n")
    monkeypatch.setenv("R2_STRATEGIES", str(tmp_path))
    cli.main(["strategy", "list"])
    out = capsys.readouterr().out
    assert "a\ton" in out and "b\toff" in out
