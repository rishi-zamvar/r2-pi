"""Strategy slot: each folder under /srv/r2/work/strategies is plain-words rules; a timer runs the due ones through the runner."""
import asyncio
import json
import os
import sys
import tomllib
from datetime import datetime, time
from pathlib import Path
from zoneinfo import ZoneInfo

ET = ZoneInfo("America/New_York")
ROOT = "/srv/r2/work/strategies"
RULES = "/etc/r2/guardrails/trading-rules.md"

TEMPLATE_MD = """# {name}

## Thesis
Why this should make money.

## Universe
Which symbols it may trade.

## Entry
When to buy.

## Exit
When to sell.

## Sizing
How much per trade.

## On a loss
What to do after a loss.
"""
TEMPLATE_TOML = 'enabled = false  # set true to start\nrun_at = ["09:45", "15:30"]  # ET, weekdays\nbudget_usd = 1000  # sizing target for Claude; the guard enforces the real limits\n'


def load(d: Path) -> dict:
    try:
        return tomllib.loads((d / "strategy.toml").read_text())
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def due(strategies: list[Path], now: datetime, last_runs: dict[str, str]) -> list[str]:
    """Enabled strategies whose latest run_at slot today (ET) came after their last run."""
    now = now.astimezone(ET) if now.tzinfo else now.replace(tzinfo=ET)
    if now.weekday() >= 5:  # ponytail: no holiday calendar; a holiday run just finds the market closed
        return []
    out = []
    for d in strategies:
        cfg = load(d)
        if not cfg.get("enabled"):
            continue
        try:
            slots = [datetime.combine(now.date(), time.fromisoformat(t), ET) for t in cfg.get("run_at", [])]
        except ValueError:
            continue
        slots = [s for s in slots if s <= now]
        if not slots:
            continue
        last = last_runs.get(d.name)
        if last is None or datetime.fromisoformat(last) < max(slots):
            out.append(d.name)
    return out


def run_prompt(name: str, rules: str) -> str:
    return (f"Run strategy {name}. Read strategies/{name}/strategy.md and journal.md. "
            "Check positions, quotes and open orders with the Robinhood tools. Decide whether to trade. "
            "Review every order before placing it. "
            f"Follow these owner rules: {rules}. "
            "Append to journal.md what you saw, what you did and why. If nothing to do, say so in one line.")


def turn_text(name: str, rules: str) -> str:
    return f"[strategy:{name}] {run_prompt(name, rules)}"


def new(root: Path, name: str) -> Path:
    d = root / name
    d.mkdir(parents=True)  # FileExistsError if taken
    (d / "strategy.md").write_text(TEMPLATE_MD.format(name=name))
    (d / "strategy.toml").write_text(TEMPLATE_TOML)
    (d / "journal.md").write_text("")
    return d


def folders(root: Path) -> list[Path]:
    return sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")) if root.is_dir() else []


def tick(root: Path, now: datetime, rules: str, send) -> None:
    """Run what is due, one at a time. The run is recorded first: a crash must not re-fire an order-placing turn."""
    store = root / ".last_runs.json"
    try:
        last = json.loads(store.read_text())
    except (OSError, ValueError):
        last = {}
    for name in due(folders(root), now, last):
        last[name] = now.isoformat()
        tmp = store.with_suffix(".tmp")
        tmp.write_text(json.dumps(last))
        os.replace(tmp, store)
        send(turn_text(name, rules))


def send_to_runner(text: str) -> None:
    """Send one turn over the gateway's runner client; print the answer (the journal has the detail)."""
    from .gateway import runner_call

    async def go():
        async for ev in runner_call(text):
            if ev["type"] == "text":
                print(ev["data"])
            elif ev["type"] == "error":
                print(f"runner error: {ev['data']}", file=sys.stderr)
    asyncio.run(go())


def read_rules() -> str:
    try:
        return Path(os.environ.get("R2_TRADING_RULES", RULES)).read_text().strip()
    except OSError:
        return ""
