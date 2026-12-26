"""Strategy slot: each folder under /srv/r2/work/strategies is plain-words rules; a timer runs the due ones through the runner."""
import asyncio
import json
import os
import re
import sys
import tomllib
from datetime import datetime, time, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

ET = ZoneInfo("America/New_York")
ROOT = "/srv/r2/work/strategies"
STALE_MIN = 30  # a slot older than this is not fired, so enabling at 15:00 skips 09:45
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


def valid_name(name: str) -> bool:
    return re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name) is not None


def latest_slot(cfg: dict, now: datetime) -> datetime | None:
    """Newest run_at slot today that is at most STALE_MIN old. Raises on a malformed run_at."""
    run_at = cfg["run_at"]
    if not isinstance(run_at, list):
        raise TypeError("run_at must be a list")
    slots = [datetime.combine(now.date(), time.fromisoformat(t), ET) for t in run_at]
    slots = [s for s in slots if s <= now and now - s <= timedelta(minutes=STALE_MIN)]
    return max(slots, default=None)


def to_et(now: datetime) -> datetime:
    return now.astimezone(ET) if now.tzinfo else now.replace(tzinfo=ET)


def due(strategies: list[Path], now: datetime, last_runs: dict[str, str]) -> list[str]:
    """Enabled strategies whose latest recent run_at slot today (ET) came after their last run."""
    now = to_et(now)
    if now.weekday() >= 5:  # ponytail: no holiday calendar; a holiday run just finds the market closed
        return []
    out = []
    for d in strategies:
        try:
            cfg = load(d)
            if cfg.get("enabled") is not True:
                continue
            slot = latest_slot(cfg, now)
            if slot is None:
                continue
            try:
                last = datetime.fromisoformat(last_runs[d.name])
                if last.tzinfo is None:
                    last = None
            except (KeyError, TypeError, ValueError):
                last = None
            if last is None or last < slot:
                out.append(d.name)
        except (TypeError, ValueError, KeyError):  # one bad strategy must not stop the others
            print(f"strategy {d.name}: bad strategy.toml, skipped", file=sys.stderr)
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
    if not valid_name(name):
        raise ValueError("Name must be lowercase letters, digits, - or _, starting with a letter or digit.")
    d = root / name
    d.mkdir(parents=True)  # FileExistsError if taken
    (d / "strategy.md").write_text(TEMPLATE_MD.format(name=name))
    (d / "strategy.toml").write_text(TEMPLATE_TOML)
    (d / "journal.md").write_text("")
    return d


def folders(root: Path) -> list[Path]:
    return sorted(p for p in root.iterdir() if p.is_dir() and valid_name(p.name)) if root.is_dir() else []


def read_last(root: Path) -> dict:
    try:
        last = json.loads((root / ".last_runs.json").read_text())
    except (OSError, ValueError):
        return {}
    return last if isinstance(last, dict) else {}


def record(root: Path, name: str, now: datetime) -> None:
    last = read_last(root)
    last[name] = to_et(now).isoformat()
    store = root / ".last_runs.json"
    tmp = store.with_suffix(".tmp")
    tmp.write_text(json.dumps(last))
    os.replace(tmp, store)


def tick(root: Path, now: datetime, rules: str, send) -> int:
    """Run what is due, one at a time. The run is recorded first: a crash must not re-fire an order-placing turn.
    Returns non-zero if any turn failed."""
    code = 0
    for name in due(folders(root), now, read_last(root)):
        record(root, name, now)
        code |= send(turn_text(name, rules)) or 0
    return code


def send_to_runner(text: str) -> int:
    """Send one turn over the gateway's runner client; print the answer. Non-zero if it errored or never finished."""
    from .gateway import runner_call
    result = {"done": False, "error": False}

    async def go():
        try:
            async for ev in runner_call(text):
                if ev["type"] == "text":
                    print(ev["data"])
                elif ev["type"] == "error":
                    result["error"] = True
                    print(f"runner error: {ev['data']}", file=sys.stderr)
                elif ev["type"] == "done":
                    result["done"] = True
        except Exception as e:  # log the class only: messages may carry values
            print(f"runner failed: {e.__class__.__name__}", file=sys.stderr)
    asyncio.run(go())
    return 0 if result["done"] and not result["error"] else 1


def read_rules() -> str:
    """The owner's rules. Empty or unreadable means no turn is sent: Claude must not trade without them."""
    try:
        return Path(os.environ.get("R2_TRADING_RULES", RULES)).read_text().strip()
    except OSError:
        return ""
