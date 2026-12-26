# Strategies

A strategy is a folder in `/srv/r2/work/strategies/<name>/`. Claude runs it at the times you set and trades only through the Robinhood tools.

## Plug one in

The folder belongs to the `claude` user, so run these as claude: `sudo -u claude r2 strategy ...`.

1. `sudo -u claude r2 strategy new <name>` makes the folder with three files.
2. Write `strategy.md` in plain words: thesis, universe, entry, exit, sizing, what to do on a loss.
3. Edit `strategy.toml`: `run_at` (ET times, weekdays only) and `budget_usd`, then set `enabled = true`.
4. `sudo -u claude r2 strategy run <name>` runs it now. `r2 strategy list` shows all.

`journal.md` is Claude's log. Each run it appends what it saw, did and why. Runs go straight to Claude, not through chat. Read them in `journal.md` and in Claude's own session log, where turns are prefixed `[strategy:<name>]`.

A timer fires every 5 minutes on weekdays; `r2 strategy tick` runs whatever slot has come due. A slot missed while the Pi was off runs once when it is back, if it is at most 30 minutes late; several missed slots of one day run once. A slot more than 30 minutes late is skipped, so a long outage skips that run. There is no holiday calendar: on a holiday the run finds the market closed. Strategies run one at a time.

## Enforced by code vs followed by Claude

Enforced by the trading guard (root-owned `/etc/r2/guardrails/trading.toml`): per-order and daily dollar limits, allowed order kinds and types, trading hours, symbol allow/deny lists, the day-trade cap, a fresh review before every order, and anything over a limit asking you first. `r2 trading stop` freezes all orders at once and stays in force across reboots; `r2 trading resume` lifts it.

Followed by Claude, not enforced: everything in `strategy.md`, `budget_usd`, and your plain-words rules in `trading-rules.md`. `budget_usd` is only Claude's sizing target, and Claude can edit `strategy.toml`, so it is not a limit. The guard's limits are the real ones. The Agentic account balance is the final cap.
