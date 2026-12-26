"""Trading guard for the Robinhood MCP. decide() is pure: vaultd hands it the config, the ledger and the freeze flag.

Ledger rows (vault dir, written only by vaultd): {"ts": epoch, "kind": "review"|"allow"|"place", "tool", "input", "result", "auto"}.
"""
import json
import re
from datetime import datetime, time, timedelta
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo

ET = ZoneInfo("America/New_York")
CONFIG = "/etc/r2/guardrails/trading.toml"
FREEZE = "/var/lib/r2/flags/trading.freeze"  # on disk: a stop survives a reboot
PREFIX = "mcp__robinhood-trading__"
REVIEW_FOR = {"place_equity_order": "review_equity_order", "place_option_order": "review_option_order",
              "place_advanced_order": "review_advanced_order", "place_crypto_order": "preview_crypto_order"}
REVIEWS = set(REVIEW_FOR.values())
GUARDED = re.compile(r"place_(equity|option|crypto|advanced)_order|cancel_\w+|exercise_option")


def short(tool: str) -> str:
    return tool[len(PREFIX):] if tool.startswith(PREFIX) else ""


def guarded(tool: str) -> bool:
    return bool(GUARDED.fullmatch(short(tool)))


def recorded(tool: str) -> bool:
    return short(tool) in REVIEW_FOR or short(tool) in REVIEWS


def same(a: dict, b: dict) -> bool:
    """Same order. ref_id is only on the place call."""
    return {k: v for k, v in a.items() if k != "ref_id"} == {k: v for k, v in b.items() if k != "ref_id"}


def _dec(x) -> Decimal | None:
    try:
        d = Decimal(str(x))
        return d if x is not None and d.is_finite() and 0 < d and d.adjusted() < 15 else None  # no order is 10^15 of anything
    except (ArithmeticError, ValueError):  # InvalidOperation, Overflow
        return None


def _sym(x) -> str:
    return str(x).upper().removesuffix("-USD")


def _quote(result) -> Decimal | None:
    """Price from a review result: first present of ask_price, last_trade_price, price, at top level or under quote."""
    # ponytail: the key list is a guess; confirm it against a live review_equity_order result.
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except ValueError:
            return None
    if isinstance(result, list):  # MCP content blocks
        for b in result:
            q = _quote(b.get("text") if isinstance(b, dict) else b)
            if q is not None:
                return q
        return None
    if not isinstance(result, dict):
        return None
    for d in (result, result.get("quote")):
        for k in ("ask_price", "last_trade_price", "price"):
            if isinstance(d, dict) and k in d:
                return _dec(d[k])
    for k in ("structuredContent", "content"):
        if k in result:
            return _quote(result[k])
    return None


def _reviews(inp: dict, ledger: list[dict]) -> list[dict]:
    return [r for r in ledger if r.get("kind") == "review" and isinstance(r.get("input"), dict) and same(r["input"], inp)]


def _last_quote(inp: dict, ledger: list[dict]) -> Decimal | None:
    reviews = _reviews(inp, ledger)
    return _quote(reviews[-1].get("result")) if reviews else None


def notional(inp: dict, ledger: list[dict]) -> Decimal | None:
    q, lp = _dec(inp.get("quantity")), _dec(inp.get("limit_price"))
    if q and lp and inp.get("side") == "sell":
        # a limit is a floor for a sell: a low one fills at market, so size it at the higher of limit and quote
        price = _last_quote(inp, ledger)
        return q * max(lp, price) if price else None
    if q and lp:
        return q * lp
    if "dollar_amount" in inp:
        return _dec(inp["dollar_amount"])
    if q and inp.get("type") == "market":
        price = _last_quote(inp, ledger)
        return q * price if price else None
    return None


def _regular_hours(now: datetime) -> bool:
    # ponytail: market holidays aren't checked; Robinhood rejects or queues those orders and the review shows it.
    t = now.astimezone(ET)
    return t.weekday() < 5 and time(9, 30) <= t.time() < time(16)


def _day(r: dict):
    return datetime.fromtimestamp(r["ts"], ET).date()


def _day_trades(ledger: list[dict], today) -> tuple[int, dict]:
    """Day trades (a buy and a sell of one symbol on one ET day) over the last 5 weekdays, and today's sides per symbol."""
    # ponytail: weekdays, not exchange business days (holidays ignored).
    days, d = set(), today
    while len(days) < 5:
        if d.weekday() < 5:
            days.add(d)
        d -= timedelta(days=1)
    sides = {}
    for r in ledger:
        if r.get("kind") == "place" and isinstance(r.get("input"), dict):
            sides.setdefault((_day(r), _sym(r["input"].get("symbol"))), set()).add(str(r["input"].get("side")))
    trades = sum(1 for (day, _), s in sides.items() if day in days and {"buy", "sell"} <= s)
    return trades, {sym: s for (day, sym), s in sides.items() if day == today}


def decide(tool: str, inp: dict, now: datetime, ledger: list[dict], cfg: dict, frozen: bool) -> tuple[str, str]:
    name, sym = short(tool), _sym(inp.get("symbol"))
    if frozen:
        return "deny", "trading is stopped"
    if "symbol" in inp and sym in map(_sym, cfg["deny_symbols"]):
        return "deny", f"{sym} is on the deny list"
    if name not in REVIEW_FOR:  # cancels and exercises
        return "ask", "needs the owner"
    if not any(r.get("tool") == PREFIX + REVIEW_FOR[name] and 0 <= now.timestamp() - r["ts"] <= cfg["review_max_age_s"]
               for r in _reviews(inp, ledger)):
        return "deny", "review first"
    kind = name.split("_")[1]
    if kind not in cfg["auto_kinds"]:
        return "ask", f"{kind} orders need the owner"
    if inp.get("type") not in cfg["auto_order_types"]:
        return "ask", f"{inp.get('type')} orders need the owner"
    hours = inp.get("market_hours", "regular_hours")  # the server's default
    if hours not in cfg["auto_hours"] or (hours == "regular_hours" and not _regular_hours(now)):
        return "ask", "outside regular hours"
    if cfg["allow_symbols"] and sym not in map(_sym, cfg["allow_symbols"]):
        return "ask", f"{sym} is not on the allow list"
    n = notional(inp, ledger)
    if n is None:
        return "ask", "can't work out the order size"
    if n > Decimal(str(cfg["auto_limit_usd"])):
        return "ask", f"over ${cfg['auto_limit_usd']} per order"
    today, cap = now.astimezone(ET).date(), Decimal(str(cfg["daily_auto_limit_usd"]))
    # Counted from vaultd's allow rows, written in the same step as the check, so orders still going out count too.
    # An allow that is never placed still counts: the safe direction.
    spent = sum((notional(r["input"], ledger) or cap for r in ledger
                 if r.get("kind") == "allow" and _day(r) == today), Decimal(0))  # unknown size counts as the whole cap
    if spent + n > cap:
        return "ask", f"over ${cfg['daily_auto_limit_usd']} auto today"
    trades, sides = _day_trades(ledger, today)
    if {"buy": "sell", "sell": "buy"}.get(inp.get("side"), "") in sides.get(sym, set()) and trades >= cfg["max_day_trades_5d"]:
        return "ask", "day trade cap"
    return "allow", "within limits"


def _usd(n: Decimal) -> str:
    return f"${n:,.0f}" if n == n.to_integral_value() else f"${n:,.2f}"


def describe(tool: str, inp: dict, done: bool = False) -> str:
    """Owner-facing text: "Riolu wants to buy 6 VOO at $100.00 ($600)", or "Riolu bought ..." once placed."""
    side, sym, q, lp = inp.get("side"), inp.get("symbol"), _dec(inp.get("quantity")), _dec(inp.get("limit_price"))
    verb = {"buy": "bought", "sell": "sold"}.get(side, f"placed {side}") if done else f"wants to {side}"
    if short(tool) == "place_equity_order" and inp.get("type") in ("limit", "market"):
        if inp.get("type") == "limit" and q and lp:
            return f"Riolu {verb} {inp['quantity']} {sym} at ${lp:.2f} ({_usd(q * lp)})"
        if inp.get("type") == "market" and _dec(inp.get("dollar_amount")):
            return f"Riolu {verb} {_usd(_dec(inp['dollar_amount']))} of {sym}"
        if inp.get("type") == "market" and q:
            return f"Riolu {verb} {inp['quantity']} {sym} at market"
    return f"Riolu wants to {short(tool) or tool}: {json.dumps(inp, ensure_ascii=False)}"
