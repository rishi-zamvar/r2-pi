import tomllib
from datetime import datetime, timedelta
from decimal import Decimal
from zoneinfo import ZoneInfo

from conftest import DEPLOY
from r2core import trading
from r2core.trading import decide, notional

ET = ZoneInfo("America/New_York")
NOW = datetime(2026, 12, 23, 11, 0, tzinfo=ET)  # a Wednesday
CFG = tomllib.loads((DEPLOY / "trading.toml").read_text())
P = "mcp__robinhood-trading__"
QUOTED = {"quote": {"last_trade_price": "100"}}


def order(qty="2", price="100", **kw):
    return {"symbol": "VOO", "side": "buy", "type": "limit", "quantity": qty, "limit_price": price, **kw}


def row(kind, tool, inp, age=10, when=NOW, **kw):
    return {"ts": (when - timedelta(seconds=age)).timestamp(), "kind": kind, "tool": P + tool, "input": inp, **kw}


def review(inp, age=10, tool="review_equity_order", result=None):
    return row("review", tool, inp, age, result=result or {})


def placed(inp, when=NOW, auto=True, tool="place_equity_order"):
    return row("place", tool, inp, 60, when, auto=auto, result={})


def check(inp, ledger=None, tool="place_equity_order", now=NOW, frozen=False, cfg=CFG):
    ledger = [review(inp)] if ledger is None else ledger
    return decide(P + tool, inp, now, ledger, cfg, frozen)[0]


def test_small_reviewed_limit_buy_allowed():
    assert check(order()) == "allow"


def test_over_limit_asks():
    assert check(order("6")) == "ask"


def allowed(inp, when=NOW):
    return row("allow", "place_equity_order", inp, 60, when)


def test_daily_cap_asks():
    done = [allowed(order("7")), allowed(order("7"))]  # $1,400 auto today, counted from vaultd's allow rows
    inp = order("2")
    assert check(inp, done + [review(inp)]) == "ask"
    yesterday = [allowed(order("7"), NOW - timedelta(days=1))] * 2
    assert check(inp, yesterday + [review(inp)]) == "allow"
    asked = [placed(order("7"), auto=False)] * 2  # owner-approved orders don't count
    assert check(inp, asked + [review(inp)]) == "allow"
    both = done + [placed(order("7"))] * 2  # an allow and its place row count once
    assert check(order("1"), both + [review(order("1"))]) == "allow"


def test_checks_in_flight_count_toward_cap():
    inp, ledger = order("4"), [review(order("4"))]
    out = []
    for _ in range(5):  # no place rows yet: the orders are still going out
        out.append(check(inp, ledger))
        if out[-1] == "allow":
            ledger.append(allowed(inp))
    assert out == ["allow", "allow", "allow", "ask", "ask"]  # $1,200 auto, then $1,600 would pass the cap


def test_malformed_rows_do_not_crash():
    bad = row("place", "place_equity_order", {"symbol": ["VOO"], "side": {"x": 1}}, 30 * 86400, auto=False)
    assert check(order("1"), [bad, review(order("1"))]) == "allow"


def test_huge_number_asks():
    inp = order("1e999999999")
    assert notional(inp, []) is None
    assert check(inp) == "ask"


def test_symbol_case_and_crypto_suffix():
    lower = order("1", symbol="voo")
    assert check(lower, cfg={**CFG, "deny_symbols": ["VOO"]}) == "deny"
    assert check(lower, cfg={**CFG, "allow_symbols": ["voo"]}) == "allow"
    btc = {"symbol": "btc-usd", "side": "buy", "type": "limit", "quantity": "1", "limit_price": "1"}
    assert check(btc, [review(btc, tool="preview_crypto_order")], tool="place_crypto_order", cfg={**CFG, "deny_symbols": ["BTC"]}) == "deny"


def test_no_review_denied():
    assert decide(P + "place_equity_order", order(), NOW, [], CFG, False) == ("deny", "review first")


def test_stale_review_denied():
    assert check(order(), [review(order(), age=301)]) == "deny"
    assert check(order(), [review(order(), age=299)]) == "allow"


def test_review_mismatch_denied():
    assert check(order("3"), [review(order("2"))]) == "deny"


def test_frozen_denies_everything():
    assert check(order("0.01"), frozen=True) == "deny"
    assert check({"order_id": "x"}, [], tool="cancel_equity_order", frozen=True) == "deny"


def test_market_order_asks():
    inp = {"symbol": "VOO", "side": "buy", "type": "market", "dollar_amount": "50"}
    assert check(inp) == "ask"
    assert check(order(type="stop_limit", stop_price="99")) == "ask"


def test_after_hours_asks():
    assert check(order(market_hours="extended_hours")) == "ask"
    late = NOW.replace(hour=16, minute=30)
    assert check(order(), [row("review", "review_equity_order", order(), 10, late)], now=late) == "ask"
    sat = NOW + timedelta(days=3)
    assert check(order(), [row("review", "review_equity_order", order(), 10, sat)], now=sat) == "ask"


def test_option_asks():
    inp = {"symbol": "VOO", "side": "buy", "type": "limit", "quantity": "1", "limit_price": "1"}
    assert check(inp, [review(inp, tool="review_option_order")], tool="place_option_order") == "ask"


def test_crypto_asks():
    inp = {"symbol": "BTC", "side": "buy", "type": "limit", "quantity": "0.001", "limit_price": "100"}
    assert check(inp, [review(inp, tool="preview_crypto_order")], tool="place_crypto_order") == "ask"


def test_cancel_asks():
    assert check({"order_id": "x"}, [], tool="cancel_equity_order") == "ask"
    assert check({"id": "x"}, [], tool="exercise_option") == "ask"


def test_deny_symbol_denied():
    assert check(order(), cfg={**CFG, "deny_symbols": ["VOO"]}) == "deny"


def test_allowlist_excludes_others_asks():
    assert check(order(), cfg={**CFG, "allow_symbols": ["SPY"]}) == "ask"
    assert check(order(), cfg={**CFG, "allow_symbols": ["VOO"]}) == "allow"


def test_day_trade_cap_asks():
    trips = []
    for d in (1, 2, 5):  # three round trips in the last 5 weekdays (d=5 is last Friday)
        when = NOW - timedelta(days=d)
        trips += [placed(order("1", symbol=f"S{d}"), when, False), placed(order("1", symbol=f"S{d}", side="sell"), when, False)]
    sell = order("1", side="sell")  # sells need a quote: QUOTED is at the limit
    assert check(sell, trips + [placed(order("1"), auto=False), review(sell, result=QUOTED)]) == "ask"
    assert check(sell, trips[2:] + [placed(order("1"), auto=False), review(sell, result=QUOTED)]) == "allow"  # only two trips
    assert check(sell, trips + [review(sell, result=QUOTED)]) == "allow"  # nothing bought today
    old = [dict(r, ts=r["ts"] - 2 * 86400) for r in trips[4:]]  # d=5 moved to d=7: outside 5 weekdays
    assert check(sell, trips[:4] + old + [placed(order("1"), auto=False), review(sell, result=QUOTED)]) == "allow"


def test_notional_market_uses_review_quote():
    inp = {"symbol": "VOO", "side": "buy", "type": "market", "quantity": "3"}
    assert notional(inp, [review(inp, result={"quote": {"ask_price": "101.50"}})]) == Decimal("304.50")
    assert notional(inp, [review(inp, result='{"last_trade_price": "100"}')]) == Decimal("300")
    assert notional(order(), []) == Decimal("200")
    assert notional({"type": "market", "dollar_amount": "75"}, []) == Decimal("75")


def test_limit_sell_sized_by_higher_of_limit_and_quote():
    """A low-limit sell fills at market, so the quote can be the real size."""
    low = order("2", "1", side="sell")
    assert notional(low, [review(low, result={"quote": {"last_trade_price": "500"}})]) == Decimal("1000")
    high = order("2", "600", side="sell")
    assert notional(high, [review(high, result={"price": "500"})]) == Decimal("1200")
    assert notional(low, [review(low)]) is None  # no quote known: ask
    assert check(low) == "ask"
    assert notional(order("2", "1"), []) == Decimal("2")  # buys still use the limit


def test_unknown_size_asks():
    inp = order(price="lots")
    assert notional(inp, [review(inp)]) is None
    assert check(inp) == "ask"
    mkt = {"symbol": "VOO", "side": "buy", "type": "market", "quantity": "3"}
    assert notional(mkt, [review(mkt)]) is None


def test_describe():
    assert trading.describe(P + "place_equity_order", order("6")) == "Riolu wants to buy 6 VOO at $100.00 ($600)"
    assert trading.describe(P + "place_equity_order", {"symbol": "VOO", "side": "sell", "type": "market", "dollar_amount": "50"}) \
        == "Riolu wants to sell $50 of VOO"


def test_freeze_flag_survives_reboot():
    assert not trading.FREEZE.startswith("/run/")  # /run is tmpfs: a stop must not vanish on reboot
