"""r2 chat | r2 vault add/list/rename/rm | r2 trading stop/resume | r2 strategy new/list/run/tick | r2-secret run. Never prints a vault value."""
import argparse
import getpass
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone

from pathlib import Path

from . import strategy, trading
from .client import call


def chat() -> None:
    url = os.environ.get("R2_GATEWAY", "http://127.0.0.1:8787") + "/chat"
    while True:
        try:
            text = input("you> ")
        except EOFError:
            return
        req = urllib.request.Request(url, json.dumps({"text": text}).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as r:
            event = ""
            for raw in r:
                line = raw.decode().strip()
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:") and event in ("text", "error", "offline"):
                    data = json.loads(line[5:])
                    print(f"[offline] " if event == "offline" else data or "")
                elif line.startswith("data:") and event == "tool":
                    print(f"[tool] {json.loads(line[5:])}")


def vault(args) -> None:
    if args.cmd == "list":
        for name, kind in call("list")["entries"]:
            print(f"{name}\t{kind}")
    elif args.cmd == "add":
        if not sys.stdin.isatty():
            sys.exit("r2 vault add needs a terminal.")
        value = getpass.getpass(f"Value for {args.name} (hidden): ")
        print(call("command", text=f"/vault {args.name} {value}")["reply"])
    elif args.cmd == "rename":
        call("rename", old=args.old, new=args.new)
    elif args.cmd == "rm":
        call("remove", name=args.name)


def trading_cmd(cmd: str) -> None:
    """The freeze flag: while it exists the trading guard denies every order."""
    flag = Path(os.environ.get("R2_TRADING_FREEZE", trading.FREEZE))
    if cmd == "stop":
        flag.touch()
        print("Trading stopped.")
    else:
        try:
            flag.unlink(missing_ok=True)
        except PermissionError:  # created by another user in the sticky flags dir
            sys.exit(f"Can't remove {flag}: root must remove {flag} (sudo rm {flag}). Trading stays stopped.")
        print("Trading resumed.")


def strategy_cmd(a) -> None:
    root = Path(os.environ.get("R2_STRATEGIES", strategy.ROOT))
    if a.cmd == "new":
        try:
            print(f"Created {strategy.new(root, a.name)}. Write strategy.md, then set enabled = true in strategy.toml.")
        except ValueError as e:
            sys.exit(str(e))
        except FileExistsError:
            sys.exit(f"{a.name} already exists.")
    elif a.cmd == "list":
        for d in strategy.folders(root):
            cfg = strategy.load(d)
            run_at = cfg.get("run_at")
            times = " ".join(map(str, run_at)) if isinstance(run_at, list) else "bad run_at"
            print(f"{d.name}\t{'on' if cfg.get('enabled') is True else 'off'}\t{times}")
    else:  # run | tick
        rules = strategy.read_rules()
        if not rules:
            sys.exit("Owner rules are missing or unreadable (trading-rules.md); no turn sent.")
        now = datetime.now(timezone.utc)
        if a.cmd == "run":
            if not strategy.valid_name(a.name) or not (root / a.name).is_dir():
                sys.exit(f"No strategy {a.name}.")
            strategy.record(root, a.name, now)  # so the timer does not fire the same slot again
            sys.exit(strategy.send_to_runner(strategy.turn_text(a.name, rules)))
        sys.exit(strategy.tick(root, now, rules, strategy.send_to_runner))


def secret_run(argv: list[str]) -> None:
    p = argparse.ArgumentParser(prog="r2-secret run")
    p.add_argument("--env", action="append", default=[])
    p.add_argument("argv", nargs=argparse.REMAINDER)
    a = p.parse_args(argv)
    cmd = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    r = call("run", env=a.env, argv=cmd, cwd=os.getcwd())
    sys.stdout.write(r["output"])
    sys.exit(r["code"])


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="r2")
    sub = p.add_subparsers(dest="top", required=True)
    sub.add_parser("chat")
    v = sub.add_parser("vault").add_subparsers(dest="cmd", required=True)
    v.add_parser("list")
    v.add_parser("add").add_argument("name")
    r = v.add_parser("rename")
    r.add_argument("old")
    r.add_argument("new")
    v.add_parser("rm").add_argument("name")
    sub.add_parser("trading").add_argument("cmd", choices=["stop", "resume"])
    st = sub.add_parser("strategy").add_subparsers(dest="cmd", required=True)
    st.add_parser("new").add_argument("name")
    st.add_parser("list")
    st.add_parser("run").add_argument("name")
    st.add_parser("tick")
    a = p.parse_args(argv)
    if a.top == "chat":
        chat()
    elif a.top == "trading":
        trading_cmd(a.cmd)
    elif a.top == "strategy":
        strategy_cmd(a)
    else:
        vault(a)


def secret_main() -> None:
    if sys.argv[1:2] != ["run"]:
        sys.exit("usage: r2-secret run --env NAME [--env NAME] -- argv...")
    secret_run(sys.argv[2:])
