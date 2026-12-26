"""r2 chat | r2 vault add/list/rename/rm | r2 trading stop/resume | r2-secret run. Never prints a vault value."""
import argparse
import getpass
import json
import os
import sys
import urllib.request

from pathlib import Path

from . import trading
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
        except PermissionError:  # created by another user in the sticky /run/r2
            sys.exit(f"Can't remove {flag}: root must remove {flag} (sudo rm {flag}). Trading stays stopped.")
        print("Trading resumed.")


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
    a = p.parse_args(argv)
    if a.top == "chat":
        chat()
    elif a.top == "trading":
        trading_cmd(a.cmd)
    else:
        vault(a)


def secret_main() -> None:
    if sys.argv[1:2] != ["run"]:
        sys.exit("usage: r2-secret run --env NAME [--env NAME] -- argv...")
    secret_run(sys.argv[2:])
