"""Ask the owner yes/no on their phone, and send plain alerts, through ntfy."""
import json
import os
import time
import urllib.request
import uuid

POLL_SECONDS = 2


def _base() -> tuple[str, str]:
    return os.environ.get("R2_NTFY_URL", "https://ntfy.sh").rstrip("/"), os.environ["R2_NTFY_TOPIC"]


def _post(url: str, body: str, headers: dict) -> None:
    req = urllib.request.Request(url, body.encode(), headers, method="POST")
    urllib.request.urlopen(req, timeout=10).close()


def notify(title: str, body: str) -> None:
    base, topic = _base()
    _post(f"{base}/{topic}", body, {"Title": title})


def ask(action: str, timeout: float = 600) -> bool:
    """True only if the owner taps Approve. No answer in `timeout` seconds is a deny."""
    base, topic = _base()
    reply = f"{base}/{topic}-reply"
    id = uuid.uuid4().hex[:8]
    buttons = "; ".join(
        f"http, {label}, {reply}, method=POST, body={verb} {id}" for label, verb in (("Approve", "approve"), ("Deny", "deny"))
    )
    t0 = int(time.time())
    _post(f"{base}/{topic}", action, {"Title": "R2 needs your OK", "Actions": buttons})
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        time.sleep(POLL_SECONDS)
        try:
            with urllib.request.urlopen(f"{reply}/json?poll=1&since={t0}", timeout=10) as r:
                lines = r.read().decode().splitlines()
        except OSError:  # a network blip: poll again until the deadline
            continue
        for line in lines:
            msg = json.loads(line).get("message", "") if line.strip() else ""
            if msg == f"approve {id}":
                return True
            if msg == f"deny {id}":
                return False
    return False
