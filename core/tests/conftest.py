"""Test fixtures built at run time, so no literal secrets live in the repo."""
import random
import string
from pathlib import Path

_ALNUM = string.ascii_letters + string.digits


def fake_card() -> str:
    """16-digit Luhn-valid number starting with 4."""
    body = [4] + [random.randint(0, 9) for _ in range(14)]
    total = 0
    for i, d in enumerate(reversed(body)):  # check digit will sit at position 0
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return "".join(map(str, body)) + str((10 - total % 10) % 10)


def fake_key(prefix: str) -> str:
    return prefix + "".join(random.choices(_ALNUM, k=36))


# deploy/ sits beside core/ in the repo and inside /opt/r2 on the Pi (tests are in /opt/r2/tests there).
DEPLOY = next(p for p in (Path(__file__).parents[1] / "deploy", Path(__file__).parents[2] / "deploy") if p.is_dir())
