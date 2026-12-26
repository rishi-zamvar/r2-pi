"""Replace secrets with ⟦NAME⟧ placeholders, put them back, and handle /vault and /notsecret.

No function here puts a secret value in a return value meant for logs or replies.
"""
import re

from .patterns import Finding, detect
from .vault import Vault

PLACEHOLDER = re.compile(r"⟦([A-Z0-9_]+)⟧")
_CONTEXT = r"(?:cvv|cvc|pin|code|otp|verification)"
NAME = re.compile(r"[A-Z][A-Z0-9_]*")
_VAULT_TYPE = {"iban": "bank_account"}  # detector kind -> vault type; others as-is


def _value_regex(value: str) -> str:
    if value.isdigit():  # card-style: allow a space or dash between digits
        return r"(?<!\d)" + "[ -]?".join(map(re.escape, value)) + r"(?!\d)"
    return re.escape(value)


def _stored_spans(text: str, items: dict[str, str]) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []

    def free(s: int, e: int) -> bool:
        return all(e <= a or s >= b for a, b, _ in spans)

    for name, value in sorted(items.items(), key=lambda kv: -len(kv[1])):
        if not value:
            continue
        if len(value) >= 6:
            rx = re.compile(_value_regex(value))
            grp = 0
        else:  # short: only within 20 chars after a context word
            rx = re.compile(rf"\b{_CONTEXT}\b[^\n]{{0,20}}?(?<!\w)({re.escape(value)})(?!\w)", re.I)
            grp = 1
        for m in rx.finditer(text):
            if free(m.start(grp), m.end(grp)):
                spans.append((m.start(grp), m.end(grp), name))
    return spans


def _scan(text: str, vault: Vault, autostore: bool, source: str = "", kinds=None):
    """Return (spans, labels): spans are (start, end, name) to replace; labels name every hit."""
    spans = _stored_spans(text, vault.items())
    merged: list[list] = []  # overlapping findings become one span, so no fragment is left behind
    for f in sorted(detect(text), key=lambda f: f.start):
        if kinds is not None and f.kind not in kinds:
            continue
        if merged and f.start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], f.end)
        else:
            merged.append([f.start, f.end, f.kind])
    extra: list[str] = []
    for s, e, kind in merged:
        hit = [sp for sp in spans if s < sp[1] and e > sp[0]]
        if any(a <= s and e <= b for a, b, _ in hit) or vault.allowed(text[s:e]):
            continue  # wholly inside a stored value (or allowlisted)
        if hit and autostore:  # partial overlap: one placeholder over the union, so no fragment stays
            s, e = min(s, *(a for a, _, _ in hit)), max(e, *(b for _, b, _ in hit))
            spans = [sp for sp in spans if sp not in hit]
        if autostore:
            name = vault.add(_VAULT_TYPE.get(kind, kind), text[s:e], source)
            spans.append((s, e, name))
            extra.append(name)
        else:
            extra.append(kind)
    labels = [n for _, _, n in sorted(spans) if n not in extra] + extra
    return spans, labels


def scrub(text: str, vault: Vault, source: str, autostore: bool = True) -> tuple[str, list[str]]:
    # ponytail: with autostore=False an unstored pattern hit is left in the text; callers use contains_secret to block
    spans, _ = _scan(text, vault, autostore, source)
    names: list[str] = []
    for s, e, name in sorted(spans, reverse=True):
        text = text[:s] + f"⟦{name}⟧" + text[e:]
    for _, _, name in sorted(spans):
        if name not in names:
            names.append(name)
    return text, names


def contains_secret(text: str, vault: Vault, kinds=None) -> list[str]:
    """kinds limits which detector kinds count; stored values always do."""
    return _scan(text, vault, autostore=False, kinds=kinds)[1]


def restore(text: str, vault: Vault) -> str:
    items = vault.items()
    return PLACEHOLDER.sub(lambda m: items.get(m.group(1), m.group(0)), text)


def handle_command(text: str, vault: Vault) -> str | None:
    parts = text.strip().split(None, 2)
    if not parts:
        return None
    if parts[0] == "/vault":
        if len(parts) < 3:
            return "Usage: /vault NAME VALUE"
        name, value = parts[1], parts[2]
        if not NAME.fullmatch(name):
            return "Name must be capitals, digits and underscores."
        if name in vault.items():
            return f"{name} already exists."
        return f"Stored as ⟦{vault.add('secret', value, 'chat', name=name)}⟧."
    if parts[0] == "/notsecret" and len(parts) == 2:
        name = parts[1].strip("⟦⟧")
        items = vault.items()
        if name not in items:
            return f"No stored secret named {name}."
        value = items[name]
        vault.remove(name)
        vault.allow(value)
        return f"Removed {name}; it won't be flagged again."
    return None
