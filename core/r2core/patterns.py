"""Deterministic secret detectors: regexes plus checksums and context rules.

detect(text) returns Findings sorted by start and never overlapping.
Where two overlap, the longer one wins (ties go to the earlier rule).
"""
import math
import re
from collections import Counter
from typing import NamedTuple


class Finding(NamedTuple):
    start: int
    end: int
    kind: str
    value: str


def luhn_ok(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    moved = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def aba_ok(s: str) -> bool:
    if not re.fullmatch(r"\d{9}", s) or s == "0" * 9:
        return False
    d = [int(c) for c in s]
    return (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + d[2] + d[5] + d[8]) % 10 == 0


def _entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


_HEX_HASH = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}", re.I)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def _high_entropy(v: str) -> bool:
    return (len(v) >= 12 and _entropy(v) >= 3.5
            and not _HEX_HASH.fullmatch(v) and not _UUID.fullmatch(v))


def _always(_v: str) -> bool:
    return True


def _digits_luhn(v: str) -> bool:
    d = re.sub(r"[ -]", "", v)
    return 13 <= len(d) <= 19 and luhn_ok(d)


# (kind, regex, value group, validator). Order breaks ties between equal spans.
_RULES = [
    # provider tokens (subset of gitleaks)
    ("api_key", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}"), 0, _always),
    ("api_key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}"), 0, _always),
    ("api_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0, _always),
    ("api_key", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), 0, _always),
    ("api_key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"), 0, _always),
    ("api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}"), 0, _always),
    ("api_key", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"), 0, _always),
    ("api_key", re.compile(r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,}"), 0, _always),
    ("private_key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), 0, _always),
    # 13-19 digits, plain or grouped 4-4-4-n / Amex 4-6-5, then Luhn
    ("card", re.compile(
        r"(?<!\d)(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{1,7}|\d{4}([ -])\d{6}\2\d{5})(?!\d)"),
        0, _digits_luhn),
    ("ssn", re.compile(r"(?<!\d)(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)"), 0, _always),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"), 0, iban_ok),
    # context-gated: the value must follow a context word
    ("routing", re.compile(r"\b(?:routing|aba)\b[^\d\n]{0,20}(?<!\d)(\d{9})(?!\d)", re.I), 1, aba_ok),
    ("passport", re.compile(
        r"\bpassport(?:\s+(?:number|no\.?|#))?[\s:#]*((?-i:(?=[A-Z0-9]*\d)[A-Z0-9]{6,9}))", re.I), 1, _always),
    ("license", re.compile(
        r"\blicen[sc]e(?:\s+(?:number|no\.?|#))?[\s:#]*((?-i:(?=[A-Z0-9-]*\d)[A-Z0-9-]{6,15}))", re.I), 1, _always),
    ("cvv", re.compile(r"\b(?:cvv2?|cvc2?)\b[^\d\n]{0,20}(\d{3,4})(?!\d)", re.I), 1, _always),
    # OTP and PIN share a kind: both are short codes
    ("otp", re.compile(r"\b(?:otp|code|pin|verification|passcode)\b[^\d\n]{0,20}(?<!\d)(\d{4,8})(?!\d)", re.I), 1, _always),
    # high entropy only after a context word, or after = / : in a config-like line
    ("secret", re.compile(
        # the key may be quoted, as in JSON: "access_token": "..."
        r"\b\w*(?:key|token|password|passwd|secret|pwd)\w*\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{12,})", re.I), 1, _high_entropy),
    ("secret", re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{12,})"), 1, _high_entropy),
    ("secret", re.compile(
        # whitespace form: value must hold a digit; keep the whole non-space run minus one final . , ;
        r"\b(?:key|token|password|secret)\s+(?:is\s+)?[\"']?((?=[^\s\"']*\d)[^\s\"']{12,}?)[.,;]?(?![^\s\"'])", re.I), 1, _high_entropy),
    # not URLs without userinfo, <placeholders>, and multi-pair header values ("a=1; b=2");
    # with no context word the value must hold a digit, so identifier lists ("select:mcp__x,mcp__y") pass
    ("secret", re.compile(
        r"^[ \t]*[\w.-]+[ \t]*[:=][ \t]*[\"']?(?!//(?![^\s/]*:[^\s/@]*@)|[A-Za-z][A-Za-z0-9+.-]*://(?![^\s/]*:[^\s/@]*@)|<[^<>\s]*>|[\w.-]+=[^\s\"']*;)(?=[^\s\"']*\d)([^\s\"']{20,})", re.M),
     1, _high_entropy),
]


def detect(text: str) -> list[Finding]:
    found = []
    for kind, rx, grp, ok in _RULES:
        for m in rx.finditer(text):
            v = m.group(grp)
            if ok(v):
                found.append(Finding(m.start(grp), m.end(grp), kind, v))
    kept: list[Finding] = []
    for f in sorted(found, key=lambda f: f.start - f.end):  # longest first, stable
        if all(f.end <= k.start or f.start >= k.end for k in kept):
            kept.append(f)
    return sorted(kept)
