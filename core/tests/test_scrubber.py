import pytest
from pyrage import x25519

from r2core.scrubber import contains_secret, handle_command, restore, scrub
from r2core.vault import Vault

KEY = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


@pytest.fixture
def v(tmp_path):
    idfile = tmp_path / "identity.txt"
    idfile.write_text(str(x25519.Identity.generate()))
    d = tmp_path / "vault"
    d.mkdir()
    return Vault(d, idfile)


def test_pattern_hit_autostored(v):
    assert scrub(f"push with {KEY}", v, "chat") == ("push with ⟦API_KEY_1⟧", ["API_KEY_1"])
    assert v.get("API_KEY_1") == KEY


def test_stored_value_replaced_anywhere(v):
    v.add("password", "correct horse", "chat")
    assert scrub("login correct horse ok", v, "chat")[0] == "login ⟦PASSWORD_1⟧ ok"


def test_card_formats_match(v):
    v.add("card", "4111111111111111", "chat")
    for s in ("4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111"):
        assert scrub(f"pay {s} now", v, "chat")[0] == "pay ⟦CARD_1⟧ now"


def test_short_secret_needs_context(v):
    v.add("cvv", "123", "chat")
    assert scrub("cvv: 123", v, "chat")[0] == "cvv: ⟦CVV_1⟧"
    assert scrub("room 123", v, "chat") == ("room 123", [])
    assert scrub("CVV is 123", v, "chat")[0] == "CVV is ⟦CVV_1⟧"
    assert scrub("cvv " + "x" * 25 + " 123", v, "chat")[0].endswith(" 123")


def test_allowlisted_value_ignored(v):
    v.allow(KEY)
    assert scrub(f"k {KEY}", v, "chat") == (f"k {KEY}", [])
    assert contains_secret(f"k {KEY}", v) == []


def test_autostore_false_does_not_store(v):
    scrub(f"k {KEY}", v, "chat", autostore=False)
    assert v.names() == []


def test_restore(v):
    v.add("api_key", "real-value-1", "chat")
    assert restore("export T=⟦API_KEY_1⟧", v) == "export T=real-value-1"


def test_restore_unknown_placeholder_untouched(v):
    assert restore("⟦NOT_STORED⟧", v) == "⟦NOT_STORED⟧"


def test_iban_stored_as_bank_account(v):
    assert scrub("to GB82 WEST 1234 5698 7654 32 please", v, "chat")[1] == ["BANK_ACCOUNT_1"]


def test_commands(v):
    assert handle_command("/vault GITHUB_TOKEN abc123xyz789", v) == "Stored as ⟦GITHUB_TOKEN⟧."
    assert v.get("GITHUB_TOKEN") == "abc123xyz789"
    v.add("card", "4111111111111111", "chat")
    assert handle_command("/notsecret CARD_1", v) == "Removed CARD_1; it won't be flagged again."
    assert v.names() == [("GITHUB_TOKEN", "secret")]
    assert v.allowed("4111111111111111")
    assert handle_command("hello", v) is None


def test_command_errors_leak_nothing(v):
    assert "abc" not in handle_command("/vault bad-name abc123xyz789", v)
    assert handle_command("/notsecret NOPE", v) == "No stored secret named NOPE."
    assert handle_command("/vault ONLY_NAME", v).startswith("Usage")


def test_contains_secret_no_store(v):
    v.add("password", "correct horse", "chat")
    assert contains_secret(f"correct horse and {KEY}", v) == ["PASSWORD_1", "api_key"]
    assert v.names() == [("PASSWORD_1", "password")]


def test_overlapping_findings_merge_to_one_placeholder(v, monkeypatch):
    from r2core import scrubber
    from r2core.patterns import Finding
    text = "x abcdefghij_KLMNOP y"
    a, b = text[2:12], text[8:19]
    monkeypatch.setattr(scrubber, "detect", lambda t: [Finding(2, 12, "secret", a), Finding(8, 19, "secret", b)])
    out, names = scrub(text, v, "chat")
    assert out == "x ⟦SECRET_1⟧ y" and names == ["SECRET_1"]
    assert v.get("SECRET_1") == text[2:19]


def test_stored_digits_need_boundaries(v):
    v.add("password", "123456", "chat")
    assert scrub("id 99123456789", v, "chat") == ("id 99123456789", [])
    assert scrub("id 123456.", v, "chat")[0] == "id ⟦PASSWORD_1⟧."


@pytest.mark.parametrize("sub", [KEY[:12], KEY[10:], KEY[10:30]], ids=["prefix", "suffix", "middle"])
def test_finding_partly_overlapping_stored_span_is_fully_scrubbed(v, sub):
    v.add("password", sub, "chat")
    text = f"use {KEY} now"
    out, names = scrub(text, v, "chat")
    assert out.count("⟦") == 1 and len(names) == 1
    assert KEY[:6] not in out and KEY[-6:] not in out and sub[:6] not in out
    assert restore(out, v) == text
    v2 = contains_secret(text, v)
    assert "api_key" in v2 or any(n.startswith("API_KEY") for n in v2)


@pytest.mark.parametrize("sub", [KEY[:12], KEY[10:], KEY[10:30]], ids=["prefix", "suffix", "middle"])
def test_contains_secret_reports_kind_for_partial_overlap(v, sub):
    v.add("password", sub, "chat")
    assert "api_key" in contains_secret(f"use {KEY} now", v)
