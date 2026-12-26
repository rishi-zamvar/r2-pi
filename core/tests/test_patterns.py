import pytest
from conftest import fake_card, fake_key
from r2core.patterns import aba_ok, detect, iban_ok, luhn_ok


@pytest.mark.parametrize("text,kind", [
    (lambda: f"my token is {fake_key('ghp_')}", "api_key"),
    (lambda: f"key={fake_key('sk-')}", "api_key"),
    (lambda: "AKIA" + "ABCDEFGHIJKLMNOP", "api_key"),
    (lambda: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", "private_key"),
    (lambda: f"card {fake_card()}", "card"),
    (lambda: "ssn 123-45-6789", "ssn"),
    (lambda: "GB82 WEST 1234 5698 7654 32", "iban"),
    (lambda: "routing 011000015", "routing"),
    (lambda: "passport number X12345678", "passport"),
    (lambda: "your verification code is 482913", "otp"),
    (lambda: "cvv 123", "cvv"),
    (lambda: "password: hT9#kq2LmZ!w8", "secret"),
])
def test_detects(text, kind):
    assert kind in {f.kind for f in detect(text())}


@pytest.mark.parametrize("text", [
    "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
    "id 3f2504e0-4f89-11d3-9a0c-0305e82c3301",
    "call me at 401-555-0199", "order #112-3456789-1234567",
    "it costs $1,234.56", "card ending 4242", "4111 1111 1111 1112",  # fails Luhn
    "the code is clean", "PIN the poster up",
    "token is refreshed-automatically",
    "token is refreshed-automatically.",
    "token is refreshed-automatically, then",
    "token is refreshed-automatically; ok",
    "token is refreshed-automatically!",
    "token is refreshed-automatically?",
    "token is refreshed-automatically:",
    "(token is refreshed-automatically)",
    "(token is refreshed-automatically!)",
    "*token is refreshed-automatically*",
    *[f"token is refreshed-automatically{c}" for c in "—…>~/!?:."],
])
def test_ignores_lookalikes(text):
    assert detect(text) == []


def test_luhn():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")


def test_iban():
    assert iban_ok("GB82WEST12345698765432") and not iban_ok("GB82WEST12345698765433")


def test_aba():
    assert aba_ok("011000015") and not aba_ok("011000016")


def test_findings_sorted_non_overlapping():
    text = f"{fake_key('ghp_')} and ssn 123-45-6789"
    fs = detect(text)
    assert [f.kind for f in fs] == ["api_key", "ssn"]
    assert all(a.end <= b.start for a, b in zip(fs, fs[1:]))
    assert all(text[f.start:f.end] == f.value for f in fs)


@pytest.mark.parametrize("sep", [" ", "-"])
def test_formatted_card(sep):
    c = fake_card()
    spaced = sep.join(c[i:i + 4] for i in range(0, 16, 4))
    assert [f.kind for f in detect(f"pay {spaced} now")] == ["card"]


@pytest.mark.parametrize("text", ["482913", "1234", "order 482913 shipped"])
def test_short_values_need_context_word(text):
    assert detect(text) == []


def test_short_value_too_far_from_context_word():
    assert detect("cvv is written on the back of the card: 123") == []
    assert detect("verification email was sent yesterday afternoon: 482913") == []


@pytest.mark.parametrize("value", [
    "9fceb02d0ae598e95dc970b74767f19372d61af8",
    "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
])
def test_hash_and_uuid_after_token_ignored(value):
    assert detect(f"token={value}") == []


def test_high_entropy_without_context_ignored():
    assert detect("see aB3xK9mQ2zL7vR4tY8wN1pC6 for details") == []


@pytest.mark.parametrize("text,value", [
    ("token is hT9#kq2LmZ!w8x", "hT9#kq2LmZ!w8x"),
    ("token is hT9#kq2LmZ!w8x.", "hT9#kq2LmZ!w8x"),
    ("token is hT9#kq2LmZ!w8x!", "hT9#kq2LmZ!w8x!"),
    ("token is hT9#kq2LmZ!w8x)", "hT9#kq2LmZ!w8x)"),
])
def test_secret_after_context_word_drops_only_sentence_ender(text, value):
    fs = detect(text)
    assert [(f.kind, f.value) for f in fs] == [("secret", value)]


@pytest.mark.parametrize("text", [
    "x-anthropic-billing-header: cc_version=2.1.358.79a; cc_entrypoint=sdk-cli;",
    "name: <short-kebab-case-slug>",
    "https://json-schema.org/draft/2020-12/schema",
    "$schema: https://json-schema.org/draft/2020-12/schema",
    # Claude Code's ToolSearch query: identifiers, no digit
    "select:mcp__robinhood-trading__get_trade_approval_setting,mcp__robinhood-trading__get_accounts",
])
def test_config_rule_skips_urls_and_placeholders(text):
    assert not [f for f in detect(text) if f.kind == "secret"]


def test_config_rule_still_flags_api_key_line():
    assert [f for f in detect("api_key: Xk9#mQ2$vL7pZ4wR8nT3") if f.kind == "secret"]


@pytest.mark.parametrize("text", [
    "DATABASE_URL: postgres://admin:Xk9mQ2vL7pZ4wR8nT3@db.host/x",
    "DATABASE_URL=postgres://admin:Xk9mQ2vL7pZ4wR8nT3@db.host/x",
    "COOKIE: sid=Xk9mQ2vL7pZ4wR8nT3hY",
    "Authorization: Bearer=Xk9mQ2vL7pZ4wR8nT3hY",
    "DSN: a=Xk9mQ2vL7pZ4wR8nT3hY",
])
def test_config_rule_still_catches_credentials(text):
    assert [f for f in detect(text) if f.kind == "secret"]


@pytest.mark.parametrize("text", [
    "webhook: https://hooks.slack.com/services/" + "T0ABCDEF1/B0ABCDEF2/" + "Xk9mQ2vL7pZ4" + "wR8nT3hYb5Cd",
    "https://discord.com/api/webhooks/123456789012345678/" + "Ab9_-" * 12,
    "https://canary.discordapp.com/api/webhooks/123456789012345678/" + "Ab9_-" * 12,
])
def test_webhooks_are_api_keys(text):
    assert [f for f in detect(text) if f.kind == "api_key"]


def _rand(n=32):
    import random
    import string
    return "".join(random.choices(string.ascii_letters + string.digits, k=n))


@pytest.mark.parametrize("make", [
    lambda v: '{"access_token": "%s"}' % v,
    lambda v: '{"password": "%s", "user": "me"}' % v,
    lambda v: '"api_key":"%s"' % v,
    lambda v: '{"mcpOAuth": {"accessToken": "%s"}}' % v,
    lambda v: "'client_secret': '%s'" % v,
    lambda v: "Authorization: Bearer " + v,
    lambda v: "curl -H 'Authorization: Bearer %s' https://x" % v,
])
def test_json_quoted_keys_and_bearer_headers(make):
    v = _rand()
    assert v in [f.value for f in detect(make(v)) if f.kind == "secret"]


@pytest.mark.parametrize("text", ["Bearer token required", "use a Bearer header", '"token": "abc123"'])
def test_bearer_and_quoted_keys_need_a_real_value(text):
    assert not [f for f in detect(text) if f.kind == "secret"]
