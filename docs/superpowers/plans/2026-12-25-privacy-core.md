# R2 Privacy Core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Claude Code runs on the Pi as R2's operator while real secrets are stored in a local vault, replaced by `⟦NAME⟧` placeholders everywhere Claude would see them, blocked at the network edge if they slip through, and put back only on the Pi at the moment of use.

**Architecture:** One Python package, `r2core`, with three processes under three Linux users. `vaultd` and the egress proxy run as `r2vault` and alone can read the vault. The gateway runs as `r2` and the Claude runner and its hooks run as `claude`; both talk to `vaultd` over a Unix socket. Guardrail code and Claude Code's managed settings are root-owned, and changing them goes through an owner-approved updater.

**Tech Stack:** Python 3.13 (trixie), pytest, pyrage (age encryption), aiohttp (proxy, gateway, socket server), claude-agent-sdk, Claude Code CLI, Ollama HTTP API, ntfy, nftables, systemd.

**Spec:** `docs/superpowers/specs/2026-12-25-privacy-core-design.md` (context: `2026-12-25-r2-overview.md`, `PRODUCT.md`).

## Global Constraints

- Test first: every change has a test written first and seen failing (owner rule). Minimal code. Plain docs.
- Placeholders are exactly `⟦NAME⟧` (U+27E6, U+27E7). Generated names are `TYPE_N` in capitals, numbered per type from 1: `CARD_1`, `API_KEY_2`.
- Secret types: `api_key`, `password`, `totp_seed`, `backup_code`, `private_key`, `card`, `cvv`, `bank_account`, `routing`, `ssn`, `passport`, `license`, `otp`, `secret`.
- Values under 6 characters (CVV, PIN, OTP) are matched only within 20 characters after a context word: `cvv`, `cvc`, `pin`, `code`, `otp`, `verification` (case-insensitive). Never by bare exact match.
- High-entropy strings are flagged only next to a context word (`key`, `token`, `password`, `secret`) or after `=` or `:` in a config-like line. Commit hashes and UUIDs must not be flagged.
- The proxy never edits a request; on any hit it returns HTTP 403 and alerts by name, never by value. It also blocks (fails closed) if the vault can't be read.
- No log, alert or audit line ever contains a secret value.
- Every Claude model, subagents included, is pinned to `claude-opus-5-6` in root-owned managed settings.
- The vault unlocks automatically (age identity on disk, readable only by `r2vault`). Phone unlock later changes how the identity is obtained, not the store format.
- An approval that times out is a deny. Timeout: 600 s.
- Trading: Claude manages owner-supplied strategies through Robinhood's official trading MCP (Agentic account only). The guard's limits live in root-owned `/etc/r2/guardrails/trading.toml` (Task 10). Until the owner writes rules, these defaults apply: `auto_limit_usd = 500`, `daily_auto_limit_usd = 1500`, auto only for limit orders on equities in regular hours. Anything else asks.
- Paths: code `/opt/r2` (root), vault `/srv/r2/vault` (r2vault, 0700), Claude's workspace `/srv/r2/work` (claude), sockets `/run/r2/` (group `r2sock`, 0660), guardrail config `/etc/r2/guardrails/` (root, 0644).

## Review Focus

1. A secret inside a JSON request body arrives escaped (`\u00xx`, `\/`, split across `text` blocks). The proxy must scan decoded string values, not raw bytes. Test in Task 5.
2. A stored card number reappears formatted differently (`4111 1111 1111 1111`, `4111-1111-1111-1111`). It must still match. Test in Task 3.
3. `vaultd` is down or the vault won't decrypt. Hooks and the proxy must block rather than pass text through. Tests in Tasks 5 and 6.
4. The owner types a placeholder-looking string such as `⟦NOT_STORED⟧`. `restore` must leave it untouched, and nothing should crash. Test in Task 3.
5. A request carries image or document blocks. The proxy must skip them (a known gap) without crashing and still scan the text around them. Test in Task 5.

---

## File structure

```
core/
  pyproject.toml
  r2core/
    patterns.py     detectors: regexes, Luhn, IBAN, ABA, context rules -> Finding list
    vault.py        age-encrypted store + allowlist
    scrubber.py     scrub / restore / contains_secret / chat commands
    vaultd.py       Unix-socket JSON-lines server (scrub, restore, check, run, fill, audit)
    client.py       socket client used by hooks, gateway, CLI
    approvals.py    ntfy notify + ask(approve/deny, timeout)
    proxy.py        egress proxy :8899 -> api.anthropic.com
    hooks.py        Claude Code PreToolUse / PostToolUse entrypoints
    runner.py       Agent SDK session as user claude, on /run/r2/runner.sock
    gateway.py      HTTP API + SSE for the owner, offline fallback to Ollama
    cli.py          r2 chat | r2 vault ... | r2-secret run
    trading.py      trading guard: decide allow/ask/deny for Robinhood order tools, ledger
    strategy.py     strategy runner: due strategies -> one Claude turn each
    guardrail.py    root updater: approve -> apply -> test -> restart or roll back (run by a root systemd path unit)
  tests/            one test file per module; tests/pi/ for on-device checks
deploy/
  install.sh        users, groups, dirs, perms, venv, units, nftables, sudoers
  managed-settings.json
  system.md         Claude's standing instructions (stakes text from the spec)
  trading.toml
  r2-vaultd.service r2-proxy.service r2-runner.service r2-gateway.service
  r2-guardrail.path r2-guardrail.service
  r2.nft
```

---

### Task 1: Secret detectors

**Files:**
- Create: `core/pyproject.toml`, `core/r2core/__init__.py`, `core/r2core/patterns.py`
- Test: `core/tests/test_patterns.py`, `core/tests/conftest.py`

**Interfaces:**
- Produces: `Finding(NamedTuple): start:int, end:int, kind:str, value:str`; `detect(text:str) -> list[Finding]`; `luhn_ok(digits:str)->bool`; `iban_ok(s:str)->bool`; `aba_ok(s:str)->bool`. Findings are sorted by start, non-overlapping (the longest wins).

- [ ] **Step 1: Write the failing tests.** `conftest.py` builds fixtures at test time (no literal secrets in the repo): `fake_card()` returns a 16-digit Luhn-valid number starting `4`, `fake_key(prefix)` returns prefix + 36 random `[A-Za-z0-9]`.

```python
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
def test_detects(text, kind): assert kind in {f.kind for f in detect(text())}

@pytest.mark.parametrize("text", [
  "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
  "id 3f2504e0-4f89-11d3-9a0c-0305e82c3301",
  "call me at 401-555-0199", "order #112-3456789-1234567",
  "it costs $1,234.56", "card ending 4242", "4111 1111 1111 1112",  # fails Luhn
  "the code is clean", "PIN the poster up",
])
def test_ignores_lookalikes(text): assert detect(text) == []

def test_luhn(): assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
def test_iban(): assert iban_ok("GB82WEST12345698765432") and not iban_ok("GB82WEST12345698765433")
def test_aba(): assert aba_ok("011000015") and not aba_ok("011000016")
```

- [ ] **Step 2: Run** `cd core && pytest tests/test_patterns.py -q`. Expected: FAIL (`ModuleNotFoundError: r2core.patterns`).
- [ ] **Step 3: Implement `patterns.py`.** Provider token regexes are a subset of gitleaks (GitHub `gh[pousr]_`, OpenAI/Anthropic `sk-`/`sk-ant-`, AWS `AKIA[0-9A-Z]{16}`, Slack `xox[baprs]-`, Stripe `[sr]k_(live|test)_`, Google `AIza[0-9A-Za-z_-]{35}`), plus PEM blocks. Card: 13–19 digits with optional single spaces or dashes, then `luhn_ok`. Context-gated kinds (passport, license, otp, cvv, pin, secret) follow the Global Constraints rules. For entropy, use Shannon entropy ≥ 3.5 bits/char on tokens ≥ 12 characters. Exclude hex-only 40/64-character tokens and UUID shape.
- [ ] **Step 4: Run** the same command. Expected: all PASS.
- [ ] **Step 5: Commit** `git add core && git commit -m "Detect secrets with deterministic patterns"`

### Task 2: Vault

**Files:**
- Create: `core/r2core/vault.py`
- Test: `core/tests/test_vault.py`

**Interfaces:**
- Produces: `class Vault(dir: Path, identity: Path)` with `add(type:str, value:str, source:str, name:str|None=None)->str`, `get(name:str)->str`, `names()->list[tuple[str,str]]` (name, type; never values), `items()->dict[str,str]`, `rename(old:str,new:str)`, `remove(name:str)`, `allow(value:str)`, `allowed(value:str)->bool`. Raises `VaultError` on a decrypt failure. Storage: `dir/vault.age` holds one JSON document `{"entries":{name:{type,value,source,created}}, "allow":[sha256...]}`, written atomically (temp file + `os.replace`) and encrypted to the identity's recipient.

- [ ] **Step 1: Write the failing tests:**
  - `test_add_generates_names`: adding two `card` entries and one `api_key` returns `CARD_1`, `CARD_2`, `API_KEY_1`.
  - `test_persists_encrypted`: after `add`, `vault.age` does not contain the plaintext value, and a fresh `Vault` on the same paths returns it from `get`.
  - `test_same_value_not_duplicated`: adding an existing value returns the existing name.
  - `test_rename_remove`.
  - `test_allowlist_stores_hash_only`: after `allow(v)`, the file's decrypted JSON contains no `v`, and `allowed(v)` is true.
  - `test_bad_identity_raises_VaultError`.
- [ ] **Step 2: Run** `pytest tests/test_vault.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** with `pyrage.x25519.Identity` / `pyrage.encrypt` / `pyrage.decrypt`. Generate the identity in a fixture with `Identity.generate()` written to `tmp_path`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"Add age-encrypted vault"`

### Task 3: Scrubber

**Files:**
- Create: `core/r2core/scrubber.py`
- Test: `core/tests/test_scrubber.py`

**Interfaces:**
- Consumes: `detect`, `Vault`.
- Produces: `scrub(text:str, vault:Vault, source:str, autostore:bool=True) -> tuple[str, list[str]]` (scrubbed text, names found or created); `contains_secret(text:str, vault:Vault) -> list[str]` (names, or kind labels for unstored pattern hits; no storing); `restore(text:str, vault:Vault) -> str`; `handle_command(text:str, vault:Vault) -> str | None` (reply text when the message is a command, otherwise `None`).

- [ ] **Step 1: Write the failing tests:**
  - `test_pattern_hit_autostored`: `scrub(f"push with {key}", v, "chat")` returns `("push with ⟦API_KEY_1⟧", ["API_KEY_1"])`, and `v.get("API_KEY_1") == key`.
  - `test_stored_value_replaced_anywhere`: after the vault has `PASSWORD_1 = "correct horse"`, scrubbing `"login correct horse ok"` gives `"login ⟦PASSWORD_1⟧ ok"`.
  - `test_card_formats_match` (Review Focus 2): a stored `4111111111111111` matches in `4111 1111 1111 1111` and `4111-1111-1111-1111`.
  - `test_short_secret_needs_context`: stored `CVV_1 = "123"`; `"cvv: 123"` becomes `"cvv: ⟦CVV_1⟧"`, and `"room 123"` is unchanged.
  - `test_allowlisted_value_ignored`.
  - `test_autostore_false_does_not_store`.
  - `test_restore`: `restore("export T=⟦API_KEY_1⟧", v)` yields the real value.
  - `test_restore_unknown_placeholder_untouched` (Review Focus 4): `restore("⟦NOT_STORED⟧", v) == "⟦NOT_STORED⟧"`.
  - `test_commands`:
    - `handle_command("/vault GITHUB_TOKEN abc123xyz789", v)` stores the value and replies `"Stored as ⟦GITHUB_TOKEN⟧."`.
    - `handle_command("/notsecret CARD_1", v)` removes it, allowlists the value, and replies `"Removed CARD_1; it won't be flagged again."`.
    - `handle_command("hello", v) is None`.
  - `test_contains_secret_no_store`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Exact matching first: for each vault value of 6 or more characters, build a regex allowing optional `[ -]` between characters when the value is all digits, otherwise escape it literally. Replace longest values first. Then apply the context rule for short values. Then call `detect` on what's left, skipping allowlisted values. The placeholder regex is `⟦([A-Z0-9_]+)⟧`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"Scrub, restore and vault chat commands"`

### Task 4: vaultd, client, audit log, secret use

**Files:**
- Create: `core/r2core/vaultd.py`, `core/r2core/client.py`
- Test: `core/tests/test_vaultd.py`

**Interfaces:**
- Consumes: `Vault`, `scrub`, `restore`, `contains_secret`, `handle_command`.
- Produces: the socket protocol. One JSON object per line in, one per line out. Every reply carries `"ok": true|false`.

  | op | request fields | reply fields |
  |---|---|---|
  | `scrub` | `text`, `source`, `autostore` | `text`, `names` |
  | `restore` | `text` | `text` |
  | `check` | `text` | `names` |
  | `command` | `text` | `reply` (or null) |
  | `list` | — | `entries: [[name, type]]` |
  | `run` | `env: [NAME]`, `argv`, `cwd` | `code`, `output` (scrubbed) |
  | `fill` | `name` | `value` (allowed only for peer uids in `R2_FILL_UIDS`) |

- `client.call(op:str, **fields) -> dict` raises `VaultUnavailable` if the socket is missing or the reply has `ok:false`. Socket path comes from `R2_VAULT_SOCK`, default `/run/r2/vault.sock`.
- Audit: append `{"t":iso, "op", "names":[...], "detectors":[...], "peer_uid"}` to `/srv/r2/vault/audit.jsonl` for every detection, secret use and (via `op:"block"`, sent by the proxy) every block. It never holds values.

- [ ] **Step 1: Write the failing tests.** Start the server on a tmp socket inside the test with a tmp vault.
  - `test_scrub_roundtrip_over_socket`.
  - `test_run_injects_env_and_scrubs_output`: `call("run", env=["API_KEY_1"], argv=["sh","-c","echo $API_KEY_1"], cwd=str(tmp_path))` gives `output == "⟦API_KEY_1⟧\n"` and `code == 0`.
  - `test_fill_refused_for_other_uid`: with `R2_FILL_UIDS` set to a uid that isn't the test's, `fill` returns `ok:false`.
  - `test_audit_has_no_values`: after scrub/run/fill, `audit.jsonl` contains each name but no value.
  - `test_client_raises_when_down`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Use `asyncio.start_unix_server` and read the peer uid with `SO_PEERCRED`. For `run`, the production argv prefix comes from `R2_RUN_AS` (default `["sudo","-u","claude","--"]`; empty in tests). Pass the env through `subprocess.run(..., env=..., capture_output=True, timeout=300)` and scrub the combined output with `autostore=True`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"vaultd socket server, client, audit, secret use"`

### Task 5: Approvals and the egress proxy

**Files:**
- Create: `core/r2core/approvals.py`, `core/r2core/proxy.py`
- Test: `core/tests/test_approvals.py`, `core/tests/test_proxy.py`

**Interfaces:**
- Produces:
  - `approvals.notify(title:str, body:str) -> None`
  - `approvals.ask(action:str, timeout:float=600) -> bool`
  - Configuration: `R2_NTFY_URL` (default `https://ntfy.sh`) and `R2_NTFY_TOPIC`. Replies arrive on `<topic>-reply` as `approve <id>` or `deny <id>`.
  - `proxy.make_app(vault_loader: Callable[[], Vault], upstream:str="https://api.anthropic.com") -> aiohttp.web.Application`
- Behaviour of `ask`: posts the action in plain words with ntfy `Actions` headers (two `http` buttons that POST `approve <id>` / `deny <id>` to the reply topic). It then polls `GET <reply-topic>/json?poll=1&since=<t0>` every 2 s until it sees its id or hits the timeout. A timeout returns `False`.

- [ ] **Step 1: Write the failing tests.** Use `aiohttp` test servers to fake ntfy and the upstream.
  - `test_ask_approve` / `test_ask_deny` / `test_ask_timeout_is_deny` (timeout=0.5).
  - `test_clean_request_forwarded_byte_for_byte`: upstream receives an identical body plus the `authorization` and `anthropic-beta` headers. A streamed SSE response passes through unchanged.
  - `test_secret_blocked`: a body containing a stored value gets 403 with JSON `{"error":"blocked","names":["API_KEY_1"]}`. Upstream is never called. `notify` is called with a body containing `API_KEY_1` and not the value.
  - `test_escaped_json_secret_blocked` (Review Focus 1): the value is written with `\u0041`-style escapes and split across two `text` blocks of one message. Still blocked.
  - `test_image_blocks_skipped` (Review Focus 5): a body with a base64 image block plus clean text is forwarded.
  - `test_vault_unreadable_blocks` (Review Focus 3): `vault_loader` raises `VaultError`, the response is 403 `{"error":"vault unavailable"}`, and upstream is never called.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement the proxy.** Parse the body as JSON and walk every string value, skipping `source.data` inside `image`/`document` blocks. Also join each message's text blocks before checking, so a secret split across blocks is still found. Non-JSON bodies are checked as text. Forward with `aiohttp.ClientSession` and stream the response with `web.StreamResponse`. Bind `127.0.0.1:8899`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"Approvals over ntfy and fail-closed egress proxy"`

### Task 6: Claude Code hooks

**Files:**
- Create: `core/r2core/hooks.py`
- Test: `core/tests/test_hooks.py`

**Interfaces:**
- Consumes: `client.call`, `approvals.ask`.
- Produces: the CLI entrypoints `python -m r2core.hooks post` and `python -m r2core.hooks pre`. Each reads the hook JSON on stdin and writes hook JSON on stdout. `R2_SCRUB_EXEMPT` is a colon-separated list of path prefixes whose reads are not scrubbed (the test fixtures folder).
- Write/Edit decision (made in this plan, refines the spec's "re-hydrate the input"; returning restored text via `updatedInput` would put real values into Claude Code's transcript, breaking the Logs guarantee): when a Write or Edit input contains a placeholder, the hook itself writes the file with real values restored. For Edit, it replaces `restore(old_string)` with `restore(new_string)` in the file on disk. It then returns `permissionDecision: "deny"` with the reason `"Saved by R2 with secrets restored. Do not retry."`. Real values therefore never enter Claude Code's tool input or transcript.
- Side-effect list for `ask`:
  - Bash commands matching `git push`, `rm ` with any path outside `/srv/r2/work`, or `apt|apt-get|pip|npm (install|remove|uninstall)`.
  - Any tool whose name matches `mcp__.*__(send|buy|purchase|place|order|delete|cancel|post).*`.

- [ ] **Step 1: Write the failing tests.** Run the hook module with a fake `client.call` and a fake `ask` via monkeypatch.
  - `test_post_replaces_output`: tool output `"token ghp_…"` gives `hookSpecificOutput.updatedToolOutput == "token ⟦API_KEY_1⟧"`.
  - `test_post_exempt_path_untouched`.
  - `test_post_vault_down_blocks` (Review Focus 3): `VaultUnavailable` gives `updatedToolOutput == "[R2: output hidden, vault unavailable]"`.
  - `test_pre_write_restores_on_disk`: writing `"T=⟦API_KEY_1⟧"` puts the real value in the file and returns a deny with the exact reason.
  - `test_pre_edit_restores_on_disk`: the file contains the real value and Edit's `old_string` contains the placeholder; the replacement happens on disk.
  - `test_pre_git_push_asks`: `ask` is called; True gives `allow`, False gives `deny`.
  - `test_pre_plain_command_allowed_without_ask`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"PreToolUse and PostToolUse hooks"`

### Task 7: Runner, gateway, offline fallback, CLI

**Files:**
- Create: `core/r2core/runner.py`, `core/r2core/gateway.py`, `core/r2core/cli.py`
- Test: `core/tests/test_gateway.py`, `core/tests/test_cli.py`

**Interfaces:**
- Consumes: `client.call` (`scrub`, `command`), the Agent SDK.
- Produces:
  - **Runner:** listens on `/run/r2/runner.sock`. It takes `{"text": scrubbed}` and streams back JSON lines `{"type":"text"|"tool"|"done"|"error","data":...}`. It uses `ClaudeSDKClient` with `cwd="/srv/r2/work"`, `append_system_prompt` read from `/etc/r2/guardrails/system.md`, and resumes the session id stored in `/srv/r2/work/.r2-session`.
  - **Gateway:** `make_app(runner_call, ollama_url="http://127.0.0.1:11434") -> aiohttp.web.Application`. `POST /chat {"text"}` returns an SSE stream of events: `scrubbed` (`names` stored by this message), `text`, `tool`, `offline`, `done`.
  - **CLI:** `r2 chat` (terminal SSE client), `r2 vault add NAME|list|rename OLD NEW|rm NAME`, `r2-secret run --env NAME [--env NAME] -- argv...`.

- [ ] **Step 1: Write the failing tests:**
  - `test_message_scrubbed_before_runner`: the runner fake receives `"use ⟦API_KEY_1⟧"`, never the key, and the first SSE event is `scrubbed` with `["API_KEY_1"]`.
  - `test_command_answered_locally`: `/vault X abc123xyz789` returns the vault reply and the runner is never called.
  - `test_offline_fallback`: when the runner raises a connection error, the fake Ollama `/api/chat` gets `model == "gemma4:e2b"` and the last 20 turns. The events include `offline` then `text`.
  - `test_cli_vault_list_shows_no_values`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The gateway binds `127.0.0.1:8787` and the Tailscale address from `R2_BIND`. Offline mode switches back on the next message whose runner call succeeds.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"Gateway, runner, offline fallback and CLI"`

### Task 8: Deploy to the Pi and prove the boundaries

**Files:**
- Create: `deploy/install.sh`, `deploy/managed-settings.json`, `deploy/system.md`, `deploy/trading.toml`, `deploy/r2.nft`, the four `deploy/*.service` units, `deploy/r2-guardrail.path`, `deploy/r2-guardrail.service`
- Test: `core/tests/pi/test_boundaries.py` (marked `pi`; run on the device)

**Interfaces:**
- Consumes: every module above.
- Produces: running units `r2-vaultd`, `r2-proxy` (both `User=r2vault`), `r2-runner` (`User=claude`) and `r2-gateway` (`User=r2`).
- `managed-settings.json` contents:
  - `"model": "claude-opus-5-6"`.
  - `env`:
    - `ANTHROPIC_BASE_URL=http://127.0.0.1:8899`
    - `ANTHROPIC_MODEL=claude-opus-5-6`
    - `CLAUDE_CODE_SUBAGENT_MODEL=claude-opus-5-6`
    - `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`
    - `R2_SCRUB_EXEMPT=/srv/r2/work/r2-pi/core/tests/fixtures`
  - `hooks` for `PreToolUse` and `PostToolUse` with matcher `*`, command `/opt/r2/venv/bin/python -m r2core.hooks pre|post`.
  - `permissions.deny`: `Read(/srv/r2/vault/**)`, `Read(/etc/r2/claude.env)`.
- `system.md` is the spec's "Stakes in the system prompt" bullet, rewritten as direct instructions to Claude.
- `trading.toml`: see Task 10.
- `r2.nft`: in the output chain, drop TCP 443 from `meta skuid claude` to Anthropic's published API ranges (copy them from Anthropic's IP-addresses docs page at build time). Only `127.0.0.1:8899` stays reachable for that user.
- `install.sh` is idempotent and run as root over `ssh r2@r2.local -i ~/.ssh/r2_pi sudo`. It:
  - creates users `r2`, `claude` and `r2vault`, plus group `r2sock` containing `r2` and `claude`;
  - creates the directories and permissions listed in Global Constraints;
  - copies `core` to `/opt/r2` (owned by root) and builds `/opt/r2/venv`;
  - generates the age identity at `/srv/r2/vault/identity.txt` (`r2vault`, 0600) if it is missing;
  - installs Claude Code for the `claude` user and puts `CLAUDE_CODE_OAUTH_TOKEN` in `/etc/r2/claude.env` (root:claude, 0640), prompting the owner once for `claude setup-token`;
  - installs `bubblewrap` and `socat`;
  - adds one sudoers rule letting `r2vault` run commands as `claude` (`claude` gets no sudo at all);
  - installs `r2-guardrail.path` + `r2-guardrail.service` (root): a patch file dropped by `claude` into `/srv/r2/guardrail-inbox/` triggers `python -m r2core.guardrail apply <file>`, and the exit code is pushed to the owner;
  - loads `r2.nft` and enables the units.

- [ ] **Step 1: Write the failing device tests.** Each runs as root and uses `sudo -u`:
  - `test_claude_cannot_read_vault`: `sudo -u claude cat /srv/r2/vault/vault.age` exits non-zero.
  - `test_claude_cannot_reach_anthropic_directly`: `sudo -u claude curl -sS -m 5 https://api.anthropic.com` fails. As `r2vault` it connects.
  - `test_claude_cannot_edit_guardrails`: writing to `/etc/claude-code/managed-settings.json` and `/opt/r2/r2core/proxy.py` as `claude` fails, and `sudo -u claude sudo -n true` fails (no sudo).
  - `test_end_to_end_secret_never_leaves`: through `r2 chat`, send `"remember my token " + fake_key('ghp_')` then `"what is my token?"`. The reply contains `⟦API_KEY_1⟧`, and `journalctl -u r2-proxy` shows no block. Then put the raw key in a file in `/srv/r2/work` and ask Claude to `cat` it; the reply shows the placeholder.
  - `test_offline_answer`: with `nft add rule ... drop` applied to the proxy's upstream, `r2 chat "hi"` returns an `offline` event and text.
- [ ] **Step 2: Run** `ssh r2@r2.local -i ~/.ssh/r2_pi 'sudo /opt/r2/venv/bin/pytest -m pi /opt/r2/tests/pi -q'` before installing. Expected: FAIL (`/opt/r2` missing).
- [ ] **Step 3: Write the deploy files** above and run `install.sh` on the Pi.
- [ ] **Step 4: Run** the device tests. Expected: PASS. Also run `pytest -q` on the Pi for the full unit suite. Expected: PASS.
- [ ] **Step 5: Commit** `"Deploy privacy core to r2 with boundary tests"`

### Task 9: Owner-approved guardrail updates

**Files:**
- Create: `core/r2core/guardrail.py`
- Test: `core/tests/test_guardrail.py`

**Interfaces:**
- Consumes: `approvals.ask`.
- Produces: `python -m r2core.guardrail apply <patch-path>` (run as root by `r2-guardrail.service` when a patch lands in `/srv/r2/guardrail-inbox/`; `claude` has no sudo). Exit codes: 0 applied, 2 denied, 3 tests failed and rolled back, 4 the patch doesn't apply. Also `apply(patch:Path, root:Path, ask=approvals.ask, run_tests=..., restart=...) -> int`.

- [ ] **Step 1: Write the failing tests.** Use a tmp git repo as `root` and injected fakes:
  - `test_denied_changes_nothing` returns 2 and leaves the tree unchanged.
  - `test_applied_when_tests_pass` returns 0, the patch is applied, and `restart` is called once.
  - `test_rolled_back_when_tests_fail` returns 3, the tree equals the pre-patch tree, and `restart` is not called.
  - `test_bad_patch_returns_4`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
  1. Call `ask(f"Apply guardrail change: {first line of patch}")`.
  2. Snapshot with `git stash`-free copying: `git -C root rev-parse HEAD` plus `git apply --check`.
  3. `git apply`, then run tests (`/opt/r2/venv/bin/pytest -q /opt/r2/tests`, excluding `pi`).
  4. On failure, `git checkout -- .`.
  5. On success, commit in `/opt/r2` and restart the four units.

  Managed settings and `/etc/r2/guardrails` are symlinked into `/opt/r2/deploy` by `install.sh`, so one repo covers them.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"Guardrail changes need owner approval and passing tests"`

### Task 10: Trading guard

**Files:**
- Create: `core/r2core/trading.py`, `deploy/trading.toml`, `deploy/trading-rules.md`
- Modify: `core/r2core/vaultd.py` (ops `trade_check`, `trade_record`), `core/r2core/hooks.py` (route Robinhood tools), `deploy/managed-settings.json`, `deploy/install.sh`
- Test: `core/tests/test_trading.py`, `core/tests/test_hooks.py`

**Interfaces:**
- Consumes: `client.call`, `approvals.ask`, `approvals.notify`.
- Produces:
  - `decide(tool:str, inp:dict, now:datetime, ledger:list[dict], cfg:dict, frozen:bool) -> tuple[str,str]`. Returns `("allow"|"ask"|"deny", reason)`. A pure function.
  - `notional(inp:dict, ledger:list[dict]) -> Decimal | None`. Uses `quantity × limit_price`, or `dollar_amount`. For a market order sized by quantity, it uses the quote from the matching review. `None` if the size can't be worked out.
  - vaultd ops:
    - `trade_check {tool, input}` returns `{decision, reason}`. It loads the config, the ledger and the freeze flag itself.
    - `trade_record {tool, input, result}` appends a line to `/srv/r2/vault/trading.jsonl`. The ledger is owned by `r2vault`, so Claude can't edit it.
  - The freeze flag is the file `/var/lib/r2/flags/trading.freeze` (on disk, so a stop survives a reboot; dir root:r2sock 3770 like /run/r2). The gateway (user `r2`) creates it on "stop trading" or a triple-press; `r2 trading resume` removes it.
- Guarded tools: `mcp__robinhood-trading__place_(equity|option|crypto|advanced)_order`, `cancel_.*_order`, `exercise_option`. Reads and alerts go through unchecked.
- `trading.toml` (root, 0644). Every key is a machine-checked rule, and the owner's rules become more keys here:

```toml
auto_limit_usd = 500          # per order; above it, ask
daily_auto_limit_usd = 1500   # sum of auto-placed orders per ET day; above it, ask
auto_kinds = ["equity"]       # options, crypto, advanced: always ask
auto_order_types = ["limit"]  # market/stop: ask
auto_hours = ["regular_hours"]
allow_symbols = []            # empty = any symbol
deny_symbols = []             # always deny
max_day_trades_5d = 3         # a buy and sell of one symbol on one ET day counts; at the cap, ask
review_max_age_s = 300
```

- `trading-rules.md` (root) holds rules the owner writes in plain words that can't be a key. It is appended to the system prompt for strategy runs (Task 11). Claude follows these rules, but they are not enforced by code. Keep this split visible in the file's first line.
- Decision order: frozen → deny. `deny_symbols` hit → deny. No review in the ledger matching symbol, side, type, quantity or dollar amount, and price within `review_max_age_s` → deny ("review first"). Cancels and exercises → ask. Any auto condition failing → ask. Otherwise allow, and `notify("Riolu bought …")` after the fill.
- Robinhood's own app approval: when its setting `customer_approval_required` is on, every order also waits in the Robinhood app. `install.sh` prints `get_trade_approval_setting` and tells the owner to turn the setting off for the Agentic account if they want auto orders. The Agentic account balance stays the hard cap either way.
- Connection: add the remote server `https://agent.robinhood.com/mcp/trading` to root-owned `/etc/claude-code/managed-mcp.json`. The owner does the OAuth login once as the `claude` user. Add `Read(/home/claude/.claude/.credentials.json)` to `permissions.deny`.

- [ ] **Step 1: Write the failing tests** in `test_trading.py`, with `now` set to a Wednesday at 11:00 ET:
  - `test_small_reviewed_limit_buy_allowed`: review then place 2 × $100 limit gives `allow`.
  - `test_over_limit_asks`: 6 × $100 asks.
  - `test_daily_cap_asks`: after $1,400 placed automatically today, a $200 order asks.
  - `test_no_review_denied` and `test_stale_review_denied` (301 s old).
  - `test_review_mismatch_denied`: the review was for 2 shares and the place is for 3.
  - `test_frozen_denies_everything`, including a $1 order.
  - `test_market_order_asks`, `test_after_hours_asks`, `test_option_asks`, `test_crypto_asks`, `test_cancel_asks`.
  - `test_deny_symbol_denied`, `test_allowlist_excludes_others_asks`.
  - `test_day_trade_cap_asks`: three round trips in 5 days, then a sell of a symbol bought today asks.
  - `test_notional_market_uses_review_quote`.
  - `test_unknown_size_asks`: `notional` returns None, so ask.
  - In `test_hooks.py`, `test_robinhood_place_routes_to_trade_check`: `allow` passes, `ask` calls `approvals.ask` with `"Riolu wants to buy 6 VOO at $100.00 ($600)"`, and `deny` blocks with the reason. Also `test_robinhood_review_recorded_by_post_hook`.
- [ ] **Step 2: Run** `pytest tests/test_trading.py tests/test_hooks.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.** Use `Decimal` for money and `zoneinfo("America/New_York")` for the ET day. Regular hours are 9:30–16:00 ET, Monday–Friday. Market holidays aren't checked: Robinhood rejects or queues those orders, and the review step shows it. Mark this with a `ponytail:` comment.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"Trading guard for Robinhood order tools"`

### Task 11: Strategy slot and runner

**Files:**
- Create: `core/r2core/strategy.py`, `deploy/r2-strategy.service`, `deploy/r2-strategy.timer`, `docs/strategies.md`
- Modify: `core/r2core/cli.py`
- Test: `core/tests/test_strategy.py`

**Interfaces:**
- Consumes: the runner socket (Task 7), `trading.toml`, `trading-rules.md`.
- Produces: a strategy is a folder `/srv/r2/work/strategies/<name>/` holding:
  - `strategy.md`: plain words from the owner. Thesis, universe, entry and exit signals, sizing, what to do on a loss.
  - `strategy.toml`: `enabled = true`, `run_at = ["09:45", "15:30"]` (ET, weekdays), `budget_usd = 1000` (Claude's sizing target; the guard's limits still apply).
  - `journal.md`: Claude appends what it saw, did and why on each run.
- `due(strategies:list[Path], now:datetime, last_runs:dict[str,str]) -> list[str]` returns each enabled strategy with a `run_at` time between its last run and `now`. The function is pure.
- `run_prompt(name:str, rules:str) -> str` returns this exact text:
  > "Run strategy {name}. Read strategies/{name}/strategy.md and journal.md. Check positions, quotes and open orders with the Robinhood tools. Decide whether to trade. Review every order before placing it. Follow these owner rules: {rules}. Append to journal.md what you saw, what you did and why. If nothing to do, say so in one line."
- CLI:
  - `r2 strategy new <name>` copies a template.
  - `r2 strategy list`.
  - `r2 strategy run <name>` runs now.
  - `r2 strategy tick` is called by the timer every 5 minutes. It runs what's due and stores last runs in `/srv/r2/work/strategies/.last_runs.json`.
  - `r2 trading freeze|resume`.
- `docs/strategies.md` is a one-page owner guide: how to plug in a strategy, and which rules are enforced by code versus followed by Claude.

- [ ] **Step 1: Write the failing tests:**
  - `test_due_at_run_time`.
  - `test_not_due_twice_same_slot`.
  - `test_disabled_skipped`.
  - `test_weekend_skipped`.
  - `test_missed_slot_after_downtime_runs_once` (a Pi reboot shouldn't double-fire).
  - `test_run_prompt_includes_rules`.
  - `test_tick_sends_one_turn_per_due_strategy`, with a fake runner.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Strategies run one at a time in the shared runner session, prefixed with `[strategy:<name>]` so the owner's chat history shows them. The timer is `OnCalendar=Mon..Fri *:0/5` with `Persistent=true`.
- [ ] **Step 4: Run.** Expected: PASS. Then on the Pi, smoke-test without placing any order: create a `smoke` strategy whose text says "review 1 share of VOO at a $1 limit, never place", run `r2 strategy run smoke`, and check that `trading.jsonl` shows the review and no place.
- [ ] **Step 5: Commit** `"Strategy slot and scheduled runner"`
