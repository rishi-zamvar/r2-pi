# Secret Storage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** R2's real secrets live in one small LUKS2 area that unlocks at boot from a key on the SD card. Later the SSD takes the secrets (encrypted) and the bulk data (plain), and the SD card goes read-only.

**Architecture:**
- Task 1 makes the area a LUKS2 file on the SD card, opened by `/etc/crypttab` and mounted at `/srv/r2/secure`. The old secret paths become bind mounts into it, and every r2 service requires the mount.
- Task 2 adds `r2 storage migrate <disk>`, which partitions a confirmed new disk and moves the area and the bulk data onto it.
- Task 3 adds the read-only SD card and the `r2 maintenance on|off` switch.

**Tech Stack:** Python 3 (`r2core`), cryptsetup (LUKS2), systemd (crypttab, mount and bind units), raspi-config overlayfs, pytest.

**Spec:** `docs/superpowers/specs/2026-12-25-secret-storage-design.md`

## Global Constraints

- **Secrets:** only the vault (`/srv/r2/vault/`), `/etc/r2/claude.env`, `/etc/r2/vault.env` and `/home/claude/.claude/.credentials.json`. Nothing else is encrypted.
- **Area:** LUKS2, 64 MB. Key: 64 random bytes at `/boot/firmware/r2-secure.key`, root 0400. Key slot 0 holds it; slot 1 stays free for phone unlock.
- **Mounts and units:** the area mounts at `/srv/r2/secure`. r2-vaultd, r2-proxy, r2-runner and r2-gateway require it. None of them may fall back to plain disk.
- **Interim backing file:** `/var/lib/r2/secure.img` (Task 1). No plain copy of a secret may remain afterwards: overwrite it, then remove it.
- **Never print secrets:** never print the key, the env files, the Robinhood file or vault contents. Claude never sees secret values.
- **Disks:**
  - Touch only the SD root until `migrate` gets a disk the owner confirmed by typing its name and size.
  - `migrate` refuses the boot disk, refuses any disk with a mounted partition, and refuses any disk with a filesystem unless `--erase` is also given.
  - Never touch the "Untitled" music SSD.
- **Keep working:** SSH, Tailscale, NetworkManager, Ollama and r2-screen.
- **Install safety:**
  - Back up `/etc` files to `.r2bak`.
  - `install.sh` is idempotent: re-runs with the area already open change nothing.
  - nftables changes go only in `table inet r2`.
- **Public repo:** commit no device identifiers.
- **Owner rules:** TDD (test first, seen failing), minimal code, plain comments and docs.

## Review Focus

1. **The key file is missing or wrong at boot.** The four services stay down and the Pi still boots with SSH up. Test: device test `test_services_refuse_without_area` (Task 1).
2. **`install.sh` re-runs with the area open, or with a half-made `secure.img` from an earlier crash.** The first case is a no-op. The second rebuilds the image or stops with a clear message, and never formats an image that holds data. Test: `test_install_rerun_keeps_secrets` (Task 1).
3. **`migrate` is pointed at the wrong disk:** the SD card, a disk with a mounted partition, the music SSD (it has an exFAT filesystem), or a typo in the confirm text. It refuses before writing anything. Tests: `test_plan_refuses_*` (Task 2).
4. **Power loss in the middle of `migrate`.** The SD copies stay the source of truth until the final switch. Re-running `migrate` on the same disk starts over cleanly. Test: `test_switch_happens_last` (Task 2).
5. **The SD card is read-only while bulk state still lives on it** (trading freeze flag, guardrail-applied patches, journal, workspace, Ollama models). Without SSD backing, these would be lost at every reboot. `maintenance off` refuses unless every bulk path is backed by the SSD. Test: `test_readonly_gate` (Task 3).

---

### Task 1: Secure area on the SD card

**Files:**
- Create: `deploy/r2-secure.sh` (create, open and fill the area; called by install.sh), `deploy/srv-r2-secure.mount`, plus bind mounts as `deploy/r2-secure-binds.service` (a oneshot that runs `mount --bind` for each path and `umount`s on stop)
- Modify: `deploy/install.sh`, and `deploy/r2-vaultd.service`, `r2-proxy.service`, `r2-runner.service`, `r2-gateway.service` (`Requires=` and `After=r2-secure-binds.service`)
- Test: `core/tests/pi/test_secure.py`

**Interfaces:**
- Produces:
  - crypttab line `r2secure /var/lib/r2/secure.img /boot/firmware/r2-secure.key luks`. Task 2 swaps the device field.
  - Mount `/dev/mapper/r2secure` → `/srv/r2/secure` (ext4). Layout inside: `vault/` (r2vault 0700), `etc/claude.env` (root 0600), `etc/vault.env` (root:r2vault 0640), `robinhood/.credentials.json` (claude 0600; created empty if the owner hasn't logged in yet, so the CLI writes into the bind).
  - Bind targets: `/srv/r2/vault`, `/etc/r2/claude.env`, `/etc/r2/vault.env`, `/home/claude/.claude/.credentials.json`.
  - `install.sh` prints, only when it creates the key: `Back up the key by running this on your Mac: ssh -i ~/.ssh/r2_pi r2@r2.local 'sudo cat /boot/firmware/r2-secure.key' > ~/r2-secure.key && chmod 600 ~/r2-secure.key`

- [ ] **Step 1: Write the failing device tests** in `core/tests/pi/test_secure.py`, run as root on the Pi like the existing `core/tests/pi` tests:
  - `test_area_is_luks2_with_free_slot`: `cryptsetup luksDump /var/lib/r2/secure.img` shows LUKS2, keyslot 0 used and keyslot 1 free.
  - `test_secret_paths_are_bind_mounts`: each bind target appears in `findmnt` with source under `/dev/mapper/r2secure`.
  - `test_no_plain_copies`: with the binds temporarily lazily unmounted inside a private mount namespace (`unshare -m`), the underlying plain paths are absent or empty.
  - `test_services_require_area`: `systemctl show -p Requires,After` for each of the four services includes `r2-secure-binds.service`.
  - `test_services_refuse_without_area`: inside a test that stops the four services, stops binds, closes r2secure, then `systemctl start r2-vaultd` fails and the vault path holds nothing. Then reopen and restart all four, and assert they are active (cleanup in `finally`).
  - `test_install_rerun_keeps_secrets`: record sha256 of each secret file (hashes only, never contents), run `install.sh`, and check the hashes are unchanged and all four services are active.
  - `test_key_mode`: `/boot/firmware/r2-secure.key` is root 0400 and 64 bytes.
  - Existing boundary tests stay green: claude can't read the vault, the token or the topic.
- [ ] **Step 2: Run.** `bin/pitest` device mode for `core/tests/pi/test_secure.py`. Expected: FAIL, because the area doesn't exist yet.
- [ ] **Step 3: Implement `r2-secure.sh`** (idempotent):
  1. If the key is missing, generate it (`head -c 64 /dev/urandom`) with umask 077.
  2. If `secure.img` is missing, `fallocate -l 64M`, `cryptsetup luksFormat --type luks2 --batch-mode --key-file`, open it, run `mkfs.ext4`. If it exists but isn't LUKS, stop with a message and never format it.
  3. Ensure the crypttab line (back up `/etc/crypttab` to `.r2bak`), open the area and mount it.
  4. For each secret path whose plain file still exists and the area copy doesn't, copy it in, keeping owner and mode, then `shred -u` the plain file. For the vault dir, use `shred -u` per file, then `rmdir`.
  5. Create empty bind targets and enable the units.
  
  `install.sh` calls it before starting r2 services.
- [ ] **Step 4: Run** the unit suite (`bin/pitest -q`) and the full device suite. Expected: PASS, including the new tests and the existing e2e secret and offline tests.
- [ ] **Step 5: Reboot once** (`sudo systemctl reboot`), wait for SSH, and rerun the device suite. Expected: PASS. If SSH doesn't return within 5 min, stop and report BLOCKED. Don't guess at recovery.
- [ ] **Step 6: Commit** `"Secrets live in an encrypted area unlocked from the boot SD"`.

### Task 2: `r2 storage migrate <disk>`

**Files:**
- Create: `core/r2core/storage.py`, `core/tests/test_storage.py`, `core/tests/pi/test_migrate.py`
- Modify: `core/r2core/cli.py` (add `storage migrate`)

**Interfaces:**
- Consumes: Task 1's crypttab line and the key path.
- Produces:
  - `plan(disk: str, lsblk: dict, boot_disk: str, confirm: str, erase: bool) -> list[list[str]]`. A pure function. `lsblk` is `lsblk -J -b -o NAME,PATH,SIZE,TYPE,MOUNTPOINTS,FSTYPE` output. It returns the command list, or raises `Refused(reason)`.
  - `run(cmds, *, switch: bool = True)`.
  - Confirm text format: `"<disk path> <size in GB rounded, e.g. 500G>"`, typed by the owner. The CLI prints what it expects first.
  - Partition layout: p1 = 64 MiB LUKS2 (same key, slot 0), p2 = rest, ext4 labeled `r2data`.
  - Bulk paths moved to p2 and bind-mounted back: `/srv/r2/work`, `/srv/r2/guardrail-inbox`, `/srv/r2/guardrail-applied`, `/var/lib/r2`, `/var/log/journal`, `/usr/share/ollama/.ollama`, `/home/claude`. `/var/lib/r2/secure.img` is dropped after the switch. The list is a module constant `BULK`.
  - Switch = rewrite the crypttab device to p1's `UUID=`, add the fstab entry for p2 by `UUID=`, install the bulk bind units, then write `/var/lib/r2/migrated` (on p2). The switch is last.

- [ ] **Step 1: Write failing unit tests** in `test_storage.py` with hand-made lsblk dicts:
  - `test_plan_refuses_boot_disk`.
  - `test_plan_refuses_mounted_partition`.
  - `test_plan_refuses_existing_fs_without_erase` (exFAT partition).
  - `test_plan_refuses_bad_confirm` (wrong size, wrong path, extra spaces).
  - `test_plan_refuses_non_disk` (a partition path or a loop device unless `allow_loop=True` for tests).
  - `test_plan_ok_layout`: commands include `sgdisk`/`parted` for 64MiB + rest, `luksFormat --type luks2` on p1 with the key file, and `mkfs.ext4 -L r2data` on p2.
  - `test_switch_happens_last`: the crypttab/fstab rewrite and the `migrated` marker are the final commands, after every copy and verify step.
  - `test_copy_is_verified`: each copy step is followed by an `rsync -aHAX --checksum --dry-run` (or equivalent) step whose non-empty output fails the run.
- [ ] **Step 2: Run** `bin/pitest -q core/tests/test_storage.py`. Expected: FAIL.
- [ ] **Step 3: Implement** `storage.py` and the CLI. `run` stops at the first failing command and prints which step failed. Re-running `migrate` on the same disk with `--erase` starts over.
- [ ] **Step 4: Device test** `test_migrate_on_loop_disk` in `core/tests/pi/test_migrate.py`:
  - Make a 1 GiB file, `losetup` it, and run `run(plan(..., allow_loop=True), switch=False)`.
  - Assert p1 opens with the key, the area files' sha256 hashes match the SD area, and p2 holds the bulk copies.
  - Then close, detach and delete everything.
  - Live state is untouched: crypttab and fstab are byte-identical before and after.
- [ ] **Step 5: Run** the unit suite and the device suite. Expected: PASS.
- [ ] **Step 6: Commit** `"Storage migrate: move secrets and bulk data to a confirmed new disk"`.

### Task 3: Read-only SD and maintenance switch

**Files:**
- Modify: `core/r2core/storage.py`, `core/r2core/cli.py`, `deploy/install.sh`; create `docs/storage.md` (one-page owner guide: key backup command, migrate steps, maintenance on/off, what's encrypted and what isn't, and the whole-Pi-theft limit)
- Test: `core/tests/test_storage.py`

**Interfaces:**
- Produces:
  - `readonly_ready(findmnt: dict, migrated: bool) -> tuple[bool, str]`. Pure. True only if the `migrated` marker exists, `/srv/r2/secure` is backed by a non-loop LUKS device, and every `BULK` path is backed by the `r2data` filesystem.
  - CLI `r2 maintenance off`: refuses with the reason unless `readonly_ready`; otherwise runs `raspi-config nonint enable_overlayfs` and `raspi-config nonint enable_bootro`, then reboots.
  - CLI `r2 maintenance on`: runs `raspi-config nonint disable_overlayfs` and `disable_bootro`, then reboots. Check the exact raspi-config nonint names on the Pi with `grep` before writing them.
  - `migrate` (Task 2) ends by printing: "After the reboot unlocks cleanly, run `r2 maintenance off` to make the SD read-only."

- [ ] **Step 1: Write failing tests**:
  - `test_readonly_gate`: refuses with no marker; refuses when the area is a loop device; refuses when any `BULK` path is on the SD; ok when all are on r2data.
  - `test_maintenance_off_refuses_now`: the CLI with today's findmnt shape exits 1 and prints the reason, and raspi-config is never called (fake runner).
  - `test_maintenance_on_calls_disable`: fake runner sees the disable commands then a reboot.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Write the guide in `docs/storage.md`, in plain words.
- [ ] **Step 4: Run** the unit suite. Also run on the device `r2 maintenance off`, which must refuse now (no SSD), print the reason and leave the SD writable. Expected: PASS.
- [ ] **Step 5: Commit** `"Read-only SD switch, gated on secrets and bulk data being on the SSD"`.
