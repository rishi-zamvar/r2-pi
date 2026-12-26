# Secret storage on the device

Approved by the owner on 2026-12-25.

## Why

R2's real secrets should not sit on disk as plain files. If the SSD is pulled and read on its own, it should show no keys or tokens.

## What counts as a secret

Only real secrets:

- the vault (`/srv/r2/vault/`): stored secrets, its age key, and the audit and trade logs that live with it;
- Claude's login token (`/etc/r2/claude.env`);
- the ntfy topic (`/etc/r2/vault.env`);
- the Robinhood login (`/home/claude/.claude/.credentials.json`).

Everything else stays unencrypted: chat history, R2's memory, Claude's session logs, the workspace, models, code, normal logs and music. This was the owner's call.

## Goals

- The secrets above live in one small encrypted area that unlocks by itself at boot.
- The unlock key lives on the boot SD card. The owner keeps a backup copy of it on their Mac.
- When the SSD arrives, the owner partitions it into a small encrypted partition for secrets and a large plain partition for bulk data. The Pi still boots from the SD card.
- Once the SSD is set up and has unlocked on a reboot, the SD card becomes read-only.

## Non-goals

- This does not protect against someone taking the whole Pi, because the key is on the SD card next to the data. Phone unlock comes later.
- The SD card itself is not encrypted.

## Approaches

1. **One small LUKS2 area** (picked). It is a LUKS2 file on the SD card now and a LUKS2 partition on the SSD later. It is mounted at `/srv/r2/secure`, and the secret paths above point into it with bind mounts, so the services keep their paths. This is one mechanism for every kind of secret file, including the Robinhood file that the Claude CLI reads as a plain file.
2. **systemd-creds for each file.** This is native for the env files, but the Robinhood file and the vault folder don't fit it. It would mean two mechanisms instead of one.
3. **Encrypt the whole SSD.** The owner rejected this: only secrets need encrypting.

## Design

- **The area.** A LUKS2 area of 64 MB, which is plenty for these files.
  - Its key is a random 64-byte file at `/boot/firmware/r2-secure.key` (root, 0400).
  - It sits in its own key slot, and a second slot is left free for phone unlock. Adding that later must be a key swap, not a reformat.
  - `/etc/crypttab` and a mount unit open and mount it at boot, before r2-vaultd, r2-proxy, r2-runner and r2-gateway.
  - Those services require the mount unit. If the area is missing or won't open, they don't start, and a phone alert goes out (best effort, using the topic only when it is readable).
  - Nothing falls back to writing secrets on the plain disk.
- **Bind mounts.** These point into the area:
  - `/srv/r2/secure/vault` → `/srv/r2/vault`
  - `/srv/r2/secure/etc` → the env files (`claude.env`, `vault.env`)
  - `/srv/r2/secure/robinhood` → `/home/claude/.claude/.credentials.json`
  
  Owners and modes stay what they are today.
- **Now, before the SSD.** The area is a file on the SD card (`/var/lib/r2/secure.img`).
  - `install.sh` creates it if it is missing, moves the existing secret files into it, and leaves no plain copies (it overwrites, then removes them).
  - Re-runs are idempotent.
- **When the SSD arrives.** `r2 storage migrate <disk>`:
  - It refuses unless the disk is not the SD card and the owner types the disk's name and size.
  - It erases only that disk and makes two partitions: a 64 MB LUKS2 partition for secrets and the rest as plain ext4 for bulk data.
  - It copies the area into the new LUKS2 partition with the same key, and moves bulk data (models, workspace) to the plain partition.
  - It checks the copies, then switches crypttab and fstab to the SSD.
  - After a reboot unlocks cleanly, it turns the SD card read-only.
  - It never touches any other disk.
- **Read-only SD.** Once the SSD is set up, the SD root runs read-only and the system's temporary writes go to RAM.
  - `r2 maintenance on` reboots with the SD writable, for installs and updates.
  - `r2 maintenance off` makes it read-only again.
- **Key backup.** The owner copies the key file to their Mac with a command they run themselves, so it never passes through Claude. `install.sh` prints that exact command once.

## Constraints

These carry over from the privacy core:

- Claude never sees secret values. Never print the key, the env files or the vault.
- Never touch disks other than the SD root until `migrate` is given a confirmed disk. Never touch the "Untitled" music SSD.
- Keep SSH, Tailscale, NetworkManager, Ollama and r2-screen working.
- Back up `/etc` files to `.r2bak`. `install.sh` is idempotent.
- Commit no device identifiers (the repo is public).
- Owner rules: TDD, minimal code, plain docs.

## Left to the builder

- Exact unit names and ordering.
- How to test the boot path on the Pi without bricking it. Prefer testing the mount and service dependencies with the area closed and open, and reboot only once at the end.
