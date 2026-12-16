# GhostVault

An offline, single-file password vault built to fix what most vaults lack:
**plausible deniability (decoy vaults)** and **fully encrypted metadata**.
There is no cloud, no network code, and no account.

## Download (no Python needed)

Get the latest app from the **Releases** page: `GhostVault-Windows.exe` for
Windows, or `GhostVault-macOS.zip` for Mac. Check its `.sha256` file first. The
apps are unsigned, so Windows or macOS will warn you (see the release notes).
It is a beta: keep another vault as a backup until 1.0.

## Quick start

Install it, then always use the installed `ghostvault` command. It's
immune to planted-module attacks; `python -m` is not fully immune
(see SECURITY_AUDIT.md, F1).

```bash
python -m venv .venv
.venv\Scripts\activate             # Windows  (macOS/Linux: source .venv/bin/activate)
pip install ".[clipboard]"

ghostvault-gui                     # the desktop window (recommended)
ghostvault init vault.bin          # or: command-line, master password + optional decoy
ghostvault open vault.bin          #     unlock (real or decoy) and use the shell
ghostvault gen 32                  #     strong random password

pip install ".[test]" && python -m pytest -q   # 88 tests (GUI tests need a display and tkinter)
```

The window needs Python's `tkinter`, which the standard python.org installer
for Windows and macOS includes (on Debian/Ubuntu: `sudo apt install python3-tk`).
Create your first vault from the unlock screen ("Create a new vault file…").

### The window ("Redacted" look, v0.6)

Paper, ink and one stamp-orange. Secrets are black bars: the list shows a bar
instead of each username (its length is random per entry, so it never reveals
how long anything is), and the password is a bar you **hold with the mouse**
to read (or press Space on it); let go and it covers itself again. Locking is
"sealing", unlocking is "breaking the seal". The look uses only your system's
own fonts (Menlo, Consolas or DejaVu Sans Mono for the mono text) and adds no
dependency. It is identical for the real vault and the decoy.

- **Unlock screen:** the same for every vault; the title bar and every message are identical whether you opened the real vault or the decoy. Nothing is remembered between runs (no recent-files list, no settings file).
- **Folders and search** (`Ctrl+F`), entry details with a masked password that **auto-hides after 10 s**, copy buttons that auto-clear the clipboard after 20 s (`Ctrl+C` password, `Ctrl+B` username).
- **One-time codes (TOTP)** with a live countdown, if you add a secret to an entry.
- **Generator:** random passwords (length, character kinds, avoid look-alikes) and **passphrases** from the EFF wordlist, with a strength estimate.
- **Health report:** weak, reused and year-old passwords, checked offline.
- **Locks itself** after 1 to 15 minutes idle (default 3), when you minimise the window, or on `Ctrl+L`. Locking wipes the screen, closes every dialog, clears the clipboard and drops the session.
- **Windows:** the window is excluded from screenshots and screen recordings (Options menu to turn off).

Shell commands: `ls`, `show N [reveal]`, `add`, `edit N`, `rm N`,
`copy N [user]`, `history N [reveal]`, `gen`, `passwd`, `addvault`, `quit`.
`addvault` lives inside the shell on purpose: it never shows up in your
terminal's command history.

### Recovery kit (Shamir shares)

Forget the master password and the vault is gone, by design. A recovery kit
splits the **master password** into N shares; any K of them bring it back and
fewer reveal nothing (3-of-5 by default, up to 10 shares).

```
ghostvault kit create vault.bin --out /Volumes/USB1     # or use the window: Vault > Recovery kit
ghostvault kit check  vault.bin                         # do this after creating, and once a year
ghostvault kit recover vault.bin                        # forgot it: unlocks, then run passwd
```

In the window: **Vault > Recovery kit…** to make shares, and **Forgot the password? Recover with shares…** on the unlock screen (it can also just test them). After a recovery GhostVault asks you to set a new master password straight away.

Rules that matter: give each share to a different person or place; never keep two together or next to the vault; **changing the master password makes the old shares recover the old password**, so make a new kit (`kit check` tells you if one has gone stale). Share files are plain text, so put them on removable media or print them, and don't leave a folder of them on your main disk. Each share carries a checksum, so a mistyped character is caught on entry.

### Verified backups

```
ghostvault backup create vault.bin /Volumes/BACKUPDRIVE/gv   # or the window: Backup > Back up now
ghostvault backup verify /Volumes/BACKUPDRIVE/gv --file vault.bin [--deep]
ghostvault backup restore /Volumes/BACKUPDRIVE/gv/<backup>.dat vault.bin [--force]
```

- A backup is the **encrypted file, copied byte for byte**. Making one needs no password.
- After copying, the backup is **read back from the drive and compared** with the original. If it doesn't match, it is removed and you get an error, never a false "done".
- The file name carries the time and the first 8 hex digits of its SHA-256, so **bit rot is detected without any extra file**. `verify --deep` goes further and opens each backup with your password (a real restore test).
- Unchanged vault: no new copy. Rotation keeps the newest 10 verified copies (`--keep N`, minimum 3) and **only ever deletes verified copies GhostVault itself named**: never a damaged one, never your other files.
- `restore` never overwrites silently: with `--force` the old file is set aside as `.replaced-<time>`, not deleted.
- It warns if the backup folder is on the same drive as the vault, since that doesn't survive a dead drive.

### Hiding the vault file

```
ghostvault init notes.bin --hide      # create it already hidden
ghostvault hide  notes.bin            # hide an existing vault; prints its new path
ghostvault unhide .notes.bin
```

In the window, "Hide the file from folder views" is ticked by default when you create a vault, and **Vault > Hide vault file from folder views** hides one that is open.

- **Windows:** the file gets the *hidden* attribute. **macOS:** the name gets a leading dot and the *hidden* flag. **Linux:** the name gets a leading dot.
- The file stays hidden when you save (GhostVault carries the marker over to the new file on every save).
- A hidden file isn't listed by file pickers, so type its exact path on the unlock screen (`~/.notes.bin`). Nothing is remembered between runs on purpose.
- **This is cosmetic.** It keeps the file off the Desktop, out of casual browsing and out of thumbnails. "Show hidden files" or a search finds it again, and so would anyone who knows to look. What really protects you is that the file has no header and looks like random bytes. The *program* is not hidden either: it appears in the process list and wherever you installed it, and a determined person on your unlocked machine can find both. Hide the shortcut yourself by giving it a neutral name.

### Auto-lock with your own time

- **Window:** Options > Auto-lock after > a preset (1 to 15 minutes), or **Custom…** for any whole number of minutes from 1 to 1440 (24 hours). Start with a time already set: `ghostvault gui --autolock 20m` (also `90s`, `2h`; a bare number means minutes).
- **Terminal:** `ghostvault open --autolock 5m` (10 seconds to 24 hours; `90`, `90s`, `5m`, `2h`), or `autolock 10m` inside the shell.
- The lock also triggers on minimise. Locking wipes the screen, closes dialogs, clears the clipboard and drops the session.
- The chosen time is **not saved**: the next start uses the default (3 minutes in the window, 2 in the terminal) unless you pass `--autolock` again. Saving it would mean a settings file, and this tool leaves none behind.

Tip: give the file a dull name (for example `backup_2024.dat`). Nothing inside
it identifies it as a vault.

## What it does that most vaults don't

| Gap in most vaults | How GhostVault handles it |
|---|---|
| A forced unlock exposes everything | A **decoy password** opens a separate, believable vault. The program behaves identically for either. |
| You can prove a hidden vault exists | **Every file has 4 slots** and unused slots are random bytes, indistinguishable from ciphertext. Nobody can tell whether a file holds 1, 2, 3 or 4 vaults. |
| The file announces what it is | **No header, magic bytes or version field.** The whole file looks like random noise. |
| Metadata leaks (site names, entry count, dates) | Every field, timestamp and password history lives inside the encrypted slot, **padded to a fixed size**. A vault with 0 entries and one with 1,000 produce the same file size. |
| Timing reveals which vault opened | Unlocking tries the key on **every slot, with no early exit**. |
| Encrypted blocks can be shuffled | Each slot's position is bound into the authenticated data, so swapping or moving slots is detected. |
| Passwords leak through clipboard history | Clipboard auto-clears after 20s (only if it still holds the secret). On Windows the data is **excluded from Win+V history and cloud clipboard sync**. |
| A crash corrupts the vault | Writes are **atomic** (temp file, fsync, rename). |
| Idle unlocked vaults | **Auto-lock** after idle time (CLI: 2 min, `--autolock N`; window: 1 to 15 min), and on minimise. |
| Two windows overwrite each other | Saving **refuses if the vault changed elsewhere**, instead of silently erasing data. |
| Crash dumps and memory scraping | Core dumps disabled. On Linux, other programs can't attach to or read the process. |
| Malicious text in entries | Terminal escape codes and right-to-left URL tricks are **neutralised on display**. |

## Cryptography

All of it comes from libsodium (PyNaCl). Nothing is home-made.

- **Argon2id**: 3 passes, 256 MiB memory per key derivation. Each password guess costs an attacker that much, which kills GPU cracking. The parameters are fixed by the format rather than stored, because storing them would make the file recognisable.
- **XChaCha20-Poly1305**: authenticated encryption with a fresh random 192-bit nonce on every save.
- **File layout:** `salt(16) | 4 × [nonce(24) | ciphertext(128 KiB) | tag(16)]`, 524,464 bytes in total.

## Using the decoy well

- Fill the decoy with **real but low-value** accounts (shopping, streaming, forums). An empty decoy is suspicious.
- Open it now and then, so it looks used.
- Never tell anyone how many passwords the file has. The format itself proves nothing.

## Honest limitations

Read these before relying on the tool.

1. **Malware on an unlocked machine can still steal secrets.** No vault fixes this. Use hardware security keys for critical accounts.
2. **Snapshot comparison.** An attacker who has two copies of your file from different times can see which slot changed. It doesn't reveal contents, but it shows which region is active. Keep old backups as safe as the vault itself. Every backup is another snapshot, so a stack of them makes this comparison easier: keep the backup drive private.
3. **Adding a vault later** (`addvault`) requires entering *every* other vault's password. Leave one out and that vault can be overwritten.
4. **Python can't guarantee memory wiping.** Secrets may stay in RAM or swap until overwritten. Enable encrypted swap or full-disk encryption.
5. **SSDs keep old blocks.** Old versions of the file may be physically recoverable from the drive. Full-disk encryption covers this.
6. **File modification time** shows when the vault was last saved, but not which vault.
7. Each vault holds about **128 KiB of compressed data**, roughly a few thousand entries. You get a clear error, never corruption, if one fills up.
8. The code is **not independently audited**. See SECURITY_AUDIT.md for the self-audit. Keep a KeePassXC export as a fallback until you trust it.
9. **Clipboard (GUI).** On Windows copied secrets are kept out of clipboard history and cloud sync. On macOS/Linux the window uses Tk's plain clipboard, which a clipboard manager may record. Text you select and copy by hand (for example from the notes box) is never auto-cleared.
10. **The strength estimate is optimistic for passwords a person invented.** It is accurate for generated passwords and passphrases, but a human-made pattern like `Tr0ub4dor&3` scores far higher than a real attacker's guessing would. Treat "Weak" as a firm warning and "Strong" as a hint, not a promise.
11. **One-time codes live in the same vault as the passwords.** One stolen vault gives up both factors. For your most important accounts keep the code in a separate authenticator or use a hardware key.
12. The window was tested on Linux (216 automated tests plus a visual check). The **Windows-only parts** (clipboard history exclusion, screenshot protection) follow Microsoft's documented APIs but have not been run on Windows or macOS yet.

13. **Recovery kit:** a dishonest share holder can hand you a wrong share (the shares are not verifiable); the vault check catches it, but not who did it. Anyone who collects K shares has your master password, so choose holders and K with that in mind. A kit protects the password at the moment it was made.
14. **Backups don't protect against a vault that was already damaged or deleted by mistake before the backup ran**; keep several versions (the default does). A backup is only as private as its drive.

15. **Hidden file:** see "Hiding the vault file" above. It is cosmetic. The Windows and macOS hiding code has not been run on those systems (on Linux the dot-prefix behaviour is tested, and the macOS flag logic is tested only against a simulation).

## Credits and licensing

The feature ideas (folders, one-time codes, passphrases, health report, lock on
minimise, hide from screen capture) were inspired by [KeePassXC](https://keepassxc.org),
which is licensed GPL-2/GPL-3. **No KeePassXC code was copied**: everything here
was written from public standards (RFC 6238 for one-time codes, tested against
its official test vectors). Keeping it that way matters: copying GPL code would
require GhostVault itself to be released under the GPL.

`ghostvault/data/eff_large_wordlist.txt` is the EFF Long Wordlist, licensed
CC BY 3.0 US (see `ghostvault/data/WORDLIST_LICENSE.txt`).

GhostVault itself is released under the MIT License (see `LICENSE`). The EFF
wordlist keeps its own CC BY 3.0 US license, noted above. The software comes
with no warranty; see "Honest limitations" and SECURITY_AUDIT.md.

## Roadmap ideas

- YubiKey challenge-response as a second unlock factor
- Lock when the operating system locks the screen
- Import from a KeePassXC CSV export
- Packaged Windows app (a single .exe) so no Python install is needed
