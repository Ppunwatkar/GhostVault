# GhostVault security audit (v0.1 → v0.2)

**Scope:** every module (crypto, container, data model, CLI, clipboard), the
file format, the deniability design, the process environment, and dependencies.

**Method:**
- manual adversarial review
- `bandit` static analysis
- fuzzing the file parser (random files and bit flips)
- working proof-of-concept exploits for the serious findings
- one regression test per fix (35 tests, all passing)

**Result:** the cryptography and file format held up. Every finding was in the
code *around* the crypto: how the program starts, saves, prints and cleans up.
That is also where most real-world password-manager bugs are found.

## Findings and fixes

| # | Severity | Finding | Proven? | Fix | Test |
|---|---|---|---|---|---|
| F1 | **Critical** | **Import hijacking.** `python -m` searches the current folder first, so a planted `getpass.py` captured the master password. | Yes, PoC captured the password | Installed `ghostvault` command (never searches the current folder; verified immune to 6 planted modules). `python -m` now refuses to start if the folder contains other Python code. | `test_F1_*` |
| F2 | High | **Silent data loss.** Two windows on the same vault: the second save erased the first window's changes. | Yes, PoC lost an entry | Each session remembers its slot; saving refuses if the slot changed on disk. File lock (POSIX) around read-modify-write. | `test_F2_*` |
| F3 | Medium | **Clipboard left holding the secret** if copying half-failed, or if the terminal was closed or killed. | Code review | Secret tracked before copying. SIGHUP/SIGTERM/SIGQUIT handlers, and a Windows console-close handler, wipe the clipboard first. | `test_F3_*`, `test_F10_*` |
| F4 | Medium | **Terminal escape injection.** Stored text with escape codes could retitle the window, write the clipboard (OSC 52), fake output, or spoof URLs with right-to-left overrides. | Yes, end-to-end | All output passes through `safe()`, which neutralises control and invisible formatting characters. | `test_F4_*` |
| F5 | Medium | **Deniability leak via shell history.** `ghostvault add-vault` in bash history proved that a file held more than one vault. | Design review | `add-vault` moved inside the shell (`addvault`), which keeps no history. `init` prints the same text whether or not a decoy was made. | e2e run |
| F6 | Low | `history` printed old passwords unmasked. `aaaaaaaaaaaa` was accepted as a master password. | Yes | History masked unless `reveal`. Passwords must have 12+ characters and 6+ distinct characters, with no edge spaces. | `test_F6_*` |
| F7 | Low | Parser read the whole file before checking its size (a planted 4 GB file could exhaust RAM). | Code review | Size checked with `fstat` first. | `test_F7_*` |
| F8 | Low | `.gv-` temp-file prefix identified the app. `create` had a check-then-create race. | Code review | Generic temp names. `O_EXCL` atomic create. | `test_F8_*` |
| F9 | Low | With no real terminal (some IDE consoles), getpass **echoed the password**. Crashes could write core dumps containing secrets. Same-user programs could read process memory (Linux). | Yes | Refuses to run without a secure terminal. Core dumps disabled. Process marked non-dumpable (`PR_SET_DUMPABLE=0`) on Linux. | `test_F9_*` |
| F10 | Low | Auto-lock during a hidden prompt left terminal echo off. | Code review | Terminal settings restored during clean-up. | `test_F10_*` |
| F11 | Low | Dependencies unpinned (supply-chain risk). | — | Exact versions pinned. Hash-pinning documented. | — |

**Fuzzing:**
- 25 random vault-sized files: none opened, nothing crashed.
- 150 random bit flips in a real vault: each one was rejected or left other vaults intact, with no crash and no wrong decryption.

## What was checked and found sound

- **Crypto:** libsodium Argon2id at 256 MiB and XChaCha20-Poly1305, with random 192-bit nonces (reuse is negligible). Slot index and salt are authenticated, so moved or swapped slots are rejected.
- **Unlock timing:** the same work is done whichever slot matches.
- **Format:** no header or magic bytes, constant size, and empty slots that can't be told apart from used ones (entropy above 7.99 bits/byte).
- **Saves:** atomic (temp file, fsync, rename, directory fsync).
- **Process list:** clipboard helpers on macOS and Linux receive secrets through stdin, never command-line arguments.
- **Untrusted parsing:** JSON and zlib only ever run on data that already passed authentication.

## Residual risks (inherent; documented, not fixable in code)

1. **Malware on an unlocked machine.** No vault can stop this. Use hardware keys for critical accounts.
2. **`python -m` from a hostile folder.** Python's own launcher loads `types` and `importlib` before any GhostVault code runs. **Always use the installed `ghostvault` command.**
3. **Snapshot comparison.** Two copies of the file from different times show which slot changed (but not its contents).
4. **Shared salt.** One attacker guess tests all 4 slots at once, worth up to 2 bits (4×). This was chosen over 4× slower unlocking for you.
5. **Rollback.** An attacker could swap in an older copy of your file without you noticing.
6. **Python memory.** Strings can't be wiped. Use full-disk encryption and encrypted swap.
7. **Windows-only code paths** (clipboard flags, console-close handler) were written to Microsoft's documented APIs but could not be run in this Linux test environment.
8. **Not independently audited.** This review was done by the same AI that wrote the code. Treat it as a strong first pass, not a certification.

---

# Addendum: v0.3 (desktop window and new features)

**Scope:** `gui.py`, `totp.py`, `generator.py`, `health.py` and the clipboard
changes. **This pass was lighter than the one above**: automated tests on a
virtual display, a visual check of every screen, and `bandit` (0 medium, 0
high). It did not repeat the proof-of-concept exploit hunt, and the GUI's
input handling was not fuzzed.

## Checked by tests (88 pass, 26 of them drive the real window)

| Property | Test |
|---|---|
| Title bar and all messages identical for real and decoy vault | `test_title_is_identical_*`, `test_wrong_password_*` |
| After locking, no title, username, password or note remains in any widget | `test_lock_wipes_screen_*` |
| Locking also destroys open dialogs (a revealed password in an editor can't linger) | `test_lock_also_destroys_open_dialogs` |
| Clipboard cleared on lock, on timeout, and on quit, but not if the user copied something else since | `test_clipboard_*`, `test_quit_*` |
| Idle, minimise and activity behave as designed | `test_idle_autolock`, `test_minimising_locks`, `test_activity_*` |
| Revealed password re-hides itself after 10 s | `test_revealed_password_hides_itself` |
| Terminal-style tricks (escape codes, right-to-left overrides) in stored text are neutralised on screen | `test_hostile_text_*` |
| A save blocked by another window rolls back memory and tells the user | `test_conflict_*`, `test_edit_records_history_*` |
| Nothing is written to disk besides the vault file (no settings, no recent list) | `test_nothing_is_written_*` |
| One-time codes match the official RFC 6238 vectors (SHA-1/256/512) | `test_totp_rfc6238_vectors` |

## Defects found while building (and fixed)

| # | Kind | Finding | Fix |
|---|---|---|---|
| G1 | Functional | After saving an entry, a late "folder selected" event rebuilt the list and dropped the selection, so the detail pane went blank. Found by the GUI tests. | The folder handler now refreshes only when the filter really changes. |
| G2 | Layout | The detail pane cut off the password, website and one-time code, and clipped the Delete button. Found by looking at the rendered window. | Buttons moved onto the caption row, compact widths, wider pane. Re-rendered and confirmed. |
| G3 | Hygiene | The refresh timer kept running after the window closed. | Timer is cancelled on close. |

## New residual risks

See README "Honest limitations" 9 to 12: Tk's clipboard on macOS/Linux,
hand-copied text is never auto-cleared, the strength estimate is optimistic for
human-made passwords, one-time codes share the vault with their passwords, and
the Windows-specific code has not been run on Windows.

The GUI also inherits residual risks 1 and 6 above: malware on an unlocked
machine can read the screen or memory, and Tk widgets hold Python strings that
cannot be wiped.

**Licensing note:** features were inspired by KeePassXC (GPL) but no code was
copied; everything was written from public standards.


---

# v0.4 addendum: recovery kit and verified backups

Same caveat as before: this is a **self-review by the AI that wrote the code**,
not an independent audit.

## What was added
Shamir secret sharing over GF(256) (`shamir.py`), a share format and kit logic
(`kit.py`), verified rotating backups (`backup.py`), CLI commands and window
dialogs. 65 new automated tests (34 kit, 21 backup, 4 end-to-end command-line
tests with the real key derivation, 6 window tests).

## Design decisions
| Decision | Reason |
|---|---|
| Only the master password is split, not a separate recovery key | A second key would need its own slot or header, which would break "no header, nothing identifies the file". |
| Share = version, kit id, K, N, x, 64 data bytes, 4-byte checksum; checksum is **not** derived from the password | A mistyped share is caught on entry; the checksum leaks nothing about the secret. |
| `create_kit` self-tests two subsets of shares before handing them out | A bad split can never be released. |
| Secret padded to 64 bytes, zero padding checked on recovery | Hides the password length and gives a built-in integrity check. |
| Backup file name includes the SHA-256 prefix | Bit rot is detectable with no manifest, so a backup folder holds only vault-shaped files. |
| Verify by read-back with the page cache dropped where the OS allows | A copy that "succeeded" into the cache but not onto the drive is caught. |
| Rotation counts and deletes only verified files with matching names | A corrupt backup can't push a good one out, and unrelated files are never touched. |
| `restore` sets aside, never deletes, an existing file, and rolls back on failure | Restoring can't lose the current vault. |

## Attack surface review
| Item | Result |
|---|---|
| Forged or tampered share | Detected by checksum, or by the vault refusing the recovered password. Tested for every single-character typo. |
| Shares from different kits mixed | Rejected by kit id (CLI and window). |
| Fewer than K shares | Reveal nothing (uniformity tested); program stops asking after K. |
| Shares at rest | Plain text files, 0600 in a 0700 folder, never overwritten (`O_EXCL`). `.gitignore` blocks them. **Residual:** a file on disk can outlive deletion (SSD), so removable media is advised. |
| Stale kit after password change | `kit check` reports it; the CLI and window warn after `passwd`. |
| Decoy and kit | The window checks the password opens the **same** vault as the open session, so a decoy password can't be mistaken for the real one. A kit of the decoy password is possible and works for that vault. |
| Backup deletes wrong files | Property tests: corrupt, foreign, differently-named and symlinked files are never removed; the just-made backup is never removed, even with a wrong clock. |
| Backups and deniability | Each backup is another snapshot (residual risk 2 grows). The README says so. |
| Secrets in the window | Shares live in a Tk text widget and are cleared on close, on lock and on quit; dialogs are hidden from capture on Windows (untested). |

## Not verified
Windows- and macOS-specific code paths (cache bypass with `F_NOCACHE`, screenshot protection) have only been reviewed, not run. Shamir sharing is not verifiable secret sharing: a dishonest holder can submit a wrong share.


---

# v0.5 addendum: hidden vault file and custom auto-lock

Self-review again, not an independent audit.

| Item | Result |
|---|---|
| A save replaces the file with a fresh one, which would silently make a hidden vault visible again | The writer copies the hidden marker to the new file before the swap (`hidefile.carry_over`). Tested on Linux, and on macOS only against a simulation. |
| Windows may refuse to replace a hidden file | On a permission error the old file's attribute is cleared and the swap retried; the new file already carries the attribute. **Not run on Windows.** |
| Hiding renames the file, which could overwrite something | `hide` and `unhide` refuse if the target name exists. Tested. |
| `hide` on a non-vault file | The command checks the file is vault-sized first. Tested. |
| Hiding gives a false sense of safety | README says plainly it is cosmetic and what still reveals the file (hidden-file view, search, process list). |
| Backup names from a hidden file | The stem ignores the leading dot, so backups are named normally. Tested. |
| Auto-lock values | Range-checked everywhere (10 s to 24 h in the terminal, 1 to 1440 min in the window); bad input is rejected, never silently clamped. Tested, including that the window really locks at the chosen time and not before. |
| Custom time not persisted | By design: no settings file. Documented. |

**Not done:** hiding the *program itself* (process list, install folder, taskbar entry). A normal user-level program cannot do this reliably on every platform, and pretending otherwise would be misleading.


---

# v0.5.1 addendum: attacker-style penetration test

Method: pulled the live GitHub repo and compared it to the local source (identical, 31 tracked files); scanned the
files and the whole git history for secrets, vault files and identity leaks; ran `pip-audit` on the pinned
dependencies (no known vulnerabilities) and `bandit` (no medium or high findings); then wrote attack scripts:
malformed-but-authenticated vault payloads, a decompression bomb, 20,000 fuzzed share strings, every one-character
edit of a share, forged shares with valid checksums, crafted share fields, random backup histories with wrong
clocks, corruption and junk files (60 runs), restore and hide edge cases, and GUI abuse (the window locking itself
while a dialog is open, odd file paths, a vault file moved under an open window).

**Same caveat as before: this was done by the AI that wrote the code. It is not an independent audit.**

## Found and fixed
| # | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| P1 | Medium | Saving a vault that is reached through a symlink replaced the link with a private copy, so the real vault silently stopped updating. | Writes resolve the link first. | `test_P1_*` |
| P2 | Low-Med | A vault whose decrypted data was malformed (wrong types, missing fields, not zlib) crashed the program with an uncaught exception, in the window or the terminal. Needs a valid password for that slot, so it can't be done to someone else's vault, but a damaged or imported slot hit it. | `Vault.from_bytes` validates every field and raises one clean "damaged" error. | `test_P2_*` (9 cases) |
| P3 | Low-Med | A 140 KB authenticated payload expanded to 140 MB in memory. | Decompression is capped at 16 MiB. | `test_P3_*` |
| P4 | Medium | If one share file already existed, `kit create` wrote the other shares anyway and left them behind as loose secret material. | All-or-nothing: checks first, and removes anything it wrote if anything fails. | `test_P4_*` |
| P5 | Low | A share could be written two ways (stray bits in the last character) and a share claiming `n` above the 10-share limit was accepted. | Parser requires the canonical encoding and the limit. | `test_P5_*` |
| P6 | Low | `backup restore --force` onto a folder moved the folder aside. | Refused. | `test_P6_*` |
| P7 | Medium | A file in the backup folder named like a backup but with an impossible date (`v-99999999-999999-abcdef12.dat`) crashed `backup create`, `verify` and the window's backup list for everyone using that folder. | Such names are treated as "not ours" and never touched. | `test_P7_*` |
| P8 | Low | Durations accepted non-ASCII digits (`٥m`, full-width `５m`). | ASCII digits only. | `test_P8_*` |
| P9 | Medium | If the vault file vanished, was on a read-only drive or the disk was full, saving raised a raw OS error. In the window the entry stayed in memory but not on disk. | All write failures become a clean "Not saved" error and the existing roll-back runs. | `test_P9_*`, `test_P12_*` |
| P10 | Low | `backup verify --deep` asked for a password without turning off core dumps. | Hardening is applied first. | `test_P10_*` |
| P11 | Low | If auto-lock fired while the backup folder picker or the deep-verify password prompt was open, the window raised an exception when the dialog returned. | The session is re-checked after each blocking dialog. | `test_P11_*` |
| P13 | Low | `ghostvault-gui --autolock=5m` (with an equals sign) was taken as a file name. | Proper option parsing; unknown options are errors. | `test_P13_*` |

## Found, not a code bug: needs your action
| # | Finding |
|---|---|
| R1 | **Your v0.4 commit (`baadecb`) still shows your real name and `mikko@...local` hostname in public history.** The v0.5 commit was fixed, the one before it was not. Rewriting history and force-pushing fixes the branch. Old commit pages can stay reachable by their hash on GitHub for a while (cached views, forks); GitHub support can purge them. |

## Reviewed and accepted (documented, not changed)
* Backup names carry an unauthenticated timestamp. Someone who can write into your backup folder could plant files with future dates to push real backups out of rotation. They could equally delete the folder. Keep the backup drive private.
* The window's "Recover with shares" box shows the pasted shares in plain text (the terminal version hides them). Shoulder-surfing needs K shares to matter.
* One dishonest share holder who has already seen the other K-1 shares could forge the K-th; the result still has to open a vault in the file, so it only produces a failure.
* No unlock attempt limit exists. The file is offline, so an attacker with it can guess without any limit; only Argon2 (256 MiB, 3 passes) slows them. Use a long passphrase.
* The clipboard behaviour, in-memory secrets, same-user malware and the Windows/macOS-specific code remain as listed in README limitations 1, 4, 9 and 12.

## Not found
No way to open a vault without its password, no plaintext or key material written to disk, no secrets or vault files in the repo or its history, no known-vulnerable dependency, no crash from 20,000 fuzzed shares, no violation of the backup-rotation rules in 60 random histories with corruption and clock changes.


# v0.6.0 addendum: "Redacted" interface

A presentation change, no change to the cryptography or file format.
* The entry list no longer shows usernames. Each row shows a redaction bar
  whose length is derived from the entry id, not from any secret, so it leaks
  nothing about length. This also reduces shoulder-surfing exposure.
* The password is a bar revealed only while the mouse button is held (or via
  Space); release, lock, idle and the 10 s limit all cover it again.
* Real and decoy vaults still render identically (test added).
* Tested on Linux (Tk 8.6, Xvfb) only. The Windows and macOS look, including
  rotated stamp text and system fonts, has not been run on those systems.
* Self-review by the same AI that wrote the code, not an independent audit.
