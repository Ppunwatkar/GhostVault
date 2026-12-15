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
