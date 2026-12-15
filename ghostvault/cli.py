"""Command-line interface.

    ghostvault init [FILE]     create a vault file (+ optional decoy)
    ghostvault open [FILE]     unlock (real or decoy) and work in a shell
    ghostvault gen  [LENGTH]   print a strong random password
    ghostvault gui  [FILE]     open the desktop window (--autolock 5m sets the idle lock)
    ghostvault hide FILE       hide the vault file from folder views (unhide to undo)

    ghostvault kit create  [FILE]   split your password into recovery shares
    ghostvault kit check   [FILE]   test that your shares still work
    ghostvault kit recover [FILE]   unlock with shares if you forgot the password

    ghostvault backup create  FILE DEST   verified, dated copy of the vault
    ghostvault backup verify  DEST        check every backup (add --deep to open them)
    ghostvault backup restore BACKUP FILE bring a backup back (never overwrites silently)

Adding further hidden vaults is done inside the shell ('addvault'), so it never
appears in your terminal's command history.

Design rule: the program behaves IDENTICALLY whichever vault (real or decoy)
was opened. It never prints slot numbers or how many vaults exist.
"""

import argparse
import getpass
import os
import sys
import threading
import unicodedata
import warnings
from datetime import datetime

from . import backup as backup_mod
from . import clipboard, container, hardening, hidefile
from . import kit as kit_mod
from .vault import Session, create_vault, generate_password, password_problem

DEFAULT_FILE = "vault.bin"
AUTOLOCK_SECONDS = 120
CLIPBOARD_SECONDS = 20


# ------------------------------------------------------------- helpers --

def ask_secret(prompt):
    # If there is no real terminal, getpass would silently fall back to
    # ECHOING the password on screen (e.g. in some IDE consoles). Refuse.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            die("No secure terminal available (your password would be shown). "
                "Run GhostVault in a real terminal window.")


def ask_new_password(label):
    while True:
        p1 = ask_secret(f"New {label} password: ")
        problem = password_problem(p1)
        if problem:
            print(f"  {problem}")
            continue
        if ask_secret(f"Repeat {label} password: ") != p1:
            print("  Passwords did not match.")
            continue
        return p1


def yes(prompt):
    return input(f"{prompt} [y/N]: ").strip().lower() in ("y", "yes")


def safe(value) -> str:
    """Neutralise terminal-control and invisible characters before printing.
    Stored text containing escape sequences could otherwise re-title the
    window, write to the clipboard (OSC 52), hide or fake output, or use
    right-to-left overrides to disguise a URL."""
    out = []
    for ch in str(value):
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Zl", "Zp") or (cat == "Cf" and ch != "‍"):
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def fmt_time(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


AUTOLOCK_MIN_SECONDS = 10
AUTOLOCK_MAX_SECONDS = 24 * 3600


def parse_duration(text, default_unit="s"):
    """'90' (default unit), '45s', '5m' or '2h' -> seconds. Raises ValueError."""
    text = str(text).strip().lower()
    units = {"s": 1, "m": 60, "h": 3600}
    unit = default_unit
    if text and text[-1] in units:
        unit, text = text[-1], text[:-1].strip()
    if not (text.isascii() and text.isdigit()):
        raise ValueError("use a whole number, optionally followed by s, m or h (for example 90s, 5m, 2h)")
    seconds = int(text) * units[unit]
    if not AUTOLOCK_MIN_SECONDS <= seconds <= AUTOLOCK_MAX_SECONDS:
        raise ValueError("choose between 10 seconds and 24 hours")
    return seconds


def duration_arg(default_unit="s"):
    """argparse `type=` for an auto-lock time."""
    def convert(text):
        try:
            return parse_duration(text, default_unit)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(str(exc))
    return convert


def die(msg, code=1):
    print(msg, file=sys.stderr)
    hardening.run_cleanups()
    sys.exit(code)


# ------------------------------------------------------------ commands --

def cmd_init(args):
    path = args.file
    if os.path.exists(path):
        die(f"{path} already exists.")
    print("Creating your vault file. Choose a strong master password.")
    master = ask_new_password("master")
    decoy = None
    if yes("Also create a decoy vault (a second password that opens a "
           "believable, low-value vault)?"):
        while True:
            decoy = ask_new_password("decoy")
            if decoy != master:
                break
            print("  The decoy password must differ from the master password.")
    print("Deriving keys (this takes a moment by design)...")
    container.create_empty(path)
    try:
        create_vault(path, master)
        if decoy:
            create_vault(path, decoy, known_passwords=[master])
    except BaseException:
        os.remove(path)
        raise
    if getattr(args, "hide", False):
        try:
            path = hidefile.hide(path)
        except (hidefile.HideError, OSError) as e:
            print(f"Note: the vault was created but could not be hidden ({e}).")
    # Same output either way, so screen history doesn't reveal a decoy exists.
    print(f"Created {path}. Clear this terminal's scrollback if others can see it.")


def cmd_gui(args):
    from . import gui            # imported here so the CLI never needs tkinter
    argv = [args.file] if args.file else []
    if args.autolock:
        argv += ["--autolock", f"{args.autolock}s"]
    gui.main(argv)


def cmd_gen(args):
    print(generate_password(args.length, symbols=not args.no_symbols))


def cmd_open(args):
    path = args.file
    if not os.path.exists(path):
        die(f"{path} not found. Create one with: ghostvault init {path}")
    hardening.harden()
    hardening.add_cleanup(clipboard.clear_now)
    try:
        session = Session.open(path, ask_secret("Password: "))
    except container.ContainerError as e:
        die(str(e))
    if session is None:
        die("Could not open the vault.")       # same message for every failure
    hardening.add_cleanup(session.lock)
    Shell(session, args.autolock).run()


# ----------------------------------------------------- recovery kit ------

def _open_or_die(path, password):
    try:
        session = Session.open(path, password)
    except container.ContainerError as e:
        die(str(e))
    if session is None:
        die("Could not open the vault.")
    return session


def cmd_kit_create(args):
    path = args.file
    if not os.path.exists(path):
        die(f"{path} not found.")
    if args.out and args.screen:
        die("Choose --out or --screen, not both.")
    hardening.harden()
    print("A recovery kit lets people you trust bring your vault back together, "
          f"if {args.needed} of {args.total} of them cooperate.")
    pw = ask_secret("Master password of the vault to protect: ")
    _open_or_die(path, pw).lock()                  # proves the password is right
    try:
        kit_id, shares = kit_mod.create_kit(pw, args.needed, args.total)
    except kit_mod.ShareError as e:
        die(str(e))
    label = shares[0].kit_label
    if args.screen:
        print(f"\nKit ID {label}. Write each share down on its own piece of paper.")
        for s in shares:
            input(f"\nPress Enter to show share {s.x} of {s.n} (make sure nobody is looking)... ")
            print(kit_mod.share_file_text(s))
        print("Clear this terminal's scrollback now (Cmd+K on macOS).")
    else:
        out = args.out or f"ghostvault-kit-{label}"
        try:
            paths = kit_mod.write_share_files(out, shares)
        except FileExistsError:
            die(f"A share file already exists in {out}; choose a new folder with --out.")
        print(f"\nKit ID {label}: wrote {len(paths)} share files to {out}/")
        print("These are plain text files on this disk. Move each one to its own USB "
              "stick or print it, then delete the folder. (Deleting does not erase "
              "data on an SSD; writing straight to a USB stick with --out is better.)")
    print(f"\nAny {args.needed} of the {args.total} shares recover the password; fewer reveal nothing.")
    print("Give each share to a different person or place. Never keep two together, "
          "and never store one next to the vault file.")
    print("Test it now:   ghostvault kit check " + path)
    print("If you ever change the master password, this kit stops working: make a new one.")


def _collect_shares():
    shares = []
    print("Enter your shares one at a time (they stay hidden). "
          "Typing a blank line finishes.")
    while True:
        needed = shares[0].k if shares else None
        text = ask_secret(f"Share #{len(shares) + 1}"
                          + (f" (need {needed})" if needed else "") + ": ").strip()
        if not text:
            break
        try:
            s = kit_mod.parse_share(text)
        except kit_mod.ShareError as e:
            print(f"  {e}")
            continue
        if shares and s.kit_id != shares[0].kit_id:
            print("  That share belongs to a different kit; not added.")
            continue
        if any(s.x == t.x for t in shares):
            print("  You already entered that share.")
            continue
        shares.append(s)
        print(f"  OK ({len(shares)} of {s.k} needed)")
        if len(shares) >= s.k:
            break
    if not shares:
        die("No shares entered.")
    if len(shares) < shares[0].k:
        die(f"Need {shares[0].k} shares; only {len(shares)} entered.")
    return shares


def _session_from_shares(path):
    shares = _collect_shares()
    try:
        pw = kit_mod.recover(shares)
    except kit_mod.ShareError as e:
        die(str(e))
    try:
        session = Session.open(path, pw)
    except container.ContainerError as e:
        die(str(e))
    if session is None:
        die("The shares fit together, but the password they give does not open any "
            "vault in this file. The kit may be out of date (was the password "
            "changed since?), or belong to a different file, or one share is wrong.")
    return session


def cmd_kit_check(args):
    if not os.path.exists(args.file):
        die(f"{args.file} not found.")
    hardening.harden()
    _session_from_shares(args.file).lock()
    print("Good: these shares recover a password that opens a vault in this file.")


def cmd_kit_recover(args):
    if not os.path.exists(args.file):
        die(f"{args.file} not found.")
    hardening.harden()
    hardening.add_cleanup(clipboard.clear_now)
    session = _session_from_shares(args.file)
    hardening.add_cleanup(session.lock)
    print("Recovered and unlocked. Choose a new master password now with the "
          "'passwd' command, then make a new recovery kit.")
    Shell(session, args.autolock).run()


# ------------------------------------------------- hide file on disk -----

def cmd_hide(args):
    try:
        container.read_bytes(args.file)                  # must be a vault-sized file
        new = hidefile.hide(args.file)
    except (hidefile.HideError, container.ContainerError, OSError) as e:
        die(str(e))
    print(f"Hidden. The vault file is now: {new}")
    print("Open it with that exact path (file pickers won't list hidden files).")
    print("This only keeps it off the Desktop and out of casual browsing; "
          "'show hidden files' or a search will still find it.")


def cmd_unhide(args):
    try:
        new = hidefile.unhide(args.file)
    except (hidefile.HideError, OSError) as e:
        die(str(e))
    print(f"The vault file is now visible as: {new}")


# ------------------------------------------------------------ backups ----

def cmd_backup_create(args):
    try:
        r = backup_mod.create_backup(args.file, args.dest, keep=args.keep)
    except (backup_mod.BackupError, container.ContainerError, OSError) as e:
        die(str(e))
    if r.status == "unchanged":
        print(f"Nothing has changed since the newest backup ({os.path.basename(r.path)}); "
              "no new copy was made.")
    else:
        print(f"Backed up to {r.path}")
        print("  Verified: read back from the drive and compared byte for byte.")
        print(f"  {r.valid_count} verified backup(s) kept"
              + (f"; removed {len(r.pruned)} older one(s)." if r.pruned else "."))
    for w in r.warnings:
        print("Warning: " + w)


def cmd_backup_verify(args):
    items = backup_mod.list_backups(args.dest)
    if not items:
        die("No GhostVault backups found in that folder.")
    password = None
    if args.deep:
        hardening.harden()                  # no core dumps while a password is in memory
        password = ask_secret("Password (used to open each backup; ~1 s each by design): ")
    bad = 0
    print("Backups, newest first:")
    for b in items:
        line = f"  {b.status.upper():<10} {fmt_time(b.taken)}  {b.name}"
        if not b.ok:
            bad += 1
        elif args.deep:
            try:
                info = backup_mod.deep_check(b.path, password)
            except container.ContainerError:
                info = None
            if info is None:
                bad += 1
                line += "  -> that password does NOT open it"
            else:
                line += f"  -> opens, {info['entries']} entries"
                if info["last_modified"]:
                    line += f", last change {fmt_time(info['last_modified'])}"
        print(line)
    if args.file:
        try:
            state, newest = backup_mod.status_vs_vault(args.file, args.dest)
        except (container.ContainerError, OSError) as e:
            die(str(e))
        print({"current": "The newest backup matches your current vault.",
               "outdated": "Your vault has changed since the newest backup: back up again.",
               "none": "There is no good backup of this vault yet."}[state])
        if state != "current":
            bad += 1
    print(f"\n{len(items) - sum(not b.ok for b in items)} of {len(items)} backups verified"
          + ("." if not bad else "; see the problems above."))
    sys.exit(1 if bad else 0)


def cmd_backup_restore(args):
    try:
        target, replaced = backup_mod.restore(args.backup, args.file, force=args.force)
    except (backup_mod.BackupError, container.ContainerError, OSError) as e:
        die(str(e))
    print(f"Restored {args.backup} to {target}")
    if replaced:
        print(f"The file that was there before is kept as {replaced}")
    print(f"Check it opens with the password you remember:  ghostvault open {target}")


# --------------------------------------------------------------- shell --

class Shell:
    def __init__(self, session, autolock):
        self.s = session
        self.autolock = max(10, autolock)
        self.timer = None
        self.listing = []

    # auto-lock: if idle too long, wipe and exit the process
    def _arm(self):
        if self.timer:
            self.timer.cancel()
        self.timer = threading.Timer(self.autolock, self._autolock_fire)
        self.timer.daemon = True
        self.timer.start()

    def _autolock_fire(self):
        hardening.run_cleanups()               # clipboard, session, terminal
        print(f"\n[auto-locked after {self.autolock}s idle]", flush=True)
        os._exit(0)

    def run(self):
        print(f"Unlocked. Auto-lock after {self.autolock}s idle. Type 'help'.")
        try:
            while True:
                self._arm()
                try:
                    line = input("vault> ").strip()
                except EOFError:
                    break
                if not line:
                    continue
                cmd, _, rest = line.partition(" ")
                if cmd in ("quit", "exit", "lock"):
                    break
                handler = getattr(self, "do_" + cmd.replace("-", "_"), None)
                if handler is None:
                    print("Unknown command. Type 'help'.")
                    continue
                try:
                    handler(rest.strip())
                except container.ContainerError as e:
                    print(f"Not saved: {e}")
                except (ValueError, IndexError) as e:
                    print(f"Error: {e}")
        except KeyboardInterrupt:
            print()
        finally:
            if self.timer:
                self.timer.cancel()
            hardening.run_cleanups()
            print("Locked.")

    def _pick(self, arg):
        if not arg:
            raise ValueError("Give an entry number from 'ls'.")
        n = int(arg.split()[0])
        if not self.listing:
            self.listing = self.s.vault.search()
        if not 1 <= n <= len(self.listing):
            raise IndexError("No such entry number; run 'ls' first.")
        return self.listing[n - 1]

    @staticmethod
    def _flag(arg, word):
        return word in arg.split()[1:]

    # -- commands --
    def do_help(self, _):
        print("""Commands:
  ls [text]           list entries (optionally filter)
  show N [reveal]     show entry N (password hidden unless 'reveal')
  add                 add an entry
  edit N              edit entry N (blank keeps the current value)
  rm N                delete entry N
  copy N [user]       copy password (or username) to clipboard, auto-clears
  history N [reveal]  previous passwords of entry N
  gen [LEN]           generate a password
  passwd              change this vault's password
  autolock [TIME]     show or set the idle time before locking (90s, 5m, 2h)
  addvault            add another hidden vault to this file
  lock / quit         lock and exit""")

    def do_ls(self, arg):
        self.listing = self.s.vault.search(arg)
        if not self.listing:
            print("(no entries)")
        for i, e in enumerate(self.listing, 1):
            user = f"  [{safe(e['username'])}]" if e["username"] else ""
            print(f"{i:3}. {safe(e['title'])}{user}")

    def do_show(self, arg):
        e = self._pick(arg)
        reveal = self._flag(arg, "reveal")
        print(f"  Title:    {safe(e['title'])}")
        print(f"  Username: {safe(e['username'])}")
        print(f"  Password: {safe(e['password']) if reveal else '********'}")
        print(f"  URL:      {safe(e['url'])}")
        if e["notes"]:
            print(f"  Notes:    {safe(e['notes'])}")
        print(f"  Modified: {fmt_time(e['modified'])}")

    def _read_password(self, current=None):
        hint = " (blank = keep, 'g' = generate)" if current is not None \
            else " (blank = generate)"
        p = ask_secret(f"Password{hint}: ")
        if p == "g" or (not p and current is None):
            p = generate_password()
            print("  Generated a 24-character password.")
        elif not p:
            return current
        return p

    def do_add(self, _):
        title = input("Title: ").strip()
        if not title:
            raise ValueError("Title is required.")
        e = self.s.vault.add(
            title,
            username=input("Username: ").strip(),
            password=self._read_password(),
            url=input("URL: ").strip(),
            notes=input("Notes: ").strip(),
        )
        try:
            self.s.save()
        except container.ContainerError:
            self.s.vault.delete(e)             # keep memory consistent with disk
            raise
        self.listing = []
        print(f"Saved '{safe(e['title'])}'.")

    def do_edit(self, arg):
        e = self._pick(arg)
        before = dict(e, history=list(e["history"]))
        changes = {}
        for field in ("title", "username", "url", "notes"):
            v = input(f"{field.capitalize()} [{safe(e[field])}]: ").strip()
            if v:
                changes[field] = v
        changes["password"] = self._read_password(current=e["password"])
        self.s.vault.update(e, **changes)
        try:
            self.s.save()
        except container.ContainerError:
            e.clear()
            e.update(before)
            raise
        print("Saved.")

    def do_rm(self, arg):
        e = self._pick(arg)
        if yes(f"Delete '{safe(e['title'])}'?"):
            idx = self.s.vault.entries.index(e)
            self.s.vault.delete(e)
            try:
                self.s.save()
            except container.ContainerError:
                self.s.vault.entries.insert(idx, e)
                raise
            self.listing = []
            print("Deleted.")

    def do_copy(self, arg):
        e = self._pick(arg)
        what = "username" if self._flag(arg, "user") else "password"
        try:
            clipboard.copy_secret(e[what], CLIPBOARD_SECONDS)
        except clipboard.ClipboardUnavailable as exc:
            reason = str(exc).splitlines()[0][:80]
            print(f"Clipboard unavailable ({reason}). Use 'show N reveal' instead.")
            return
        print(f"Copied {what}; clipboard clears in {CLIPBOARD_SECONDS}s.")

    def do_history(self, arg):
        e = self._pick(arg)
        reveal = self._flag(arg, "reveal")
        if not e["history"]:
            print("(no previous passwords)")
        for h in e["history"]:
            shown = safe(h["password"]) if reveal else "********"
            print(f"  until {fmt_time(h['until'])}: {shown}")

    def do_gen(self, arg):
        n = int(arg) if arg else 24
        if n > 256:
            raise ValueError("Maximum length is 256.")
        print(generate_password(n))

    def do_autolock(self, arg):
        if arg:
            self.autolock = parse_duration(arg, "m")     # a bare number means minutes here
        print(f"Auto-lock after {self.autolock} seconds idle "
              f"({self.autolock / 60:g} min). Applies to this session only.")

    def do_passwd(self, _):
        # Verify by actually unlocking with it and checking it is THIS vault.
        check = Session.open(self.s.path, ask_secret("Current password: "))
        if check is None or check._index != self.s._index:
            raise ValueError("That is not this vault's password.")
        new = ask_new_password("vault")
        self.s.change_password(new)
        print("Password changed.")
        print("If you made a recovery kit for the old password, it no longer works. "
              "Make a new one: ghostvault kit create <file>")

    def do_addvault(self, _):
        print("Enter the password of every OTHER vault in this file (not this "
              "one), one per prompt; leave blank when done.\n"
              "WARNING: a vault you leave out may be overwritten and lost.")
        known = []
        while True:
            p = ask_secret(f"Other vault password #{len(known) + 1} (blank to finish): ")
            if not p:
                break
            other = Session.open(self.s.path, p)
            if other is None:
                print("  That password does not open a vault in this file.")
                continue
            known.append(p)
        if not yes("Create the new vault now?"):
            return
        new = ask_new_password("new vault")
        create_vault(self.s.path, new, known_passwords=known, known_keys=[self.s._key])
        print("Vault added.")


# ---------------------------------------------------------------- main --

def main(argv=None):
    p = argparse.ArgumentParser(prog="ghostvault", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    for name, fn in (("init", cmd_init), ("open", cmd_open)):
        sp = sub.add_parser(name)
        sp.add_argument("file", nargs="?", default=DEFAULT_FILE)
        sp.set_defaults(func=fn)
        if name == "init":
            sp.add_argument("--hide", action="store_true",
                            help="also hide the file from folder views (see 'hide')")
        if name == "open":
            sp.add_argument("--autolock", type=duration_arg("s"), default=AUTOLOCK_SECONDS,
                            metavar="TIME", help="idle time before auto-lock: 90, 90s, 5m or 2h "
                            "(10 seconds to 24 hours, default 2m)")

    def file_arg(sp, name="file", default=DEFAULT_FILE):
        sp.add_argument(name, nargs="?" if default else None, default=default)

    kp = sub.add_parser("kit", help="recovery kit: split your password into shares")
    ksub = kp.add_subparsers(dest="kit_command", required=True)
    kc = ksub.add_parser("create", help="make shares of your master password")
    file_arg(kc)
    kc.add_argument("-k", "--needed", type=int, default=3, help="shares needed to recover (default 3)")
    kc.add_argument("-n", "--total", type=int, default=5, help="shares to make (default 5)")
    kc.add_argument("--out", help="folder for the share files (default: a new folder here)")
    kc.add_argument("--screen", action="store_true",
                    help="show shares on screen instead of writing files")
    kc.set_defaults(func=cmd_kit_create)
    kk = ksub.add_parser("check", help="test that shares still open your vault")
    file_arg(kk)
    kk.set_defaults(func=cmd_kit_check)
    kr = ksub.add_parser("recover", help="unlock with shares (forgot the password)")
    file_arg(kr)
    kr.add_argument("--autolock", type=duration_arg("s"), default=AUTOLOCK_SECONDS, metavar="TIME",
                    help="idle time before auto-lock: 90, 90s, 5m or 2h")
    kr.set_defaults(func=cmd_kit_recover)

    bp = sub.add_parser("backup", help="verified, versioned backups")
    bsub = bp.add_subparsers(dest="backup_command", required=True)
    bc = bsub.add_parser("create", help="make a verified backup of the vault file")
    file_arg(bc, "file", None)
    bc.add_argument("dest", help="folder for backups, ideally on another drive")
    bc.add_argument("--keep", type=int, default=backup_mod.KEEP_DEFAULT,
                    help=f"verified backups to keep (default {backup_mod.KEEP_DEFAULT}, minimum {backup_mod.KEEP_MIN})")
    bc.set_defaults(func=cmd_backup_create)
    bv = bsub.add_parser("verify", help="check every backup in a folder")
    bv.add_argument("dest")
    bv.add_argument("--file", help="also compare the newest backup with this vault file")
    bv.add_argument("--deep", action="store_true",
                    help="open each backup with your password (a real restore test)")
    bv.set_defaults(func=cmd_backup_verify)
    bs = bsub.add_parser("restore", help="bring a backup back")
    bs.add_argument("backup")
    bs.add_argument("file", help="where to put it")
    bs.add_argument("--force", action="store_true",
                    help="replace an existing file (it is kept aside, never deleted)")
    bs.set_defaults(func=cmd_backup_restore)

    hp = sub.add_parser("hide", help="hide the vault file from normal folder views")
    hp.add_argument("file", nargs="?", default=DEFAULT_FILE)
    hp.set_defaults(func=cmd_hide)
    up = sub.add_parser("unhide", help="undo 'hide'")
    up.add_argument("file")
    up.set_defaults(func=cmd_unhide)

    gui = sub.add_parser("gui", help="open the desktop window")
    gui.add_argument("file", nargs="?", default=None)
    gui.add_argument("--autolock", type=duration_arg("m"), default=None, metavar="TIME",
                     help="idle time before auto-lock: 5 (minutes), 90s, 5m or 2h "
                     "(whole minutes, 1 minute to 24 hours; default 3m)")
    gui.set_defaults(func=cmd_gui)

    g = sub.add_parser("gen")
    g.add_argument("length", nargs="?", type=int, default=24)
    g.add_argument("--no-symbols", action="store_true")
    g.set_defaults(func=cmd_gen)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
