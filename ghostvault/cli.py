"""Command-line interface.

    ghostvault init [FILE]     create a vault file (+ optional decoy)
    ghostvault open [FILE]     unlock (real or decoy) and work in a shell
    ghostvault gen  [LENGTH]   print a strong random password
    ghostvault gui  [FILE]     open the desktop window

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

from . import clipboard, container, hardening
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
    # Same output either way, so screen history doesn't reveal a decoy exists.
    print(f"Created {path}. Clear this terminal's scrollback if others can see it.")


def cmd_gui(args):
    from . import gui            # imported here so the CLI never needs tkinter
    gui.main([args.file] if args.file else [])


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

    def do_passwd(self, _):
        # Verify by actually unlocking with it and checking it is THIS vault.
        check = Session.open(self.s.path, ask_secret("Current password: "))
        if check is None or check._index != self.s._index:
            raise ValueError("That is not this vault's password.")
        new = ask_new_password("vault")
        self.s.change_password(new)
        print("Password changed.")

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
        if name == "open":
            sp.add_argument("--autolock", type=int, default=AUTOLOCK_SECONDS,
                            help="seconds idle before auto-lock (minimum 10)")

    gui = sub.add_parser("gui", help="open the desktop window")
    gui.add_argument("file", nargs="?", default=None)
    gui.set_defaults(func=cmd_gui)

    g = sub.add_parser("gen")
    g.add_argument("length", nargs="?", type=int, default=24)
    g.add_argument("--no-symbols", action="store_true")
    g.set_defaults(func=cmd_gen)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
