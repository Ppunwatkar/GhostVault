"""GhostVault desktop window (tkinter: ships with Python, adds no dependencies).

Start it with the installed command `ghostvault-gui` (or `ghostvault gui`),
never with `python -m` from an untrusted folder (see SECURITY_AUDIT.md, F1).

Privacy rules the window follows:
* The title bar and every message are identical whichever vault was opened.
* Nothing is remembered between runs: no recent-files list, no settings file.
* Locking, minimising, closing or going idle wipes the screen, the clipboard
  and the in-memory session.
"""

import math
import os
import sys
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter import font as tkfont

from . import backup, clipboard, container, generator, hardening, health, hidefile, totp
from . import kit as kitmod
from .cli import parse_duration, safe
from .vault import Session, create_vault, password_problem

APP_TITLE = "GhostVault"
DEFAULT_FILE = "vault.bin"
CLIPBOARD_SECONDS = 20
REVEAL_SECONDS = 10
AUTOLOCK_CHOICES = (1, 2, 3, 5, 10, 15)
DEFAULT_AUTOLOCK_MIN = 3
AUTOLOCK_MIN_LIMIT, AUTOLOCK_MAX_LIMIT = 1, 1440     # custom range, in minutes

# "Redacted" look: paper, ink, and one stamp-orange used sparingly.
BG = PANEL = "#ECE8DF"          # paper
INK, MUTED = "#141414", "#6B675E"
RULE, FIELD = "#CFC9BC", "#F6F3EC"  # hairlines, input fields
STAMP = "#B83A12"               # the single accent colour
ACCENT, ACCENT_DARK, LINE = INK, "#000000", INK
DANGER, WARN, OK = STAMP, "#8A5A00", "#2F6B3A"
STRENGTH_COLOR = {"Very weak": DANGER, "Weak": DANGER, "Reasonable": WARN,
                  "Strong": OK, "Excellent": OK}
BAR = "\u2588"                  # full block: the redaction bar
HOLD_TEXT = "HOLD TO READ"


def mono_family() -> str:
    """A monospace face that ships with the operating system (nothing is bundled)."""
    if sys.platform == "win32":
        return "Consolas"
    if sys.platform == "darwin":
        return "Menlo"
    return "DejaVu Sans Mono"


def redaction_bar(seed: str) -> str:
    """A black bar whose length comes from the entry id, NOT from the secret,
    so the list never leaks how long a username or password is."""
    return BAR * (5 + sum(seed.encode("utf-8", "replace")) % 8)


def shown(text) -> str:
    """Single-line text made safe to display (control and invisible
    formatting characters are replaced by visible escapes)."""
    return safe(text).replace("\\u000a", " ").replace("\\u000d", " ")


def shown_multiline(text) -> str:
    return "\n".join(safe(line) for line in str(text).replace("\r\n", "\n").split("\n"))


def mmss(seconds: int) -> str:
    return f"{seconds // 60}:{seconds % 60:02d}"


# =============================================================== dialogs ==

class Modal(tk.Toplevel):
    """A dialog that sits on top of the main window. Build it, then .run()."""

    def __init__(self, app, title):
        super().__init__(app.root, bg=BG, padx=18, pady=16)
        self.app = app
        self.title(title)
        self.transient(app.root)
        self.resizable(False, False)
        app.protect(self)
        self.bind("<Escape>", lambda _e: self.destroy())

    def run(self):
        self.update_idletasks()
        r = self.app.root
        x = r.winfo_rootx() + max(0, (r.winfo_width() - self.winfo_reqwidth()) // 2)
        y = r.winfo_rooty() + max(0, (r.winfo_height() - self.winfo_reqheight()) // 3)
        self.geometry(f"+{x}+{y}")
        try:
            self.wait_visibility()
            self.grab_set()
        except tk.TclError:
            pass
        self.wait_window()

    def buttons(self, row, *specs):
        bar = ttk.Frame(self)
        bar.grid(row=row, column=0, columnspan=3, sticky="e", pady=(14, 0))
        for text, cmd, style in specs:
            ttk.Button(bar, text=text, command=cmd, style=style).pack(side="left", padx=(8, 0))
        return bar


class GeneratorDialog(Modal):
    """Password / passphrase generator. With `pick`, offers 'Use this'."""

    def __init__(self, app, pick=None):
        super().__init__(app, "Generator")
        self.pick = pick
        self.mode = tk.StringVar(value="password")
        self.length = tk.IntVar(value=24)
        self.opts = {k: tk.BooleanVar(value=v) for k, v in
                     (("lower", True), ("upper", True), ("digits", True),
                      ("symbols", True), ("lookalikes", False))}
        self.words = tk.IntVar(value=6)
        self.sep = tk.StringVar(value="-")
        self.cap = tk.BooleanVar(value=False)
        self.num = tk.BooleanVar(value=False)
        self.result = tk.StringVar()
        self.note = tk.StringVar()

        top = ttk.Frame(self)
        top.grid(row=0, column=0, sticky="w")
        ttk.Radiobutton(top, text="Password", value="password", variable=self.mode,
                        command=self._mode_changed).pack(side="left")
        ttk.Radiobutton(top, text="Passphrase", value="phrase", variable=self.mode,
                        command=self._mode_changed).pack(side="left", padx=14)

        out = ttk.Frame(self)
        out.grid(row=1, column=0, sticky="ew", pady=(10, 2))
        self.out_entry = ttk.Entry(out, textvariable=self.result, width=46,
                                   font=app.mono, state="readonly")
        self.out_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(out, text="New", command=self.regenerate).pack(side="left", padx=(8, 0))
        self.strength = ttk.Label(self, textvariable=self.note)
        self.strength.grid(row=2, column=0, sticky="w", pady=(0, 8))

        self.pw_frame = ttk.Frame(self)
        ttk.Label(self.pw_frame, text="Length").grid(row=0, column=0, sticky="w")
        ttk.Scale(self.pw_frame, from_=8, to=64, variable=self.length, length=220,
                  command=lambda _v: self._slider(self.length)).grid(row=0, column=1, padx=8)
        self.len_label = ttk.Label(self.pw_frame, width=3)
        self.len_label.grid(row=0, column=2)
        for i, (key, text) in enumerate((("lower", "a-z"), ("upper", "A-Z"),
                                         ("digits", "0-9"), ("symbols", "!@#$"),
                                         ("lookalikes", "Avoid look-alikes (O 0 l 1 I)"))):
            ttk.Checkbutton(self.pw_frame, text=text, variable=self.opts[key],
                            command=self.regenerate).grid(
                row=1 + i // 2, column=(i % 2) * 2, columnspan=2 if key == "lookalikes" else 1,
                sticky="w", pady=2)

        self.ph_frame = ttk.Frame(self)
        ttk.Label(self.ph_frame, text="Words").grid(row=0, column=0, sticky="w")
        ttk.Scale(self.ph_frame, from_=4, to=12, variable=self.words, length=220,
                  command=lambda _v: self._slider(self.words)).grid(row=0, column=1, padx=8)
        self.word_label = ttk.Label(self.ph_frame, width=3)
        self.word_label.grid(row=0, column=2)
        ttk.Label(self.ph_frame, text="Separator").grid(row=1, column=0, sticky="w", pady=4)
        sep = ttk.Combobox(self.ph_frame, textvariable=self.sep, values=("-", " ", ".", "_", ""),
                           width=4)
        sep.grid(row=1, column=1, sticky="w", padx=8)
        sep.bind("<<ComboboxSelected>>", lambda _e: self.regenerate())
        ttk.Checkbutton(self.ph_frame, text="Capitalise", variable=self.cap,
                        command=self.regenerate).grid(row=2, column=0, sticky="w")
        ttk.Checkbutton(self.ph_frame, text="Add a digit", variable=self.num,
                        command=self.regenerate).grid(row=2, column=1, sticky="w", padx=8)

        specs = [("Copy", self.copy, "TButton")]
        if pick:
            specs.append(("Use this", self.use, "Accent.TButton"))
        specs.append(("Close", self.destroy, "TButton"))
        self.buttons(5, *specs)
        self._mode_changed()

    def _slider(self, var):
        var.set(int(round(float(var.get()))))
        self.regenerate()

    def _mode_changed(self):
        self.pw_frame.grid_forget()
        self.ph_frame.grid_forget()
        (self.pw_frame if self.mode.get() == "password" else self.ph_frame).grid(
            row=3, column=0, sticky="w")
        self.regenerate()

    def regenerate(self):
        try:
            if self.mode.get() == "password":
                n = int(round(float(self.length.get())))
                self.len_label.config(text=str(n))
                pw = generator.generate_password(
                    n, self.opts["lower"].get(), self.opts["upper"].get(),
                    self.opts["digits"].get(), self.opts["symbols"].get(),
                    self.opts["lookalikes"].get())
            else:
                n = int(round(float(self.words.get())))
                self.word_label.config(text=str(n))
                pw = generator.generate_passphrase(n, self.sep.get(), self.cap.get(),
                                                   self.num.get())
        except ValueError as exc:
            self.result.set("")
            self.note.set(str(exc))
            self.strength.config(foreground=DANGER)
            return
        self.result.set(pw)
        bits = generator.estimate_bits(pw)
        label = generator.strength_label(bits)
        self.note.set(f"{label}  ·  about {int(bits)} bits")
        self.strength.config(foreground=STRENGTH_COLOR[label])

    def copy(self):
        if self.result.get():
            self.app.copy_text(self.result.get(), "Generated password")

    def use(self):
        if self.result.get() and self.pick:
            self.pick(self.result.get())
        self.destroy()

    def destroy(self):
        self.result.set("")
        super().destroy()


class EntryDialog(Modal):
    def __init__(self, app, entry=None, group=""):
        super().__init__(app, "Edit entry" if entry else "New entry")
        self.entry = entry
        e = entry or {}
        self.vars = {
            "title": tk.StringVar(value=e.get("title", "")),
            "group": tk.StringVar(value=e.get("group", group or "")),
            "username": tk.StringVar(value=e.get("username", "")),
            "password": tk.StringVar(value=e.get("password", "")),
            "url": tk.StringVar(value=e.get("url", "")),
            "totp": tk.StringVar(value=e.get("totp", "")),
        }
        self.error = tk.StringVar()
        self.note = tk.StringVar()
        self.show_pw = tk.BooleanVar(value=False)

        def label(row, text):
            ttk.Label(self, text=text).grid(row=row, column=0, sticky="ne", padx=(0, 10), pady=5)

        label(0, "Title")
        self.title_entry = ttk.Entry(self, textvariable=self.vars["title"], width=44)
        self.title_entry.grid(row=0, column=1, columnspan=2, sticky="ew")
        label(1, "Folder")
        ttk.Combobox(self, textvariable=self.vars["group"], width=41,
                     values=app.session.vault.groups()).grid(row=1, column=1, columnspan=2, sticky="ew")
        label(2, "Username")
        ttk.Entry(self, textvariable=self.vars["username"]).grid(row=2, column=1, columnspan=2, sticky="ew")
        label(3, "Password")
        self.pw_entry = ttk.Entry(self, textvariable=self.vars["password"], show="•")
        self.pw_entry.grid(row=3, column=1, sticky="ew")
        pwbar = ttk.Frame(self)
        pwbar.grid(row=3, column=2, padx=(8, 0))
        ttk.Checkbutton(pwbar, text="Show", variable=self.show_pw,
                        command=self._toggle).pack(side="left")
        ttk.Button(pwbar, text="Generate…", command=self._generate).pack(side="left", padx=(8, 0))
        self.strength = ttk.Label(self, textvariable=self.note)
        self.strength.grid(row=4, column=1, sticky="w")
        label(5, "Website")
        ttk.Entry(self, textvariable=self.vars["url"]).grid(row=5, column=1, columnspan=2, sticky="ew")
        label(6, "One-time code")
        ttk.Entry(self, textvariable=self.vars["totp"], show="•").grid(row=6, column=1, columnspan=2, sticky="ew")
        ttk.Label(self, text="Paste the Base32 secret or otpauth:// link (optional)",
                  foreground=MUTED).grid(row=7, column=1, columnspan=2, sticky="w")
        label(8, "Notes")
        self.notes = tk.Text(self, width=44, height=6, wrap="word", relief="solid", bd=1,
                             highlightthickness=0, font=app.base_font, bg=FIELD, fg=INK,
                             insertbackground=STAMP)
        self.notes.grid(row=8, column=1, columnspan=2, sticky="ew")
        self.notes.insert("1.0", e.get("notes", ""))
        ttk.Label(self, textvariable=self.error, foreground=DANGER).grid(
            row=9, column=1, columnspan=2, sticky="w", pady=(6, 0))
        self.buttons(10, ("Cancel", self.destroy, "TButton"),
                     ("Save", self.save, "Accent.TButton"))
        self.vars["password"].trace_add("write", lambda *_: self._update_strength())
        self._update_strength()
        self.title_entry.focus_set()
        self.bind("<Return>", lambda e: self.save() if e.widget is not self.notes else None)

    def _toggle(self):
        self.pw_entry.config(show="" if self.show_pw.get() else "•")

    def _generate(self):
        GeneratorDialog(self.app, pick=lambda pw: self.vars["password"].set(pw)).run()

    def _update_strength(self):
        pw = self.vars["password"].get()
        if not pw:
            self.note.set("")
            return
        bits = generator.estimate_bits(pw)
        label = generator.strength_label(bits)
        self.note.set(f"{label}  ·  about {int(bits)} bits")
        self.strength.config(foreground=STRENGTH_COLOR[label])

    def fields(self):
        f = {k: v.get().strip() if k != "password" else v.get() for k, v in self.vars.items()}
        f["group"] = "/".join(p.strip() for p in f["group"].split("/") if p.strip())
        f["notes"] = self.notes.get("1.0", "end-1c")
        return f

    def save(self):
        f = self.fields()
        if not f["title"]:
            self.error.set("A title is required.")
            return
        if f["totp"]:
            try:
                totp.parse(f["totp"])
            except totp.TotpError as exc:
                self.error.set(str(exc))
                return
        if self.app.commit_entry(f, self.entry):
            self.destroy()

    def destroy(self):
        self.vars["password"].set("")
        self.vars["totp"].set("")
        super().destroy()


class HealthDialog(Modal):
    def __init__(self, app):
        super().__init__(app, "Vault health")
        r = health.report(app.session.vault)
        self.tree = ttk.Treeview(self, show="tree", height=14, selectmode="browse")
        self.tree.column("#0", width=470)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ttk.Label(self, foreground=MUTED, wraplength=470, text=(
            "Checked offline, on this device only. 'Weak' is a rough estimate "
            "of guessing effort; passwords you invented are usually weaker "
            "than it says.")).grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.ids = {}

        def section(key, title, items, fmt):
            node = self.tree.insert("", "end", text=f"{title} ({len(items)})", open=bool(items))
            for it in items:
                iid = self.tree.insert(node, "end", text=fmt(it))
                self.ids[iid] = it if isinstance(it, dict) else it[0]

        section("weak", "Weak passwords", r["weak"], lambda e: shown(e["title"]))
        section("reused", "Reused passwords", r["reused"],
                lambda g: "Shared by: " + ", ".join(shown(e["title"]) for e in g))
        section("old", "Not changed in over a year", r["old"],
                lambda e: f"{shown(e['title'])}  ·  {time.strftime('%Y-%m-%d', time.localtime(e['modified']))}")
        section("missing", "No password stored", r["missing"], lambda e: shown(e["title"]))
        self.summary = r
        self.tree.bind("<Double-1>", self._go)
        self.buttons(2, ("Close", self.destroy, "TButton"))

    def _go(self, _e):
        sel = self.tree.selection()
        if sel and sel[0] in self.ids:
            self.app.select_entry(self.ids[sel[0]]["id"])
            self.destroy()


class HistoryDialog(Modal):
    def __init__(self, app, entry):
        super().__init__(app, "Previous passwords")
        self.entry = entry
        self.tree = ttk.Treeview(self, columns=("when", "pw"), show="headings", height=8)
        self.tree.heading("when", text="Replaced on")
        self.tree.heading("pw", text="Password")
        self.tree.column("when", width=160)
        self.tree.column("pw", width=200)
        for i, h in enumerate(entry["history"]):
            self.tree.insert("", "end", iid=str(i), values=(
                time.strftime("%Y-%m-%d %H:%M", time.localtime(h["until"])), "••••••••"))
        if not entry["history"]:
            self.tree.insert("", "end", values=("No previous passwords", ""))
        self.tree.grid(row=0, column=0)
        self.buttons(1, ("Copy selected", self.copy, "TButton"),
                     ("Close", self.destroy, "TButton"))

    def copy(self):
        sel = self.tree.selection()
        if sel and sel[0].isdigit():
            self.app.copy_text(self.entry["history"][int(sel[0])]["password"], "Old password")


class NewVaultDialog(Modal):
    def __init__(self, app, path):
        super().__init__(app, "Create a vault file")
        self.path = tk.StringVar(value=path)
        self.pw1, self.pw2 = tk.StringVar(), tk.StringVar()
        self.want_decoy = tk.BooleanVar(value=True)
        self.want_hidden = tk.BooleanVar(value=True)
        self.d1, self.d2 = tk.StringVar(), tk.StringVar()
        self.error = tk.StringVar()
        ttk.Label(self, text="File").grid(row=0, column=0, sticky="e", padx=(0, 10), pady=4)
        ttk.Entry(self, textvariable=self.path, width=38).grid(row=0, column=1, sticky="ew")
        ttk.Button(self, text="Browse…", command=self._browse).grid(row=0, column=2, padx=(8, 0))
        for i, (text, var) in enumerate((("Master password", self.pw1), ("Repeat", self.pw2)), 1):
            ttk.Label(self, text=text).grid(row=i, column=0, sticky="e", padx=(0, 10), pady=4)
            ttk.Entry(self, textvariable=var, show="•").grid(row=i, column=1, sticky="ew")
        ttk.Checkbutton(self, text="Also create a decoy vault (a second password that opens "
                        "a believable, low-value vault)", variable=self.want_decoy,
                        command=self._decoy_toggle).grid(row=3, column=0, columnspan=3,
                                                         sticky="w", pady=(12, 2))
        self.decoy_widgets = []
        for i, (text, var) in enumerate((("Decoy password", self.d1), ("Repeat", self.d2)), 4):
            lab = ttk.Label(self, text=text)
            lab.grid(row=i, column=0, sticky="e", padx=(0, 10), pady=4)
            ent = ttk.Entry(self, textvariable=var, show="•")
            ent.grid(row=i, column=1, sticky="ew")
            self.decoy_widgets += [lab, ent]
        ttk.Checkbutton(self, text="Hide the file from folder views (Desktop, Finder, Explorer)",
                        variable=self.want_hidden).grid(row=6, column=0, columnspan=3,
                                                        sticky="w", pady=(10, 0))
        ttk.Label(self, textvariable=self.error, foreground=DANGER, wraplength=420).grid(
            row=7, column=0, columnspan=3, sticky="w", pady=(8, 0))
        self.buttons(8, ("Cancel", self.destroy, "TButton"),
                     ("Create", self.create, "Accent.TButton"))
        self.created = None

    def _decoy_toggle(self):
        for w in self.decoy_widgets:
            w.state(["!disabled"] if self.want_decoy.get() else ["disabled"])

    def _browse(self):
        p = filedialog.asksaveasfilename(parent=self, title="Where should the vault be saved?",
                                         initialfile=DEFAULT_FILE)
        if p:
            self.path.set(p)

    def create(self):
        path = self.path.get().strip()
        if not path:
            self.error.set("Choose where to save the file.")
            return
        problem = password_problem(self.pw1.get())
        if problem:
            self.error.set(problem)
            return
        if self.pw1.get() != self.pw2.get():
            self.error.set("The master passwords don't match.")
            return
        decoy = None
        if self.want_decoy.get():
            problem = password_problem(self.d1.get())
            if problem:
                self.error.set("Decoy: " + problem)
                return
            if self.d1.get() != self.d2.get():
                self.error.set("The decoy passwords don't match.")
                return
            if self.d1.get() == self.pw1.get():
                self.error.set("The decoy password must differ from the master password.")
                return
            decoy = self.d1.get()
        self.error.set("Deriving keys… this takes a moment by design.")
        self.update_idletasks()
        try:
            container.create_empty(path)
        except (container.ContainerError, OSError) as exc:
            self.error.set(str(exc))
            return
        try:
            create_vault(path, self.pw1.get())
            if decoy:
                create_vault(path, decoy, known_passwords=[self.pw1.get()])
        except BaseException:
            import os
            os.remove(path)
            raise
        if self.want_hidden.get():
            try:
                path = hidefile.hide(path)
            except (hidefile.HideError, OSError):
                pass                           # the vault is fine; it is just not hidden
        self.created = path
        self.destroy()

    def destroy(self):
        for v in (self.pw1, self.pw2, self.d1, self.d2):
            v.set("")
        super().destroy()


class ChangePasswordDialog(Modal):
    """Change the master password of the open vault. After a recovery
    (`recovering=True`) the old password is not asked for: the shares already
    proved who you are."""

    def __init__(self, app, recovering=False):
        super().__init__(app, "Change master password")
        self.recovering = recovering
        self.old, self.new1, self.new2 = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.error = tk.StringVar()
        rows = [] if recovering else [("Current password", self.old)]
        rows += [("New password", self.new1), ("Repeat", self.new2)]
        if recovering:
            ttk.Label(self, wraplength=380, text=(
                "Your vault is open. Choose a new master password now, then make "
                "a new recovery kit (the old shares only recover the old password)."),
                ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        for i, (text, var) in enumerate(rows, 1):
            ttk.Label(self, text=text).grid(row=i, column=0, sticky="e", padx=(0, 10), pady=4)
            ttk.Entry(self, textvariable=var, show="•", width=34).grid(row=i, column=1)
        ttk.Label(self, textvariable=self.error, foreground=DANGER, wraplength=380).grid(
            row=9, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.buttons(10, ("Cancel", self.destroy, "TButton"),
                     ("Change", self.change, "Accent.TButton"))
        self.changed = False

    def change(self):
        s = self.app.session
        if not self.recovering and not self.app.password_opens_this_vault(self.old.get()):
            self.error.set("The current password is not right.")
            return
        problem = password_problem(self.new1.get())
        if problem:
            self.error.set(problem)
            return
        if self.new1.get() != self.new2.get():
            self.error.set("The new passwords don't match.")
            return
        self.error.set("Deriving keys… this takes a moment by design.")
        self.update_idletasks()
        try:
            s.change_password(self.new1.get())
        except (ValueError, container.ContainerError, OSError) as exc:
            self.error.set(str(exc))
            return
        self.changed = True
        self.destroy()

    def destroy(self):
        for v in (self.old, self.new1, self.new2):
            v.set("")
        super().destroy()


class KitDialog(Modal):
    """Create recovery shares for the open vault's master password."""

    def __init__(self, app):
        super().__init__(app, "Recovery kit")
        self.pw, self.error = tk.StringVar(), tk.StringVar()
        self.k, self.n = tk.IntVar(value=3), tk.IntVar(value=5)
        self.shares = []
        self.body = ttk.Frame(self)
        self.body.grid(row=0, column=0, sticky="nsew")
        ttk.Label(self.body, wraplength=440, text=(
            "Split your master password into shares. Any K of the N shares "
            "bring it back; fewer reveal nothing. Give each to a different "
            "person or place. If you later change the master password, make a "
            "new kit.")).grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 10))
        ttk.Label(self.body, text="Master password").grid(row=1, column=0, sticky="e", padx=(0, 10))
        ttk.Entry(self.body, textvariable=self.pw, show="•", width=30).grid(row=1, column=1, columnspan=3, sticky="w")
        ttk.Label(self.body, text="Shares needed (K)").grid(row=2, column=0, sticky="e", padx=(0, 10), pady=8)
        ttk.Spinbox(self.body, from_=2, to=kitmod.MAX_SHARES, textvariable=self.k, width=4).grid(row=2, column=1, sticky="w")
        ttk.Label(self.body, text="Shares made (N)").grid(row=2, column=2, sticky="e", padx=(14, 10))
        ttk.Spinbox(self.body, from_=2, to=kitmod.MAX_SHARES, textvariable=self.n, width=4).grid(row=2, column=3, sticky="w")
        ttk.Label(self.body, textvariable=self.error, foreground=DANGER, wraplength=440).grid(
            row=3, column=0, columnspan=4, sticky="w")
        self.bar = self.buttons(1, ("Cancel", self.destroy, "TButton"),
                                ("Create shares", self.create, "Accent.TButton"))

    def create(self):
        try:
            k, n = int(self.k.get()), int(self.n.get())
        except (tk.TclError, ValueError):
            self.error.set("K and N must be numbers.")
            return
        if not self.app.password_opens_this_vault(self.pw.get()):
            self.error.set("That is not the master password of this vault.")
            return
        try:
            _id, self.shares = kitmod.create_kit(self.pw.get(), k, n)
        except kitmod.ShareError as exc:
            self.error.set(str(exc))
            return
        self.pw.set("")
        self._show_shares()

    def _show_shares(self):
        for w in self.body.winfo_children():
            w.destroy()
        for w in self.bar.winfo_children():
            w.destroy()
        s0 = self.shares[0]
        ttk.Label(self.body, wraplength=500, text=(
            f"Kit ID {s0.kit_label}. Any {s0.k} of these {s0.n} shares recover your "
            "password. Write each one on its own piece of paper, or save them "
            "straight onto separate USB sticks. They disappear from this window "
            "when you close it.")).grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.text = tk.Text(self.body, width=70, height=12, wrap="word", font="TkFixedFont", bg=FIELD, fg=INK,
                         relief="solid", bd=1, highlightthickness=0)
        self.text.grid(row=1, column=0)
        for s in self.shares:
            self.text.insert("end", f"Share {s.x} of {s.n}\n{kitmod.encode_share(s)}\n\n")
        self.text.config(state="disabled")
        for text, cmd, style in (("Save to folder…", self.save_files, "TButton"),
                                 ("Done", self.destroy, "Accent.TButton")):
            ttk.Button(self.bar, text=text, command=cmd, style=style).pack(side="left", padx=(8, 0))
        self.update_idletasks()

    def save_files(self):
        folder = filedialog.askdirectory(parent=self, title="Folder for the share files (a USB stick is best)")
        if not folder:
            return
        out = os.path.join(folder, f"ghostvault-kit-{self.shares[0].kit_label}")
        try:
            paths = kitmod.write_share_files(out, self.shares)
        except (FileExistsError, OSError) as exc:
            messagebox.showerror(APP_TITLE, f"Could not write the share files: {exc}", parent=self)
            return
        messagebox.showinfo(APP_TITLE, f"Wrote {len(paths)} share files to\n{out}\n\n"
                            "Move each to its own place and delete the others.", parent=self)

    def destroy(self):
        self.pw.set("")
        self.shares = []
        if hasattr(self, "text"):
            try:
                self.text.config(state="normal")
                self.text.delete("1.0", "end")
            except tk.TclError:
                pass
        super().destroy()


class RecoverDialog(Modal):
    """On the unlock screen: paste shares to test them or to unlock."""

    def __init__(self, app, path):
        super().__init__(app, "Recover with shares")
        self.path = path
        self.error = tk.StringVar()
        self.unlocked = False
        ttk.Label(self, wraplength=440, text=(
            "Paste your recovery shares, one per line (they start with GVS1-). "
            "Spaces, dashes and capitals don't matter.")).grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.text = tk.Text(self, width=64, height=8, wrap="char", font="TkFixedFont", bg=FIELD, fg=INK,
                         relief="solid", bd=1, highlightthickness=0)
        self.text.grid(row=1, column=0)
        ttk.Label(self, textvariable=self.error, foreground=DANGER, wraplength=440).grid(
            row=2, column=0, sticky="w", pady=(8, 0))
        self.buttons(3, ("Cancel", self.destroy, "TButton"),
                     ("Test only", lambda: self.go(False), "TButton"),
                     ("Recover and unlock", lambda: self.go(True), "Accent.TButton"))

    def _parse(self):
        lines = [ln.strip() for ln in self.text.get("1.0", "end").splitlines() if ln.strip()]
        shares = []
        for i, ln in enumerate(lines, 1):
            try:
                s = kitmod.parse_share(ln)
            except kitmod.ShareError as exc:
                raise kitmod.ShareError(f"Line {i}: {exc}")
            if shares and s.kit_id != shares[0].kit_id:
                raise kitmod.ShareError(f"Line {i} belongs to a different kit.")
            if any(s.x == t.x for t in shares):
                raise kitmod.ShareError(f"Line {i} repeats a share you already entered.")
            shares.append(s)
        if not shares:
            raise kitmod.ShareError("Paste at least one share.")
        if len(shares) < shares[0].k:
            raise kitmod.ShareError(f"Need {shares[0].k} shares; you pasted {len(shares)}.")
        return shares

    def go(self, unlock):
        try:
            password = kitmod.recover(self._parse())
        except kitmod.ShareError as exc:
            self.error.set(str(exc))
            return
        self.error.set("Deriving keys… this takes a moment by design.")
        self.update_idletasks()
        try:
            session = Session.open(self.path, password)
        except (container.ContainerError, OSError) as exc:
            session = None
        finally:
            password = None
        if session is None:
            self.error.set("The shares fit together, but the password they give does not "
                           "open this file. The kit may be out of date, belong to a "
                           "different file, or include a wrong share.")
            return
        if not unlock:
            session.lock()
            self.error.set("")
            messagebox.showinfo(APP_TITLE, "Good: these shares recover a password that "
                                "opens a vault in this file.", parent=self)
            return
        self.session = session
        self.unlocked = True
        self.destroy()

    def destroy(self):
        try:
            self.text.delete("1.0", "end")
        except tk.TclError:
            pass
        super().destroy()


class BackupReportDialog(Modal):
    """List every backup in a folder with its verification status."""

    def __init__(self, app, folder, deep_password=None):
        super().__init__(app, "Verify backups")
        cols = ("status", "when", "name", "deep")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=10)
        for c, t, w in (("status", "Status", 80), ("when", "Taken", 140),
                        ("name", "File", 300), ("deep", "Opens with password", 150)):
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w)
        self.tree.grid(row=0, column=0)
        items = backup.list_backups(folder, backup.vault_stem(app.session.path))
        self.problems = 0
        for b in items:
            deep = ""
            if not b.ok:
                self.problems += 1
            elif deep_password is not None:
                try:
                    info = backup.deep_check(b.path, deep_password)
                except (container.ContainerError, OSError):
                    info = None
                if info is None:
                    deep = "No"
                    self.problems += 1
                else:
                    deep = f"Yes, {info['entries']} entries"
            self.tree.insert("", "end", values=(
                b.status.upper(), time.strftime("%Y-%m-%d %H:%M", time.localtime(b.taken)),
                shown(b.name), deep))
        if not items:
            self.tree.insert("", "end", values=("", "", "No backups of this vault here", ""))
        try:
            state, _newest = backup.status_vs_vault(app.session.path, folder)
        except (container.ContainerError, OSError):
            state = "none"
        self.state = state
        note = {"current": "The newest backup matches your current vault.",
                "outdated": "Your vault has changed since the newest backup. Back up again.",
                "none": "There is no good backup of this vault in this folder yet."}[state]
        ttk.Label(self, text=note, foreground=OK if state == "current" else WARN).grid(
            row=1, column=0, sticky="w", pady=(8, 0))
        self.buttons(2, ("Close", self.destroy, "TButton"))


# ================================================================== app ==

class App:
    def __init__(self, root, path=None, autolock_seconds=None):
        self.root = root
        self.session = None
        self.path = path or DEFAULT_FILE
        minutes = DEFAULT_AUTOLOCK_MIN if not autolock_seconds else max(
            AUTOLOCK_MIN_LIMIT, round(autolock_seconds / 60))
        self.autolock_min = tk.IntVar(value=min(minutes, AUTOLOCK_MAX_LIMIT))
        self.hide_capture = tk.BooleanVar(value=sys.platform == "win32")
        self.last_activity = time.monotonic()
        self.clip_deadline = None
        self.reveal_deadline = None
        self.revealed = False
        self.current = None            # entry being shown in the detail pane
        self.group_filter = None
        self.status_text = ""
        self._tick_job = None
        self._closed = False

        root.title(APP_TITLE)          # never changes, whichever vault is open
        root.geometry("1140x660")
        root.minsize(1000, 560)
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self._fonts_and_styles()
        clipboard.set_backend(self._tk_clip_set, self._tk_clip_get)
        for seq in ("<Key>", "<Motion>", "<ButtonPress>"):
            root.bind_all(seq, self._activity, add="+")
        root.bind("<Unmap>", self._on_unmap)
        hardening.no_core_dumps()
        hardening.install_signal_handlers()
        hardening.add_cleanup(clipboard.clear_now)
        self.show_unlock()
        self._tick()

    # --------------------------------------------------------- plumbing --

    def _fonts_and_styles(self):
        base = tkfont.nametofont("TkDefaultFont")
        base.configure(size=10)
        tkfont.nametofont("TkTextFont").configure(size=10)
        sans = base.actual("family")
        mono = mono_family()
        self.base_font = base
        self.sans_family, self.mono_family = sans, mono
        self.mono = tkfont.Font(family=mono, size=10)
        self.root.configure(bg=BG)
        self.root.option_add("*TCombobox*Listbox.background", FIELD)
        self.root.option_add("*TCombobox*Listbox.foreground", INK)
        self.root.option_add("*TCombobox*Listbox.selectBackground", INK)
        self.root.option_add("*TCombobox*Listbox.selectForeground", BG)
        st = ttk.Style(self.root)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        flat = dict(lightcolor=BG, darkcolor=BG)
        st.configure(".", background=BG, foreground=INK, bordercolor=INK, focuscolor=BG,
                     troughcolor=RULE, selectbackground=INK, selectforeground=BG)
        st.configure("TFrame", background=BG)
        st.configure("Panel.TFrame", background=PANEL)
        st.configure("TLabel", background=BG, foreground=INK)
        st.configure("Panel.TLabel", background=PANEL)
        st.configure("Muted.TLabel", background=PANEL, foreground=MUTED, font=(mono, 8))
        st.configure("Hero.TLabel", font=(sans, 40, "bold"))
        st.configure("Sub.TLabel", foreground=MUTED, font=(mono, 9))
        st.configure("Title.Panel.TLabel", background=PANEL, font=(sans, 26, "bold"))
        st.configure("Code.Panel.TLabel", background=PANEL, foreground=INK, font=(mono, 24))
        st.configure("TButton", padding=(12, 6), background=BG, foreground=INK, relief="solid",
                     borderwidth=1, font=(mono, 9, "bold"), **flat)
        st.map("TButton", background=[("active", INK)], foreground=[("active", BG)],
               bordercolor=[("focus", INK)])
        st.configure("Accent.TButton", background=INK, foreground=BG, bordercolor=INK,
                     lightcolor=INK, darkcolor=INK)
        st.map("Accent.TButton", background=[("active", "#3A3A3A")], foreground=[("active", BG)],
               lightcolor=[("active", "#3A3A3A")], darkcolor=[("active", "#3A3A3A")])
        st.configure("Flat.TButton", background=BG, bordercolor=BG, padding=(6, 2), relief="flat",
                     foreground=INK, font=(mono, 9, "underline"), **flat)
        st.map("Flat.TButton", background=[("active", BG)], foreground=[("active", STAMP)],
               bordercolor=[("active", BG)])
        st.configure("Treeview", rowheight=34, background=PANEL, fieldbackground=PANEL,
                     foreground=INK, borderwidth=0, font=(sans, 11))
        st.configure("Treeview.Heading", font=(mono, 8, "bold"), background=BG,
                     foreground=MUTED, relief="flat", bordercolor=BG, lightcolor=BG, darkcolor=BG)
        st.map("Treeview", background=[("selected", INK)], foreground=[("selected", BG)])
        st.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        for name in ("TEntry", "TCombobox", "TSpinbox"):
            st.configure(name, fieldbackground=FIELD, background=FIELD, foreground=INK,
                         bordercolor=INK, padding=5, lightcolor=FIELD, darkcolor=FIELD,
                         arrowcolor=INK, insertcolor=INK)
        st.configure("TCheckbutton", background=BG, foreground=INK, indicatorbackground=FIELD,
                     indicatorforeground=INK)
        st.map("TCheckbutton", background=[("active", BG)], indicatorbackground=[("selected", INK)])
        st.configure("TRadiobutton", background=BG, foreground=INK, indicatorbackground=FIELD)
        st.map("TRadiobutton", background=[("active", BG)], indicatorbackground=[("selected", INK)])
        st.configure("Horizontal.TScale", background=BG, troughcolor=RULE)
        st.configure("Horizontal.TProgressbar", troughcolor=RULE, background=STAMP,
                     thickness=4, borderwidth=0, lightcolor=STAMP, darkcolor=STAMP,
                     bordercolor=RULE)
        st.configure("Vertical.TScrollbar", background=BG, troughcolor=BG, bordercolor=BG,
                     arrowcolor=INK)

    def protect(self, win):
        """Windows: ask the OS to exclude this window from screenshots and
        screen recordings (works on Windows 10 v2004 and later)."""
        if sys.platform != "win32" or not self.hide_capture.get():
            return
        try:
            import ctypes
            win.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
            ctypes.windll.user32.SetWindowDisplayAffinity(hwnd, 0x11)  # EXCLUDEFROMCAPTURE
        except Exception:
            pass

    def _toggle_capture_protection(self):
        affinity = 0x11 if self.hide_capture.get() else 0
        if sys.platform != "win32":
            return
        try:
            import ctypes
            hwnd = ctypes.windll.user32.GetParent(self.root.winfo_id())
            ctypes.windll.user32.SetWindowDisplayAffinity(hwnd, affinity)
        except Exception:
            pass

    def _tk_clip_set(self, text):
        self.root.clipboard_clear()
        if text:
            self.root.clipboard_append(text)
        self.root.update_idletasks()

    def _tk_clip_get(self):
        try:
            return self.root.clipboard_get()
        except tk.TclError:
            return ""

    def _activity(self, _e=None):
        self.last_activity = time.monotonic()

    def _on_unmap(self, event):
        # Minimising locks the vault (KeePassXC does the same).
        if event.widget is self.root and self.session and self.root.state() == "iconic":
            self.lock("Locked because the window was minimised.")

    def close(self):
        """Stop the periodic timer; safe to call more than once."""
        self._closed = True
        job, self._tick_job = self._tick_job, None
        if job:
            try:
                self.root.after_cancel(job)
            except tk.TclError:
                pass

    def quit(self):
        self._wipe()
        self.close()
        self.root.destroy()

    def _wipe(self):
        clipboard.clear_now()
        if self.session:
            self.session.lock()
            self.session = None
        self.current = None

    # ------------------------------------------------------ periodic tick --

    def _tick(self):
        try:
            now = time.monotonic()
            if self.session:
                limit = self.autolock_min.get() * 60
                idle = now - self.last_activity
                if idle >= limit:
                    self.lock(f"Locked after {self.autolock_min.get()} min of inactivity.")
                else:
                    self._refresh_status(int(limit - idle))
                    self._refresh_totp()
                    if self.revealed and self.reveal_deadline and now >= self.reveal_deadline:
                        self._hide_password()
            if self.clip_deadline and now >= self.clip_deadline:
                clipboard.clear_now()
                self.clip_deadline = None
                self._set_status("Clipboard cleared.")
        finally:
            if not self._closed:
                self._tick_job = self.root.after(1000, self._tick)

    # --------------------------------------------------------- unlock UI --

    def _clear_window(self):
        for w in self.root.winfo_children():
            w.destroy()
        self.root.config(menu=tk.Menu(self.root))

    def _rule(self, parent, thickness=1, color=INK):
        return tk.Frame(parent, bg=color, height=thickness)

    def _line_entry(self, parent, var, show=None, thickness=1):
        """A borderless entry sitting on a ruled line (the 'form on paper' look)."""
        box = tk.Frame(parent, bg=BG)
        ent = tk.Entry(box, textvariable=var, show=show or "", relief="flat", bd=0, bg=BG,
                       fg=INK, insertbackground=STAMP, insertwidth=2, highlightthickness=0,
                       font=(self.mono_family, 11))
        ent.pack(fill="x", pady=(2, 5))
        self._rule(box, thickness).pack(fill="x")
        return box, ent

    def _draw_stamp(self, cv, text, cx, cy, w=184, h=44, deg=6):
        """The rotated SEALED stamp, drawn on a canvas (no images, no fonts to bundle)."""
        t = math.radians(deg)

        def rot(x, y):
            return (cx + x * math.cos(t) + y * math.sin(t), cy - x * math.sin(t) + y * math.cos(t))
        for inset, width in ((0, 3), (6, 1)):
            hw, hh = w / 2 - inset, h / 2 - inset
            pts = [rot(-hw, -hh), rot(hw, -hh), rot(hw, hh), rot(-hw, hh), rot(-hw, -hh)]
            cv.create_line(*[c for pt in pts for c in pt], fill=STAMP, width=width)
        try:
            cv.create_text(cx, cy, text=text, fill=STAMP, angle=deg,
                           font=(self.mono_family, 17, "bold"))
        except tk.TclError:                       # a Tk without rotated text
            cv.create_text(cx, cy, text=text, fill=STAMP, font=(self.mono_family, 17, "bold"))

    def show_unlock(self, message=""):
        self._clear_window()
        self.session = None
        self.pw_var = tk.StringVar()
        self.path_var = tk.StringVar(value=self.path)
        self.msg_var = tk.StringVar(value=message)
        mono = self.mono_family
        outer = tk.Frame(self.root, bg=BG)
        outer.place(relx=0.5, rely=0.5, anchor="center")
        W = 480
        tk.Label(outer, text="FILE \u00b7 PERSONAL \u00b7 SEALED", font=(mono, 8), fg=MUTED, bg=BG
                 ).grid(row=0, column=0, columnspan=2, sticky="w")
        tk.Label(outer, text="Ghost\nVault", font=(self.sans_family, 52, "bold"), fg=INK, bg=BG,
                 justify="left").grid(row=1, column=0, columnspan=2, sticky="w", pady=(6, 10))
        self._rule(outer, 2).grid(row=2, column=0, columnspan=2, sticky="ew")
        tk.Label(outer, text="Offline. Encrypted. Nothing leaves this device.", font=(mono, 9),
                 fg=MUTED, bg=BG).grid(row=3, column=0, columnspan=2, sticky="w", pady=(10, 0))
        stamp = tk.Canvas(outer, width=W, height=84, bg=BG, highlightthickness=0)
        stamp.grid(row=4, column=0, columnspan=2, sticky="ew")
        self._draw_stamp(stamp, "SEALED", W - 110, 44)

        tk.Label(outer, text="VAULT FILE", font=(mono, 8), fg=MUTED, bg=BG
                 ).grid(row=5, column=0, sticky="w")
        browse = tk.Label(outer, text="Browse", font=(mono, 9, "underline"), fg=INK, bg=BG,
                          cursor="hand2")
        browse.grid(row=5, column=1, sticky="e")
        browse.bind("<Button-1>", lambda _e: self._browse_open())
        box, _ent = self._line_entry(outer, self.path_var)
        box.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(0, 16))
        tk.Label(outer, text="PASSWORD", font=(mono, 8), fg=MUTED, bg=BG
                 ).grid(row=7, column=0, sticky="w")
        box, self.pw_entry = self._line_entry(outer, self.pw_var, show="\u25a0", thickness=2)
        box.grid(row=8, column=0, columnspan=2, sticky="ew", pady=(0, 18))
        ttk.Button(outer, text="BREAK THE SEAL", style="Accent.TButton", padding=(12, 12),
                   command=self.unlock_clicked).grid(row=9, column=0, columnspan=2, sticky="ew")
        tk.Label(outer, textvariable=self.msg_var, font=(mono, 9), fg=STAMP, bg=BG,
                 wraplength=W, justify="left").grid(row=10, column=0, columnspan=2, sticky="w",
                                                    pady=(10, 0))
        ttk.Button(outer, text="Forgot it? Recover with shares", style="Flat.TButton",
                   command=self.recover_clicked).grid(row=11, column=0, sticky="w", pady=(8, 0))
        ttk.Button(outer, text="New vault", style="Flat.TButton",
                   command=self.new_vault).grid(row=11, column=1, sticky="e", pady=(8, 0))
        outer.columnconfigure(0, minsize=W - 90)
        self.pw_entry.focus_set()
        self.root.bind("<Return>", lambda _e: self.unlock_clicked() if not self.session else None)

    def _browse_open(self):
        p = filedialog.askopenfilename(parent=self.root, title="Open vault file")
        if p:
            self.path_var.set(p)

    def new_vault(self):
        dlg = NewVaultDialog(self, self.path_var.get() or DEFAULT_FILE)
        dlg.run()
        if dlg.created:
            self.path_var.set(dlg.created)
            self.msg_var.set("")
            self.pw_entry.focus_set()

    def unlock_clicked(self):
        pw = self.pw_var.get()
        self.pw_var.set("")                        # drop the password immediately
        self.root.config(cursor="watch")
        self.root.update_idletasks()
        try:
            ok = self.unlock_with(self.path_var.get().strip(), pw)
        finally:
            self.root.config(cursor="")
        if not ok:
            self.pw_entry.focus_set()

    def unlock_with(self, path, password) -> bool:
        """Open a vault. Returns False and shows ONE generic message for every
        failure that involves the password, so a decoy can't be told apart."""
        self.path = path
        try:
            session = Session.open(path, password)
        except FileNotFoundError:
            self.msg_var.set("That file was not found.")
            return False
        except (container.ContainerError, OSError):
            session = None
        if session is None:
            self.msg_var.set("Could not open the vault.")
            return False
        self.session = session
        hardening.add_cleanup(session.lock)
        self._activity()
        self.show_main()
        return True

    # ----------------------------------------------------------- main UI --

    def show_main(self):
        self._clear_window()
        self._build_menu()
        root, mono = self.root, self.mono_family
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh())
        self.header_var, self.seal_var = tk.StringVar(), tk.StringVar(value="--:--")
        self.autoseal_var = tk.StringVar()

        # ---- header: name, entry count, seal countdown, SEAL button
        head = tk.Frame(root, bg=BG)
        head.pack(fill="x", padx=18, pady=(12, 10))
        tk.Label(head, text="GHOSTVAULT", font=(mono, 10, "bold"), bg=BG, fg=INK).pack(side="left")
        tk.Label(head, textvariable=self.header_var, font=(mono, 8), bg=BG, fg=MUTED
                 ).pack(side="left", padx=(14, 0))
        ttk.Button(head, text="SEAL", style="Accent.TButton", padding=(14, 4),
                   command=self.lock).pack(side="right")
        self.seal_bar = ttk.Progressbar(head, length=76, maximum=60, mode="determinate")
        self.seal_bar.pack(side="right", padx=(10, 12))
        tk.Label(head, textvariable=self.seal_var, font=(mono, 11, "bold"), bg=BG, fg=INK
                 ).pack(side="right")
        tk.Label(head, text="SEALS IN", font=(mono, 8), bg=BG, fg=MUTED
                 ).pack(side="right", padx=(0, 8))
        self._rule(root, 2).pack(fill="x")

        # ---- status bar first, so it keeps its place when the window shrinks
        status = tk.Frame(root, bg=BG)
        status.pack(side="bottom", fill="x", padx=18, pady=(0, 8))
        self._rule(root, 1, RULE).pack(side="bottom", fill="x")
        self.status_var, self.lock_var = tk.StringVar(), tk.StringVar()
        tk.Label(status, textvariable=self.status_var, font=(mono, 8), bg=BG, fg=MUTED
                 ).pack(side="left", pady=(6, 0))
        tk.Label(status, textvariable=self.lock_var, font=(mono, 8), bg=BG, fg=MUTED
                 ).pack(side="right", pady=(6, 0))

        body = tk.Frame(root, bg=BG)
        body.pack(fill="both", expand=True)
        body.columnconfigure(2, weight=1)
        body.rowconfigure(0, weight=1)

        # ---- left: the index of folders
        side = tk.Frame(body, bg=BG, width=200)
        side.grid(row=0, column=0, sticky="ns")
        side.grid_propagate(False)
        side.rowconfigure(1, weight=1)
        tk.Label(side, text="INDEX", font=(mono, 8), bg=BG, fg=MUTED
                 ).grid(row=0, column=0, sticky="w", padx=18, pady=(14, 8))
        self.groups = ttk.Treeview(side, show="tree", selectmode="browse")
        self.groups.column("#0", width=176)
        self.groups.grid(row=1, column=0, sticky="nsew", padx=(8, 0))
        side.columnconfigure(0, weight=1)
        self.groups.bind("<<TreeviewSelect>>", self._group_selected)
        foot = tk.Frame(side, bg=BG)
        foot.grid(row=2, column=0, sticky="we", padx=14, pady=(0, 12))
        tk.Label(foot, textvariable=self.autoseal_var, font=(mono, 8), bg=BG, fg=MUTED
                 ).pack(anchor="w", padx=4)
        for text, cmd in (("Recovery kit", self.open_kit), ("Back up now", self.backup_now),
                          ("Health report", self.open_health)):
            ttk.Button(foot, text=text, style="Flat.TButton", command=cmd).pack(anchor="w")
        tk.Frame(body, bg=INK, width=1).grid(row=0, column=1, sticky="ns")

        # ---- middle: search and the list, secrets shown only as bars
        mid = tk.Frame(body, bg=BG)
        mid.grid(row=0, column=2, sticky="nsew")
        mid.rowconfigure(2, weight=1)
        mid.columnconfigure(0, weight=1)
        sbar = tk.Frame(mid, bg=BG)
        sbar.grid(row=0, column=0, sticky="ew", padx=(16, 14), pady=(14, 0))
        tk.Label(sbar, text="Ctrl F", font=(mono, 8), bg=BG, fg=MUTED).pack(side="right")
        self.search_entry = tk.Entry(sbar, textvariable=self.search_var, relief="flat", bd=0,
                                     bg=BG, fg=INK, insertbackground=STAMP, insertwidth=2,
                                     highlightthickness=0, font=(mono, 10))
        self.search_entry.pack(side="left", fill="x", expand=True, pady=(0, 6))
        hint = tk.Label(sbar, text="Find an entry", font=(mono, 10), bg=BG, fg=MUTED, cursor="xterm")
        hint.place(x=0, y=0)
        hint.bind("<Button-1>", lambda _e: self.search_entry.focus_set())
        self.search_var.trace_add("write", lambda *_: hint.place_forget() if self.search_var.get()
                                  else hint.place(x=0, y=0))
        self._rule(mid, 1).grid(row=1, column=0, sticky="ew", padx=(16, 14))
        self.tree = ttk.Treeview(mid, columns=("bar",), show="tree", selectmode="browse")
        self.tree.column("#0", width=200, stretch=True)
        self.tree.column("bar", width=110, stretch=False, anchor="e")
        self.tree.grid(row=2, column=0, sticky="nsew", padx=(8, 8))
        self.tree.bind("<<TreeviewSelect>>", self._entry_selected)
        self.tree.bind("<Double-1>", lambda _e: self.edit_entry())
        self.tree.bind("<Control-c>", lambda _e: self.copy_password())
        self.tree.bind("<Control-b>", lambda _e: self.copy_username())
        self.tree.bind("<Delete>", lambda _e: self.delete_entry())
        tk.Frame(body, bg=INK, width=1).grid(row=0, column=3, sticky="ns")

        self._build_detail(body)

        root.bind("<Control-l>", lambda _e: self.lock())
        root.bind("<Control-n>", lambda _e: self.add_entry())
        root.bind("<Control-f>", lambda _e: self.search_entry.focus_set())
        root.bind("<Return>", lambda _e: None)
        self.group_filter, self.current = None, None
        self.refresh_groups()
        self.refresh()
        self._set_status(f"{len(self.session.vault.entries)} entries")
        self.search_entry.focus_set()

    def _build_menu(self):
        m = tk.Menu(self.root)
        f = tk.Menu(m, tearoff=0)
        f.add_command(label="Lock", accelerator="Ctrl+L", command=self.lock)
        f.add_separator()
        f.add_command(label="Quit", command=self.quit)
        m.add_cascade(label="File", menu=f)
        v = tk.Menu(m, tearoff=0)
        v.add_command(label="New entry", accelerator="Ctrl+N", command=self.add_entry)
        v.add_command(label="Generator…", command=self.open_generator)
        v.add_command(label="Health report…", command=self.open_health)
        v.add_separator()
        v.add_command(label="Change master password…", command=self.change_password)
        v.add_command(label="Recovery kit…", command=self.open_kit)
        v.add_command(label="Hide vault file from folder views", command=self.hide_vault_file)
        m.add_cascade(label="Vault", menu=v)
        b = tk.Menu(m, tearoff=0)
        b.add_command(label="Back up now…", command=self.backup_now)
        b.add_command(label="Verify backups…", command=self.verify_backups)
        b.add_command(label="Verify backups (open each with password)…",
                      command=lambda: self.verify_backups(deep=True))
        m.add_cascade(label="Backup", menu=b)
        o = tk.Menu(m, tearoff=0)
        al = tk.Menu(o, tearoff=0)
        current = self.autolock_min.get()
        for n in sorted(set(AUTOLOCK_CHOICES) | {current}):
            al.add_radiobutton(label=f"{n} minute{'s' if n > 1 else ''}"
                               + ("  (custom)" if n not in AUTOLOCK_CHOICES else ""),
                               value=n, variable=self.autolock_min)
        al.add_separator()
        al.add_command(label="Custom…", command=self.custom_autolock)
        o.add_cascade(label="Auto-lock after", menu=al)
        o.add_checkbutton(label="Hide window from screenshots (Windows)",
                          variable=self.hide_capture, command=self._toggle_capture_protection)
        m.add_cascade(label="Options", menu=o)
        self.root.config(menu=m)

    def recover_clicked(self):
        path = self.path_var.get().strip()
        if not path or not os.path.exists(path):
            self.msg_var.set("Choose the vault file first.")
            return
        dlg = RecoverDialog(self, path)
        dlg.run()
        if not dlg.unlocked:
            return
        self.path = path
        self.session = dlg.session
        hardening.add_cleanup(self.session.lock)
        self._activity()
        self.show_main()
        self.change_password(recovering=True)

    def password_opens_this_vault(self, password) -> bool:
        """True only if `password` unlocks the SAME vault that is open now
        (so a decoy password can't be mistaken for the real one)."""
        try:
            other = Session.open(self.session.path, password)
        except (container.ContainerError, OSError):
            return False
        if other is None:
            return False
        same = other._index == self.session._index
        other.lock()
        return same

    def change_password(self, recovering=False):
        if not self.session:
            return
        dlg = ChangePasswordDialog(self, recovering=recovering)
        dlg.run()
        if dlg.changed:
            self._set_status("Master password changed. Make a new recovery kit if you had one.")

    def set_autolock_minutes(self, minutes) -> bool:
        """Set the idle time (whole minutes, 1 to 1440). The menu is rebuilt so
        a custom value shows as the selected entry. Not remembered between runs."""
        try:
            minutes = int(minutes)
        except (TypeError, ValueError):
            return False
        if not AUTOLOCK_MIN_LIMIT <= minutes <= AUTOLOCK_MAX_LIMIT:
            return False
        self.autolock_min.set(minutes)
        if self.session:
            self._build_menu()
            self._set_status(f"Auto-lock after {minutes} min of inactivity.")
        return True

    def custom_autolock(self):
        value = simpledialog.askinteger(
            APP_TITLE, f"Lock after how many minutes without activity?\n"
            f"({AUTOLOCK_MIN_LIMIT} to {AUTOLOCK_MAX_LIMIT}; this is not remembered next time)",
            initialvalue=self.autolock_min.get(), minvalue=AUTOLOCK_MIN_LIMIT,
            maxvalue=AUTOLOCK_MAX_LIMIT, parent=self.root)
        if value is not None:
            self.set_autolock_minutes(value)

    def hide_vault_file(self):
        """Hide the open vault's file from folder views and keep working on it."""
        if not self.session:
            return
        if hidefile.is_hidden(self.session.path):
            messagebox.showinfo(APP_TITLE, "The vault file is already hidden.", parent=self.root)
            return
        try:
            new = hidefile.hide(self.session.path)
        except (hidefile.HideError, OSError) as exc:
            messagebox.showerror(APP_TITLE, str(exc), parent=self.root)
            return
        self.session.path = new
        self.path = new
        messagebox.showinfo(APP_TITLE, (
            f"The vault file is now hidden:\n{new}\n\nNext time, type that exact path "
            "on the unlock screen: file pickers don't list hidden files. Hiding only "
            "keeps the file off the Desktop and out of casual browsing."), parent=self.root)

    def open_kit(self):
        if self.session:
            KitDialog(self).run()

    def backup_now(self):
        if not self.session:
            return
        folder = filedialog.askdirectory(parent=self.root, title="Backup folder (another drive is best)")
        if not folder or not self.session:      # cancelled, or the window locked meanwhile
            return
        try:
            r = backup.create_backup(self.session.path, folder)
        except (backup.BackupError, container.ContainerError, OSError) as exc:
            messagebox.showerror(APP_TITLE, f"Backup failed: {exc}", parent=self.root)
            return
        if r.status == "unchanged":
            msg = "Nothing has changed since the newest backup, so no new copy was made."
        else:
            msg = (f"Backed up and verified (read back and compared byte for byte).\n"
                   f"{r.valid_count} verified backup(s) kept in this folder.")
        if r.warnings:
            msg += "\n\n" + "\n".join(r.warnings)
        messagebox.showinfo(APP_TITLE, msg, parent=self.root)

    def verify_backups(self, deep=False):
        if not self.session:
            return
        folder = filedialog.askdirectory(parent=self.root, title="Folder with your backups")
        if not folder or not self.session:
            return
        password = None
        if deep:
            password = simpledialog.askstring(APP_TITLE, "Password to open each backup with:",
                                              show="•", parent=self.root)
            if password is None or not self.session:
                return
        self.root.config(cursor="watch")
        self.root.update_idletasks()
        try:
            BackupReportDialog(self, folder, password).run()
        finally:
            self.root.config(cursor="")
            password = None

    def _build_detail(self, body):
        mono = self.mono_family
        d = tk.Frame(body, bg=PANEL, width=430)
        d.grid(row=0, column=4, sticky="ns")
        d.grid_propagate(False)
        d.columnconfigure(0, weight=1)
        self.d = {}
        self.d["empty"] = tk.Label(d, text="Select an entry to see its details.", font=(mono, 9),
                                   bg=PANEL, fg=MUTED)
        self.d["empty"].grid(row=0, column=0, sticky="w", padx=22, pady=22)
        panel = tk.Frame(d, bg=PANEL)
        panel.columnconfigure(0, weight=1)
        self.d["panel"] = panel
        px = {"padx": 22}

        def cap(row, text, col=0):
            return tk.Label(panel, text=text, font=(mono, 8), bg=PANEL, fg=MUTED
                            ).grid(row=row, column=col, sticky="w", **px)

        self.d_group = tk.Label(panel, font=(mono, 8), bg=PANEL, fg=MUTED)
        self.d_group.grid(row=0, column=0, sticky="w", pady=(18, 0), **px)
        self.d_title = tk.Label(panel, font=(self.sans_family, 26, "bold"), bg=PANEL, fg=INK,
                                wraplength=380, justify="left", anchor="w")
        self.d_title.grid(row=1, column=0, sticky="w", **px)
        self.d_url = tk.Label(panel, font=(mono, 9, "underline"), bg=PANEL, fg=INK, anchor="w",
                              wraplength=380, justify="left")
        self.d_url.grid(row=2, column=0, sticky="w", pady=(2, 10), **px)
        tk.Frame(panel, bg=INK, height=2).grid(row=3, column=0, sticky="ew", **px)

        cap(4, "USERNAME")
        self.d_user = tk.Label(panel, font=(mono, 10), bg=PANEL, fg=INK, anchor="w",
                               wraplength=380, justify="left")
        self.d_user.grid(row=5, column=0, sticky="w", pady=(0, 10), **px)

        cap(6, "PASSWORD  \u00b7  HOLD THE BAR TO READ")
        # The password is a black bar. Holding the mouse button on it (or pressing
        # Space while it has focus) reveals it; letting go covers it again.
        self.d_pw = tk.Label(panel, text=HOLD_TEXT, bg=INK, fg=BG, anchor="e", padx=12, pady=9,
                             font=(mono, 8, "bold"), cursor="hand2", takefocus=True,
                             wraplength=380, justify="left", highlightthickness=1,
                             highlightbackground=INK, highlightcolor=STAMP)
        self.d_pw.grid(row=7, column=0, sticky="ew", pady=(3, 2), **px)
        self.d_pw.bind("<ButtonPress-1>", self._hold_press)
        self.d_pw.bind("<ButtonRelease-1>", self._hold_release)
        self.d_pw.bind("<space>", lambda _e: self.toggle_reveal())
        self.d_strength = tk.Label(panel, font=(mono, 8), bg=PANEL, fg=MUTED, anchor="w")
        self.d_strength.grid(row=8, column=0, sticky="w", pady=(0, 8), **px)

        self.d_totp_cap = tk.Frame(panel, bg=PANEL)
        self.d_totp_cap.grid(row=9, column=0, sticky="ew", **px)
        tk.Label(self.d_totp_cap, text="ONE-TIME CODE", font=(mono, 8), bg=PANEL, fg=MUTED
                 ).pack(side="left")
        ttk.Button(self.d_totp_cap, text="Copy", style="Flat.TButton", command=self.copy_totp
                   ).pack(side="right")
        self.d_totp = tk.Label(panel, font=(mono, 24), bg=PANEL, fg=INK, anchor="w")
        self.d_totp.grid(row=10, column=0, sticky="w", **px)
        self.d_totp_bar = ttk.Progressbar(panel, maximum=30, mode="determinate")
        self.d_totp_bar.grid(row=11, column=0, sticky="ew", pady=(2, 10), **px)

        self.d_notes_cap = tk.Label(panel, text="NOTES", font=(mono, 8), bg=PANEL, fg=MUTED)
        self.d_notes_cap.grid(row=12, column=0, sticky="w", **px)
        self.d_notes = tk.Text(panel, height=4, width=30, wrap="word", relief="flat", bg=PANEL,
                               fg=INK, highlightthickness=0, state="disabled",
                               font=(mono, 9), bd=0, padx=0, pady=2)
        self.d_notes.grid(row=13, column=0, sticky="ew", **px)
        self.d_meta = tk.Label(panel, font=(mono, 8), bg=PANEL, fg=MUTED, anchor="w")
        self.d_meta.grid(row=14, column=0, sticky="w", pady=(6, 10), **px)

        row = tk.Frame(panel, bg=PANEL)
        row.grid(row=15, column=0, sticky="ew", **px)
        ttk.Button(row, text="COPY PASSWORD", style="Accent.TButton",
                   command=self.copy_password).pack(side="left")
        ttk.Button(row, text="COPY USER", command=self.copy_username).pack(side="left", padx=6)
        ttk.Button(row, text="EDIT", command=self.edit_entry).pack(side="left")
        links = tk.Frame(panel, bg=PANEL)
        links.grid(row=16, column=0, sticky="w", pady=(6, 0), padx=16)
        ttk.Button(links, text="History", style="Flat.TButton", command=self.open_history
                   ).pack(side="left")
        ttk.Button(links, text="Delete", style="Flat.TButton", command=self.delete_entry
                   ).pack(side="left")

    # --------------------------------------------------------- list logic --

    def refresh_groups(self):
        self.groups.delete(*self.groups.get_children())
        self.groups.insert("", "end", iid="__all__", text="All entries", open=True)
        known = self.session.vault.groups()
        for g in known:
            parent, _, name = g.rpartition("/")
            self.groups.insert(parent or "", "end", iid=g, text=name, open=True)
        if self.group_filter not in known:          # that folder no longer exists
            self.group_filter = None
        self.groups.selection_set("__all__" if self.group_filter is None else self.group_filter)

    def _group_selected(self, _e=None):
        sel = self.groups.selection()
        if not sel:
            return
        new = None if sel[0] == "__all__" else sel[0]
        if new == self.group_filter:
            return          # a programmatic re-select: don't rebuild the list and lose the selection
        self.group_filter = new
        self.refresh()

    def refresh(self, select=None):
        if not self.session:
            return
        keep = select or (self.current["id"] if self.current else None)
        n = len(self.session.vault.entries)
        self.header_var.set(f"personal file \u00b7 {n} entr{'y' if n == 1 else 'ies'}")
        hits = self.session.vault.search(self.search_var.get(), self.group_filter)
        self.tree.delete(*self.tree.get_children())
        for e in hits:
            self.tree.insert("", "end", iid=e["id"], text=shown(e["title"]),
                             values=(redaction_bar(e["id"]),))
        if keep and self.tree.exists(keep):
            self.tree.selection_set(keep)
            self.tree.see(keep)
        else:
            self.current = None
            self._show_detail(None)

    def select_entry(self, entry_id):
        self.search_var.set("")
        self.group_filter = None
        self.refresh_groups()
        self.refresh(select=entry_id)

    def _entry_selected(self, _e=None):
        sel = self.tree.selection()
        entry = next((e for e in self.session.vault.entries if e["id"] == sel[0]), None) if sel else None
        self.current = entry
        self._show_detail(entry)

    # -------------------------------------------------------- detail pane --

    def _show_detail(self, e):
        self._hide_password(reset_only=True)
        if not e:
            self.d["panel"].grid_forget()
            self.d["empty"].grid(row=0, column=0, sticky="w")
            return
        self.d["empty"].grid_forget()
        self.d["panel"].grid(row=0, column=0, sticky="nsew")
        self.d_title.config(text=shown(e["title"]))
        self.d_group.config(text="ENTRY \u00b7 " + (shown(e.get("group", "")).upper() or "NO FOLDER"))
        self.d_user.config(text=shown(e["username"]) or "—")
        self._paint_pw(False)
        bits = generator.estimate_bits(e["password"])
        if e["password"]:
            label = generator.strength_label(bits)
            self.d_strength.config(text=f"{label}  ·  about {int(bits)} bits",
                                   foreground=STRENGTH_COLOR[label])
        else:
            self.d_strength.config(text="")
        self.d_url.config(text=shown(e["url"]) or "—")
        self.d_notes.config(state="normal")
        self.d_notes.delete("1.0", "end")
        self.d_notes.insert("1.0", shown_multiline(e["notes"]) or "—")
        self.d_notes.config(state="disabled")
        self.d_meta.config(text="MODIFIED " + time.strftime("%Y-%m-%d %H:%M",
                                                            time.localtime(e["modified"])))
        has_totp = bool(e.get("totp"))
        for w in (self.d_totp_cap, self.d_totp, self.d_totp_bar):
            (w.grid if has_totp else w.grid_remove)()
        self._refresh_totp()

    def _refresh_totp(self):
        e = self.current
        if not e or not e.get("totp"):
            return
        try:
            code, left = totp.current(e["totp"])
            period = totp.parse(e["totp"])["period"]
        except totp.TotpError:
            self.d_totp.config(text="Invalid secret")
            return
        self.d_totp.config(text=f"{code[:len(code) // 2]} {code[len(code) // 2:]}")
        self.d_totp_bar.config(maximum=period, value=left)

    def _paint_pw(self, show):
        """Draw the password bar: black with 'HOLD TO READ', or the password itself."""
        pw = self.current["password"] if self.current else ""
        mono = self.mono_family
        if show and pw:
            self.d_pw.config(text=shown(pw), bg=FIELD, fg=INK, anchor="w", font=(mono, 11))
        elif pw:
            self.d_pw.config(text=HOLD_TEXT, bg=INK, fg=BG, anchor="e", font=(mono, 8, "bold"))
        else:
            self.d_pw.config(text="—", bg=PANEL, fg=MUTED, anchor="w", font=(mono, 11))

    def toggle_reveal(self):
        if self.revealed:
            self._hide_password()
        elif self.current and self.current["password"]:
            self.revealed = True
            self._paint_pw(True)
            self.reveal_deadline = time.monotonic() + REVEAL_SECONDS

    def _hold_press(self, _e=None):
        self._holding = True
        if not self.revealed:
            self.toggle_reveal()
        return "break"

    def _hold_release(self, _e=None):
        if getattr(self, "_holding", False):
            self._holding = False
            if self.revealed:
                self._hide_password()
        return "break"

    def _hide_password(self, reset_only=False):
        self.revealed = False
        self._holding = False
        self.reveal_deadline = None
        if not reset_only and self.current:
            try:
                self._paint_pw(False)
            except tk.TclError:
                pass

    # ------------------------------------------------------------ actions --

    def copy_text(self, text, what):
        try:
            clipboard.copy_secret(text, None)
        except clipboard.ClipboardUnavailable as exc:
            messagebox.showerror(APP_TITLE, f"Could not use the clipboard: {exc}")
            return
        self.clip_deadline = time.monotonic() + CLIPBOARD_SECONDS
        self._set_status(f"{what} copied. The clipboard clears in {CLIPBOARD_SECONDS} s.")

    def copy_password(self):
        if self.current and self.current["password"]:
            self.copy_text(self.current["password"], "Password")

    def copy_username(self):
        if self.current and self.current["username"]:
            self.copy_text(self.current["username"], "Username")

    def copy_totp(self):
        if self.current and self.current.get("totp"):
            try:
                self.copy_text(totp.current(self.current["totp"])[0], "One-time code")
            except totp.TotpError:
                pass

    def add_entry(self):
        EntryDialog(self, None, group=self.group_filter or "").run()

    def edit_entry(self):
        if self.current:
            EntryDialog(self, self.current).run()

    def open_generator(self):
        GeneratorDialog(self).run()

    def open_health(self):
        HealthDialog(self).run()

    def open_history(self):
        if self.current:
            HistoryDialog(self, self.current).run()

    def delete_entry(self):
        e = self.current
        if not e or not messagebox.askyesno(APP_TITLE, f"Delete '{shown(e['title'])}'?"):
            return
        entries = self.session.vault.entries
        idx = entries.index(e)
        self.session.vault.delete(e)
        try:
            self.session.save()
        except container.ContainerError as exc:
            entries.insert(idx, e)
            messagebox.showerror(APP_TITLE, f"Not saved: {exc}")
            return
        self.current = None
        self.refresh_groups()
        self.refresh()
        self._set_status("Entry deleted.")

    def commit_entry(self, f, entry=None) -> bool:
        """Create or update an entry and write it to disk. On failure the
        in-memory vault is rolled back so it never disagrees with the file."""
        v = self.session.vault
        try:
            if entry is None:
                target = v.add(f["title"], f["username"], f["password"], f["url"],
                               f["notes"], f["group"], f["totp"])
                try:
                    self.session.save()
                except container.ContainerError:
                    v.delete(target)
                    raise
            else:
                before = dict(entry, history=list(entry["history"]))
                v.update(entry, **f)
                try:
                    self.session.save()
                except container.ContainerError:
                    entry.clear()
                    entry.update(before)
                    raise
                target = entry
        except container.ContainerError as exc:
            messagebox.showerror(APP_TITLE, f"Not saved: {exc}")
            return False
        self.group_filter = None
        self.refresh_groups()
        self.refresh(select=target["id"])
        self._set_status("Saved.")
        return True

    # --------------------------------------------------------------- misc --

    def _set_status(self, text):
        self.status_text = text
        if hasattr(self, "status_var") and self.session:
            try:
                self.status_var.set(text)
            except tk.TclError:
                pass

    def _refresh_status(self, seconds_to_lock):
        try:
            total = max(1, self.autolock_min.get() * 60)
            self.seal_var.set(mmss(seconds_to_lock))
            self.seal_bar.config(maximum=total, value=min(total, seconds_to_lock))
            n = self.autolock_min.get()
            self.autoseal_var.set(f"Auto-seal {n} min")
            self.lock_var.set(f"Auto-lock in {mmss(seconds_to_lock)}")
            if self.clip_deadline:
                left = max(0, int(self.clip_deadline - time.monotonic()))
                self.status_var.set(f"Clipboard clears in {left} s")
        except tk.TclError:
            pass

    def lock(self, message="Locked."):
        """Wipe everything sensitive and return to the unlock screen."""
        if not isinstance(message, str):
            message = "Locked."
        self._hide_password(reset_only=True)
        self._wipe()
        self.clip_deadline = None
        self.show_unlock(message)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        sys.exit(f"Could not open a window: {exc}")
    path, autolock = None, None
    it = iter(argv)
    for a in it:
        if a == "--autolock" or a.startswith("--autolock="):
            value = a.partition("=")[2] if "=" in a else next(it, "")
            try:
                autolock = parse_duration(value, "m")
            except ValueError as exc:
                root.destroy()
                sys.exit(f"--autolock: {exc}")
        elif path is None and not a.startswith("--"):
            path = a
        else:
            root.destroy()
            sys.exit(f"Unknown option: {a}")
    App(root, path, autolock)
    root.mainloop()
