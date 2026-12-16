"""GUI tests. They need tkinter and a display (run under `xvfb-run -a pytest`);
they are skipped automatically if either is missing."""

import os
import signal
import time
import types

import nacl.pwhash
import pytest

tk = pytest.importorskip("tkinter")
from tkinter import ttk  # noqa: E402

from ghostvault import clipboard, container, crypto, totp  # noqa: E402
from ghostvault import gui  # noqa: E402
from ghostvault.vault import Session, create_vault  # noqa: E402

REAL, DECOY = "real master passphrase", "boring decoy passphrase"


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setitem(crypto.KDF, "ops", nacl.pwhash.argon2id.OPSLIMIT_MIN)
    monkeypatch.setitem(crypto.KDF, "mem", nacl.pwhash.argon2id.MEMLIMIT_MIN)


@pytest.fixture
def vault_path(tmp_path):
    p = str(tmp_path / "vault.bin")
    container.create_empty(p)
    create_vault(p, REAL)
    create_vault(p, DECOY, known_passwords=[REAL])
    return p


@pytest.fixture
def app(vault_path, monkeypatch):
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display available")
    sigs = [getattr(signal, n) for n in ("SIGHUP", "SIGTERM", "SIGQUIT") if hasattr(signal, n)]
    saved = {s: signal.getsignal(s) for s in sigs}
    shown_errors = []
    monkeypatch.setattr(gui.messagebox, "showerror", lambda *a, **k: shown_errors.append(a))
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *a, **k: True)
    a = gui.App(root, vault_path)
    a.errors = shown_errors
    a._tk_clip_set("")                      # start every test with an empty clipboard
    root.update()
    yield a
    a.close()
    try:
        root.destroy()
    except tk.TclError:
        pass
    for s, h in saved.items():
        signal.signal(s, h)
    clipboard._backend = None
    clipboard._last_secret = None


def screen_text(root):
    """Every piece of text currently shown or held by any widget."""
    out = []

    def tree_items(tv, parent=""):
        for iid in tv.get_children(parent):
            item = tv.item(iid)
            out.append(str(item["text"]))
            out.extend(str(v) for v in item["values"])
            tree_items(tv, iid)

    def walk(w):
        for opt in ("text",):
            try:
                out.append(str(w.cget(opt)))
            except tk.TclError:
                pass
        if isinstance(w, ttk.Treeview):
            tree_items(w)
        if isinstance(w, tk.Text):
            out.append(w.get("1.0", "end"))
        if isinstance(w, ttk.Entry):
            out.append(w.get())
        for c in w.winfo_children():
            walk(c)

    walk(root)
    return "\n".join(out)


def fields(**kw):
    base = dict(title="Site", group="", username="", password="", url="", notes="", totp="")
    base.update(kw)
    return base


# ---------------------------------------------------------------- unlock --

def test_wrong_password_gives_one_generic_message(app, vault_path):
    assert app.unlock_with(vault_path, "wrong password here") is False
    assert app.msg_var.get() == "Could not open the vault."
    assert app.session is None


def test_missing_file_message(app, tmp_path):
    assert app.unlock_with(str(tmp_path / "nope.bin"), REAL) is False
    assert "not found" in app.msg_var.get()


def test_title_is_identical_for_real_and_decoy(app, vault_path):
    titles = [app.root.title()]
    assert app.unlock_with(vault_path, REAL)
    titles.append(app.root.title())
    app.lock()
    assert app.unlock_with(vault_path, DECOY)
    titles.append(app.root.title())
    assert len(set(titles)) == 1 == len({"GhostVault"})


def test_real_and_decoy_show_different_contents(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="RealBank"))
    app.lock()
    app.unlock_with(vault_path, DECOY)
    app.root.update()
    assert "RealBank" not in screen_text(app.root)
    app.commit_entry(fields(title="DecoyNetflix"))
    app.lock()
    app.unlock_with(vault_path, REAL)
    text = screen_text(app.root)
    assert "RealBank" in text and "DecoyNetflix" not in text


# ------------------------------------------------------------- entries ----

def test_add_search_and_folders(app, vault_path):
    app.unlock_with(vault_path, REAL)
    assert app.commit_entry(fields(title="Gmail", group="Personal/Email", username="me"))
    assert app.commit_entry(fields(title="Slack", group="Work"))
    app.root.update()
    assert set(app.tree.get_children()) == {e["id"] for e in app.session.vault.entries}
    assert {"Personal", "Personal/Email", "Work"} <= set(app.groups.get_children("")) | {
        c for p in app.groups.get_children("__all__") for c in [p]} | set(
        app.groups.get_children("Personal"))
    app.search_var.set("slack")
    app.root.update()
    assert [app.tree.item(i)["text"] for i in app.tree.get_children()] == ["Slack"]
    app.search_var.set("")
    app.groups.selection_set("Personal")
    app.root.update()
    assert [app.tree.item(i)["text"] for i in app.tree.get_children()] == ["Gmail"]


def test_entry_is_persisted_to_disk(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="Saved", password="pw-one-two-three"))
    fresh = Session.open(vault_path, REAL)
    assert [e["title"] for e in fresh.vault.entries] == ["Saved"]


def test_edit_records_history_and_conflict_rolls_back(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="Mail", password="first-password-1"))
    entry = app.session.vault.entries[0]
    assert app.commit_entry(fields(title="Mail", password="second-password-2"), entry)
    assert entry["history"][0]["password"] == "first-password-1"

    other = Session.open(vault_path, REAL)        # a second window changes the vault
    other.vault.add("Elsewhere")
    other.save()
    assert app.commit_entry(fields(title="Renamed", password="third-password-3"), entry) is False
    assert app.errors, "the user must be told the save failed"
    assert entry["title"] == "Mail" and entry["password"] == "second-password-2"


def test_conflict_on_add_is_rolled_back(app, vault_path):
    app.unlock_with(vault_path, REAL)
    other = Session.open(vault_path, REAL)
    other.vault.add("Elsewhere")
    other.save()
    assert app.commit_entry(fields(title="Lost")) is False
    assert app.session.vault.entries == []


def test_hostile_text_is_neutralised_on_screen(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="A\x1b]0;x\x07B‮C", url="evil‮.com",
                            notes="line1\x1b[2Jline2\nline3"))
    iid = app.tree.get_children()[0]
    app.tree.selection_set(iid)
    app.root.update()
    text = screen_text(app.root)
    assert "\x1b" not in text and "‮" not in text and "\x07" not in text
    assert "line3" in text                          # real newlines in notes survive


def test_entry_dialog_validation(app, vault_path):
    app.unlock_with(vault_path, REAL)
    dlg = gui.EntryDialog(app)
    dlg.save()
    assert dlg.error.get() == "A title is required."
    dlg.vars["title"].set("T")
    dlg.vars["totp"].set("not base32 !!")
    dlg.save()
    assert "Base32" in dlg.error.get()
    dlg.vars["totp"].set("JBSWY3DPEHPK3PXP")
    dlg.vars["group"].set(" Work / Email ")
    dlg.save()
    saved = app.session.vault.entries[0]
    assert saved["group"] == "Work/Email" and saved["totp"] == "JBSWY3DPEHPK3PXP"


def test_totp_code_is_displayed(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="2FA", totp="JBSWY3DPEHPK3PXP"))
    app.root.update()
    shown_code = app.d_totp.cget("text").replace(" ", "")
    now = time.time()
    assert shown_code in {totp.current("JBSWY3DPEHPK3PXP", now - 1)[0],
                          totp.current("JBSWY3DPEHPK3PXP", now)[0]}


def test_delete_entry(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="Gone"))
    app.root.update()
    app.delete_entry()
    assert app.session.vault.entries == []
    assert Session.open(vault_path, REAL).vault.entries == []


# ------------------------------------------------- locking and clipboard ---

def _need_clipboard(app):
    """Some machines (e.g. a CI Windows service session) have no usable clipboard."""
    app._tk_clip_set("probe-123")
    app.root.update()
    if app._tk_clip_get() != "probe-123":
        pytest.skip("no working clipboard on this machine")
    app._tk_clip_set("")


def test_lock_wipes_screen_clipboard_and_session(app, vault_path):
    _need_clipboard(app)
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="UniqueTitle9731", username="uniqueuser77",
                            password="UniquePassw0rd!!42", notes="uniquenote55"))
    app.root.update()
    app.copy_password()
    assert not app.errors, app.errors                 # e.g. "Could not use the clipboard: ..."
    assert app._tk_clip_get() == "UniquePassw0rd!!42"
    app.toggle_reveal()
    assert "UniquePassw0rd!!42" in screen_text(app.root)
    app.lock()
    app.root.update()
    text = screen_text(app.root)
    for secret in ("UniqueTitle9731", "uniqueuser77", "UniquePassw0rd!!42", "uniquenote55"):
        assert secret not in text
    assert app._tk_clip_get() == ""
    assert app.session is None and app.current is None


def test_lock_also_destroys_open_dialogs(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="Dlg", password="dialog-secret-777"))
    entry = app.session.vault.entries[0]
    dlg = gui.EntryDialog(app, entry)
    dlg.show_pw.set(True); dlg._toggle()
    gen = gui.GeneratorDialog(app)
    app.root.update()
    assert dlg.winfo_exists() and gen.winfo_exists()
    app.lock()
    app.root.update()
    assert not dlg.winfo_exists() and not gen.winfo_exists()
    assert "dialog-secret-777" not in screen_text(app.root)


def test_clipboard_clears_when_deadline_passes(app, vault_path):
    _need_clipboard(app)
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="x", password="clipboard-secret-1"))
    app.root.update()
    app.copy_password()
    assert not app.errors, app.errors
    assert app._tk_clip_get() == "clipboard-secret-1"
    app.clip_deadline = time.monotonic() - 1
    app._tick()
    assert app._tk_clip_get() == ""


def test_clipboard_not_wiped_if_user_copied_something_else(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="x", password="clipboard-secret-2"))
    app.root.update()
    app.copy_password()
    app._tk_clip_set("something the user copied later")
    app.clip_deadline = time.monotonic() - 1
    app._tick()
    assert app._tk_clip_get() == "something the user copied later"


def test_idle_autolock(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.last_activity -= 10_000
    app._tick()
    assert app.session is None and "inactivity" in app.msg_var.get()


def test_activity_postpones_autolock(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.last_activity -= app.autolock_min.get() * 60 - 30
    app._activity()
    app._tick()
    assert app.session is not None


def test_minimising_locks(app, vault_path, monkeypatch):
    app.unlock_with(vault_path, REAL)
    monkeypatch.setattr(app.root, "state", lambda *a: "iconic")
    app._on_unmap(types.SimpleNamespace(widget=app.root))
    assert app.session is None and "minimised" in app.msg_var.get()


def test_other_widget_unmap_does_not_lock(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app._on_unmap(types.SimpleNamespace(widget=app.tree))
    assert app.session is not None


def test_revealed_password_hides_itself(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="x", password="reveal-me-please-1"))
    app.root.update()
    app.toggle_reveal()
    assert app.d_pw.cget("text") == "reveal-me-please-1"
    app.reveal_deadline = time.monotonic() - 1
    app._tick()
    assert "reveal-me-please-1" not in app.d_pw.cget("text")


def test_quit_wipes_clipboard_and_session(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="x", password="quit-secret-123"))
    app.root.update()
    app.copy_password()
    board = app._tk_clip_get
    app._wipe()
    assert board() == "" and app.session is None


# ---------------------------------------------------------------- dialogs --

def test_new_vault_dialog_rules_and_creation(app, tmp_path):
    path = str(tmp_path / "fresh.dat")
    dlg = gui.NewVaultDialog(app, path)
    dlg.pw1.set("short"); dlg.pw2.set("short")
    dlg.create()
    assert "at least" in dlg.error.get() and not os.path.exists(path)
    dlg.pw1.set(REAL); dlg.pw2.set("different one entirely")
    dlg.create()
    assert "match" in dlg.error.get()
    dlg.pw2.set(REAL); dlg.d1.set(REAL); dlg.d2.set(REAL)
    dlg.create()
    assert "differ" in dlg.error.get()
    dlg.d1.set(DECOY); dlg.d2.set(DECOY)
    dlg.create()
    path = dlg.created                       # hidden by default, so the name may differ
    assert os.path.getsize(path) == container.FILE_SIZE
    assert Session.open(path, REAL) and Session.open(path, DECOY)
    assert Session.open(path, "not it at all!!") is None


def test_new_vault_refuses_to_overwrite(app, vault_path):
    dlg = gui.NewVaultDialog(app, vault_path)
    dlg.pw1.set(REAL); dlg.pw2.set(REAL); dlg.want_decoy.set(False)
    dlg.create()
    assert "already exists" in dlg.error.get()
    assert Session.open(vault_path, REAL) is not None


def test_generator_dialog(app, vault_path):
    app.unlock_with(vault_path, REAL)
    dlg = gui.GeneratorDialog(app)
    first = dlg.result.get()
    assert len(first) == 24
    dlg.length.set(40); dlg.regenerate()
    assert len(dlg.result.get()) == 40
    for k in ("lower", "upper", "digits", "symbols"):
        dlg.opts[k].set(False)
    dlg.regenerate()
    assert dlg.result.get() == "" and "at least one" in dlg.note.get().lower()
    dlg.mode.set("phrase"); dlg._mode_changed()
    assert len(dlg.result.get().split("-")) == 6
    picked = []
    dlg2 = gui.GeneratorDialog(app, pick=picked.append)
    value = dlg2.result.get()
    dlg2.use()
    assert picked == [value]


def test_health_dialog(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="A", password="abc12345"))
    app.commit_entry(fields(title="B", password="Xk9$mQ2#vL8@pR4!zN7&"))
    app.commit_entry(fields(title="C", password="Xk9$mQ2#vL8@pR4!zN7&"))
    dlg = gui.HealthDialog(app)
    assert [len(dlg.summary[k]) for k in ("weak", "reused", "old", "missing")] == [1, 1, 0, 0]


def test_nothing_is_written_besides_the_vault(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="x", password="some-password-123"))
    app.lock()
    assert sorted(os.listdir(os.path.dirname(vault_path))) == ["vault.bin"]


# ---------------------------------------------------------------- v0.4 ----

def _noop_run(monkeypatch):
    """Make Modal.run just build the dialog (no grab/wait), keeping it for the test."""
    made = []
    monkeypatch.setattr(gui.Modal, "run", lambda self: made.append(self))
    return made


def test_change_password_dialog(app, vault_path, monkeypatch):
    app.unlock_with(vault_path, REAL)
    dlg = gui.ChangePasswordDialog(app)
    dlg.old.set("wrong wrong wrong"); dlg.new1.set("brand new passphrase 1"); dlg.new2.set("brand new passphrase 1")
    dlg.change()
    assert "not right" in dlg.error.get() and not dlg.changed
    dlg.old.set(DECOY)                                   # the decoy's password is not "the" password
    dlg.change()
    assert not dlg.changed
    dlg.old.set(REAL); dlg.new2.set("different one here")
    dlg.change()
    assert "match" in dlg.error.get()
    dlg.new2.set("brand new passphrase 1")
    dlg.change()
    assert dlg.changed
    app.lock()
    assert not app.unlock_with(vault_path, REAL)
    assert app.unlock_with(vault_path, "brand new passphrase 1")


def test_kit_dialog_and_recovery_roundtrip(app, vault_path, tmp_path, monkeypatch):
    app.unlock_with(vault_path, REAL)
    dlg = gui.KitDialog(app)
    dlg.pw.set(DECOY); dlg.create()                       # wrong vault's password is refused
    assert not dlg.shares and "not the master" in dlg.error.get()
    dlg.pw.set(REAL); dlg.k.set(2); dlg.n.set(3); dlg.create()
    assert len(dlg.shares) == 3 and dlg.pw.get() == ""
    texts = [kit_encode(s) for s in dlg.shares]
    assert REAL not in dlg.text.get("1.0", "end")
    out_parent = str(tmp_path / "usb"); os.makedirs(out_parent)
    monkeypatch.setattr(gui.filedialog, "askdirectory", lambda **k: out_parent)
    monkeypatch.setattr(gui.messagebox, "showinfo", lambda *a, **k: None)
    dlg.save_files()
    folders = os.listdir(out_parent)
    assert len(folders) == 1 and len(os.listdir(os.path.join(out_parent, folders[0]))) == 3
    dlg.destroy()
    app.lock()

    # forgot the password: test only, then recover
    made = _noop_run(monkeypatch)
    rd = gui.RecoverDialog(app, vault_path)
    rd.text.insert("1.0", texts[0] + "\n")
    rd.go(False)
    assert "Need 2" in rd.error.get()
    rd.text.insert("end", texts[2] + "\n")
    rd.go(False)
    assert not rd.unlocked and rd.error.get() == ""
    rd.go(True)
    assert rd.unlocked and rd.session.vault is not None
    rd.destroy()


def kit_encode(share):
    from ghostvault import kit
    return kit.encode_share(share)


def test_recover_dialog_rejects_mixed_and_repeated_shares(app, vault_path, monkeypatch):
    from ghostvault import kit
    _id1, a = kit.create_kit(REAL, 2, 3)
    _id2, b = kit.create_kit(REAL, 2, 3)
    rd = gui.RecoverDialog(app, vault_path)
    rd.text.insert("1.0", kit.encode_share(a[0]) + "\n" + kit.encode_share(b[1]))
    rd.go(True)
    assert "different kit" in rd.error.get() and not rd.unlocked
    rd.text.delete("1.0", "end")
    rd.text.insert("1.0", kit.encode_share(a[0]) + "\n" + kit.encode_share(a[0]))
    rd.go(True)
    assert "repeats" in rd.error.get()
    rd.text.delete("1.0", "end")
    rd.text.insert("1.0", kit.encode_share(a[0])[:-3] + "AAA\n" + kit.encode_share(a[1]))
    rd.go(True)
    assert not rd.unlocked and rd.error.get()


def test_recovery_from_the_unlock_screen_prompts_for_a_new_password(app, vault_path, monkeypatch):
    from ghostvault import kit
    _id, shares = kit.create_kit(REAL, 2, 3)
    texts = [kit.encode_share(s) for s in shares[:2]]
    app.path_var.set(vault_path)

    def fake_run(self):
        if isinstance(self, gui.RecoverDialog):
            self.text.insert("1.0", "\n".join(texts))
            self.go(True)
        elif isinstance(self, gui.ChangePasswordDialog):
            assert self.recovering
            self.new1.set("after recovery passphrase 7"); self.new2.set("after recovery passphrase 7")
            self.change()
    monkeypatch.setattr(gui.Modal, "run", fake_run)
    app.recover_clicked()
    assert app.session is not None
    app.lock()
    assert not app.unlock_with(vault_path, REAL)
    assert app.unlock_with(vault_path, "after recovery passphrase 7")


def test_backup_menu_actions(app, vault_path, tmp_path, monkeypatch):
    app.unlock_with(vault_path, REAL)
    app.commit_entry(fields(title="A", password="abc12345xyz"))
    dest = str(tmp_path / "bk")
    monkeypatch.setattr(gui.filedialog, "askdirectory", lambda **k: dest)
    infos = []
    monkeypatch.setattr(gui.messagebox, "showinfo", lambda *a, **k: infos.append(a[1]))
    app.backup_now()
    assert "verified" in infos[-1] and len(os.listdir(dest)) == 1
    app.backup_now()
    assert "Nothing has changed" in infos[-1]
    made = _noop_run(monkeypatch)
    app.verify_backups()
    rep = made[-1]
    assert rep.state == "current" and rep.problems == 0
    app.commit_entry(fields(title="B", password="abc12345xyz2"))
    rep2 = gui.BackupReportDialog(app, dest, REAL)
    assert rep2.state == "outdated" and rep2.problems == 0
    rep3 = gui.BackupReportDialog(app, dest, "not the password")
    assert rep3.problems == 1


def test_menus_exist(app, vault_path):
    app.unlock_with(vault_path, REAL)
    menu = app.root.nametowidget(app.root["menu"])
    labels = [menu.entrycget(i, "label") for i in range(menu.index("end") + 1)
              if menu.type(i) == "cascade"]
    assert "Backup" in labels and "Vault" in labels


# ------------------------------------------------- v0.5: autolock + hide ----

def test_custom_autolock_minutes(app, vault_path, monkeypatch):
    app.unlock_with(vault_path, REAL)
    assert app.autolock_min.get() == gui.DEFAULT_AUTOLOCK_MIN
    assert app.set_autolock_minutes(90)
    assert app.autolock_min.get() == 90
    for bad in (0, -5, 1441, "abc", None):
        assert not app.set_autolock_minutes(bad)
    assert app.autolock_min.get() == 90                    # rejected values change nothing
    menu = app.root.nametowidget(app.root["menu"])
    opt = [menu.nametowidget(menu.entrycget(i, "menu")) for i in range(menu.index("end") + 1)
           if menu.type(i) == "cascade" and menu.entrycget(i, "label") == "Options"][0]
    sub = opt.nametowidget(opt.entrycget(0, "menu"))
    labels = [sub.entrycget(i, "label") for i in range(sub.index("end") + 1)
              if sub.type(i) in ("radiobutton", "command")]
    assert "90 minutes  (custom)" in labels and "Custom…" in labels


def test_custom_autolock_really_locks_at_the_chosen_time(app, vault_path):
    app.unlock_with(vault_path, REAL)
    app.set_autolock_minutes(7)
    app.last_activity = time.monotonic() - 6 * 60          # 6 min idle: still unlocked
    app._tick()
    assert app.session is not None
    app.last_activity = time.monotonic() - 7 * 60 - 1      # past 7 min: locked
    app._tick()
    assert app.session is None
    assert "7 min" in app.msg_var.get()


def test_custom_autolock_dialog(app, vault_path, monkeypatch):
    app.unlock_with(vault_path, REAL)
    monkeypatch.setattr(gui.simpledialog, "askinteger", lambda *a, **k: 45)
    app.custom_autolock()
    assert app.autolock_min.get() == 45
    monkeypatch.setattr(gui.simpledialog, "askinteger", lambda *a, **k: None)   # cancelled
    app.custom_autolock()
    assert app.autolock_min.get() == 45


def test_autolock_from_the_launch_option(vault_path):
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display available")
    a = gui.App(root, vault_path, autolock_seconds=2 * 3600)
    try:
        assert a.autolock_min.get() == 120
    finally:
        a.close(); root.destroy()


@pytest.mark.skipif(os.name == "nt", reason="POSIX naming")
def test_new_vault_dialog_can_hide_the_file(app, tmp_path, monkeypatch):
    folder = tmp_path / "docs"; folder.mkdir()
    tmp_path = folder
    target = str(tmp_path / "notes.bin")
    dlg = gui.NewVaultDialog(app, target)
    assert dlg.want_hidden.get()
    dlg.pw1.set("a long enough passphrase 1"); dlg.pw2.set("a long enough passphrase 1")
    dlg.want_decoy.set(False)
    dlg.create()
    assert dlg.created == str(tmp_path / ".notes.bin")
    assert sorted(os.listdir(tmp_path)) == [".notes.bin"]
    assert Session.open(dlg.created, "a long enough passphrase 1") is not None


@pytest.mark.skipif(os.name == "nt", reason="POSIX naming")
def test_hide_open_vault_file_keeps_saving_to_it(app, vault_path, tmp_path, monkeypatch):
    app.unlock_with(vault_path, REAL)
    infos = []
    monkeypatch.setattr(gui.messagebox, "showinfo", lambda *a, **k: infos.append(a[1]))
    app.hide_vault_file()
    hidden = str(tmp_path / ".vault.bin")
    assert app.session.path == hidden and os.path.exists(hidden) and not os.path.exists(vault_path)
    assert "hidden" in infos[-1]
    app.commit_entry(fields(title="after hiding", password="some-password-123"))
    assert [e["title"] for e in Session.open(hidden, REAL).vault.entries] == ["after hiding"]
    assert sorted(os.listdir(tmp_path)) == [".vault.bin"]
    app.hide_vault_file()                                   # second time: just says it's hidden
    assert "already hidden" in infos[-1]


# --------------------------------------- v0.5.1 pentest regressions (P11+) ----

def test_P11_lock_while_the_backup_folder_picker_is_open(app, vault_path, tmp_path, monkeypatch):
    app.unlock_with(vault_path, REAL)

    def pick(**k):
        app.lock("Locked after idle.")
        return str(tmp_path / "bk")
    monkeypatch.setattr(gui.filedialog, "askdirectory", pick)
    app.backup_now()                                # must not raise
    assert app.session is None and not os.path.exists(tmp_path / "bk")


def test_P11_lock_while_the_deep_verify_prompt_is_open(app, vault_path, tmp_path, monkeypatch):
    app.unlock_with(vault_path, REAL)
    monkeypatch.setattr(gui.filedialog, "askdirectory", lambda **k: str(tmp_path))

    def ask(*a, **k):
        app.lock("Locked after idle.")
        return REAL
    monkeypatch.setattr(gui.simpledialog, "askstring", ask)
    app.verify_backups(deep=True)                   # must not raise
    assert app.session is None


def test_P12_save_to_a_vanished_file_rolls_back_and_says_so(app, vault_path, monkeypatch):
    app.unlock_with(vault_path, REAL)
    os.rename(vault_path, vault_path + ".moved")
    ok = app.commit_entry(fields(title="t", password="some-password-123"))
    assert ok is False and app.session.vault.entries == []          # rolled back
    assert app.errors and "Could not write" in app.errors[-1][1]


def test_P13_gui_main_option_parsing(monkeypatch):
    seen = {}

    class FakeApp:
        def __init__(self, root, path, autolock):
            seen.update(path=path, autolock=autolock)

        def close(self): pass

    class FakeRoot:
        def mainloop(self): pass
        def destroy(self): seen["destroyed"] = True

    monkeypatch.setattr(gui.tk, "Tk", lambda: FakeRoot())
    monkeypatch.setattr(gui, "App", FakeApp)
    gui.main(["--autolock=20m", "x.bin"])
    assert seen == {"path": "x.bin", "autolock": 1200}
    with pytest.raises(SystemExit):
        gui.main(["--nonsense"])
    with pytest.raises(SystemExit):
        gui.main(["--autolock", "2s"])


# ---- v0.6 "Redacted" look ---------------------------------------------------

def test_password_is_a_bar_until_held(app):
    from ghostvault import gui
    app.unlock_with(app.path, REAL)
    app.commit_entry(dict(title="Bar", username="u", password="s3cret-pass-1", url="", notes="",
                          group="", totp=""))
    app.select_entry(app.session.vault.entries[-1]["id"])
    app.root.update()
    assert app.d_pw.cget("text") == gui.HOLD_TEXT
    app._hold_press()
    assert app.d_pw.cget("text") == "s3cret-pass-1"
    app._hold_release()
    assert "s3cret-pass-1" not in app.d_pw.cget("text")
    assert app.revealed is False


def test_list_bars_do_not_leak_secret_length(app):
    from ghostvault import gui
    app.unlock_with(app.path, REAL)
    a = gui.redaction_bar("same-id")
    assert a == gui.redaction_bar("same-id")            # stable per entry
    for iid in app.tree.get_children():
        assert app.tree.item(iid)["values"][0].strip("█") == ""   # only bar blocks
    for e in app.session.vault.entries:                 # username/password never in the list
        for iid in app.tree.get_children():
            assert e["password"] not in str(app.tree.item(iid)["values"])


def test_unlock_screen_same_for_real_and_decoy(app):
    app.unlock_with(app.path, DECOY)
    shot_decoy = app.header_var.get().split("·")[0]
    app.lock()
    app.unlock_with(app.path, REAL)
    assert app.header_var.get().split("·")[0] == shot_decoy
    assert app.root.title() == "GhostVault"
