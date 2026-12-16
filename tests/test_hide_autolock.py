import os
import subprocess
import sys

import nacl.pwhash
import pytest

from ghostvault import backup, cli, container, crypto, hidefile
from ghostvault.vault import Session, create_vault

REAL = "real master passphrase"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setitem(crypto.KDF, "ops", nacl.pwhash.argon2id.OPSLIMIT_MIN)
    monkeypatch.setitem(crypto.KDF, "mem", nacl.pwhash.argon2id.MEMLIMIT_MIN)


@pytest.fixture
def vault(tmp_path):
    p = str(tmp_path / "notes.bin")
    container.create_empty(p)
    create_vault(p, REAL)
    return p


# ------------------------------------------------------------- durations --

@pytest.mark.parametrize("text,unit,expected", [
    ("90", "s", 90), ("90s", "s", 90), ("5m", "s", 300), ("2h", "s", 7200),
    ("5", "m", 300), (" 15M ", "s", 900), ("24h", "s", 86400), ("10", "s", 10),
])
def test_parse_duration_ok(text, unit, expected):
    assert cli.parse_duration(text, unit) == expected


@pytest.mark.parametrize("text", ["", "abc", "9", "9s", "25h", "-5m", "1.5m", "5 minutes", "0", "1e3"])
def test_parse_duration_rejects(text):
    with pytest.raises(ValueError):
        cli.parse_duration(text, "s")


def test_cli_rejects_a_bad_autolock_value(vault):
    r = subprocess.run([sys.executable, "-m", "ghostvault", "open", vault, "--autolock", "3s"],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 2 and "10 seconds and 24 hours" in r.stderr


def test_shell_autolock_command_sets_the_time(vault, capsys):
    shell = cli.Shell(Session.open(vault, REAL), 120)
    shell.do_autolock("")
    assert "120 seconds" in capsys.readouterr().out
    shell.do_autolock("5")                      # bare number = minutes in the shell
    assert shell.autolock == 300
    shell.do_autolock("45s")
    assert shell.autolock == 45
    with pytest.raises(ValueError):
        shell.do_autolock("1s")                 # below the 10-second floor
    assert shell.autolock == 45


# ----------------------------------------------------------- hiding files --

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX naming")
def test_hide_and_unhide_by_dot_prefix(vault, tmp_path):
    new = hidefile.hide(vault)
    assert os.path.basename(new) == ".notes.bin" and os.path.exists(new) and not os.path.exists(vault)
    assert hidefile.is_hidden(new)
    assert hidefile.hide(new) == new                       # idempotent
    back = hidefile.unhide(new)
    assert back == vault and os.path.exists(vault) and not hidefile.is_hidden(vault)
    assert Session.open(vault, REAL) is not None           # contents untouched


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX naming")
def test_hide_never_overwrites_another_file(vault, tmp_path):
    (tmp_path / ".notes.bin").write_bytes(b"someone else's")
    with pytest.raises(hidefile.HideError, match="already exists"):
        hidefile.hide(vault)
    assert (tmp_path / ".notes.bin").read_bytes() == b"someone else's" and os.path.exists(vault)


def test_hide_missing_file(tmp_path):
    with pytest.raises(hidefile.HideError):
        hidefile.hide(str(tmp_path / "nope.bin"))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX naming")
def test_saves_keep_a_hidden_vault_hidden_and_in_place(vault, tmp_path):
    new = hidefile.hide(vault)
    s = Session.open(new, REAL)
    s.vault.add("bank", password="pw-123456789")
    s.save()
    assert os.listdir(tmp_path) == [".notes.bin"]          # no visible leftovers, no temp files
    assert [e["title"] for e in Session.open(new, REAL).vault.entries] == ["bank"]


@pytest.mark.skipif(sys.platform == "win32", reason="simulates macOS")
def test_macos_hidden_flag_is_copied_to_the_replacement_file(vault, monkeypatch):
    """Simulated macOS (the real chflags/st_flags don't exist on this Linux box):
    a save swaps in a new file, which must receive the old file's hidden flag."""
    flags = {}
    key = os.path.abspath
    monkeypatch.setattr(os, "chflags", lambda p, f: flags.__setitem__(key(p), f), raising=False)
    real_lstat = os.lstat

    class FakeStat:
        def __init__(self, real, f):
            self._r, self.st_flags = real, f

        def __getattr__(self, name):
            return getattr(self._r, name)

    monkeypatch.setattr(os, "lstat", lambda p: FakeStat(real_lstat(p), flags.get(key(p), 0)))
    new = hidefile.hide(vault)
    assert flags[key(new)] & 0x8000 and os.path.basename(new).startswith(".")
    fresh = new + ".fresh"
    open(fresh, "wb").close()
    assert key(fresh) not in flags
    hidefile.carry_over(new, fresh)                        # what the atomic writer does
    assert flags[key(fresh)] & 0x8000
    assert hidefile.is_hidden(fresh)
    os.remove(fresh)


def test_backup_of_a_hidden_vault_has_a_normal_stem(vault, tmp_path):
    if sys.platform == "win32":
        pytest.skip("POSIX naming")
    new = hidefile.hide(vault)
    r = backup.create_backup(new, str(tmp_path / "bk"))
    assert os.path.basename(r.path).startswith("notes-")


def test_cli_hide_and_unhide_commands(vault, tmp_path):
    if sys.platform == "win32":
        pytest.skip("POSIX naming")
    r = subprocess.run([sys.executable, "-m", "ghostvault", "hide", vault],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and ".notes.bin" in r.stdout and "show hidden files" in r.stdout
    junk = tmp_path / "readme.txt"
    junk.write_text("not a vault")
    r = subprocess.run([sys.executable, "-m", "ghostvault", "hide", str(junk)],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode != 0 and junk.exists()             # refuses non-vault files
    r = subprocess.run([sys.executable, "-m", "ghostvault", "unhide", str(tmp_path / ".notes.bin")],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and os.path.exists(vault)


def test_init_hide_flag(tmp_path):
    if sys.platform == "win32":
        pytest.skip("POSIX naming")
    if sys.platform == "win32":
        pytest.skip("pexpect needs a POSIX terminal")
    pexpect = pytest.importorskip("pexpect")
    path = str(tmp_path / "x.bin")
    c = pexpect.spawn(sys.executable, ["-m", "ghostvault", "init", path, "--hide"],
                      cwd=ROOT, encoding="utf-8", timeout=60)
    for _ in range(2):
        c.expect("master password: "); c.sendline("a long enough passphrase 1")
    c.expect("decoy"); c.sendline("n")
    c.expect(pexpect.EOF)
    assert os.listdir(tmp_path) == [".x.bin"]


def test_windows_missing_file_is_not_reported_hidden(monkeypatch, tmp_path):
    """ctypes hands back GetFileAttributesW's 'invalid' result as -1. Treating that as
    'every attribute set' made every NEW file (e.g. a backup) hidden on Windows."""
    import ctypes
    import types
    calls = []

    def fake_get(path):
        return -1                                  # what a missing file returns

    k32 = types.SimpleNamespace(GetFileAttributesW=fake_get,
                                SetFileAttributesW=lambda p, a: calls.append((p, a)) or 1)
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(kernel32=k32), raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    missing = str(tmp_path / "nope.dat")
    assert hidefile.is_hidden(missing) is False
    hidefile.carry_over(missing, str(tmp_path / "new.dat"))    # must not hide the new file
    assert calls == []
