"""Regression tests for the security audit findings (see SECURITY_AUDIT.md)."""

import os
import random
import shutil
import signal
import subprocess
import sys
import time

import nacl.pwhash
import pytest

from ghostvault import clipboard, container, crypto
from ghostvault.cli import safe
from ghostvault.vault import Session, create_vault, password_problem

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL, DECOY = "real master passphrase", "boring decoy passphrase"


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setitem(crypto.KDF, "ops", nacl.pwhash.argon2id.OPSLIMIT_MIN)
    monkeypatch.setitem(crypto.KDF, "mem", nacl.pwhash.argon2id.MEMLIMIT_MIN)


@pytest.fixture
def vault_file(tmp_path):
    path = str(tmp_path / "vault.bin")
    container.create_empty(path)
    create_vault(path, REAL)
    create_vault(path, DECOY, known_passwords=[REAL])
    return path


# F1: import hijacking --------------------------------------------------------

def test_F1_planted_module_is_refused_and_never_runs(tmp_path):
    work = tmp_path / "work"
    shutil.copytree(os.path.join(ROOT, "ghostvault"), work / "ghostvault")
    marker = tmp_path / "PWNED"
    (work / "json.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    r = subprocess.run([sys.executable, "-m", "ghostvault", "gen"], cwd=work,
                       capture_output=True, text=True)
    assert r.returncode == 2
    assert "Refusing to start" in r.stderr
    assert not marker.exists(), "planted module was executed"


def test_F1_clean_folder_still_works():
    r = subprocess.run([sys.executable, "-m", "ghostvault", "gen"], cwd=ROOT,
                       capture_output=True, text=True)
    assert r.returncode == 0 and len(r.stdout.strip()) == 24


# F2: lost updates -----------------------------------------------------------

def test_F2_two_windows_same_vault_never_silently_lose_data(vault_file):
    a = Session.open(vault_file, REAL)
    b = Session.open(vault_file, REAL)
    a.vault.add("from A")
    a.save()
    b.vault.add("from B")
    with pytest.raises(container.ConcurrentModification):
        b.save()
    titles = [e["title"] for e in Session.open(vault_file, REAL).vault.entries]
    assert titles == ["from A"]


def test_F2_real_and_decoy_saving_alternately_both_survive(vault_file):
    r, d = Session.open(vault_file, REAL), Session.open(vault_file, DECOY)
    for i in range(5):
        r.vault.add(f"r{i}"); r.save()
        d.vault.add(f"d{i}"); d.save()
    assert len(Session.open(vault_file, REAL).vault.entries) == 5
    assert len(Session.open(vault_file, DECOY).vault.entries) == 5


# F3: clipboard left holding a secret ----------------------------------------

def test_F3_half_failed_copy_is_still_wiped(monkeypatch):
    board = {"v": ""}

    def bad_set(text):
        board["v"] = text
        if text:
            raise clipboard.ClipboardUnavailable("flags failed")

    monkeypatch.setattr(clipboard, "_set", bad_set)
    monkeypatch.setattr(clipboard, "_get", lambda: board["v"])
    with pytest.raises(clipboard.ClipboardUnavailable):
        clipboard.copy_secret("TOPSECRET")
    assert board["v"] == ""


# F4: terminal escape / spoofing injection -----------------------------------

@pytest.mark.parametrize("evil", [
    "\x1b]0;pwned\x07",            # set window title
    "\x1b]52;c;SGVsbG8=\x07",      # OSC 52: write to clipboard
    "\x1b[2J\x1b[H",               # clear screen / fake output
    "bank‮moc.evil",          # right-to-left override URL spoofing
    "a\rFAKE",                     # carriage-return overwrite
    "x y",                    # line separator
])
def test_F4_control_characters_neutralised(evil):
    out = safe(evil)
    assert all(ord(c) >= 0x20 and c not in "‮ \x7f" for c in out)


def test_F4_normal_text_and_emoji_untouched():
    s = "Café 🔐 पासवर्ड 👨‍👩‍👧"
    assert safe(s) == s


# F6: weak passwords ---------------------------------------------------------

def test_F6_password_rules():
    assert password_problem("short")
    assert password_problem("aaaaaaaaaaaaaaaa")
    assert password_problem(" leading space here")
    assert password_problem("correct horse battery staple") is None


# F7/F8: file handling --------------------------------------------------------

def test_F7_oversized_file_rejected_without_reading(tmp_path):
    big = tmp_path / "big.bin"
    with open(big, "wb") as f:
        f.truncate(4 * 1024 ** 3)          # 4 GiB sparse file
    with pytest.raises(container.ContainerError):
        container.read_raw(str(big))


def test_F8_no_identifying_temp_name(vault_file, monkeypatch):
    seen = []
    real_mkstemp = container.tempfile.mkstemp

    def spy(*a, **kw):
        fd, name = real_mkstemp(*a, **kw)
        seen.append(os.path.basename(name))
        return fd, name

    monkeypatch.setattr(container.tempfile, "mkstemp", spy)
    s = Session.open(vault_file, REAL)
    s.vault.add("x"); s.save()
    assert seen and not any("gv" in n.lower() or "vault" in n.lower() for n in seen)
    assert sorted(os.listdir(os.path.dirname(vault_file))) == ["vault.bin"]


# Fuzzing: hostile or damaged files must never crash or mis-decrypt ----------

def test_fuzz_random_files_never_open(tmp_path):
    p = tmp_path / "r.bin"
    for _ in range(25):
        p.write_bytes(os.urandom(container.FILE_SIZE))
        assert Session.open(str(p), REAL) is None


def test_fuzz_bit_flips_never_crash_or_corrupt(vault_file):
    s = Session.open(vault_file, REAL)
    s.vault.add("Bank", "me", "pw"); s.save()
    good = open(vault_file, "rb").read()
    rng = random.Random(1234)
    for _ in range(150):
        data = bytearray(good)
        data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        open(vault_file, "wb").write(bytes(data))
        opened = Session.open(vault_file, REAL)
        if opened is not None:                       # flip hit another slot
            assert [e["title"] for e in opened.vault.entries] == ["Bank"]


# F9: secure terminal and process hardening (run as real processes) ----------

@pytest.mark.skipif(sys.platform == "win32", reason="Windows reads passwords from the console, not stdin")
def test_F9_refuses_to_echo_password_without_terminal(vault_file):
    r = subprocess.run([sys.executable, "-m", "ghostvault", "open", vault_file],
                       cwd=ROOT, input="real master passphrase\n",
                       capture_output=True, text=True, start_new_session=True)
    assert r.returncode != 0
    assert "No secure terminal" in r.stderr
    assert "real master passphrase" not in r.stdout + r.stderr


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")
def test_F9_process_not_dumpable_after_hardening():
    code = ("from ghostvault import hardening; hardening.no_core_dumps();"
            "import resource; print(hardening.is_dumpable(),"
            " resource.getrlimit(resource.RLIMIT_CORE))")
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT,
                       capture_output=True, text=True)
    assert r.stdout.strip() == "0 (0, 0)"


def test_F10_terminal_close_triggers_cleanup(tmp_path):
    if sys.platform == "win32":
        pytest.skip("pexpect needs a POSIX terminal")
    pexpect = pytest.importorskip("pexpect")
    path = str(tmp_path / "v.bin")
    container.create_empty(path)
    # real KDF settings: the child process doesn't see the test monkeypatch
    crypto.KDF.update(ops=nacl.pwhash.argon2id.OPSLIMIT_MODERATE,
                      mem=nacl.pwhash.argon2id.MEMLIMIT_MODERATE)
    create_vault(path, REAL)
    c = pexpect.spawn(sys.executable, ["-m", "ghostvault", "open", path],
                      cwd=ROOT, encoding="utf-8", timeout=30)
    c.expect("Password: "); c.sendline(REAL)
    c.expect("vault> ")
    c.kill(signal.SIGHUP)                        # like closing the window
    c.expect(pexpect.EOF); c.close()
    assert c.signalstatus is None and c.exitstatus == 128 + signal.SIGHUP
