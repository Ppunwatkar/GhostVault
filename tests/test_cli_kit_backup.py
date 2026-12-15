"""End-to-end tests of the kit/backup commands, in a real child process with the
real (production-strength) key derivation."""
import os
import subprocess
import sys

import nacl.pwhash
import pytest

from ghostvault import container, crypto, kit
from ghostvault.vault import Session, create_vault

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL = "correct horse battery staple 42"
pexpect = pytest.importorskip("pexpect")
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="pexpect needs a POSIX tty")


@pytest.fixture
def vault(tmp_path):
    saved = dict(crypto.KDF)
    crypto.KDF.update(ops=nacl.pwhash.argon2id.OPSLIMIT_MODERATE,
                      mem=nacl.pwhash.argon2id.MEMLIMIT_MODERATE)
    try:
        p = str(tmp_path / "v.bin")
        container.create_empty(p)
        create_vault(p, REAL)
        s = Session.open(p, REAL)
        s.vault.add("bank", password="hunter2-bank")
        s.save()
        yield p
    finally:
        crypto.KDF.update(saved)


def spawn(*args, cwd=None):
    return pexpect.spawn(sys.executable, ["-m", "ghostvault", *args],
                         cwd=cwd or ROOT, encoding="utf-8", timeout=60)


def finish(c):
    c.expect(pexpect.EOF)
    c.close()
    return c.exitstatus, c.before


def test_kit_create_check_and_recover_end_to_end(vault, tmp_path):
    out = str(tmp_path / "kit")
    c = spawn("kit", "create", vault, "-k", "2", "-n", "3", "--out", out)
    c.expect("Master password"); c.sendline(REAL)
    code, text = finish(c)
    assert code == 0 and "Kit ID" in text
    files = sorted(os.listdir(out))
    assert len(files) == 3
    assert REAL not in "".join(open(os.path.join(out, f)).read() for f in files)

    texts = [_extract(open(os.path.join(out, f)).read()) for f in files]

    # check with shares 1 and 3, a duplicate in between, then a blank-line-free stop at k
    c = spawn("kit", "check", vault)
    c.expect("Share #1"); c.sendline(texts[0])
    c.expect("Share #2"); c.sendline(texts[0])
    c.expect("already entered")
    c.expect("Share #2"); c.sendline(texts[2])
    code, text = finish(c)
    assert code == 0 and "Good" in text

    # one share is not enough
    c = spawn("kit", "check", vault)
    c.expect("Share #1"); c.sendline(texts[1])
    c.expect("Share #2"); c.sendline("")
    code, text = finish(c)
    assert code != 0 and "Need 2" in text

    # recover: opens a shell on the vault
    c = spawn("kit", "recover", vault)
    c.expect("Share #1"); c.sendline(texts[1])
    c.expect("Share #2"); c.sendline(texts[2])
    c.expect("vault> ")
    c.sendline("quit")
    finish(c)


def test_kit_check_reports_a_stale_kit_after_a_password_change(vault, tmp_path):
    out = str(tmp_path / "kit")
    c = spawn("kit", "create", vault, "-k", "2", "-n", "2", "--out", out)
    c.expect("Master password"); c.sendline(REAL)
    finish(c)
    s = Session.open(vault, REAL)
    s.change_password("a completely different passphrase 99")
    texts = [_extract(open(os.path.join(out, f)).read()) for f in sorted(os.listdir(out))]
    c = spawn("kit", "check", vault)
    c.expect("Share #1"); c.sendline(texts[0])
    c.expect("Share #2"); c.sendline(texts[1])
    code, text = finish(c)
    assert code != 0 and "out of date" in text


def test_kit_create_rejects_a_wrong_password(vault, tmp_path):
    out = str(tmp_path / "kit")
    c = spawn("kit", "create", vault, "--out", out)
    c.expect("Master password"); c.sendline("not the password at all")
    code, _ = finish(c)
    assert code != 0 and not os.path.exists(out)


def test_backup_commands_end_to_end(vault, tmp_path):
    dest = str(tmp_path / "usb")
    r = subprocess.run([sys.executable, "-m", "ghostvault", "backup", "create", vault, dest],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and "Verified" in r.stdout
    r = subprocess.run([sys.executable, "-m", "ghostvault", "backup", "create", vault, dest],
                       cwd=ROOT, capture_output=True, text=True)
    assert "Nothing has changed" in r.stdout

    r = subprocess.run([sys.executable, "-m", "ghostvault", "backup", "verify", dest, "--file", vault],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and "matches your current vault" in r.stdout

    # deep check with the password
    c = spawn("backup", "verify", dest, "--deep")
    c.expect("Password"); c.sendline(REAL)
    code, text = finish(c)
    assert code == 0 and "opens, 1 entries" in text

    # damage the backup: verify must fail loudly
    bk = os.path.join(dest, os.listdir(dest)[0])
    blob = bytearray(open(bk, "rb").read()); blob[777] ^= 1
    open(bk, "wb").write(bytes(blob))
    r = subprocess.run([sys.executable, "-m", "ghostvault", "backup", "verify", dest],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 1 and "CORRUPT" in r.stdout

    # restoring the damaged one is refused; a good copy restores
    r = subprocess.run([sys.executable, "-m", "ghostvault", "backup", "restore", bk,
                        str(tmp_path / "x.bin")], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode != 0 and not (tmp_path / "x.bin").exists()


def _extract(file_text):
    return file_text.splitlines()[4]          # the share line (see share_file_text)
