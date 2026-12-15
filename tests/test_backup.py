import os
import stat
import sys

import nacl.pwhash
import pytest

from ghostvault import backup, container, crypto
from ghostvault.vault import Session, create_vault

REAL, DECOY = "real master passphrase", "boring decoy passphrase"
T0 = 1_800_000_000          # a fixed "now" (UTC epoch) so names are predictable


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setitem(crypto.KDF, "ops", nacl.pwhash.argon2id.OPSLIMIT_MIN)
    monkeypatch.setitem(crypto.KDF, "mem", nacl.pwhash.argon2id.MEMLIMIT_MIN)


@pytest.fixture
def vault(tmp_path):
    p = str(tmp_path / "notes2024.dat")
    container.create_empty(p)
    create_vault(p, REAL)
    create_vault(p, DECOY, known_passwords=[REAL])
    return p


@pytest.fixture
def dest(tmp_path):
    return str(tmp_path / "usb" / "backups")


def edit(vault_path, title):
    s = Session.open(vault_path, REAL)
    s.vault.add(title, password=f"pw-for-{title}")
    s.save()


def names(d):
    return sorted(os.listdir(d))


# ---- creating --------------------------------------------------------------

def test_backup_is_an_exact_named_copy(vault, dest):
    r = backup.create_backup(vault, dest, now=T0)
    assert r.status == "created" and r.valid_count == 1
    data = open(vault, "rb").read()
    assert open(r.path, "rb").read() == data
    import hashlib
    assert os.path.basename(r.path) == (
        f"notes2024-20270115-080000-{hashlib.sha256(data).hexdigest()[:8]}.dat")
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(r.path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(dest).st_mode) == 0o700
    assert names(dest) == [os.path.basename(r.path)]     # no temp files or manifest left


def test_backup_needs_no_password_and_leaks_nothing(vault, dest):
    r = backup.create_backup(vault, dest, now=T0)
    raw = open(r.path, "rb").read()
    assert b"real master" not in raw and b"notes2024" not in raw


def test_unchanged_vault_is_not_backed_up_twice(vault, dest):
    a = backup.create_backup(vault, dest, now=T0)
    b = backup.create_backup(vault, dest, now=T0 + 3600)
    assert b.status == "unchanged" and b.path == a.path and len(names(dest)) == 1
    edit(vault, "changed")
    c = backup.create_backup(vault, dest, now=T0 + 7200)
    assert c.status == "created" and len(names(dest)) == 2


def test_old_backups_keep_the_old_contents(vault, dest):
    edit(vault, "first")
    first = backup.create_backup(vault, dest, now=T0).path
    edit(vault, "second")
    backup.create_backup(vault, dest, now=T0 + 60)
    titles = [e["title"] for e in Session.open(first, REAL).vault.entries]
    assert titles == ["first"]


def test_not_a_vault_is_rejected_before_anything_is_created(tmp_path, dest):
    junk = tmp_path / "junk.dat"
    junk.write_bytes(b"hello")
    with pytest.raises(container.ContainerError):
        backup.create_backup(str(junk), dest)
    assert not os.path.exists(dest)


def test_same_drive_warning(vault, dest):
    r = backup.create_backup(vault, dest, now=T0)
    assert any("same drive" in w for w in r.warnings)       # tmp_path is one drive


# ---- rotation --------------------------------------------------------------

def make_versions(vault, dest, count, keep):
    results = []
    for i in range(count):
        edit(vault, f"v{i}")
        results.append(backup.create_backup(vault, dest, keep=keep, now=T0 + i * 60))
    return results


def test_rotation_keeps_the_newest_n(vault, dest):
    res = make_versions(vault, dest, 6, keep=3)
    left = backup.list_backups(dest)
    assert len(left) == 3 and all(b.ok for b in left)
    assert [b.taken for b in left] == [T0 + 300, T0 + 240, T0 + 180]
    assert len(res[3].pruned) == 1 and len(res[2].pruned) == 0


def test_keep_below_minimum_is_refused(vault, dest):
    with pytest.raises(backup.BackupError, match="at least"):
        backup.create_backup(vault, dest, keep=2)
    assert not os.path.exists(dest)


def test_rotation_never_counts_or_deletes_corrupt_backups(vault, dest):
    make_versions(vault, dest, 4, keep=3)            # keeps v1, v2, v3 (3 newest of 4)
    good = backup.list_backups(dest)
    middle = good[1]                                  # corrupt the 2nd newest
    blob = bytearray(open(middle.path, "rb").read())
    blob[5000] ^= 0x40
    open(middle.path, "wb").write(bytes(blob))
    edit(vault, "v4")
    backup.create_backup(vault, dest, keep=3, now=T0 + 600)
    survivors = {b.name: b.status for b in backup.list_backups(dest)}
    assert survivors[middle.name] == "corrupt"        # untouched, still there
    # Only 3 GOOD copies exist (v4, v3, v1). The corrupt one does not count, so
    # the oldest good copy is NOT deleted: it is still needed to reach 3 good.
    assert good[2].name in survivors and sum(s == "ok" for s in survivors.values()) == 3

    edit(vault, "v5")                                 # now there are 4 good ones
    r = backup.create_backup(vault, dest, keep=3, now=T0 + 700)
    survivors = {b.name: b.status for b in backup.list_backups(dest)}
    assert r.pruned == [good[2].name]                 # only the oldest GOOD one goes
    assert survivors[middle.name] == "corrupt"        # the corrupt one is never auto-deleted
    assert sum(s == "ok" for s in survivors.values()) == 3


def test_rotation_ignores_files_it_did_not_create(vault, dest):
    os.makedirs(dest)
    for name in ("notes.txt", "other-20200101-000000-deadbeef.dat", "notes2024.dat",
                 "notes2024-2020-bad-name.dat"):
        open(os.path.join(dest, name), "wb").write(b"mine")
    make_versions(vault, dest, 5, keep=3)
    for name in ("notes.txt", "other-20200101-000000-deadbeef.dat", "notes2024.dat",
                 "notes2024-2020-bad-name.dat"):
        assert open(os.path.join(dest, name), "rb").read() == b"mine"
    assert len([b for b in backup.list_backups(dest, "notes2024")]) == 3


def test_a_vault_that_goes_backwards_in_time_cannot_delete_its_own_new_backup(vault, dest):
    make_versions(vault, dest, 4, keep=3)
    edit(vault, "late edit with a wrong clock")
    r = backup.create_backup(vault, dest, keep=3, now=T0 - 10_000)   # clock set far back
    assert r.status == "created" and os.path.exists(r.path)


def test_failed_write_verification_removes_the_copy_and_keeps_history(vault, dest, monkeypatch):
    make_versions(vault, dest, 3, keep=3)
    before = names(dest)
    edit(vault, "will fail")
    real_write = container.write_file_atomic

    def flaky(path, data):
        real_write(path, data[:-1] + bytes([data[-1] ^ 1]))          # a bad USB stick
    monkeypatch.setattr(container, "write_file_atomic", flaky)
    with pytest.raises(backup.BackupError, match="did not match"):
        backup.create_backup(vault, dest, keep=3, now=T0 + 999)
    assert names(dest) == before                      # nothing added, nothing rotated out


def test_symlinked_backup_names_are_ignored(vault, dest, tmp_path):
    os.makedirs(dest)
    target = tmp_path / "precious.dat"
    target.write_bytes(b"precious")
    link = os.path.join(dest, "notes2024-20200101-000000-deadbeef.dat")
    try:
        os.symlink(str(target), link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    make_versions(vault, dest, 5, keep=3)
    assert target.read_bytes() == b"precious" and os.path.islink(link)


# ---- verifying ---------------------------------------------------------------

def test_verify_detects_bit_rot_truncation_and_renames(vault, dest):
    make_versions(vault, dest, 4, keep=10)
    a, b, c, d = backup.list_backups(dest)
    assert all(x.ok for x in (a, b, c, d))

    blob = bytearray(open(b.path, "rb").read())
    blob[100] ^= 1                                                    # one flipped bit
    open(b.path, "wb").write(bytes(blob))
    open(c.path, "wb").write(open(c.path, "rb").read()[:-1])          # truncated
    other = os.path.join(dest, d.name.replace(d.digest8, "0" * 8))    # renamed to a lie
    os.rename(d.path, other)
    report = {x.name: x.status for x in backup.list_backups(dest)}
    assert report[a.name] == "ok"
    assert report[b.name] == "corrupt"
    assert report[c.name] == "wrong size"
    assert report[os.path.basename(other)] == "corrupt"


def test_status_against_the_live_vault(vault, dest):
    assert backup.status_vs_vault(vault, dest) == ("none", None)
    backup.create_backup(vault, dest, now=T0)
    assert backup.status_vs_vault(vault, dest)[0] == "current"
    edit(vault, "newer")
    state, newest = backup.status_vs_vault(vault, dest)
    assert state == "outdated" and newest.ok


def test_deep_check_is_a_real_restore_drill(vault, dest):
    edit(vault, "kept")
    p = backup.create_backup(vault, dest, now=T0).path
    info = backup.deep_check(p, REAL)
    assert info["entries"] == 1 and info["last_modified"] is not None
    assert backup.deep_check(p, DECOY)["entries"] == 0               # decoy behaves normally
    assert backup.deep_check(p, "a wrong password!!") is None


# ---- restoring -----------------------------------------------------------------

def test_restore_to_a_new_place(vault, dest, tmp_path):
    edit(vault, "important")
    p = backup.create_backup(vault, dest, now=T0).path
    target = str(tmp_path / "recovered.dat")
    out, replaced = backup.restore(p, target)
    assert out == target and replaced is None
    assert open(target, "rb").read() == open(p, "rb").read()
    assert [e["title"] for e in Session.open(target, REAL).vault.entries] == ["important"]
    assert not [n for n in os.listdir(tmp_path) if n.startswith("tmp")]


def test_restore_never_overwrites_without_force_and_keeps_the_old_file(vault, dest):
    edit(vault, "old")
    p = backup.create_backup(vault, dest, now=T0).path
    edit(vault, "newer than the backup")
    current = open(vault, "rb").read()
    with pytest.raises(backup.BackupError, match="already exists"):
        backup.restore(p, vault)
    assert open(vault, "rb").read() == current
    out, replaced = backup.restore(p, vault, force=True, now=T0)
    assert replaced and open(replaced, "rb").read() == current        # nothing was lost
    assert [e["title"] for e in Session.open(vault, REAL).vault.entries] == ["old"]
    out2, replaced2 = backup.restore(p, vault, force=True, now=T0)    # same second again
    assert replaced2 != replaced and os.path.exists(replaced) and os.path.exists(replaced2)


def test_restore_refuses_damaged_or_wrong_files(vault, dest, tmp_path):
    p = backup.create_backup(vault, dest, now=T0).path
    blob = bytearray(open(p, "rb").read())
    blob[10] ^= 1
    open(p, "wb").write(bytes(blob))
    with pytest.raises(backup.BackupError, match="corrupt"):
        backup.restore(p, str(tmp_path / "x.dat"))
    junk = tmp_path / "junk.dat"
    junk.write_bytes(b"short")
    with pytest.raises(backup.BackupError, match="wrong size"):
        backup.restore(str(junk), str(tmp_path / "y.dat"))
    assert not (tmp_path / "x.dat").exists() and not (tmp_path / "y.dat").exists()


def test_failed_restore_puts_the_original_back(vault, dest, monkeypatch):
    p = backup.create_backup(vault, dest, now=T0).path
    edit(vault, "current")
    current = open(vault, "rb").read()
    real_write = container.write_file_atomic

    def bad(path, data):
        real_write(path, data[:-1] + bytes([data[-1] ^ 1]))
    monkeypatch.setattr(container, "write_file_atomic", bad)
    with pytest.raises(backup.BackupError, match="did not match"):
        backup.restore(p, vault, force=True, now=T0)
    assert open(vault, "rb").read() == current
    assert [n for n in os.listdir(os.path.dirname(vault)) if "replaced" in n] == []


def test_restore_of_a_plainly_named_copy_works_if_the_size_is_right(vault, tmp_path):
    copy = tmp_path / "my_usb_copy.bin"
    copy.write_bytes(open(vault, "rb").read())
    target = str(tmp_path / "back.dat")
    backup.restore(str(copy), target)
    assert Session.open(target, REAL) is not None
