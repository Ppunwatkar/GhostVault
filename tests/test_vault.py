import math
import os
from collections import Counter

import nacl.pwhash
import pytest

from ghostvault import container, crypto
from ghostvault.vault import Session, create_vault, generate_password


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    # Production uses 256 MiB Argon2id; tests use the minimum to run quickly.
    monkeypatch.setitem(crypto.KDF, "ops", nacl.pwhash.argon2id.OPSLIMIT_MIN)
    monkeypatch.setitem(crypto.KDF, "mem", nacl.pwhash.argon2id.MEMLIMIT_MIN)


@pytest.fixture
def vault_file(tmp_path):
    path = str(tmp_path / "vault.bin")
    container.create_empty(path)
    create_vault(path, "real master passphrase")
    create_vault(path, "boring decoy passphrase", known_passwords=["real master passphrase"])
    return path


def test_real_and_decoy_are_isolated(vault_file):
    real = Session.open(vault_file, "real master passphrase")
    real.vault.add("Bank", "me", "s3cret-bank")
    real.save()

    decoy = Session.open(vault_file, "boring decoy passphrase")
    decoy.vault.add("Netflix", "me", "meh")
    decoy.save()

    real2 = Session.open(vault_file, "real master passphrase")
    decoy2 = Session.open(vault_file, "boring decoy passphrase")
    assert [e["title"] for e in real2.vault.entries] == ["Bank"]
    assert [e["title"] for e in decoy2.vault.entries] == ["Netflix"]
    assert real2._index != decoy2._index


def test_wrong_password_fails(vault_file):
    assert Session.open(vault_file, "not the password") is None


def test_file_size_constant_regardless_of_content(vault_file, tmp_path):
    empty = str(tmp_path / "empty.bin")
    container.create_empty(empty)
    s = Session.open(vault_file, "real master passphrase")
    for i in range(300):
        s.vault.add(f"site{i}.example", f"user{i}", generate_password())
    s.save()
    assert os.path.getsize(vault_file) == os.path.getsize(empty) == container.FILE_SIZE


def _entropy(data):
    counts = Counter(data)
    return -sum(c / len(data) * math.log2(c / len(data)) for c in counts.values())


def test_no_plaintext_and_looks_random(vault_file):
    s = Session.open(vault_file, "real master passphrase")
    s.vault.add("VerySecretBankName", "alice@example.com", "hunter2hunter2")
    s.save()
    raw = open(vault_file, "rb").read()
    for needle in (b"VerySecretBankName", b"alice@example", b"hunter2", b"ghostvault"):
        assert needle not in raw
    assert _entropy(raw) > 7.99          # bits per byte; 8.0 is perfectly random


def test_used_and_unused_slots_indistinguishable(vault_file):
    _, slots = container.read_raw(vault_file)
    # Every slot, used or not, is the same size and near-maximal entropy.
    assert len({len(s) for s in slots}) == 1
    assert all(_entropy(s) > 7.99 for s in slots)


def test_tampering_detected(vault_file):
    data = bytearray(open(vault_file, "rb").read())
    for i in range(container.SLOT_COUNT):
        off = crypto.SALT_LEN + i * container.SLOT_SIZE + 100
        data[off] ^= 0x01
    open(vault_file, "wb").write(bytes(data))
    assert Session.open(vault_file, "real master passphrase") is None
    assert Session.open(vault_file, "boring decoy passphrase") is None


def test_slot_swap_detected(vault_file):
    salt, slots = container.read_raw(vault_file)
    open(vault_file, "wb").write(salt + b"".join(reversed(slots)))
    assert Session.open(vault_file, "real master passphrase") is None


def test_saving_one_vault_keeps_other_slots_byte_identical(vault_file):
    real = Session.open(vault_file, "real master passphrase")
    _, before = container.read_raw(vault_file)
    real.vault.add("x", "y", "z")
    real.save()
    _, after = container.read_raw(vault_file)
    changed = [i for i in range(container.SLOT_COUNT) if before[i] != after[i]]
    assert changed == [real._index]


def test_add_vault_uses_free_slot_and_preserves_others(vault_file):
    create_vault(vault_file, "third hidden passphrase",
                 known_passwords=["real master passphrase", "boring decoy passphrase"])
    idx = {Session.open(vault_file, p)._index for p in
           ("real master passphrase", "boring decoy passphrase", "third hidden passphrase")}
    assert len(idx) == 3


def test_duplicate_password_rejected(vault_file):
    with pytest.raises(container.ContainerError):
        create_vault(vault_file, "real master passphrase",
                     known_passwords=["boring decoy passphrase"])


def test_change_password(vault_file):
    s = Session.open(vault_file, "real master passphrase")
    s.change_password("brand new passphrase!!")
    assert Session.open(vault_file, "real master passphrase") is None
    assert Session.open(vault_file, "brand new passphrase!!") is not None
    assert Session.open(vault_file, "boring decoy passphrase") is not None
    with pytest.raises(ValueError):
        Session.open(vault_file, "brand new passphrase!!").change_password(
            "boring decoy passphrase")


def test_password_history(vault_file):
    s = Session.open(vault_file, "real master passphrase")
    e = s.vault.add("Mail", "me", "old-one")
    s.vault.update(e, password="new-one")
    s.save()
    e2 = Session.open(vault_file, "real master passphrase").vault.entries[0]
    assert e2["password"] == "new-one"
    assert e2["history"][0]["password"] == "old-one"


def test_vault_full_is_reported_not_corrupting(vault_file):
    s = Session.open(vault_file, "real master passphrase")
    s.vault.add("big", notes=os.urandom(200_000).hex())   # incompressible
    with pytest.raises(container.VaultFull):
        s.save()
    assert Session.open(vault_file, "real master passphrase") is not None


def test_refuses_to_overwrite(vault_file):
    with pytest.raises(container.ContainerError):
        container.create_empty(vault_file)


def test_generator():
    pw = generate_password(24)
    assert len(pw) == 24 and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw)
    with pytest.raises(ValueError):
        generate_password(8)


def test_saving_works_without_flock_and_leaves_no_file_open(tmp_path, monkeypatch):
    """Windows has no fcntl, and an open file cannot be replaced there. Saving must
    read the vault, close it, and only then swap the new file in."""
    from ghostvault import container
    monkeypatch.setattr(container, "fcntl", None)
    real_replace, open_during_replace = os.replace, []

    def spy(src, dst):
        # nothing of ours may still hold the destination open at this moment
        import gc
        gc.collect()
        open_during_replace.append(sorted(
            f for f in os.listdir("/proc/self/fd") if os.path.realpath(f"/proc/self/fd/{f}") == os.path.realpath(dst)
        ) if os.path.isdir("/proc/self/fd") else [])
        return real_replace(src, dst)
    monkeypatch.setattr(os, "replace", spy)
    p = str(tmp_path / "v.bin")
    container.create_empty(p)
    create_vault(p, "pw-one")
    s = Session.open(p, "pw-one")
    s.vault.add("t", "u", "p")
    s.save()
    assert open_during_replace and all(not fds for fds in open_during_replace)
