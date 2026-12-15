import os
import time

import nacl.pwhash
import pytest

from ghostvault import container, crypto, generator, health, totp
from ghostvault.vault import Session, Vault, create_vault


# ---- TOTP: official RFC 6238 test vectors (Appendix B) ---------------------

def _b32(raw: bytes) -> str:
    import base64
    return base64.b32encode(raw).decode()


SHA1 = _b32(b"12345678901234567890")
SHA256 = _b32(b"12345678901234567890123456789012")
SHA512 = _b32(b"1234567890123456789012345678901234567890123456789012345678901234")


@pytest.mark.parametrize("secret,algo,t,expected", [
    (SHA1, "SHA1", 59, "94287082"),
    (SHA1, "SHA1", 1111111109, "07081804"),
    (SHA1, "SHA1", 1111111111, "14050471"),
    (SHA1, "SHA1", 1234567890, "89005924"),
    (SHA1, "SHA1", 2000000000, "69279037"),
    (SHA1, "SHA1", 20000000000, "65353130"),
    (SHA256, "SHA256", 59, "46119246"),
    (SHA512, "SHA512", 59, "90693936"),
])
def test_totp_rfc6238_vectors(secret, algo, t, expected):
    uri = f"otpauth://totp/x?secret={secret}&digits=8&algorithm={algo}"
    assert totp.code_at(totp.parse(uri), t) == expected


def test_totp_bare_secret_formats_and_countdown():
    a, left = totp.current("jbsw y3dp ehpk 3pxp", now=1000)
    b, _ = totp.current("JBSWY3DPEHPK3PXP", now=1000)
    assert a == b and len(a) == 6 and left == 30 - (1000 % 30)


@pytest.mark.parametrize("bad", [
    "", "   ", "not base32!!", "AAAA", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/x", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
])
def test_totp_rejects_bad_input(bad):
    with pytest.raises(totp.TotpError):
        totp.parse(bad)


# ---- generator --------------------------------------------------------------

def test_password_options_respected():
    pw = generator.generate_password(40, symbols=False, exclude_lookalikes=True)
    assert len(pw) == 40 and not (set(pw) & generator.LOOKALIKES)
    assert not any(c in generator.SYMBOLS for c in pw)
    assert any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw)


def test_password_bad_options():
    with pytest.raises(ValueError):
        generator.generate_password(24, False, False, False, False)
    with pytest.raises(ValueError):
        generator.generate_password(4)
    with pytest.raises(ValueError):
        generator.generate_password(1000)


def test_passphrase():
    wl = set(generator.wordlist())
    assert len(wl) == 7772
    p = generator.generate_passphrase(6, "-")
    assert len(p.split("-")) == 6 and all(w in wl for w in p.split("-"))
    p2 = generator.generate_passphrase(5, " ", capitalize=True, add_number=True)
    assert sum(c.isdigit() for c in p2) == 1 and p2[0].isupper()
    with pytest.raises(ValueError):
        generator.generate_passphrase(2)


def test_generated_values_are_not_repeating():
    assert len({generator.generate_password(24) for _ in range(200)}) == 200
    assert len({generator.generate_passphrase(6) for _ in range(200)}) == 200


def test_strength_ordering_and_labels():
    weak = generator.estimate_bits("password123")
    mid = generator.estimate_bits("Tr0ub4dor&3")
    rnd = generator.estimate_bits(generator.generate_password(24))
    phrase = generator.estimate_bits(generator.generate_passphrase(6))
    assert generator.estimate_bits("") == 0
    assert weak < 10 and generator.strength_label(weak) == "Very weak"
    assert generator.estimate_bits("aaaaaaaaaaaaaaaa") < 40
    assert generator.estimate_bits("abcdefghijklmnop") < 60
    assert weak < mid < rnd and rnd >= 100 and phrase >= 75
    assert generator.strength_label(rnd) == "Excellent"


# ---- health report ----------------------------------------------------------

def test_health_report():
    v = Vault()
    day = 86400
    v.add("Weak", password="abc12345")
    a = v.add("Reuse A", password="Xk9$mQ2#vL8@pR4!zN7&")
    b = v.add("Reuse B", password="Xk9$mQ2#vL8@pR4!zN7&")
    old = v.add("Old", password="Zq7!wE3@rT6#yU9$iO1%")
    old["modified"] -= 400 * day
    v.add("Empty")
    r = health.report(v)
    assert [e["title"] for e in r["weak"]] == ["Weak"]
    assert [sorted(e["title"] for e in g) for g in r["reused"]] == [["Reuse A", "Reuse B"]]
    assert [e["title"] for e in r["old"]] == ["Old"]
    assert [e["title"] for e in r["missing"]] == ["Empty"]
    assert r["total"] == 5


# ---- groups, search, backward compatibility ----------------------------------

def test_groups_and_search():
    v = Vault()
    v.add("Gmail", group="Personal/Email")
    v.add("Bank", group="Finance")
    v.add("Slack", group="Work")
    v.add("Outlook", group="Work/Email")
    assert v.groups() == ["Finance", "Personal", "Personal/Email", "Work", "Work/Email"]
    assert [e["title"] for e in v.search(group="Work")] == ["Outlook", "Slack"]
    assert [e["title"] for e in v.search("mail")] == ["Gmail", "Outlook"]   # matches group too
    assert v.search(group="Wor") == []                                       # not a prefix match


def test_old_entries_without_new_fields_still_load(tmp_path, monkeypatch):
    monkeypatch.setitem(crypto.KDF, "ops", nacl.pwhash.argon2id.OPSLIMIT_MIN)
    monkeypatch.setitem(crypto.KDF, "mem", nacl.pwhash.argon2id.MEMLIMIT_MIN)
    path = str(tmp_path / "v.bin")
    container.create_empty(path)
    create_vault(path, "an old vault passphrase")
    s = Session.open(path, "an old vault passphrase")
    legacy = {"id": "ab", "title": "Legacy", "username": "u", "password": "p",
              "url": "", "notes": "", "created": 1, "modified": 1, "history": []}
    s.vault.entries.append(legacy)
    s.save()
    s2 = Session.open(path, "an old vault passphrase")
    assert [e["title"] for e in s2.vault.search("leg")] == ["Legacy"]
    assert s2.vault.groups() == []
    assert health.report(s2.vault)["old"]
