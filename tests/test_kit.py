import itertools
import os
import stat
import sys

import pytest

from ghostvault import kit, shamir


# ---- GF(256) arithmetic, checked against FIPS-197 (the AES specification) ---

def test_gf_matches_aes_spec_examples():
    assert shamir.gf_mul(0x57, 0x13) == 0xFE        # FIPS-197 section 4.2
    assert shamir.gf_mul(0x57, 0x83) == 0xC1
    assert shamir.gf_mul(0x53, 0xCA) == 1            # 0x53 and 0xCA are inverses


def test_gf_field_properties():
    assert len(set(shamir._EXP[:255])) == 255        # the generator covers every non-zero value
    for a in range(1, 256):
        assert shamir.gf_mul(a, shamir.gf_inv(a)) == 1
        assert shamir.gf_mul(a, 1) == a and shamir.gf_mul(a, 0) == 0
    for a, b, c in [(3, 77, 200), (255, 254, 253), (16, 16, 16)]:
        assert shamir.gf_mul(a, b) == shamir.gf_mul(b, a)
        assert shamir.gf_mul(shamir.gf_mul(a, b), c) == shamir.gf_mul(a, shamir.gf_mul(b, c))
        assert shamir.gf_mul(a, b ^ c) == shamir.gf_mul(a, b) ^ shamir.gf_mul(a, c)
    with pytest.raises(ZeroDivisionError):
        shamir.gf_inv(0)


# ---- Shamir split / combine ------------------------------------------------

def test_every_subset_of_k_recovers_the_secret():
    secret = os.urandom(40)
    shares = shamir.split(secret, 3, 5)
    for combo in itertools.combinations(shares, 3):
        assert shamir.combine(combo) == secret
    for combo in itertools.combinations(shares, 4):    # extra shares are fine
        assert shamir.combine(combo) == secret
    assert shamir.combine(shares) == secret


@pytest.mark.parametrize("k,n", [(2, 2), (2, 3), (4, 4), (5, 10), (10, 10)])
def test_various_thresholds(k, n):
    secret = os.urandom(64)
    shares = shamir.split(secret, k, n)
    assert shamir.combine(shares[:k]) == secret
    assert shamir.combine(shares[-k:]) == secret


def test_fewer_than_k_shares_do_not_reveal_the_secret():
    secret = os.urandom(32)
    shares = shamir.split(secret, 3, 5)
    for combo in itertools.combinations(shares, 2):
        assert shamir.combine(combo) != secret


def test_a_single_share_is_uniformly_distributed():
    """With k=2 one share is s + a*x for random a, so it must look uniform no
    matter what the secret is (information-theoretic secrecy)."""
    for secret_byte in (0, 255):
        counts = [0] * 256
        for _ in range(5120):
            (_, d1), *_ = shamir.split(bytes([secret_byte]), 2, 2)
            counts[d1[0]] += 1
        chi2 = sum((c - 20) ** 2 / 20 for c in counts)
        assert chi2 < 400, chi2            # chi-square, 255 d.o.f.; 400 is ~p=1e-8


def test_leading_coefficient_may_be_zero():
    """Forcing it non-zero is a known flaw. With k=2, a zero coefficient means
    the share equals the secret byte itself; it must be possible."""
    seen = any(shamir.split(b"\x42", 2, 2)[0][1] == b"\x42" for _ in range(6000))
    assert seen


def test_bad_arguments():
    with pytest.raises(ValueError):
        shamir.split(b"x", 1, 3)           # threshold 1 would hand out the secret
    with pytest.raises(ValueError):
        shamir.split(b"x", 4, 3)
    with pytest.raises(ValueError):
        shamir.split(b"", 2, 3)
    with pytest.raises(ValueError):
        shamir.split(b"x", 2, 256)
    a, b = shamir.split(b"hello", 2, 2)
    with pytest.raises(ValueError):
        shamir.combine([a, a])             # duplicate
    with pytest.raises(ValueError):
        shamir.combine([(0, b"x"), (1, b"y")])
    with pytest.raises(ValueError):
        shamir.combine([a, (b[0], b[1][:-1])])
    with pytest.raises(ValueError):
        shamir.combine([])


# ---- the kit: share format -----------------------------------------------

PW = "correct horse battery staple"


def test_roundtrip_all_subsets_including_unicode():
    for password in (PW, "पासवर्ड-Ünïcode-🔐-ok", "a" * 63):
        _, shares = kit.create_kit(password, 3, 5)
        for combo in itertools.combinations(shares, 3):
            assert kit.recover(list(combo)) == password


def test_share_string_format_and_constant_size():
    _, shares = kit.create_kit(PW, 3, 5)
    lengths = set()
    for s in shares:
        text = kit.encode_share(s)
        assert text.startswith("GVS1-")
        groups = text.split("-")[1:]
        assert all(len(g) == 5 for g in groups[:-1]) and 1 <= len(groups[-1]) <= 5
        assert len("".join(groups)) == 122
        assert kit.parse_share(text) == s
        lengths.add(len(text))
    assert len(lengths) == 1
    _, short = kit.create_kit("twelve chars", 2, 3)
    assert len(kit.encode_share(short[0])) == lengths.pop()   # password length not visible


def test_password_does_not_appear_in_shares():
    _, shares = kit.create_kit(PW, 3, 5)
    for s in shares:
        assert PW.encode() not in s.data and PW not in kit.encode_share(s)


def test_parse_is_forgiving_about_formatting():
    _, shares = kit.create_kit(PW, 3, 5)
    s = shares[0]
    text = kit.encode_share(s)
    assert kit.parse_share(text.lower()) == s
    assert kit.parse_share(text.replace("-", " ")) == s
    assert kit.parse_share(text.replace("-", "")) == s
    assert kit.parse_share(text[len("GVS1-"):]) == s              # prefix optional
    assert kit.parse_share("  \n" + text + "\n\t ") == s
    confusable = text.replace("O", "0").replace("I", "1").replace("B", "8")
    assert kit.parse_share(confusable) == s                       # 0/O, 1/I, 8/B mix-ups


def test_every_single_character_typo_is_caught():
    _, shares = kit.create_kit(PW, 3, 5)
    s = shares[1]
    chars = kit.encode_share(s)[len("GVS1-"):].replace("-", "")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    for pos in range(len(chars)):
        for repl in alphabet:
            if repl == chars[pos]:
                continue
            mutated = chars[:pos] + repl + chars[pos + 1:]
            try:
                parsed = kit.parse_share(mutated)
            except kit.ShareError:
                continue
            # The only accepted case is the 2 unused padding bits of the very
            # last character, which decode to exactly the same share.
            assert pos == len(chars) - 1 and parsed == s


@pytest.mark.parametrize("bad,fragment", [
    ("", "empty"),
    ("GVS1-", "empty"),
    ("hello world!", "Unexpected character"),
    ("GVS1-ABCDE-FGHIJ", "characters"),
])
def test_unusable_input_gets_a_clear_message(bad, fragment):
    with pytest.raises(kit.ShareError, match=fragment):
        kit.parse_share(bad)


def test_truncated_and_extended_shares_rejected():
    _, shares = kit.create_kit(PW, 3, 5)
    text = kit.encode_share(shares[0])
    with pytest.raises(kit.ShareError, match="characters"):
        kit.parse_share(text[:-6])
    with pytest.raises(kit.ShareError, match="characters"):
        kit.parse_share(text + "-AAAAA")


# ---- recovery rules --------------------------------------------------------

def test_too_few_shares():
    _, shares = kit.create_kit(PW, 3, 5)
    with pytest.raises(kit.ShareError, match="Need 3"):
        kit.recover(shares[:2])
    with pytest.raises(kit.ShareError, match="No shares"):
        kit.recover([])


def test_duplicate_share_does_not_count_twice():
    _, shares = kit.create_kit(PW, 3, 5)
    with pytest.raises(kit.ShareError, match="twice"):
        kit.recover([shares[0], shares[1], shares[1]])


def test_shares_from_different_kits_are_refused():
    _, a = kit.create_kit(PW, 3, 5)
    _, b = kit.create_kit(PW, 3, 5)
    with pytest.raises(kit.ShareError, match="different kits"):
        kit.recover([a[0], a[1], b[2]])


def test_kit_ids_differ_between_kits():
    ids = {kit.create_kit(PW, 2, 3)[0] for _ in range(20)}
    assert len(ids) == 20


def test_tampered_share_with_valid_checksum_never_returns_the_real_password():
    """A dishonest holder can forge a share with a correct checksum (the
    checksum is public). Recovery must then fail or return something else;
    the vault check afterwards is what finally rejects it."""
    _, shares = kit.create_kit(PW, 3, 5)
    s = shares[2]
    evil = kit.Share(s.kit_id, s.k, s.n, s.x, bytes([s.data[0] ^ 1]) + s.data[1:])
    for combo in ([shares[0], shares[1], evil], [evil, shares[3], shares[4]]):
        try:
            assert kit.recover(list(combo)) != PW
        except kit.ShareError:
            pass


def test_password_limits():
    with pytest.raises(kit.ShareError, match="too long"):
        kit.create_kit("x" * 64, 3, 5)
    with pytest.raises(kit.ShareError, match="empty"):
        kit.create_kit("", 3, 5)
    assert kit.recover(kit.create_kit("é" * 31, 2, 2)[1]) == "é" * 31   # 62 bytes


@pytest.mark.parametrize("k,n", [(1, 3), (4, 3), (2, 11), (0, 0)])
def test_bad_kit_settings(k, n):
    with pytest.raises(kit.ShareError):
        kit.create_kit(PW, k, n)


def test_password_normalisation_matches_unlock():
    """The vault key is derived from the NFC-normalised password, so a kit made
    from a decomposed string must recover something that unlocks the same."""
    from ghostvault import crypto
    decomposed = "café society secret"            # 'e' + combining accent
    _, shares = kit.create_kit(decomposed, 2, 3)
    recovered = kit.recover(shares[:2])
    assert crypto.normalize_password(recovered) == crypto.normalize_password(decomposed)


# ---- share files -------------------------------------------------------------

def test_share_files(tmp_path):
    _, shares = kit.create_kit(PW, 3, 5)
    out = str(tmp_path / "kit")
    paths = kit.write_share_files(out, shares)
    assert len(paths) == 5 and sorted(os.listdir(out)) == sorted(
        os.path.basename(p) for p in paths)
    texts = [open(p, encoding="utf-8").read() for p in paths]
    assert "SHARE 1 of 5" in texts[0] and "Any 3 of the 5" in texts[0]
    assert all(kit.parse_share(line) for t in texts[:3]
               for line in t.splitlines() if line.startswith("GVS1-"))
    found = [line for t in texts[1:4] for line in t.splitlines() if line.startswith("GVS1-")]
    assert kit.recover(found) == PW
    assert PW not in "".join(texts)
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(paths[0]).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(out).st_mode) == 0o700
    with pytest.raises(FileExistsError):               # never overwrite a share
        kit.write_share_files(out, shares)
