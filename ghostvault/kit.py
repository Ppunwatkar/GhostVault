"""Recovery kit: split your master password into printable shares.

Any `k` of the `n` shares bring the password back; fewer reveal nothing. Give
shares to people or places you trust, so that losing your memory (or one
share) does not lose your vault.

What a share looks like (one line, copied by hand or pasted):

    GVS1-ABCDE-FGHIJ-...   (122 characters of Base32 in groups of 5)

Inside (76 bytes): version | kit id (4) | k | n | x | 64 bytes of share data |
4-byte checksum. The checksum only catches typos; it is NOT derived from your
password (a hash of the password inside a share would let one share holder
test guesses offline).

The secret that is split is 64 bytes: 1 length byte, the password (max 63
bytes), then zero padding. Padding makes every share the same size, so a share
does not reveal how long your password is.
"""

import base64
import hashlib
import os
import re
import secrets
from dataclasses import dataclass

from . import crypto, shamir

VERSION = 1
SECRET_LEN = 64
MAX_PASSWORD_BYTES = SECRET_LEN - 1
MAX_SHARES = 10                      # a practical limit for humans
PREFIX = "GVS1"
_RAW_LEN = 1 + 4 + 3 + SECRET_LEN + 4          # 76
_B32_LEN = -(-_RAW_LEN * 8 // 5)               # 122 characters without padding


class ShareError(ValueError):
    """A share (or set of shares) is unusable. The message says why."""


@dataclass(frozen=True)
class Share:
    kit_id: bytes
    k: int
    n: int
    x: int
    data: bytes

    @property
    def kit_label(self) -> str:
        h = self.kit_id.hex().upper()
        return f"{h[:4]}-{h[4:]}"


def _checksum(body: bytes) -> bytes:
    return hashlib.sha256(b"ghostvault-share-v1" + body).digest()[:4]


def encode_share(share: Share) -> str:
    body = (bytes([VERSION]) + share.kit_id + bytes([share.k, share.n, share.x])
            + share.data)
    b32 = base64.b32encode(body + _checksum(body)).decode().rstrip("=")
    groups = [b32[i:i + 5] for i in range(0, len(b32), 5)]
    return PREFIX + "-" + "-".join(groups)


_FIXES = str.maketrans({"0": "O", "1": "I", "8": "B"})   # digits missing from Base32


def parse_share(text: str) -> Share:
    t = re.sub(r"[\s\-_.]", "", text or "").upper()
    if t.startswith(PREFIX):
        t = t[len(PREFIX):]
    t = t.translate(_FIXES)
    if not t:
        raise ShareError("That is empty.")
    bad = sorted(set(re.sub(r"[A-Z2-7]", "", t)))
    if bad:
        raise ShareError("Unexpected character(s): " + " ".join(bad)
                         + ". Shares use only letters and the digits 2 to 7.")
    if len(t) != _B32_LEN:
        raise ShareError(f"A share has {_B32_LEN} characters after the "
                         f"{PREFIX} prefix; this one has {len(t)}. "
                         "Part of it is missing or extra.")
    try:
        raw = base64.b32decode(t + "=" * (-len(t) % 8))
    except ValueError:
        raise ShareError("That is not a valid share.")
    body, check = raw[:-4], raw[-4:]
    if len(raw) != _RAW_LEN or check != _checksum(body):
        raise ShareError("Checksum failed: at least one character was mistyped.")
    if body[0] != VERSION:
        raise ShareError("This share is from a newer GhostVault version.")
    kit_id, k, n, x, data = body[1:5], body[5], body[6], body[7], body[8:]
    if not (2 <= k <= n <= MAX_SHARES and 1 <= x <= n):
        raise ShareError("This share's numbers are inconsistent.")
    if base64.b32encode(raw).decode().rstrip("=") != t:
        raise ShareError("That is not a valid share (stray bits at the end).")
    return Share(kit_id, k, n, x, data)


def make_secret(password: str) -> bytes:
    pw = crypto.normalize_password(password)
    if not pw:
        raise ShareError("The password is empty.")
    if len(pw) > MAX_PASSWORD_BYTES:
        raise ShareError(f"The password is too long for a recovery kit "
                         f"(limit {MAX_PASSWORD_BYTES} bytes).")
    return (bytes([len(pw)]) + pw).ljust(SECRET_LEN, b"\0")


def create_kit(password: str, k: int = 3, n: int = 5):
    """Return (kit_id, [Share, ...]). Raises ShareError on bad settings."""
    if not 2 <= k <= n <= MAX_SHARES:
        raise ShareError(f"Choose 2 <= needed <= total <= {MAX_SHARES}.")
    secret = make_secret(password)
    kit_id = secrets.token_bytes(4)
    shares = [Share(kit_id, k, n, x, data) for x, data in shamir.split(secret, k, n)]
    # Self-test before anything is handed out: two different subsets must give
    # the password back. A bug here must never reach a user's paper copy.
    for subset in (shares[:k], shares[-k:]):
        if recover(subset) != crypto.normalize_password(password).decode():
            raise ShareError("Internal self-test failed; no shares were produced.")
    return kit_id, shares


def recover(shares) -> str:
    """Rebuild the password from Share objects or share strings."""
    parsed = [s if isinstance(s, Share) else parse_share(s) for s in shares]
    if not parsed:
        raise ShareError("No shares given.")
    first = parsed[0]
    if any(s.kit_id != first.kit_id for s in parsed):
        raise ShareError("These shares come from different kits.")
    if any((s.k, s.n) != (first.k, first.n) for s in parsed):
        raise ShareError("These shares disagree about the kit's settings.")
    if len({s.x for s in parsed}) != len(parsed):
        raise ShareError("The same share was entered twice.")
    if len(parsed) < first.k:
        raise ShareError(f"Need {first.k} shares; only {len(parsed)} given.")
    secret = shamir.combine([(s.x, s.data) for s in parsed])
    length = secret[0]
    if not 1 <= length <= MAX_PASSWORD_BYTES or any(secret[1 + length:]):
        # The zero padding is a built-in integrity check on the result.
        raise ShareError("These shares do not fit together (one may be wrong).")
    try:
        return secret[1:1 + length].decode("utf-8")
    except UnicodeDecodeError:
        raise ShareError("These shares do not fit together (one may be wrong).")


def share_file_text(share: Share) -> str:
    return (
        f"GHOSTVAULT RECOVERY SHARE {share.x} of {share.n}\n"
        f"Any {share.k} of the {share.n} shares recover the vault password.\n"
        f"Kit ID: {share.kit_label}   (shares with the same Kit ID belong together)\n"
        "\n"
        f"{encode_share(share)}\n"
        "\n"
        "Keep this share private. On its own it reveals nothing about the\n"
        "password. Do not store it next to the vault file or the other shares.\n"
        "To use it: ghostvault kit recover <vault file>, or\n"
        "'Recover with shares' on the GhostVault unlock screen.\n"
    )


def write_share_files(directory: str, shares) -> list:
    """Write one text file per share (owner-only permissions). Returns paths."""
    os.makedirs(directory, mode=0o700, exist_ok=True)
    targets = [os.path.join(directory, f"ghostvault-share-{s.x}-of-{s.n}.txt") for s in shares]
    taken = [p for p in targets if os.path.lexists(p)]
    if taken:                                   # check first: never write a partial kit
        raise FileExistsError(f"{taken[0]} already exists")
    written = []
    try:
        for s, path in zip(shares, targets):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_BINARY", 0), 0o600)
            written.append(path)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(share_file_text(s))
    except BaseException:
        for p in written:                       # a half-written kit is secret material: remove it
            try:
                os.remove(p)
            except OSError:
                pass
        raise
    return written
