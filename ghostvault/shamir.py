"""Shamir secret sharing over GF(256), written from the published algorithm
(A. Shamir, "How to share a secret", 1979).

Each byte of the secret is the constant term of its own random polynomial of
degree k-1. A share is that polynomial evaluated at one non-zero point x.
Any k shares recover every byte by Lagrange interpolation at x = 0. Fewer than
k shares are consistent with EVERY possible secret, so they reveal nothing
(information-theoretic security, not just "hard to crack").

Field: GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).

Notes:
* All coefficients, including the leading one, are uniformly random. (Forcing
  the leading coefficient to be non-zero is a common mistake: it slightly
  biases the shares.)
* This is plain Shamir, not verifiable secret sharing: a dishonest share
  holder can hand in a wrong share. GhostVault catches that at the end by
  checking that the recovered password really opens the vault.
* Table lookups are not constant-time. That is fine here: it runs offline on
  your own machine, on data you are about to reveal anyway.
"""

import secrets

_EXP = [0] * 512
_LOG = [0] * 256


def _build_tables():
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        doubled = x << 1
        if doubled & 0x100:
            doubled ^= 0x11B
        x = doubled ^ x                      # multiply by the generator 3
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_build_tables()


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("0 has no inverse in GF(256)")
    return _EXP[255 - _LOG[a]]


def gf_div(a: int, b: int) -> int:
    return gf_mul(a, gf_inv(b))


def split(secret: bytes, k: int, n: int):
    """Return n shares [(x, data), ...]; any k of them recover `secret`."""
    if not 2 <= k <= n <= 255:
        raise ValueError("Need 2 <= threshold <= shares <= 255.")
    if not secret:
        raise ValueError("Nothing to split.")
    out = {x: bytearray() for x in range(1, n + 1)}
    for byte in secret:
        coeffs = [byte] + [secrets.randbelow(256) for _ in range(k - 1)]
        for x in out:
            y = 0
            for c in reversed(coeffs):       # Horner's rule
                y = gf_mul(y, x) ^ c
            out[x].append(y)
    return [(x, bytes(data)) for x, data in out.items()]


def combine(shares) -> bytes:
    """Recover the secret from k or more shares [(x, data), ...].

    Fewer than k shares do NOT raise an error here (that is the whole point of
    the scheme: they look valid). They just produce meaningless bytes; callers
    must check the result."""
    shares = list(shares)
    if not shares:
        raise ValueError("No shares given.")
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("Duplicate share.")
    if any(not 1 <= x <= 255 for x in xs):
        raise ValueError("Share numbers must be 1 to 255.")
    length = len(shares[0][1])
    if any(len(d) != length for _, d in shares):
        raise ValueError("Shares have different lengths.")
    weights = []
    for i, xi in enumerate(xs):
        num = den = 1
        for j, xj in enumerate(xs):
            if i != j:
                num = gf_mul(num, xj)
                den = gf_mul(den, xi ^ xj)
        weights.append(gf_div(num, den))
    out = bytearray()
    for pos in range(length):
        value = 0
        for (_, data), w in zip(shares, weights):
            value ^= gf_mul(data[pos], w)
        out.append(value)
    return bytes(out)
