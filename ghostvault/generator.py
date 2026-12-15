"""Password and passphrase generation, plus a rough strength estimate.

Everything random comes from `secrets` (the operating system's secure RNG).
"""

import math
import re
import secrets
import string
from functools import lru_cache
from importlib import resources

LOOKALIKES = set("O0oIl1|`'\"")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"


# ---------------------------------------------------------------- random --

def generate_password(length=24, lower=True, upper=True, digits=True,
                      symbols=True, exclude_lookalikes=False, minimum=8) -> str:
    if not 1 <= minimum <= length <= 256:
        raise ValueError(f"Length must be between {minimum} and 256.")
    pools = []
    for enabled, chars in ((lower, string.ascii_lowercase),
                           (upper, string.ascii_uppercase),
                           (digits, string.digits), (symbols, SYMBOLS)):
        if enabled:
            chars = "".join(c for c in chars if not (exclude_lookalikes and c in LOOKALIKES))
            pools.append(chars)
    if not pools:
        raise ValueError("Choose at least one kind of character.")
    alphabet = "".join(pools)
    while True:                       # retry until every chosen kind appears
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in pool for c in pw) for pool in pools):
            return pw


@lru_cache(maxsize=1)
def wordlist():
    text = resources.files("ghostvault").joinpath("data/eff_large_wordlist.txt").read_text()
    words = tuple(w for w in text.split() if w)
    if len(words) < 7000:
        raise RuntimeError("Wordlist is damaged.")
    return words


def generate_passphrase(words=6, separator="-", capitalize=False, add_number=False) -> str:
    if not 4 <= words <= 20:
        raise ValueError("Use between 4 and 20 words.")
    wl = wordlist()
    picked = [secrets.choice(wl) for _ in range(words)]
    if capitalize:
        picked = [w.capitalize() for w in picked]
    if add_number:
        i = secrets.randbelow(len(picked))
        picked[i] += str(secrets.randbelow(10))
    return separator.join(picked)


# -------------------------------------------------------------- strength --

_COMMON = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123", "letmein",
    "welcome", "admin", "iloveyou", "monkey", "dragon", "football", "baseball",
    "master", "login", "princess", "sunshine", "shadow", "superman", "trustno1",
    "passw0rd", "password1", "qwerty123", "000000", "111111", "1q2w3e4r",
    "changeme", "secret", "hello123", "freedom", "whatever", "starwars",
}


def estimate_bits(pw: str) -> float:
    """Rough guess of how many bits of guessing work this password costs.

    Accurate for randomly generated passwords and passphrases. For passwords
    people made up it is an upper bound: real attackers guess names, dates
    and keyboard patterns first. Treat it as a floor warning, not a promise.
    """
    if not pw:
        return 0.0
    low = pw.lower()
    if low in _COMMON or low.rstrip("0123456789!") in _COMMON:
        return 6.0
    tokens = [t for t in re.split(r"[^a-zA-Z]+", low) if t]
    if len(tokens) >= 4:
        wl = set(wordlist())
        if all(t in wl for t in tokens):
            return len(tokens) * math.log2(len(wordlist()))
    pool = 0
    pool += 26 if any(c.islower() for c in pw) else 0
    pool += 26 if any(c.isupper() for c in pw) else 0
    pool += 10 if any(c.isdigit() for c in pw) else 0
    pool += 33 if any(c in string.punctuation or c == " " for c in pw) else 0
    pool += 100 if any(ord(c) > 127 for c in pw) else 0
    per_char = math.log2(max(pool, 2))
    bits, prev = 0.0, None
    for c in pw:
        if prev is not None and c == prev:
            bits += 1.0                          # repeated character
        elif prev is not None and abs(ord(c) - ord(prev)) == 1:
            bits += 2.0                          # abc / 321 style run
        else:
            bits += per_char
        prev = c
    return bits


def strength_label(bits: float) -> str:
    for limit, name in ((40, "Very weak"), (60, "Weak"), (80, "Reasonable"),
                        (100, "Strong")):
        if bits < limit:
            return name
    return "Excellent"
