"""Time-based one-time passwords (RFC 6238), written from the public spec.

Accepts either a bare Base32 secret ("JBSW Y3DP EHPK 3PXP") or an
otpauth://totp/... URI as shown under a service's QR code.

Security note: keeping TOTP secrets in the same vault as the passwords they
protect means one stolen vault gives up both factors. For your most important
accounts prefer a separate authenticator or a hardware key.
"""

import base64
import binascii
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, unquote, urlparse


class TotpError(ValueError):
    pass


_ALGOS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


def parse(spec: str) -> dict:
    """Return {'secret': bytes, 'digits': int, 'period': int, 'algo': str}."""
    spec = (spec or "").strip()
    if not spec:
        raise TotpError("Empty TOTP secret.")
    digits, period, algo = 6, 30, "SHA1"
    if spec.lower().startswith("otpauth://"):
        u = urlparse(spec)
        if u.netloc.lower() != "totp":
            raise TotpError("Only time-based (totp) codes are supported.")
        q = {k.lower(): v[0] for k, v in parse_qs(u.query).items()}
        if "secret" not in q:
            raise TotpError("The otpauth link has no secret.")
        secret_text = unquote(q["secret"])
        try:
            digits = int(q.get("digits", 6))
            period = int(q.get("period", 30))
        except ValueError:
            raise TotpError("Bad digits or period in the otpauth link.")
        algo = q.get("algorithm", "SHA1").upper()
    else:
        secret_text = spec
    cleaned = "".join(secret_text.split()).replace("-", "").upper().rstrip("=")
    try:
        secret = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    except (binascii.Error, ValueError):
        raise TotpError("The secret is not valid Base32 (letters A-Z and digits 2-7).")
    if len(secret) < 10:
        raise TotpError("The secret is too short to be real.")
    if digits not in (6, 7, 8):
        raise TotpError("Digits must be 6, 7 or 8.")
    if not 10 <= period <= 120:
        raise TotpError("Period must be between 10 and 120 seconds.")
    if algo not in _ALGOS:
        raise TotpError(f"Unsupported algorithm {algo}.")
    return {"secret": secret, "digits": digits, "period": period, "algo": algo}


def code_at(params: dict, t: float) -> str:
    counter = int(t // params["period"])
    mac = hmac.new(params["secret"], struct.pack(">Q", counter),
                   _ALGOS[params["algo"]]).digest()
    off = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** params["digits"]).zfill(params["digits"])


def current(spec: str, now: float = None):
    """Return (code, seconds_left_in_this_code)."""
    p = parse(spec)
    now = time.time() if now is None else now
    return code_at(p, now), p["period"] - int(now % p["period"])
