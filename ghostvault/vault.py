"""Vault data model and an unlocked session.

Everything here (titles, URLs, usernames, notes, timestamps, password history,
entry count) lives only inside the encrypted, padded slot.
"""

import json
import secrets
import time
import zlib

from . import container, crypto, generator

HISTORY_KEEP = 10
MAX_DECOMPRESSED = 16 * 1024 * 1024        # far above the ~1 MiB a full vault needs
_TEXT_FIELDS = ("title", "username", "password", "url", "notes", "group", "totp")


def _clean_entry(e) -> dict:
    """Make one stored entry safe to use: every text field is a string and
    every number is an integer. Raises ValueError for anything else."""
    if not isinstance(e, dict):
        raise ValueError("entry is not an object")
    out = dict(e)
    for k in _TEXT_FIELDS:
        v = e.get(k, "")
        if v is None:
            v = ""
        if not isinstance(v, str):
            raise ValueError(f"field {k} is not text")
        out[k] = v
    out["id"] = e["id"] if isinstance(e.get("id"), str) and e["id"] else secrets.token_hex(4)
    for k in ("created", "modified"):
        out[k] = e[k] if isinstance(e.get(k), int) and not isinstance(e.get(k), bool) else _now()
    hist = e.get("history", [])
    if not isinstance(hist, list):
        raise ValueError("history is not a list")
    out["history"] = [
        {"password": h["password"], "until": h["until"] if isinstance(h.get("until"), int) else 0}
        for h in hist if isinstance(h, dict) and isinstance(h.get("password"), str)]
    return out


def _now() -> int:
    return int(time.time())


class Vault:
    def __init__(self, entries=None, created=None):
        self.entries = entries or []
        self.created = created or _now()

    # -- serialisation --
    def to_bytes(self) -> bytes:
        doc = {"format": 1, "created": self.created, "entries": self.entries}
        raw = json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode()
        # Compressing before encryption is safe here because the result is
        # padded to a fixed size, so compressed length is never visible.
        return zlib.compress(raw, 9)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Vault":
        """Parse decrypted vault data. Anything malformed (a damaged slot, or a
        crafted file whose password you were tricked into using) raises
        ContainerError instead of crashing the program later, and the output
        size is capped so a tiny payload can't expand into gigabytes."""
        try:
            d = zlib.decompressobj()
            raw = d.decompress(data, MAX_DECOMPRESSED + 1)
            if len(raw) > MAX_DECOMPRESSED:
                raise ValueError("too large")
            doc = json.loads(raw.decode())
            if not isinstance(doc, dict) or not isinstance(doc.get("entries", []), list):
                raise ValueError("bad layout")
            entries = [_clean_entry(e) for e in doc.get("entries", [])]
            created = doc.get("created")
            return cls(entries, created if isinstance(created, int) else None)
        except (zlib.error, ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
            raise container.ContainerError(
                "The vault data is damaged and cannot be read.") from None

    # -- entries --
    def add(self, title, username="", password="", url="", notes="",
            group="", totp=""):
        e = {
            "id": secrets.token_hex(4),
            "title": title, "username": username, "password": password,
            "url": url, "notes": notes, "group": group, "totp": totp,
            "created": _now(), "modified": _now(), "history": [],
        }
        self.entries.append(e)
        return e

    def update(self, entry, **fields):
        if "password" in fields and fields["password"] != entry["password"]:
            entry["history"].insert(0, {"password": entry["password"], "until": _now()})
            del entry["history"][HISTORY_KEEP:]
        for k, v in fields.items():
            entry[k] = v
        entry["modified"] = _now()

    def delete(self, entry):
        self.entries.remove(entry)

    def search(self, query="", group=None):
        """Entries matching `query` (title, URL, username, group). `group`
        limits to one folder and its sub-folders ("Work" also matches
        "Work/Email"). Older entries without group/totp fields still work."""
        q = query.lower()
        hits = []
        for e in self.entries:
            g = e.get("group", "")
            if group is not None and not (g == group or g.startswith(group + "/")):
                continue
            if q and not (q in e["title"].lower() or q in e["url"].lower()
                          or q in e["username"].lower() or q in g.lower()):
                continue
            hits.append(e)
        return sorted(hits, key=lambda e: e["title"].lower())

    def groups(self):
        """Sorted folder paths, including parents of nested ones."""
        found = set()
        for e in self.entries:
            parts = [p for p in e.get("group", "").split("/") if p]
            for i in range(1, len(parts) + 1):
                found.add("/".join(parts[:i]))
        return sorted(found, key=str.lower)


class Session:
    """An unlocked vault. Holds the derived key, never the password."""

    def __init__(self, path, key, index, vault, blob):
        self.path, self._key, self._index, self.vault = path, key, index, vault
        self._blob = blob          # our slot as last seen on disk

    @classmethod
    def open(cls, path: str, password: str):
        key = crypto.derive_key(password, container.salt_of(path))
        found = container.unlock(path, key)
        if found is None:
            return None
        index, payload, blob = found
        return cls(path, key, index, Vault.from_bytes(payload), blob)

    def save(self):
        self._blob = container.write_slot(
            self.path, self._index, self._key, self.vault.to_bytes(),
            expected=self._blob)

    def change_password(self, new_password: str):
        new_key = crypto.derive_key(new_password, container.salt_of(self.path))
        if container.occupied_slots(self.path, [new_key]) - {self._index}:
            raise ValueError("That password already opens another vault in this file.")
        self._key = new_key
        self.save()

    def lock(self):
        # Python cannot guarantee memory is wiped, but drop every reference.
        self._key = None
        self._blob = None
        self.vault = None


MIN_PASSWORD_LEN = 12


def password_problem(pw: str):
    """Return a reason the password is too weak, or None."""
    if len(pw) < MIN_PASSWORD_LEN:
        return f"Use at least {MIN_PASSWORD_LEN} characters (a 5-6 word passphrase is ideal)."
    if len(set(pw)) < 6:
        return "Too repetitive; use more different characters."
    if pw.strip() != pw:
        return "Leading or trailing spaces are easy to mistype; remove them."
    return None


def create_vault(path: str, password: str, known_passwords=(), known_keys=()):
    """Create a new vault in a random free slot of an existing file.
    known_passwords / known_keys must cover every other vault in the file."""
    salt = container.salt_of(path)
    key = crypto.derive_key(password, salt)
    known = [crypto.derive_key(p, salt) for p in known_passwords] + list(known_keys)
    if container.occupied_slots(path, [key]):
        raise container.ContainerError("That password already opens a vault in this file.")
    index = container.pick_free_slot(path, known)
    container.write_slot(path, index, key, Vault().to_bytes())
    return index


# ---------------------------------------------------------- generator --

def generate_password(length=24, symbols=True) -> str:
    """Command-line default: at least 12 characters. The GUI's generator
    (ghostvault.generator) allows shorter ones for sites with tight limits."""
    if length < 12:
        raise ValueError("Use at least 12 characters.")
    return generator.generate_password(length, symbols=symbols)
