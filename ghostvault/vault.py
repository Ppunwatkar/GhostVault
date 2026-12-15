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
        doc = json.loads(zlib.decompress(data).decode())
        return cls(doc.get("entries", []), doc.get("created"))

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
