"""The on-disk container: the heart of the deniability and metadata design.

File layout (no magic bytes, no version field, no header of any kind):

    [ salt : 16 bytes ]
    [ slot 0 : nonce(24) + ciphertext(SLOT_PLAINTEXT) + tag(16) ]
    [ slot 1 : ... ]
    [ slot 2 : ... ]
    [ slot 3 : ... ]

* Every file has exactly SLOT_COUNT slots and the same total size, no matter
  how many vaults it holds or how many entries they contain.
* Unused slots are filled with random bytes, which are indistinguishable from
  real ciphertext. Nobody can tell how many vaults a file holds, so a decoy
  vault cannot be proven to be a decoy.
* Each password derives one key. Unlocking tries that key against EVERY slot
  (no early exit), so timing does not reveal which slot opened.
* Each slot's plaintext is padded to a fixed size, so the number of entries,
  site names, usernames, timestamps, etc. are all hidden.
* The slot index is bound into the authenticated data, so slots cannot be
  swapped or moved without detection.
"""

import contextlib
import os
import secrets
import struct
import sys
import tempfile

from . import crypto, hidefile

try:
    import fcntl          # POSIX advisory locks
except ImportError:       # Windows
    fcntl = None

SLOT_COUNT = 4
SLOT_PLAINTEXT = 128 * 1024              # usable bytes per vault (compressed data)
SLOT_SIZE = crypto.NONCE_LEN + SLOT_PLAINTEXT + crypto.TAG_LEN
FILE_SIZE = crypto.SALT_LEN + SLOT_COUNT * SLOT_SIZE
_LEN_PREFIX = 4
MAX_PAYLOAD = SLOT_PLAINTEXT - _LEN_PREFIX
_AAD_TAG = b"ghostvault/v1/slot"


class ContainerError(Exception):
    pass


class VaultFull(ContainerError):
    pass


class ConcurrentModification(ContainerError):
    pass


def _aad(salt: bytes, index: int) -> bytes:
    return _AAD_TAG + salt + bytes([index])


def _pad(payload: bytes) -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise VaultFull(
            f"Vault data is {len(payload)} bytes; the limit is {MAX_PAYLOAD}."
        )
    body = struct.pack(">I", len(payload)) + payload
    return body + bytes(SLOT_PLAINTEXT - len(body))


def _unpad(plaintext: bytes) -> bytes:
    (n,) = struct.unpack(">I", plaintext[:_LEN_PREFIX])
    if n > MAX_PAYLOAD:
        raise ContainerError("Corrupt slot length.")
    return plaintext[_LEN_PREFIX:_LEN_PREFIX + n]


# ---------------------------------------------------------------- file I/O --

def _split(data: bytes):
    salt = data[:crypto.SALT_LEN]
    slots = [
        data[crypto.SALT_LEN + i * SLOT_SIZE: crypto.SALT_LEN + (i + 1) * SLOT_SIZE]
        for i in range(SLOT_COUNT)
    ]
    return salt, slots


def _read_fd(f) -> bytes:
    # Check the size BEFORE reading, so a huge planted file can't exhaust RAM.
    if os.fstat(f.fileno()).st_size != FILE_SIZE:
        raise ContainerError("Not a valid vault file (wrong size).")
    data = f.read(FILE_SIZE + 1)
    if len(data) != FILE_SIZE:
        raise ContainerError("Not a valid vault file (wrong size).")
    return data


def read_raw(path: str):
    with open(path, "rb") as f:
        return _split(_read_fd(f))


def read_bytes(path: str) -> bytes:
    """The whole file as one consistent snapshot. Saves replace the file
    atomically, so this is always a complete old or new version, never a mix.
    Raises ContainerError if it is not vault-sized."""
    with open(path, "rb") as f:
        return _read_fd(f)


@contextlib.contextmanager
def _locked(path: str):
    """Exclusive lock for a read-modify-write cycle, so two programs saving at
    the same moment cannot overwrite each other's slots. Yields the vault's
    current bytes (one consistent snapshot).

    POSIX: we lock the file itself and re-check that the path still points at
    the file we locked (an earlier writer may have atomically replaced it); the
    lock is held while the caller writes.
    Windows: there is no flock, and an open file cannot be replaced, so the file
    is read and CLOSED before the caller writes. The optimistic check in
    write_slot still prevents silent overwrites."""
    if fcntl is None:
        yield read_bytes(path)
        return
    while True:
        f = open(path, "rb")
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            if os.fstat(f.fileno()).st_ino == os.stat(path).st_ino:
                yield _read_fd(f)
                return
        finally:
            f.close()            # closing releases the lock


def _atomic_write(path: str, data: bytes) -> None:
    """Write to a temp file in the same folder, fsync, then rename over the
    original. A crash or power cut can never leave a half-written vault.
    The temp name is generic so a leftover file doesn't identify the app."""
    # Follow a symlink to the real file, so saving updates the vault the link
    # points to instead of silently replacing the link with a private copy.
    path = os.path.realpath(path)
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        hidefile.carry_over(path, tmp)           # a hidden vault stays hidden
        try:
            os.replace(tmp, path)
        except PermissionError:
            if sys.platform != "win32":
                raise
            hidefile.clear_for_replace(path)     # Windows may refuse to replace a hidden file
            os.replace(tmp, path)
        if hasattr(os, "O_DIRECTORY"):           # POSIX: persist the rename
            dfd = os.open(directory, os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def write_file_atomic(path: str, data: bytes) -> None:
    """Public name for the crash-safe write used for saves and backups."""
    _atomic_write(path, data)


def _write_raw(path: str, salt: bytes, slots) -> None:
    assert all(len(s) == SLOT_SIZE for s in slots)
    _atomic_write(path, salt + b"".join(slots))


# ------------------------------------------------------------ public API --

def create_empty(path: str) -> None:
    """A brand-new file: random salt and SLOT_COUNT random (empty) slots."""
    # O_EXCL makes "check it doesn't exist" and "create it" one atomic step,
    # so nothing can appear at that path in between and get overwritten.
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        raise ContainerError(f"{path} already exists; refusing to overwrite.")
    with os.fdopen(fd, "wb") as f:
        f.write(crypto.random_bytes(FILE_SIZE))   # salt + 4 random slots
        f.flush()
        os.fsync(f.fileno())


def unlock(path: str, key: bytes):
    """Try the key on every slot. Returns (index, payload, slot_blob) or None.
    slot_blob is kept by the session to detect concurrent changes later."""
    salt, slots = read_raw(path)
    found = None
    for i, blob in enumerate(slots):            # deliberately no early exit
        pt = crypto.decrypt(key, blob, _aad(salt, i))
        if pt is not None and found is None:
            found = (i, _unpad(pt), blob)
    return found


def salt_of(path: str) -> bytes:
    return read_raw(path)[0]


def write_slot(path: str, index: int, key: bytes, payload: bytes,
               expected: bytes = None) -> bytes:
    """Re-encrypt one slot with a fresh nonce. Every other slot is copied back
    byte-for-byte, because we cannot (and must not) know what they hold.

    If `expected` is given and the slot on disk no longer matches it, someone
    else saved this same vault meanwhile: refuse rather than silently erase
    their changes. Returns the new slot blob."""
    padded = _pad(payload)                       # fail early if too big
    try:
        with _locked(path) as current:
            salt, slots = _split(current)        # fresh read under the lock
            if expected is not None and slots[index] != expected:
                raise ConcurrentModification(
                    "This vault was changed by another window since you opened it. "
                    "Your last change was NOT saved; quit and reopen to continue.")
            slots[index] = crypto.encrypt(key, padded, _aad(salt, index))
            _write_raw(path, salt, slots)
            return slots[index]
    except OSError as exc:
        # file moved or deleted, disk full, read-only drive... callers roll back
        raise ContainerError(f"Could not write the vault file: {exc.strerror or exc}") from None


def occupied_slots(path: str, keys) -> set:
    salt, slots = read_raw(path)
    used = set()
    for key in keys:
        for i, blob in enumerate(slots):
            if crypto.decrypt(key, blob, _aad(salt, i)) is not None:
                used.add(i)
    return used


def pick_free_slot(path: str, known_keys) -> int:
    """Choose a random slot not used by any of the known keys. The caller must
    supply the keys of ALL existing vaults, or a hidden vault may be destroyed."""
    used = occupied_slots(path, known_keys)
    free = [i for i in range(SLOT_COUNT) if i not in used]
    if not free:
        raise ContainerError("All slots are in use.")
    return secrets.choice(free)
