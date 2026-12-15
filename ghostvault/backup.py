"""Verified, versioned backups of a vault file.

A vault file is already encrypted, so a backup is an exact copy of it. That
means a backup can be made WITHOUT unlocking anything or typing a password.

Each backup is named  <stem>-<YYYYMMDD>-<HHMMSS UTC>-<hash8>.dat  where hash8
is the first 8 hex digits of the SHA-256 of the file's contents. That gives:

* versions: every changed vault becomes a new dated file;
* bit-rot detection: re-hash a backup and compare with its own name, no
  password and no separate manifest file (which would announce what the
  folder is);
* nothing to hide: the name reveals only the vault's own file name and the
  backup time, never any content.

Safety rules that matter more than the features:

1. A backup counts as made only after it was written, flushed, read back from
   the disk (not from the OS cache, where the system allows it) and compared
   byte for byte with the vault.
2. Rotation (keeping the newest N) counts and deletes ONLY backups that pass
   verification, and never touches files it did not create. A run of corrupt
   copies can therefore never push out your last good one.
3. If nothing changed since the newest good backup, no new copy is made, so
   idle runs cannot rotate good history away.
4. A restore never silently overwrites: the existing file is set aside first.
"""

import calendar
import hashlib
import os
import re
import sys
import time
from dataclasses import dataclass, field

from . import container

KEEP_DEFAULT = 10
KEEP_MIN = 3

_NAME = re.compile(
    r"^(?P<stem>[A-Za-z0-9_.-]{1,40})-(?P<date>\d{8})-(?P<time>\d{6})-(?P<hash>[0-9a-f]{8})\.dat$")
_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]")


class BackupError(Exception):
    pass


@dataclass
class Backup:
    path: str
    name: str
    stem: str
    taken: int            # UTC epoch seconds, read from the name
    digest8: str
    status: str           # "ok", "corrupt", "wrong size" or "unreadable"

    @property
    def ok(self) -> bool:
        return self.status == "ok"


@dataclass
class BackupResult:
    status: str           # "created" or "unchanged"
    path: str
    valid_count: int
    pruned: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


def vault_stem(path: str) -> str:
    base = os.path.splitext(os.path.basename(path))[0]
    return _UNSAFE.sub("_", base).strip("._")[:40] or "vault"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_fresh(path: str) -> bytes:
    """Read at most one vault's worth of bytes, asking the OS not to answer
    from its cache so that we check what really reached the disk (best
    effort: not every system honours it)."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        try:
            if hasattr(os, "posix_fadvise"):
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            elif sys.platform == "darwin":
                import fcntl
                fcntl.fcntl(fd, 48, 1)            # F_NOCACHE
        except (OSError, ImportError, AttributeError):
            pass
        chunks, remaining = [], container.FILE_SIZE + 1
        while remaining > 0:
            part = os.read(fd, min(65536, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _inspect(path: str):
    name = os.path.basename(path)
    m = _NAME.match(name)
    try:
        data = _read_fresh(path)
    except OSError:
        data = None
    if data is None:
        status = "unreadable"
    elif len(data) != container.FILE_SIZE:
        status = "wrong size"
    elif m and _sha(data)[:8] != m["hash"]:
        status = "corrupt"
    else:
        status = "ok"
    taken = None
    if m:
        try:
            taken = calendar.timegm(time.strptime(m["date"] + m["time"], "%Y%m%d%H%M%S"))
        except (ValueError, OverflowError):
            m = None                       # digits that are not a real date: not one of ours
    if m:
        stem, digest8 = m["stem"], m["hash"]
    else:
        try:
            taken = int(os.stat(path).st_mtime)
        except OSError:
            taken = 0
        stem, digest8 = "", ""
    return Backup(path, name, stem, taken, digest8, status), data


def inspect(path: str) -> Backup:
    return _inspect(path)[0]


def list_backups(dest: str, stem: str = None):
    """Backups in `dest` made by this tool (newest first). Files with other
    names are ignored, never reported and never touched."""
    found = []
    try:
        entries = list(os.scandir(dest))
    except FileNotFoundError:
        return []
    for e in entries:
        m = _NAME.match(e.name)
        if m and e.is_file(follow_symlinks=False) and (stem is None or m["stem"] == stem):
            found.append(inspect(e.path))
    return sorted(found, key=lambda b: (b.taken, b.name), reverse=True)


def create_backup(source: str, dest: str, keep: int = KEEP_DEFAULT, now: int = None):
    if keep < KEEP_MIN:
        raise BackupError(f"Keep at least {KEEP_MIN} backups; fewer makes one bad "
                          "copy a disaster.")
    data = container.read_bytes(source)                # ContainerError if not a vault
    digest = _sha(data)
    stem = vault_stem(source)
    os.makedirs(dest, mode=0o700, exist_ok=True)
    warnings = []
    try:
        if os.stat(source).st_dev == os.stat(dest).st_dev:
            warnings.append("This backup is on the same drive as the vault, so it "
                            "will not survive that drive failing. Use another drive.")
    except OSError:
        pass

    existing = list_backups(dest, stem)
    newest_ok = next((b for b in existing if b.ok), None)
    if newest_ok and newest_ok.digest8 == digest[:8] and _read_fresh(newest_ok.path) == data:
        return BackupResult("unchanged", newest_ok.path,
                            sum(b.ok for b in existing), [], warnings)

    now = int(time.time()) if now is None else now
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now))
    path = os.path.join(dest, f"{stem}-{stamp}-{digest[:8]}.dat")
    container.write_file_atomic(path, data)
    if _read_fresh(path) != data:
        try:
            os.remove(path)
        except OSError:
            pass
        raise BackupError("The copy did not match the vault after it was written "
                          "(failing drive, or the disk is full?). It was removed and "
                          "no older backup was touched.")

    valid = [b for b in list_backups(dest, stem) if b.ok]
    pruned = []
    for old in valid[keep:]:
        if old.path == path:
            continue                                   # never delete what we just made
        try:
            os.remove(old.path)
            pruned.append(old.name)
        except OSError as exc:
            warnings.append(f"Could not remove old backup {old.name}: {exc}")
    return BackupResult("created", path, min(len(valid), keep), pruned, warnings)


def status_vs_vault(source: str, dest: str):
    """('current' | 'outdated' | 'none', newest good Backup or None)."""
    data = container.read_bytes(source)
    newest = next((b for b in list_backups(dest, vault_stem(source)) if b.ok), None)
    if newest is None:
        return "none", None
    if newest.digest8 == _sha(data)[:8] and _read_fresh(newest.path) == data:
        return "current", newest
    return "outdated", newest


def deep_check(path: str, password: str):
    """Prove a backup really opens with this password (a restore drill).
    Returns {'entries': n, 'last_modified': epoch or None}, or None if the
    password does not open any vault in it."""
    from .vault import Session
    session = Session.open(path, password)
    if session is None:
        return None
    try:
        entries = session.vault.entries
        return {"entries": len(entries),
                "last_modified": max((e.get("modified", 0) for e in entries), default=None)}
    finally:
        session.lock()


def restore(backup_path: str, target: str, force: bool = False, now: int = None):
    """Copy a verified backup to `target`. Returns (target, replaced_path or None).
    An existing target is only replaced with force=True, and is kept aside."""
    info, data = _inspect(backup_path)
    if info.status != "ok":
        raise BackupError(f"That backup cannot be used: {info.status}.")
    replaced = None
    if os.path.isdir(target):
        raise BackupError(f"{target} is a folder. Give the full file name to restore to.")
    if os.path.lexists(target):
        if not force:
            raise BackupError(f"{target} already exists. Use --force to replace it; "
                              "the current file is kept aside, not deleted.")
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(time.time() if now is None else now))
        replaced, n = f"{target}.replaced-{stamp}", 1
        while os.path.lexists(replaced):
            replaced, n = f"{target}.replaced-{stamp}-{n}", n + 1
        os.replace(target, replaced)
    try:
        container.write_file_atomic(target, data)
        if _read_fresh(target) != data:
            raise BackupError("The restored file did not match the backup.")
    except BaseException:
        # Whatever is at `target` now is our own unverified copy (either the
        # path was free, or we moved the original aside): remove it, then put
        # the original back.
        try:
            if os.path.lexists(target):
                os.remove(target)
        except OSError:
            pass
        if replaced:
            os.replace(replaced, target)
        raise
    return target, replaced
