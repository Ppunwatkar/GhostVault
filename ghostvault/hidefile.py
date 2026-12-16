"""Make the vault file invisible in normal folder views (Desktop, Finder,
Explorer, file managers), on every platform.

* Windows:   the file gets the "hidden" attribute.
* macOS:     the file name gets a leading dot AND the "hidden" flag is set.
* Linux/BSD: the file name gets a leading dot.

This is cosmetic. It keeps the file off the Desktop, out of casual browsing and
out of thumbnails and "recent files" panes. Anyone who enables "show hidden
files" or runs a search sees it again. The real protection is the encryption
and the fact that the file has no header and looks like random data.
"""

import os
import sys

_WIN_HIDDEN = 0x2
_WIN_INVALID = 0xFFFFFFFF


class HideError(Exception):
    pass


# ---------------------------------------------------------- platform bits --

def _win_attrs(path):
    import ctypes
    # ctypes returns a signed int by default, so "invalid" arrives as -1, not
    # 0xFFFFFFFF. Mask it, or a missing file would look like it has every
    # attribute set (hidden included).
    attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path)) & 0xFFFFFFFF
    return None if attrs == _WIN_INVALID else attrs


def _win_set_hidden(path, hidden):
    import ctypes
    attrs = _win_attrs(path)
    if attrs is None:
        raise OSError("cannot read file attributes")
    attrs = (attrs | _WIN_HIDDEN) if hidden else (attrs & ~_WIN_HIDDEN)
    if not ctypes.windll.kernel32.SetFileAttributesW(str(path), attrs):
        raise OSError("cannot set file attributes")


def _uf_hidden():
    import stat
    return getattr(stat, "UF_HIDDEN", 0x8000)


def _posix_flag_hidden(path):
    try:
        return bool(os.lstat(path).st_flags & _uf_hidden())
    except (AttributeError, OSError):
        return False


def _posix_set_flag(path, hidden):
    """macOS/BSD 'hidden' flag. Best effort: a missing flag is harmless
    because the leading dot already hides the file."""
    if not hasattr(os, "chflags"):
        return
    try:
        flags = os.lstat(path).st_flags
        flags = (flags | _uf_hidden()) if hidden else (flags & ~_uf_hidden())
        os.chflags(path, flags)
    except OSError:
        pass


# ------------------------------------------------------------- public API --

def is_hidden(path) -> bool:
    if sys.platform == "win32":
        attrs = _win_attrs(path)
        return bool(attrs is not None and attrs & _WIN_HIDDEN)
    return os.path.basename(path).startswith(".") or _posix_flag_hidden(path)


def hide(path) -> str:
    """Hide the file. Returns the path it now has (it changes on macOS and
    Linux, where the name gains a leading dot)."""
    if not os.path.isfile(path):
        raise HideError(f"{path} not found.")
    if sys.platform == "win32":
        try:
            _win_set_hidden(path, True)
        except OSError as exc:
            raise HideError(f"Could not hide the file: {exc}")
        return path
    folder, name = os.path.split(path)
    new = path
    if not name.startswith("."):
        new = os.path.join(folder, "." + name)
        if os.path.lexists(new):
            raise HideError(f"{new} already exists; choose another name first.")
        try:
            os.rename(path, new)
        except OSError as exc:
            raise HideError(f"Could not rename the file: {exc}")
    _posix_set_flag(new, True)
    return new


def unhide(path) -> str:
    """Undo hide(). Returns the path the file now has."""
    if not os.path.isfile(path):
        raise HideError(f"{path} not found.")
    if sys.platform == "win32":
        try:
            _win_set_hidden(path, False)
        except OSError as exc:
            raise HideError(f"Could not unhide the file: {exc}")
        return path
    folder, name = os.path.split(path)
    _posix_set_flag(path, False)
    if not name.startswith(".") or not name.lstrip("."):
        return path
    new = os.path.join(folder, name.lstrip("."))
    if os.path.lexists(new):
        raise HideError(f"{new} already exists; rename one of the files first.")
    try:
        os.rename(path, new)
    except OSError as exc:
        raise HideError(f"Could not rename the file: {exc}")
    return new


def carry_over(old_path, new_path) -> None:
    """Called by the crash-safe writer just before it swaps a fresh file in
    over `old_path`: copy the hidden marker to the new file, because a rename
    gives the new file the default (visible) state. Never raises."""
    try:
        if sys.platform == "win32":
            if is_hidden(old_path):
                _win_set_hidden(new_path, True)
        elif _posix_flag_hidden(old_path):
            _posix_set_flag(new_path, True)
    except Exception:
        pass


def clear_for_replace(path) -> None:
    """Windows can refuse to replace a hidden file. The new file already has
    the hidden attribute (carry_over), so clearing the old one first is safe."""
    if sys.platform == "win32":
        try:
            _win_set_hidden(path, False)
        except Exception:
            pass
