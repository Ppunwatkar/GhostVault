"""Safer clipboard handling.

* Auto-clears after a timeout, but only if the clipboard still holds our secret
  (so we don't wipe something you copied afterwards).
* On Windows, marks the data so it is kept out of Clipboard History (Win+V)
  and out of cloud clipboard sync, and asks clipboard monitors to ignore it.
* Elsewhere it falls back to pyperclip if installed.
"""

import sys
import threading
import time

try:
    import pyperclip
except ImportError:  # optional dependency
    pyperclip = None

_timer = None
_last_secret = None


class ClipboardUnavailable(Exception):
    pass


def _win_set(text):
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterClipboardFormatW.restype = wintypes.UINT
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HANDLE
    kernel32.GlobalLock.argtypes = [wintypes.HANDLE]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HANDLE]
    GMEM_MOVEABLE, CF_UNICODETEXT = 0x0002, 13

    def put(fmt, data: bytes):
        h = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not h:
            raise ClipboardUnavailable("GlobalAlloc failed")
        p = kernel32.GlobalLock(h)
        ctypes.memmove(p, data, len(data))
        kernel32.GlobalUnlock(h)
        if not user32.SetClipboardData(fmt, h):
            raise ClipboardUnavailable("SetClipboardData failed")

    # Windows refuses SetClipboardData when the clipboard is opened with no owner
    # window (OpenClipboard(NULL) + EmptyClipboard leaves the owner NULL). So give
    # it a small hidden window of our own for the moment of copying.
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    owner = user32.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, None, None, None, None)
    if not owner:
        raise ClipboardUnavailable("Could not create a window to own the clipboard")
    try:
        for _ in range(20):                       # another program may hold it briefly
            if user32.OpenClipboard(owner):
                break
            time.sleep(0.05)
        else:
            raise ClipboardUnavailable("Could not open the clipboard")
        try:
            user32.EmptyClipboard()
            if text:
                put(CF_UNICODETEXT, (text + "\0").encode("utf-16-le"))
                zero = (0).to_bytes(4, "little")
                reg = user32.RegisterClipboardFormatW
                put(reg("ExcludeClipboardContentFromMonitorProcessing"), zero)
                put(reg("CanIncludeInClipboardHistory"), zero)
                put(reg("CanUploadToCloudClipboard"), zero)
        finally:
            user32.CloseClipboard()
    finally:
        user32.DestroyWindow(owner)


def _win_get():
    """The text currently on the Windows clipboard ('' if none). Read natively
    because the data was written natively; a toolkit's own reader can miss it."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    kernel32.GlobalLock.argtypes = [wintypes.HANDLE]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HANDLE]
    for _ in range(20):
        if user32.OpenClipboard(None):
            break
        time.sleep(0.05)
    else:
        raise ClipboardUnavailable("Could not open the clipboard")
    try:
        handle = user32.GetClipboardData(13)             # CF_UNICODETEXT
        if not handle:
            return ""
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


_backend = None     # (setter, getter) supplied by a GUI toolkit, if any


def set_backend(setter, getter):
    """Let a GUI provide the clipboard on macOS/Linux (it needs no extra
    packages). On Windows the protected native path is always used."""
    global _backend
    _backend = (setter, getter)


def _set(text):
    if sys.platform == "win32":
        _win_set(text)
    elif _backend is not None:
        try:
            _backend[0](text)
        except Exception as exc:
            raise ClipboardUnavailable(str(exc))
    elif pyperclip is not None:
        try:
            pyperclip.copy(text)
        except Exception as exc:  # no clipboard on this system
            raise ClipboardUnavailable(str(exc))
    else:
        raise ClipboardUnavailable("Install pyperclip for clipboard support.")


def _get():
    try:
        if sys.platform == "win32":
            return _win_get()
        if _backend is not None:
            return _backend[1]()
        if pyperclip is None:
            return None
        return pyperclip.paste()
    except Exception:
        return None


def clear_now():
    global _last_secret
    if _last_secret is None:
        return
    current = _get()
    if current is None or current == _last_secret:
        try:
            _set("")
        except ClipboardUnavailable:
            pass
    _last_secret = None


def copy_secret(text: str, seconds=20):
    """Copy a secret. `seconds` starts a background clear timer; pass None
    when the caller (a GUI) schedules clear_now() itself on its own thread."""
    global _timer, _last_secret
    # Remember the secret BEFORE copying: if copying half-succeeds (text set,
    # protection flags failed) we still know to wipe it.
    _last_secret = text
    try:
        _set(text)
    except ClipboardUnavailable:
        clear_now()
        raise
    if _timer:
        _timer.cancel()
        _timer = None
    if seconds is not None:
        _timer = threading.Timer(seconds, clear_now)
        _timer.daemon = True
        _timer.start()
