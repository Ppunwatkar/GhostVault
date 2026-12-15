"""Process-level hardening, applied while a vault is unlocked.

* No core dumps: a crash must not write decrypted secrets to disk.
* Linux: mark the process non-dumpable, which also stops other programs
  running as the same user from attaching a debugger or reading
  /proc/<pid>/mem to scrape secrets from memory.
* Clean-up on termination: if the terminal window is closed or the process is
  told to stop, wipe the clipboard and restore terminal settings first.
"""

import os
import signal
import sys

_cleanups = []
_saved_tty = None


def add_cleanup(fn):
    _cleanups.append(fn)


def run_cleanups():
    while _cleanups:
        try:
            _cleanups.pop()()
        except Exception:
            pass
    restore_terminal()


def no_core_dumps():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass
    if sys.platform.startswith("linux"):
        try:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            PR_SET_DUMPABLE = 4
            libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
        except Exception:
            pass


def is_dumpable():
    """Linux only: 1/0, or None if unknown. Used by the tests."""
    if not sys.platform.startswith("linux"):
        return None
    import ctypes
    PR_GET_DUMPABLE = 3
    return ctypes.CDLL(None).prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)


def save_terminal():
    global _saved_tty
    try:
        import termios
        if sys.stdin.isatty():
            _saved_tty = termios.tcgetattr(sys.stdin.fileno())
    except Exception:
        _saved_tty = None


def restore_terminal():
    # Restores echo if we were killed in the middle of a hidden password prompt.
    if _saved_tty is None:
        return
    try:
        import termios
        termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, _saved_tty)
    except Exception:
        pass


def _on_signal(signum, frame):
    run_cleanups()
    os._exit(128 + signum)


def install_signal_handlers():
    for name in ("SIGHUP", "SIGTERM", "SIGQUIT"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_signal)
            except (ValueError, OSError):
                pass
    if sys.platform == "win32":
        _install_windows_console_handler()


_win_handler_ref = None


def _install_windows_console_handler():
    """Closing the console window, logging off or shutting down gives the
    process a few seconds: use them to wipe the clipboard."""
    global _win_handler_ref
    try:
        import ctypes
        from ctypes import wintypes
        HANDLER = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

        def handler(event):
            if event in (2, 5, 6):          # CLOSE, LOGOFF, SHUTDOWN
                run_cleanups()
            return False                    # let default handling continue

        _win_handler_ref = HANDLER(handler)  # keep a reference alive
        ctypes.windll.kernel32.SetConsoleCtrlHandler(_win_handler_ref, True)
    except Exception:
        pass


def harden():
    no_core_dumps()
    save_terminal()
    install_signal_handlers()
