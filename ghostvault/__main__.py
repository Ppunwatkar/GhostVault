"""Entry point for `python -m ghostvault`.

SECURITY: `python -m` puts the current folder first on Python's import path,
so a planted file such as getpass.py or json.py in that folder would run
inside GhostVault and could steal the master password (proven in the audit).
Before importing anything else we refuse to start if the folder contains any
importable Python code other than GhostVault itself.

The safest way to run GhostVault is the installed command (`pip install .`,
then `ghostvault`), which never searches the current folder.
"""

import os
import sys


def _refuse_if_shadowed():
    if not sys.path:
        return
    first = os.path.abspath(sys.path[0] or os.getcwd())
    if first != os.path.abspath(os.getcwd()):
        return                                   # not started from this folder
    allowed = {"ghostvault", "tests", "__pycache__"}
    suspicious = []
    for name in os.listdir(first):
        full = os.path.join(first, name)
        if name in allowed:
            continue
        if name.endswith((".py", ".pyc", ".pyd", ".so", ".pyw")):
            suspicious.append(name)
        elif os.path.isdir(full) and os.path.exists(os.path.join(full, "__init__.py")):
            suspicious.append(name + "/")
    if suspicious:
        sys.stderr.write(
            "Refusing to start: this folder contains Python code that could be "
            "loaded in place of the libraries GhostVault uses:\n  "
            + ", ".join(sorted(suspicious))
            + "\nRun GhostVault from its own folder, or install it with "
            "'pip install .' and use the 'ghostvault' command.\n"
        )
        sys.exit(2)


_refuse_if_shadowed()

from .cli import main  # noqa: E402  (must come after the check)

main()
