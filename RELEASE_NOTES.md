## GhostVault (beta)

An offline password vault: nothing is ever sent anywhere. Features a decoy
vault (a second password opens a different, believable vault), encrypted
metadata, a Shamir recovery kit and verified backups.

### Download
- **Windows:** `GhostVault-Windows.exe`: double-click to run.
- **macOS:** `GhostVault-macOS.zip`: unzip, then right-click the app and choose Open the first time.
- Check the `.sha256` file next to each download against the file you got.

These apps are **not code-signed**, so Windows SmartScreen or macOS Gatekeeper
will warn you. That is expected for an unsigned open-source app: verify the
checksum, or build it yourself from the source (see the README). Some antivirus
programs also flag apps built with PyInstaller; this is a known false-positive.

### Please read
- This is a **beta**. Do not make it the only copy of passwords you cannot lose. Keep a second vault, such as KeePassXC, until 1.0.
- Reviews so far were done by the AI that wrote the code, not by an independent security professional.
- Windows and macOS behaviour (file hiding, screenshot protection, clipboard) has had little real-world testing.
- Forgetting the master password with no recovery kit means the data is gone. That is by design.
