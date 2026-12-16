# Changelog

## 0.6.0 (beta)
- New "Redacted" interface: paper and ink look, secrets shown as black bars,
  hold-to-read password, seal countdown, SEALED stamp on the unlock screen.
- Standalone Windows .exe and macOS app built by GitHub Actions.
- MIT license.
- Fix: Windows clipboard: copy uses an owner window, and auto-clear reads the real Windows clipboard.
- Fix: on Windows new backup files were created hidden (and so could not be rewritten).
- Fix: saving failed on Windows ("Access is denied") because the vault file was kept open while being replaced. Found by the new Windows test run.

## 0.5.1
- Penetration-test fixes (symlinked vaults, damaged-data handling, share
  parsing limits, backup-name checks, duration parsing).

## 0.5
- Hide the vault file from folder views; custom auto-lock time.

## 0.4
- Shamir recovery kit (3-of-5 shares of the master password); verified backups.

## 0.3
- Desktop window, one-time codes (TOTP), passphrase generator, health report.
