# Changelog

## 1.0.0 - 2026-09-09

### Added

- AES-256-GCM for new vaults. Fernet (AES-128-CBC + HMAC) still unlocks v2 files.
- Wrapper HMAC now covers version, KDF, cipher, salt, and ciphertext. v3 files
  without an HMAC are rejected. Tampering after a successful decrypt fails closed.
- Vault format v3 stores entries plus a one-slot trash so undelete survives a
  process restart. Saving a v2 vault upgrades it.
- Atomic master-password change: new salt and key are written via rename, so a
  crash cannot leave the vault deleted.
- Vault files and encrypted exports are created `0600`.
- Commands: `rename`, `undelete`, `duplicates`, `copy`, `totp`, `stats`, `doctor`.
- Duplicate-password warning when adding an entry.
- RFC 6238 TOTP test vector and a unittest suite run by GitHub Actions on
  Python 3.11–3.13.

### Changed

- Master-password change no longer deletes the vault file before rewriting it.
- Encrypted export/import use the same v3 wrapper (cipher + HMAC) as the vault.
