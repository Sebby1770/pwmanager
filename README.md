# Local Password Manager

A single-file Python vault. Argon2id, AES-256-GCM, TOTP, auto-lock, encrypted
backups, and a colorized CLI. No network, no account, nothing leaves the machine.

Live commands work either as an interactive menu or as one-shot subcommands.

## Highlights

- **Argon2id** by default (PBKDF2-HMAC-SHA256 fallback if `argon2-cffi` is missing)
- **AES-256-GCM** for new vaults; older Fernet vaults still unlock and migrate on save
- **Fail-closed HMAC** over version, KDF, cipher, salt, and ciphertext
- **TOTP / 2FA** — store base32 secrets and print live RFC 6238 codes
- **Generator** — random passwords (character classes, ambiguous-char filter) and diceware-style passphrases
- **Strength meter** — Shannon entropy estimate
- **History** — previous passwords kept per entry on edit (capped at 10)
- **Rename / undelete** — last delete is kept in the encrypted file until the next one
- **Duplicate detection** — warns when a password is reused
- **Clipboard auto-clear** — copies wipe themselves after 20 seconds
- **Auto-lock** — vault locks after 5 minutes idle
- **Lockout** — exponential backoff, 5 tries max
- **Encrypted export / import** — same wrapper format as the vault
- **Doctor / stats** — file mode, cipher, HMAC, weak and reused passwords
- **`0600` vault files** written atomically (`*.tmp` then `rename`)

## Install

```bash
python -m pip install -r requirements.txt
```

`cryptography` is required. `argon2-cffi` and `pyperclip` are optional but recommended.

```bash
python -m unittest discover -s tests -v
```

## Usage

```bash
python pwmanager.py
```

First run creates a master password (min 10 characters, with a strength check).
Then:

```
1  add         add entry
2  view        view / list entries (grouped by tag)
3  search      search across all fields
4  edit        edit entry
5  delete      delete entry (undo with undelete)
6  generate    password or passphrase
7  export      encrypted backup
8  import      restore from backup
9  master      change master password
r  rename      rename entry
u  undelete    restore last deleted entry
d  duplicates  reused passwords
c  copy        copy password
t  totp        live TOTP code
s  stats       vault summary
?  doctor      health check
l  lock        lock vault
q  quit
```

### One-shot

```bash
python pwmanager.py add github
python pwmanager.py view github
python pwmanager.py copy github
python pwmanager.py totp github
python pwmanager.py rename gh github
python pwmanager.py gen --length 32
python pwmanager.py gen --passphrase --words 6
python pwmanager.py doctor
python pwmanager.py --vault /path/to/other.json stats
```

`gen` does not need the vault. Everything else prompts for the master password.

## File format

```json
{
  "version": 3,
  "kdf": "argon2id",
  "cipher": "aes256gcm",
  "salt": "<base64 salt>",
  "vault": "<base64 nonce || ciphertext || tag>",
  "hmac": "<sha256 hmac of version|kdf|cipher|salt|vault>"
}
```

The inner plaintext is `{"entries": {...}, "trash": null | {"name", "entry"}}`.
v2 files (Fernet, entries dict, HMAC over salt|vault only) still unlock. The
next save rewrites them as v3 AES-256-GCM.

Each entry stores: `username`, `password`, `url`, `notes`, `tags`, `totp_secret`,
`history`, `created_at`, `updated_at`.

## Security notes

- The master password is **never** stored. Forget it and the vault is unrecoverable.
- Argon2id parameters are time=3, memory=64 MiB, parallelism=4.
- PBKDF2 fallback uses 600,000 iterations of HMAC-SHA256.
- New vaults use AES-256-GCM. The wrapper HMAC is checked **after** a successful
  decrypt so a wrong password stays `InvalidToken` and a swapped version/KDF/cipher
  label is still rejected.
- Decrypted entries live in process memory while unlocked. `secure_wipe` zeroes
  the derived key on lock; Python strings are immutable so plaintext passwords
  cannot be guaranteed gone.
- Auto-lock and clipboard auto-clear shrink the window. They are not a substitute
  for a clean machine.
- This is a learning/hobby tool. For high-stakes use prefer Bitwarden, 1Password,
  or KeePassXC.

## License

MIT. See `LICENSE`.
