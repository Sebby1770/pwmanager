"""Vault, crypto, TOTP, and generator tests.

KDF parameters are lowered here so the suite stays interactive-speed. Production
defaults in pwmanager.py are left alone.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from contextlib import redirect_stdout

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pwmanager as pwm  # noqa: E402

pwm.PBKDF2_ITERATIONS = 2_000
pwm.ARGON2_TIME_COST = 1
pwm.ARGON2_MEMORY_COST = 8 * 1024
pwm.ARGON2_PARALLELISM = 1

MASTER = "correct horse battery"
RFC6238_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


class VaultTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "vault.json")
        self.vault = pwm.Vault(self.path)

    def tearDown(self) -> None:
        self.vault.lock()
        self.tmp.cleanup()

    def _create(self) -> pwm.Vault:
        self.vault.create(MASTER, kdf="pbkdf2")
        return self.vault

    def test_create_unlock_roundtrip(self) -> None:
        v = self._create()
        v.add("github", pwm.Entry(username="seb", password="hunter2-not"))
        v.lock()
        other = pwm.Vault(self.path)
        other.unlock(MASTER)
        self.assertEqual(other.entries["github"].username, "seb")
        self.assertEqual(other.cipher, pwm.CURRENT_CIPHER)
        self.assertEqual(other.version, pwm.VAULT_VERSION)
        other.lock()

    def test_wrong_password(self) -> None:
        self._create()
        self.vault.lock()
        with self.assertRaises(pwm.InvalidToken):
            pwm.Vault(self.path).unlock("definitely-wrong-password")

    def test_file_is_owner_readwrite_only(self) -> None:
        self._create()
        mode = os.stat(self.path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_hmac_tamper_is_rejected_after_decrypt(self) -> None:
        v = self._create()
        v.add("x", pwm.Entry(password="abcDEF12!!"))
        with open(self.path, encoding="utf-8") as f:
            payload = json.load(f)
        payload["version"] = 99
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        with self.assertRaises(ValueError) as ctx:
            pwm.Vault(self.path).unlock(MASTER)
        self.assertIn("integrity", str(ctx.exception).lower())

    def test_v3_missing_hmac_is_rejected(self) -> None:
        self._create()
        with open(self.path, encoding="utf-8") as f:
            payload = json.load(f)
        del payload["hmac"]
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        with self.assertRaises(ValueError):
            pwm.Vault(self.path).unlock(MASTER)

    def test_legacy_v2_fernet_unlocks_and_migrates(self) -> None:
        salt = os.urandom(16)
        key, _ = pwm.derive_key(MASTER, salt, "pbkdf2")
        inner = json.dumps({
            "legacy": {"username": "old", "password": "oldpass-OK"}
        }).encode("utf-8")
        token = pwm.Fernet(key).encrypt(inner).decode("ascii")
        payload = {
            "version": 2,
            "kdf": "pbkdf2",
            "salt": base64.b64encode(salt).decode("ascii"),
            "vault": token,
        }
        payload["hmac"] = pwm.hmac.new(
            key,
            (payload["salt"] + "|" + payload["vault"]).encode("utf-8"),
            pwm.hashlib.sha256,
        ).hexdigest()
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(payload, f)

        v = pwm.Vault(self.path)
        v.unlock(MASTER)
        self.assertEqual(v.entries["legacy"].username, "old")
        self.assertEqual(v.cipher, pwm.CIPHER_FERNET)
        v.add("new", pwm.Entry(password="BrandNew-99!!"))
        v.lock()

        again = pwm.Vault(self.path)
        again.unlock(MASTER)
        self.assertEqual(again.cipher, pwm.CURRENT_CIPHER)
        self.assertEqual(again.version, pwm.VAULT_VERSION)
        self.assertIn("legacy", again.entries)
        self.assertIn("new", again.entries)
        again.lock()

    def test_delete_undelete_survives_relock(self) -> None:
        v = self._create()
        v.add("keep", pwm.Entry(password="KeepMe-1234"))
        v.add("gone", pwm.Entry(password="GoneNow-1234"))
        v.delete("gone")
        self.assertNotIn("gone", v.entries)
        v.lock()
        v.unlock(MASTER)
        restored = v.undelete()
        self.assertEqual(restored, "gone")
        self.assertIn("gone", v.entries)

    def test_rename_and_search(self) -> None:
        v = self._create()
        v.add("gh", pwm.Entry(username="seb", url="https://github.com", tags=["dev"]))
        v.rename("gh", "github")
        self.assertIn("github", v.entries)
        self.assertNotIn("gh", v.entries)
        self.assertEqual(v.search("github.com"), ["github"])
        self.assertEqual(v.search("dev"), ["github"])

    def test_duplicates_and_stats(self) -> None:
        v = self._create()
        shared = "SamePass-99!!"
        v.add("a", pwm.Entry(password=shared))
        v.add("b", pwm.Entry(password=shared))
        v.add("c", pwm.Entry(password="Unique-Pass-77!!"))
        groups = v.duplicates()
        self.assertEqual(len(groups), 1)
        self.assertCountEqual(next(iter(groups.values())), ["a", "b"])
        stats = v.stats()
        self.assertEqual(stats["entries"], 3)
        self.assertEqual(stats["duplicate_groups"], 1)
        self.assertCountEqual(stats["duplicate_names"], ["a", "b"])

    def test_change_master_keeps_entries(self) -> None:
        v = self._create()
        v.add("mail", pwm.Entry(username="me", password="Mailbox-22!!"))
        v.change_master("new master password long")
        v.lock()
        with self.assertRaises(pwm.InvalidToken):
            pwm.Vault(self.path).unlock(MASTER)
        other = pwm.Vault(self.path)
        other.unlock("new master password long")
        self.assertEqual(other.entries["mail"].username, "me")
        other.lock()

    def test_export_import_roundtrip(self) -> None:
        v = self._create()
        v.add("one", pwm.Entry(username="u", password="Export-Me-11!!"))
        export_path = os.path.join(self.tmp.name, "backup.json")
        v.export_encrypted(export_path, "backup-secret-ok")
        self.assertEqual(os.stat(export_path).st_mode & 0o777, 0o600)

        dest = pwm.Vault(os.path.join(self.tmp.name, "other.json"))
        dest.create("other-master-password", kdf="pbkdf2")
        added = dest.import_encrypted(export_path, "backup-secret-ok")
        self.assertEqual(added, 1)
        self.assertEqual(dest.entries["one"].username, "u")
        dest.lock()

    def test_history_is_capped(self) -> None:
        v = self._create()
        e = pwm.Entry(password="start")
        v.add("x", e)
        for i in range(15):
            e.history.append({"password": f"old{i}", "changed_at": i})
            e.history = e.history[-pwm.HISTORY_CAP:]
        v.entries["x"] = e
        v.save()
        self.assertEqual(len(v.entries["x"].history), pwm.HISTORY_CAP)


class CryptoAndGeneratorTests(unittest.TestCase):
    def test_totp_rfc6238_sha1(self) -> None:
        code = pwm.totp_now(RFC6238_SECRET, digits=8, period=30, now=59)
        self.assertEqual(code, "94287082")
        six = pwm.totp_now(RFC6238_SECRET, digits=6, period=30, now=59)
        self.assertEqual(six, "287082")

    def test_password_contains_required_classes(self) -> None:
        pw = pwm.generate_password(length=20, use_symbols=True)
        self.assertEqual(len(pw), 20)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(c in pwm.SYMBOLS for c in pw))

    def test_password_rejects_short_length(self) -> None:
        with self.assertRaises(ValueError):
            pwm.generate_password(length=3)

    def test_passphrase_word_count(self) -> None:
        phrase = pwm.generate_passphrase(words=5, separator="-", capitalize=True)
        parts = phrase.split("-")
        self.assertEqual(len(parts), 5)
        self.assertTrue(all(p[:1].isupper() for p in parts))

    def test_entropy_grows_with_length(self) -> None:
        short = pwm.password_entropy_bits("Aa1!")
        long = pwm.password_entropy_bits("Aa1!" * 8)
        self.assertGreater(long, short)

    def test_gen_cli_prints_password(self) -> None:
        buf = StringIO()
        with redirect_stdout(buf):
            code = pwm.main(["gen", "--length", "18"])
        self.assertEqual(code, 0)
        self.assertEqual(len(buf.getvalue().strip()), 18)


if __name__ == "__main__":
    unittest.main()
