from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import unittest

import asyncssh
import yaml

from config import AppConfig, UserConfig
from manager import (
    REDACTED_PASSWORD,
    UNSET,
    ConfigLoadError,
    ConfigManager,
    ConfigManagerError,
    InvalidInputError,
    UserAlreadyExistsError,
    UserNotFoundError,
    parse_csv_values,
    serialize_user,
    validate_public_key,
)


class TestHelpers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ed25519_pub = (
            asyncssh.generate_private_key("ssh-ed25519")
            .export_public_key()
            .decode("ascii")
            .strip()
        )
        cls.rsa2048_pub = (
            asyncssh.generate_private_key("ssh-rsa", key_size=2048)
            .export_public_key()
            .decode("ascii")
            .strip()
        )
        cls.rsa1024_pub = (
            asyncssh.generate_private_key("ssh-rsa", key_size=1024)
            .export_public_key()
            .decode("ascii")
            .strip()
        )
        cls.dsa_pub = (
            asyncssh.generate_private_key("ssh-dss")
            .export_public_key()
            .decode("ascii")
            .strip()
        )

    def test_parse_csv_values(self):
        self.assertEqual(parse_csv_values(None), [])
        self.assertEqual(parse_csv_values(""), [])
        self.assertEqual(parse_csv_values(" , , "), [])
        self.assertEqual(parse_csv_values("a,b,c"), ["a", "b", "c"])
        self.assertEqual(
            parse_csv_values(" alice , , bob , charlie "),
            ["alice", "bob", "charlie"],
        )

    def test_validate_public_key_accepts_strong_keys(self):
        self.assertEqual(
            validate_public_key(f"  {self.ed25519_pub}\n"), self.ed25519_pub
        )
        self.assertEqual(
            validate_public_key(self.rsa2048_pub), self.rsa2048_pub
        )

    def test_validate_public_key_rejects_invalid_and_weak_keys(self):
        for bad in ("", "   ", "not-a-key", self.dsa_pub, self.rsa1024_pub):
            with self.assertRaises(InvalidInputError) as ctx:
                validate_public_key(bad)
            self.assertIn("Invalid public key", str(ctx.exception))

    def test_serialize_user(self):
        user = UserConfig(
            username="alice",
            publickey=self.ed25519_pub,
            principals=["alice"],
            valid_for="8h",
        )
        user.password = user.password_hash("secret")

        redacted = serialize_user(user)
        self.assertNotIn("username", redacted)
        self.assertNotIn("extensions", redacted)
        self.assertEqual(redacted["password"], REDACTED_PASSWORD)
        self.assertEqual(redacted["publickey"], self.ed25519_pub)
        self.assertEqual(redacted["principals"], ["alice"])
        self.assertEqual(redacted["valid_for"], "8h")
        # JSON serializable
        json.dumps(redacted)

        unredacted = serialize_user(user, redact_password=False)
        self.assertEqual(unredacted["password"], user.password)

    def test_unset_sentinel_repr(self):
        self.assertEqual(repr(UNSET), "UNSET")
        self.assertIsNot(UNSET, None)


class TestConfigManager(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pubkey_1 = (
            asyncssh.generate_private_key("ssh-ed25519")
            .export_public_key()
            .decode("ascii")
            .strip()
        )
        cls.pubkey_2 = (
            asyncssh.generate_private_key("ssh-ed25519")
            .export_public_key()
            .decode("ascii")
            .strip()
        )

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.config_path = Path(self.temp_dir.name) / "config.yaml"
        self.manager = ConfigManager(self.config_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_exception_hierarchy(self):
        for exc_cls in (
            ConfigLoadError,
            UserAlreadyExistsError,
            UserNotFoundError,
            InvalidInputError,
        ):
            self.assertTrue(issubclass(exc_cls, ConfigManagerError))

    def test_load_missing_file_returns_empty_config(self):
        cfg = self.manager.load()
        self.assertIsInstance(cfg, AppConfig)
        self.assertEqual(cfg.users, {})
        self.assertEqual(cfg.default.valid_for, "1d")
        self.assertFalse(self.config_path.exists())

    def test_load_invalid_yaml_and_schema_raises_config_load_error(self):
        self.config_path.write_text(":::invalid: [yaml\n", encoding="utf-8")
        with self.assertRaises(ConfigLoadError):
            self.manager.load()

        self.config_path.write_text("- not-a-dict\n", encoding="utf-8")
        with self.assertRaises(ConfigLoadError):
            self.manager.load()

        self.config_path.write_text(
            "default:\n  valid_for: not-a-duration\n", encoding="utf-8"
        )
        with self.assertRaises(ConfigLoadError):
            self.manager.load()

    def test_get_and_update_defaults(self):
        initial = self.manager.get_defaults()
        self.assertEqual(initial.principals, [])
        self.assertEqual(initial.extensions, [])
        self.assertEqual(initial.valid_for, "1d")

        updated = self.manager.update_defaults(
            principals=["dev", "ops"],
            extensions=["permit-pty"],
            valid_for="12h",
        )
        self.assertEqual(updated.principals, ["dev", "ops"])
        self.assertEqual(updated.extensions, ["permit-pty"])
        self.assertEqual(updated.valid_for, "12h")

        # UNSET preserves untouched fields
        partial = self.manager.update_defaults(valid_for="8h")
        self.assertEqual(partial.principals, ["dev", "ops"])
        self.assertEqual(partial.extensions, ["permit-pty"])
        self.assertEqual(partial.valid_for, "8h")

        # Explicit None resets fields to DefaultConfig defaults
        cleared = self.manager.update_defaults(
            principals=None, extensions=None, valid_for=None
        )
        self.assertEqual(cleared.principals, [])
        self.assertEqual(cleared.extensions, [])
        self.assertEqual(cleared.valid_for, "1d")

    def test_update_defaults_invalid_input(self):
        with self.assertRaises(InvalidInputError):
            self.manager.update_defaults(valid_for="0s")
        with self.assertRaises(InvalidInputError):
            self.manager.update_defaults(principals=[""])
        self.assertFalse(self.config_path.exists())

    def test_create_and_get_user(self):
        self.manager.update_defaults(
            principals=["default-p"],
            extensions=["permit-pty"],
            valid_for="12h",
        )

        created = self.manager.create_user(
            "alice",
            password="secret-password",
            publickey=self.pubkey_1,
            principals=["alice"],
            valid_for="8h",
        )
        self.assertEqual(created.username, "alice")
        self.assertTrue(created.password_verify("secret-password"))
        self.assertFalse(created.password_verify("wrong"))
        self.assertEqual(created.publickey, self.pubkey_1)
        self.assertEqual(created.principals, ["alice"])
        self.assertIsNone(created.extensions)
        self.assertEqual(created.valid_for, "8h")

        # include_defaults=True merges defaults for unset fields
        full = self.manager.get_user("alice", include_defaults=True)
        self.assertEqual(full.extensions, ["permit-pty"])
        self.assertEqual(full.principals, ["alice"])
        self.assertEqual(full.valid_for, "8h")

        # include_defaults=False returns raw overrides only
        raw = self.manager.get_user("alice", include_defaults=False)
        self.assertIsNone(raw.extensions)
        self.assertEqual(raw.principals, ["alice"])

        # Duplicate creation raises UserAlreadyExistsError
        with self.assertRaises(UserAlreadyExistsError):
            self.manager.create_user("alice")

    def test_create_user_validation_errors(self):
        with self.assertRaises(InvalidInputError):
            self.manager.create_user("")
        with self.assertRaises(InvalidInputError):
            self.manager.create_user("   ")
        with self.assertRaises(InvalidInputError):
            self.manager.create_user("alice", password="")
        with self.assertRaises(InvalidInputError):
            self.manager.create_user("alice", publickey="bad-key")
        with self.assertRaises(InvalidInputError):
            self.manager.create_user("alice", valid_for="999d")
        with self.assertRaises(InvalidInputError):
            self.manager.create_user("alice", principals=["   "])
        self.assertFalse(self.config_path.exists())

    def test_get_user_not_found(self):
        with self.assertRaises(UserNotFoundError):
            self.manager.get_user("ghost")
        with self.assertRaises(UserNotFoundError):
            self.manager.get_user("ghost", include_defaults=False)

    def test_update_user_unset_vs_none_and_validation(self):
        created = self.manager.create_user(
            "bob",
            password="initial-password",
            publickey=self.pubkey_1,
            principals=["bob"],
            extensions=["permit-pty"],
            valid_for="8h",
        )
        original_hash = created.password

        # UNSET leaves everything untouched (password hash not re-hashed)
        unchanged = self.manager.update_user("bob")
        self.assertEqual(unchanged.password, original_hash)
        self.assertEqual(unchanged.publickey, self.pubkey_1)
        self.assertEqual(unchanged.principals, ["bob"])
        self.assertEqual(unchanged.extensions, ["permit-pty"])
        self.assertEqual(unchanged.valid_for, "8h")

        # Update subset of fields
        updated = self.manager.update_user(
            "bob",
            password="new-password",
            publickey=self.pubkey_2,
            valid_for="4h",
        )
        self.assertTrue(updated.password_verify("new-password"))
        self.assertFalse(updated.password_verify("initial-password"))
        self.assertEqual(updated.publickey, self.pubkey_2)
        self.assertEqual(updated.principals, ["bob"])
        self.assertEqual(updated.extensions, ["permit-pty"])
        self.assertEqual(updated.valid_for, "4h")

        # Explicit None clears fields
        cleared = self.manager.update_user(
            "bob",
            password=None,
            publickey=None,
            principals=None,
            extensions=None,
            valid_for=None,
        )
        self.assertIsNone(cleared.password)
        self.assertIsNone(cleared.publickey)
        self.assertIsNone(cleared.principals)
        self.assertIsNone(cleared.extensions)
        self.assertIsNone(cleared.valid_for)

        # Invalid updates raise InvalidInputError
        with self.assertRaises(InvalidInputError):
            self.manager.update_user("bob", password="")
        with self.assertRaises(InvalidInputError):
            self.manager.update_user("bob", publickey="not-a-key")
        with self.assertRaises(InvalidInputError):
            self.manager.update_user("bob", valid_for="invalid")
        with self.assertRaises(UserNotFoundError):
            self.manager.update_user("nobody", valid_for="2h")

    def test_clear_user_fields(self):
        self.manager.update_defaults(
            principals=["default-p"],
            extensions=["permit-pty"],
            valid_for="12h",
        )
        self.manager.create_user(
            "carol",
            password="pw",
            publickey=self.pubkey_1,
            principals=["carol"],
            extensions=["permit-port-forwarding"],
            valid_for="4h",
        )

        # Clear only password and valid_for
        partial = self.manager.clear_user_fields(
            "carol", clear_password=True, clear_valid_for=True
        )
        self.assertIsNone(partial.password)
        self.assertIsNone(partial.valid_for)
        self.assertEqual(partial.publickey, self.pubkey_1)
        self.assertEqual(partial.principals, ["carol"])
        self.assertEqual(partial.extensions, ["permit-port-forwarding"])

        # Clear remaining fields
        cleared = self.manager.clear_user_fields(
            "carol",
            clear_publickey=True,
            clear_principals=True,
            clear_extensions=True,
        )
        self.assertIsNone(cleared.publickey)
        self.assertIsNone(cleared.principals)
        self.assertIsNone(cleared.extensions)

        with self.assertRaises(UserNotFoundError):
            self.manager.clear_user_fields("nobody", clear_password=True)

    def test_delete_user(self):
        self.manager.create_user("dave", valid_for="2h")
        self.manager.delete_user("dave")
        with self.assertRaises(UserNotFoundError):
            self.manager.get_user("dave")
        with self.assertRaises(UserNotFoundError):
            self.manager.delete_user("dave")

    def test_list_users_and_export_config(self):
        self.manager.update_defaults(
            principals=["default-user"],
            extensions=["permit-pty"],
            valid_for="1d",
        )
        alice = self.manager.create_user(
            "alice", password="pw1", principals=["alice"]
        )
        self.manager.create_user("bob", publickey=self.pubkey_1)

        # Default: include_defaults=False, redact_passwords=True
        raw_users = self.manager.list_users()
        self.assertEqual(set(raw_users.keys()), {"alice", "bob"})
        self.assertEqual(raw_users["alice"]["password"], REDACTED_PASSWORD)
        self.assertNotIn("extensions", raw_users["alice"])
        self.assertNotIn("password", raw_users["bob"])

        # include_defaults=True, redact_passwords=False
        full_users = self.manager.list_users(
            include_defaults=True, redact_passwords=False
        )
        self.assertEqual(full_users["alice"]["password"], alice.password)
        self.assertEqual(full_users["alice"]["extensions"], ["permit-pty"])
        self.assertEqual(full_users["bob"]["principals"], ["default-user"])
        self.assertEqual(full_users["bob"]["valid_for"], "1d")

        # export_config
        exported = self.manager.export_config(redact_passwords=True)
        self.assertEqual(exported["default"]["valid_for"], "1d")
        self.assertEqual(
            exported["users"]["alice"]["password"], REDACTED_PASSWORD
        )
        json.dumps(exported)

    def test_persistence_across_instances_and_external_edits(self):
        mgr1 = ConfigManager(self.config_path)
        mgr2 = ConfigManager(self.config_path)

        mgr1.create_user("alice", valid_for="2h")
        self.assertEqual(mgr2.get_user("alice").valid_for, "2h")

        # Simulate external edit on disk (e.g. manual edit or another process)
        raw = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        raw["users"]["external_user"] = {"valid_for": "6h"}
        self.config_path.write_text(yaml.safe_dump(raw), encoding="utf-8")

        # mgr1 picks up external_user and does not clobber it when creating bob
        mgr1.create_user("bob", valid_for="4h")
        users = mgr2.list_users()
        self.assertEqual(
            set(users.keys()), {"alice", "external_user", "bob"}
        )

    def test_thread_safety_concurrent_crud(self):
        num_workers = 12
        mgr = ConfigManager(self.config_path)

        def create_and_update(idx: int) -> str:
            username = f"user_{idx}"
            mgr.create_user(
                username,
                principals=[username],
                valid_for="1h",
            )
            mgr.update_user(username, valid_for="2h")
            fetched = mgr.get_user(username, include_defaults=False)
            self.assertEqual(fetched.valid_for, "2h")
            return username

        with ThreadPoolExecutor(max_workers=6) as pool:
            created_names = list(
                pool.map(create_and_update, range(num_workers))
            )

        users = mgr.list_users()
        self.assertEqual(set(users.keys()), set(created_names))
        for name in created_names:
            self.assertEqual(users[name]["valid_for"], "2h")

        # Concurrently delete half the users while listing
        to_delete = created_names[: num_workers // 2]
        remaining = set(created_names[num_workers // 2 :])

        def delete_one(name: str) -> None:
            mgr.delete_user(name)
            mgr.list_users()

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(delete_one, to_delete))

        self.assertEqual(set(mgr.list_users().keys()), remaining)


if __name__ == "__main__":
    unittest.main()
