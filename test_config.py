import base64
import hashlib
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import asyncssh
from pydantic import ValidationError
import yaml

from config import (
    AppConfig,
    DefaultConfig,
    LEGACY_SCRYPT_N,
    LEGACY_SCRYPT_P,
    LEGACY_SCRYPT_R,
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    UserConfig,
)
from settings import DEFAULT_CONFIG, Settings, __VERSION__, get_settings


class TestSettings(unittest.TestCase):
    def test_version_is_semver(self):
        self.assertEqual(__VERSION__, "0.1.0")
        settings = Settings()
        self.assertEqual(settings.server_version, "SSHCert-v0.1.0")

    def test_instantiation_without_files_on_disk(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "nested" / "config.yaml"
            ca_path = Path(tmpdir) / "keys" / "ca"
            host_path = Path(tmpdir) / "keys" / "hostfile"

            settings = Settings(
                config_file=cfg_path,
                ca_private_key_file=ca_path,
                host_private_key_file=host_path,
            )

            # Instantiating Settings must NOT create config_file on disk
            self.assertFalse(cfg_path.exists())
            self.assertEqual(settings.config_directory, cfg_path.parent)
            self.assertEqual(settings.listen_port, 2222)
            self.assertEqual(settings.log_level, "INFO")
            self.assertTrue(settings.allow_password_auth)
            self.assertIsNone(settings.ca_private_key_passphrase)
            self.assertEqual(settings.max_cert_valid_for, "24h")

    def test_get_settings_helper(self):
        settings = get_settings()
        self.assertIsInstance(settings, Settings)

    def test_listen_port_validation(self):
        self.assertEqual(Settings(listen_port=1).listen_port, 1)
        self.assertEqual(Settings(listen_port=65535).listen_port, 65535)

        for bad_port in (0, -1, 65536, 99999):
            with self.assertRaises(ValidationError):
                Settings(listen_port=bad_port)

    def test_log_level_validation(self):
        self.assertEqual(Settings(log_level="debug").log_level, "DEBUG")
        self.assertEqual(Settings(log_level=" warning ").log_level, "WARNING")
        with self.assertRaises(ValidationError):
            Settings(log_level="VERBOSE")

    def test_max_cert_valid_for_validation(self):
        self.assertEqual(Settings(max_cert_valid_for="12h").max_cert_valid_for, "12h")
        for bad_dur in ("", "0", "0s", "-1h", "notaduration"):
            with self.assertRaises(ValidationError):
                Settings(max_cert_valid_for=bad_dur)

    def test_ensure_config_file_creates_with_0600_and_preserves_existing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "sub" / "dir" / "config.yaml"
            settings = Settings(config_file=cfg_path)

            created = settings.ensure_config_file()
            self.assertEqual(created, cfg_path)
            self.assertTrue(cfg_path.exists())
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), DEFAULT_CONFIG)
            self.assertEqual(stat.S_IMODE(cfg_path.stat().st_mode), 0o600)

            # Should not overwrite existing content
            cfg_path.write_text("default:\n  valid_for: 2h\n", encoding="utf-8")
            settings.ensure_config_file()
            self.assertEqual(
                cfg_path.read_text(encoding="utf-8"), "default:\n  valid_for: 2h\n"
            )

    def test_validate_server_keys(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ca_path = Path(tmpdir) / "ca"
            host_path = Path(tmpdir) / "host"
            settings = Settings(
                ca_private_key_file=ca_path, host_private_key_file=host_path
            )

            # Missing both
            with self.assertRaises(FileNotFoundError):
                settings.validate_server_keys()

            # Only CA exists
            ca_path.write_text("ca-key", encoding="utf-8")
            os.chmod(ca_path, 0o600)
            with self.assertRaises(FileNotFoundError):
                settings.validate_server_keys()

            # Both exist with 0600
            host_path.write_text("host-key", encoding="utf-8")
            os.chmod(host_path, 0o600)
            with self.assertNoLogs("settings", level="WARNING"):
                settings.validate_server_keys()

            # Overly permissive mode warns by default and raises in strict mode
            os.chmod(ca_path, 0o644)
            with self.assertLogs("settings", level="WARNING") as cm:
                settings.validate_server_keys()
            self.assertTrue(any("overly permissive" in msg for msg in cm.output))

            with self.assertRaises(PermissionError):
                settings.validate_server_keys(strict_permissions=True)


class TestPasswordHashing(unittest.TestCase):
    def test_new_versioned_scrypt_format(self):
        user = UserConfig(username="alice")
        hashed1 = user.password_hash("s3cr3t-pass!")
        hashed2 = user.password_hash("s3cr3t-pass!")

        self.assertTrue(
            hashed1.startswith(f"$scrypt$n={SCRYPT_N},r={SCRYPT_R},p={SCRYPT_P}$")
        )
        self.assertNotEqual(hashed1, hashed2)

        user.password = hashed1
        self.assertTrue(user.password_verify("s3cr3t-pass!"))
        self.assertFalse(user.password_verify("wrong-pass"))
        self.assertFalse(user.password_verify(""))

    def test_legacy_scrypt_verification(self):
        salt = os.urandom(16)
        digest = hashlib.scrypt(
            b"legacy-secret",
            salt=salt,
            n=LEGACY_SCRYPT_N,
            r=LEGACY_SCRYPT_R,
            p=LEGACY_SCRYPT_P,
            dklen=64,
        )
        legacy_hash = base64.b64encode(salt + digest).decode("ascii")

        user = UserConfig(username="bob", password=legacy_hash)
        self.assertTrue(user.password_verify("legacy-secret"))
        self.assertFalse(user.password_verify("wrong-secret"))

    def test_password_verify_malformed_and_edge_cases(self):
        cases = [
            None,
            "",
            "not-valid-base64!!!",
            base64.b64encode(b"too-short").decode("ascii"),
            "$scrypt$badformat",
            "$scrypt$n=1024,r=8$salt$digest",
            "$scrypt$n=12345,r=8,p=1$c2FsdA==$ZGlnZXN0",  # non-power-of-2 n
            "$scrypt$n=1073741824,r=8,p=1$c2FsdA==$ZGlnZXN0",  # excessive memory
            "$scrypt$n=16384,r=8,p=1$!!!$ZGlnZXN0",  # invalid base64 salt
            "$scrypt$n=16384,r=8,p=1$c2FsdA==$!!!",  # invalid base64 digest
            "$scrypt$n=16384,r=8,p=1$$",  # empty salt/digest
        ]
        for bad_pw in cases:
            user = UserConfig(username="charlie", password=bad_pw)
            self.assertFalse(
                user.password_verify("anything"),
                f"Expected False for stored password {bad_pw!r}",
            )


class TestUserFullConfigInheritance(unittest.TestCase):
    def test_inherits_defaults_when_none(self):
        app = AppConfig(
            default=DefaultConfig(
                extensions=["permit-pty", "permit-agent-forwarding"],
                principals=["default-user"],
                valid_for="8h",
            ),
            users={
                "alice": UserConfig(username="alice"),
            },
        )
        full = app.get_user_full_config("alice")
        self.assertIsNotNone(full)
        self.assertEqual(full.extensions, ["permit-pty", "permit-agent-forwarding"])
        self.assertEqual(full.principals, ["default-user"])
        self.assertEqual(full.valid_for, "8h")

    def test_explicit_empty_extensions_overrides_default(self):
        app = AppConfig(
            default=DefaultConfig(
                extensions=["permit-pty", "permit-agent-forwarding"],
                principals=["default-user"],
                valid_for="8h",
            ),
            users={
                "restricted": UserConfig(
                    username="restricted",
                    extensions=[],
                    principals=[],
                    valid_for="30m",
                ),
            },
        )
        full = app.get_user_full_config("restricted")
        self.assertIsNotNone(full)
        self.assertEqual(full.extensions, [])
        self.assertEqual(full.principals, [])
        self.assertEqual(full.valid_for, "30m")

    def test_unknown_user_returns_none(self):
        app = AppConfig()
        self.assertIsNone(app.get_user_full_config("nonexistent"))


class TestYamlLoadingEdgeCases(unittest.TestCase):
    def _write_and_load(self, content: str, **kwargs) -> AppConfig:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".yaml", encoding="utf-8", delete=False
        ) as f:
            f.write(content)
            path = f.name
        try:
            return AppConfig.from_yaml(path, **kwargs)
        finally:
            os.remove(path)

    def test_empty_yaml_file(self):
        cfg = self._write_and_load("")
        self.assertEqual(cfg.default.valid_for, "1d")
        self.assertEqual(cfg.users, {})

    def test_null_default_and_users_and_user_entry(self):
        cfg = self._write_and_load("default:\nusers:\n  alice:\n")
        self.assertEqual(cfg.default.valid_for, "1d")
        self.assertIn("alice", cfg.users)
        self.assertIsNone(cfg.users["alice"].valid_for)
        self.assertIsNone(cfg.users["alice"].extensions)
        self.assertIsNone(cfg.users["alice"].principals)

        cfg_null_users = self._write_and_load("default:\nusers:\n")
        self.assertEqual(cfg_null_users.users, {})

    def test_non_mapping_top_level_raises(self):
        with self.assertRaises(ValueError):
            self._write_and_load("- item1\n- item2\n")
        with self.assertRaises(ValueError):
            self._write_and_load("just a string\n")

    def test_non_mapping_sections_raise(self):
        with self.assertRaises(ValueError):
            self._write_and_load("default:\n  - a\n  - b\n")
        with self.assertRaises(ValueError):
            self._write_and_load("users:\n  - alice\n")
        with self.assertRaises(ValueError):
            self._write_and_load("users:\n  alice: invalid\n")

    def test_from_yaml_custom_max_valid_for(self):
        yaml_text = "default:\n  valid_for: 12h\nusers:\n  alice:\n    valid_for: 24h\n"
        cfg = self._write_and_load(yaml_text, max_valid_for="24h")
        self.assertEqual(cfg.users["alice"].valid_for, "24h")

        with self.assertRaises(ValidationError):
            self._write_and_load(yaml_text, max_valid_for="12h")


class TestFieldValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ed25519_pub = (
            asyncssh.generate_private_key("ssh-ed25519")
            .export_public_key()
            .decode("ascii")
            .strip()
        )
        cls.ecdsa_pub = (
            asyncssh.generate_private_key("ecdsa-sha2-nistp256")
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

    def test_valid_for_accepts_valid_durations(self):
        for duration in ("30", "30m", "8h", "1d", "30d", " 2h "):
            user = UserConfig(username="u", valid_for=duration)
            self.assertEqual(user.valid_for, duration.strip())

    def test_valid_for_rejects_invalid_and_excessive_durations(self):
        for bad in ("", "   ", "0", "0s", "-1d", "abc", "1y", "31d"):
            with self.assertRaises(ValidationError, msg=f"Should reject {bad!r}"):
                UserConfig(username="u", valid_for=bad)
            with self.assertRaises(ValidationError, msg=f"Should reject {bad!r}"):
                DefaultConfig(valid_for=bad)

    def test_principals_sanitization_and_rejection(self):
        user = UserConfig(username="u", principals=[" alice ", "admin\t"])
        self.assertEqual(user.principals, ["alice", "admin"])

        for bad_list in ([""], ["   "], ["alice", ""]):
            with self.assertRaises(ValidationError):
                UserConfig(username="u", principals=bad_list)
            with self.assertRaises(ValidationError):
                DefaultConfig(principals=bad_list)

    def test_publickey_accepts_strong_keys(self):
        for key in (self.ed25519_pub, self.ecdsa_pub, self.rsa2048_pub):
            user = UserConfig(username="u", publickey=f"  {key}  ")
            self.assertEqual(user.publickey, key)

    def test_publickey_rejects_invalid_and_weak_keys(self):
        for bad_key in (
            "",
            "   ",
            "not-a-key",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5...",
            self.dsa_pub,
            self.rsa1024_pub,
        ):
            with self.assertRaises(ValidationError, msg=f"Should reject {bad_key!r}"):
                UserConfig(username="u", publickey=bad_key)


class TestSaveToYaml(unittest.TestCase):
    def test_save_to_yaml_permissions_and_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "subdir" / "config.yaml"
            user = UserConfig(
                username="alice",
                principals=["alice"],
                extensions=[],
                valid_for="8h",
            )
            user.password = user.password_hash("top-secret")
            app = AppConfig(
                default=DefaultConfig(extensions=["permit-pty"], valid_for="1d"),
                users={"alice": user},
            )

            app.save_to_yaml(target)

            self.assertTrue(target.exists())
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

            # No leftover temp files
            files = list(target.parent.iterdir())
            self.assertEqual(files, [target])

            # Round-trip reload preserves explicit empty extensions and password verification
            loaded = AppConfig.from_yaml(target)
            self.assertEqual(loaded.users["alice"].extensions, [])
            self.assertTrue(loaded.users["alice"].password_verify("top-secret"))

    def test_save_to_yaml_atomic_failure_preserves_original(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "config.yaml"
            target.write_text("default:\n  valid_for: 4h\n", encoding="utf-8")

            app = AppConfig(default=DefaultConfig(valid_for="2h"))
            with patch("config.yaml.safe_dump", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    app.save_to_yaml(target)

            # Original file untouched and no temp files left behind
            self.assertEqual(
                target.read_text(encoding="utf-8"), "default:\n  valid_for: 4h\n"
            )
            self.assertEqual(list(Path(tmpdir).iterdir()), [target])


if __name__ == "__main__":
    unittest.main()
