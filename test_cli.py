import os
import tempfile
import unittest
import asyncssh
import yaml
from click.testing import CliRunner
from cli import cli
from config import AppConfig, UserConfig


class TestCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.valid_pubkey = (
            asyncssh.generate_private_key("ssh-ed25519")
            .export_public_key()
            .decode("utf-8")
            .strip()
        )
        cls.valid_pubkey_2 = (
            asyncssh.generate_private_key("ssh-ed25519")
            .export_public_key()
            .decode("utf-8")
            .strip()
        )

    def setUp(self):
        self.runner = CliRunner()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.config_file = os.path.join(self.temp_dir.name, "test_config.yaml")

    def tearDown(self):
        self.temp_dir.cleanup()

    def _load_yaml(self):
        with open(self.config_file, "r") as f:
            return yaml.safe_load(f)

    def test_create_user(self):
        """Test creating a new user with explicit duration, principals, and extensions."""
        result = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "testuser",
                "--password",
                "testpass",
                "--publickey",
                self.valid_pubkey,
                "--principals",
                "p1,p2",
                "--extensions",
                "e1,e2",
                "--valid-for",
                "1d",
            ],
        )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("User 'testuser' created successfully.", result.output)
        self.assertIn("deprecated", result.stderr.lower())

        raw = self._load_yaml()
        self.assertIn("testuser", raw["users"])
        user_raw = raw["users"]["testuser"]
        self.assertEqual(user_raw["principals"], ["p1", "p2"])
        self.assertEqual(user_raw["extensions"], ["e1", "e2"])
        self.assertEqual(user_raw["valid_for"], "1d")
        self.assertEqual(user_raw["publickey"], self.valid_pubkey)
        self.assertNotEqual(user_raw["password"], "testpass")

        app_cfg = AppConfig.load_config(self.config_file)
        user_cfg = app_cfg.get_user_config("testuser")
        self.assertIsNotNone(user_cfg)
        self.assertTrue(user_cfg.password_verify("testpass"))
        self.assertFalse(user_cfg.password_verify("wrongpass"))

    def test_create_user_whitespace_trimming_csv(self):
        """Test that comma-separated principals and extensions strip whitespace and drop empty tokens."""
        result = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "csvuser",
                "--principals",
                " p1 , , p2 , ",
                "--extensions",
                " permit-pty , , permit-port-forwarding ",
            ],
        )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        raw = self._load_yaml()
        self.assertEqual(raw["users"]["csvuser"]["principals"], ["p1", "p2"])
        self.assertEqual(
            raw["users"]["csvuser"]["extensions"],
            ["permit-pty", "permit-port-forwarding"],
        )

    def test_create_user_password_stdin_piped(self):
        """Test creating a user with password piped via --password-stdin."""
        result = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "stdinuser",
                "--password-stdin",
            ],
            input="piped-secret\n",
        )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("User 'stdinuser' created successfully.", result.output)

        app_cfg = AppConfig.load_config(self.config_file)
        user_cfg = app_cfg.get_user_config("stdinuser")
        self.assertTrue(user_cfg.password_verify("piped-secret"))
        self.assertFalse(user_cfg.password_verify("piped-secret\n"))

    def test_create_user_password_stdin_empty_rejected(self):
        """Test that empty password on --password-stdin exits non-zero."""
        result = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "emptyuser",
                "--password-stdin",
            ],
            input="\n",
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("cannot be empty", result.stderr.lower())

    def test_create_user_publickey_file(self):
        """Test creating a user with --publickey-file."""
        key_path = os.path.join(self.temp_dir.name, "id_ed25519.pub")
        with open(key_path, "w") as f:
            f.write(self.valid_pubkey + "\n")

        result = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "keyuser",
                "--publickey-file",
                key_path,
            ],
        )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        raw = self._load_yaml()
        self.assertEqual(raw["users"]["keyuser"]["publickey"], self.valid_pubkey)

    def test_create_user_invalid_publickey_rejected(self):
        """Test that invalid public keys are rejected with non-zero exit code."""
        result = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "badkeyuser",
                "--publickey",
                "not-a-valid-ssh-key",
            ],
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Invalid public key", result.stderr)
        self.assertFalse(os.path.exists(self.config_file))

    def test_create_user_missing_publickey_file_error(self):
        """Test that missing --publickey-file exits non-zero with stderr message."""
        missing_path = os.path.join(self.temp_dir.name, "does_not_exist.pub")
        result = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "nokeyfile",
                "--publickey-file",
                missing_path,
            ],
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Public key file not found", result.stderr)

    def test_update_user(self):
        """Test updating an existing user and verifying password hash with UserConfig.password_verify."""
        create_res = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "testuser",
                "--password-stdin",
                "--valid-for",
                "1d",
            ],
            input="oldpass\n",
        )
        self.assertEqual(create_res.exit_code, 0, msg=create_res.output)

        result = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "update",
                "testuser",
                "--password-stdin",
                "--publickey",
                self.valid_pubkey_2,
                "--principals",
                " admin , dev ",
                "--extensions",
                " permit-pty , ",
                "--valid-for",
                "8h",
            ],
            input="newpass\n",
        )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("User 'testuser' updated successfully.", result.output)

        raw = self._load_yaml()
        user_raw = raw["users"]["testuser"]
        self.assertEqual(user_raw["principals"], ["admin", "dev"])
        self.assertEqual(user_raw["extensions"], ["permit-pty"])
        self.assertEqual(user_raw["valid_for"], "8h")
        self.assertEqual(user_raw["publickey"], self.valid_pubkey_2)

        user_cfg = UserConfig(username="testuser", **user_raw)
        self.assertTrue(user_cfg.password_verify("newpass"))
        self.assertFalse(user_cfg.password_verify("oldpass"))

    def test_delete_user_with_yes(self):
        """Test deleting an entire user with --yes skips prompt."""
        self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "testuser",
                "--password-stdin",
            ],
            input="somepass\n",
        )

        result = self.runner.invoke(
            cli,
            ["--config-file", self.config_file, "delete", "testuser", "--yes"],
        )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("User 'testuser' deleted successfully.", result.output)

        raw = self._load_yaml()
        self.assertNotIn("testuser", raw["users"])

    def test_delete_user_confirmation_abort(self):
        """Test declining confirmation prompt does not delete the user."""
        self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "keepuser",
                "--password-stdin",
            ],
            input="somepass\n",
        )

        result = self.runner.invoke(
            cli,
            ["--config-file", self.config_file, "delete", "keepuser"],
            input="n\n",
        )
        self.assertNotEqual(result.exit_code, 0)
        raw = self._load_yaml()
        self.assertIn("keepuser", raw["users"])

    def test_delete_partial_fields(self):
        """Test partial delete flags clear fields without copying config.default.*."""
        # Write a config with non-empty defaults to ensure partial delete clears instead of copying defaults
        initial = {
            "default": {
                "principals": ["default-p"],
                "extensions": ["permit-pty"],
                "valid_for": "12h",
            },
            "users": {},
        }
        with open(self.config_file, "w") as f:
            yaml.dump(initial, f)

        create_res = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "partuser",
                "--password-stdin",
                "--publickey",
                self.valid_pubkey,
                "--principals",
                "custom-p",
                "--extensions",
                "permit-port-forwarding",
                "--valid-for",
                "7d",
            ],
            input="secret\n",
        )
        self.assertEqual(create_res.exit_code, 0, msg=create_res.output)

        del_res = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "delete",
                "partuser",
                "--password",
                "--publickey",
                "--principals",
                "--extensions",
                "--valid-for",
            ],
        )
        self.assertEqual(del_res.exit_code, 0, msg=del_res.output)

        raw = self._load_yaml()
        self.assertIn("partuser", raw["users"])
        user_raw = raw["users"]["partuser"]
        self.assertNotIn("password", user_raw)
        self.assertNotIn("publickey", user_raw)
        self.assertNotIn("principals", user_raw)
        self.assertNotIn("extensions", user_raw)
        self.assertNotIn("valid_for", user_raw)

    def test_show_commands_and_password_redaction(self):
        """Test show all, show defaults, and show user with password hash redaction."""
        initial = {
            "default": {
                "extensions": ["permit-pty"],
                "principals": ["default-user"],
                "valid_for": "1d",
            },
            "users": {},
        }
        with open(self.config_file, "w") as f:
            yaml.dump(initial, f)

        create_res = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "alice",
                "--password-stdin",
                "--publickey",
                self.valid_pubkey,
                "--principals",
                "alice",
                "--valid-for",
                "8h",
            ],
            input="supersecret\n",
        )
        self.assertEqual(create_res.exit_code, 0, msg=create_res.output)
        raw_hash = self._load_yaml()["users"]["alice"]["password"]

        # show all
        res_all = self.runner.invoke(
            cli, ["--config-file", self.config_file, "show", "all"]
        )
        self.assertEqual(res_all.exit_code, 0, msg=res_all.output)
        self.assertNotIn(raw_hash, res_all.output)
        self.assertIn("<redacted>", res_all.output)

        # show defaults
        res_def = self.runner.invoke(
            cli, ["--config-file", self.config_file, "show", "defaults"]
        )
        self.assertEqual(res_def.exit_code, 0, msg=res_def.output)
        parsed_def = yaml.safe_load(res_def.stdout)
        self.assertEqual(parsed_def["default"]["valid_for"], "1d")
        self.assertEqual(parsed_def["default"]["extensions"], ["permit-pty"])

        # show user
        res_user = self.runner.invoke(
            cli, ["--config-file", self.config_file, "show", "user", "alice"]
        )
        self.assertEqual(res_user.exit_code, 0, msg=res_user.output)
        self.assertNotIn(raw_hash, res_user.output)
        parsed_user = yaml.safe_load(res_user.stdout)
        self.assertEqual(parsed_user["alice"]["password"], "<redacted>")
        self.assertEqual(parsed_user["alice"]["valid_for"], "8h")

        # show missing user -> non-zero
        res_missing = self.runner.invoke(
            cli, ["--config-file", self.config_file, "show", "user", "ghost"]
        )
        self.assertNotEqual(res_missing.exit_code, 0)
        self.assertIn("not found", res_missing.stderr)

    def test_error_exit_codes(self):
        """Test non-zero exit codes and stderr messages on error paths."""
        # Duplicate user
        self.runner.invoke(
            cli, ["--config-file", self.config_file, "create", "dupuser"]
        )
        dup_res = self.runner.invoke(
            cli, ["--config-file", self.config_file, "create", "dupuser"]
        )
        self.assertNotEqual(dup_res.exit_code, 0)
        self.assertIn("already exists", dup_res.stderr)

        # Missing user on update & delete
        upd_res = self.runner.invoke(
            cli,
            ["--config-file", self.config_file, "update", "nobody", "--valid-for", "8h"],
        )
        self.assertNotEqual(upd_res.exit_code, 0)
        self.assertIn("not found", upd_res.stderr)

        del_res = self.runner.invoke(
            cli,
            ["--config-file", self.config_file, "delete", "nobody", "--yes"],
        )
        self.assertNotEqual(del_res.exit_code, 0)
        self.assertIn("not found", del_res.stderr)

        # Mutually exclusive flags
        pw_excl = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "u1",
                "--password",
                "abc",
                "--password-stdin",
            ],
        )
        self.assertNotEqual(pw_excl.exit_code, 0)
        self.assertIn("mutually exclusive", pw_excl.stderr)

        key_excl = self.runner.invoke(
            cli,
            [
                "--config-file",
                self.config_file,
                "create",
                "u2",
                "--publickey",
                self.valid_pubkey,
                "--publickey-file",
                "somefile.pub",
            ],
        )
        self.assertNotEqual(key_excl.exit_code, 0)
        self.assertIn("mutually exclusive", key_excl.stderr)

        # Invalid YAML config file
        bad_yaml = os.path.join(self.temp_dir.name, "bad.yaml")
        with open(bad_yaml, "w") as f:
            f.write(":::invalid: [yaml\n")
        bad_res = self.runner.invoke(
            cli, ["--config-file", bad_yaml, "show", "all"]
        )
        self.assertNotEqual(bad_res.exit_code, 0)
        self.assertIn("Failed to load configuration", bad_res.stderr)

    def test_valid_for_help_text(self):
        """Test --valid-for help text documents duration syntax rather than days."""
        for cmd in ("create", "update"):
            res = self.runner.invoke(cli, [cmd, "--help"])
            self.assertEqual(res.exit_code, 0)
            self.assertIn("8h, 1d, 7d", res.output)
            self.assertNotIn("in days", res.output)


if __name__ == "__main__":
    unittest.main()
