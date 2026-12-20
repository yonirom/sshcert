import asyncio
import logging
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import asyncssh
from watchfiles import Change

import config as config_module
import main as server_main


class TestSignCertificate(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.ca_key = asyncssh.generate_private_key("ssh-ed25519")
        self.ca_key_path = Path(self.tempdir.name) / "ca_key"
        self.ca_key.write_private_key(self.ca_key_path)
        os.chmod(self.ca_key_path, 0o600)
        server_main.clear_ca_key_cache()

    def tearDown(self) -> None:
        server_main.clear_ca_key_cache()
        self.tempdir.cleanup()

    def test_extensions_default_least_privilege(self) -> None:
        user = config_module.UserConfig(
            username="alice",
            extensions=[],
            principals=[],
            valid_for="1h",
        )
        key, cert = server_main.sign_certificate(user, ca_key=self.ca_key)
        self.assertEqual(cert.options, {})
        self.assertEqual(cert.principals, ["alice"])
        self.assertEqual(key.get_comment(), server_main.SETTINGS.installation_id)

    def test_extensions_selectively_enabled(self) -> None:
        user = config_module.UserConfig(
            username="bob",
            extensions=["permit-pty", "permit-port-forwarding"],
            principals=["bob", "ops"],
            valid_for="2h",
        )
        _, cert = server_main.sign_certificate(user, ca_key=self.ca_key)
        self.assertEqual(
            cert.options,
            {
                "permit-pty": True,
                "permit-port-forwarding": True,
            },
        )
        self.assertEqual(cert.principals, ["bob", "ops"])

    def test_extensions_all_five_enabled(self) -> None:
        all_exts = [
            "permit-X11-forwarding",
            "permit-agent-forwarding",
            "permit-port-forwarding",
            "permit-pty",
            "permit-user-rc",
        ]
        user = config_module.UserConfig(
            username="carol",
            extensions=all_exts,
            valid_for="30m",
        )
        _, cert = server_main.sign_certificate(user, ca_key=self.ca_key)
        self.assertEqual(sorted(cert.options.keys()), sorted(all_exts))

    def test_serial_key_id_and_utc_timestamps(self) -> None:
        user = config_module.UserConfig(username="dave", valid_for="1h")
        before = time.time()
        _, cert1 = server_main.sign_certificate(user, ca_key=self.ca_key)
        _, cert2 = server_main.sign_certificate(user, ca_key=self.ca_key)
        after = time.time()

        self.assertNotEqual(cert1._serial, 0)
        self.assertNotEqual(cert2._serial, 0)
        self.assertNotEqual(cert1._serial, cert2._serial)

        key_id = (
            cert1._key_id.decode("utf-8")
            if isinstance(cert1._key_id, bytes)
            else cert1._key_id
        )
        expected_key_id = (
            f"{server_main.SETTINGS.installation_id}:dave:{cert1._serial}"
        )
        self.assertEqual(key_id, expected_key_id)

        # valid_after should be ~30 seconds before now (UTC clock skew tolerance)
        self.assertGreaterEqual(cert1._valid_after, int(before) - 32)
        self.assertLessEqual(cert1._valid_after, int(after) - 28)

        # valid_before should be ~3600 seconds after now
        self.assertGreaterEqual(cert1._valid_before, int(before) + 3598)
        self.assertLessEqual(cert1._valid_before, int(after) + 3602)

    def test_invalid_valid_for_rejected(self) -> None:
        for bad_val in (None, "", "   ", "0", "-1h", "notaduration"):
            with self.subTest(valid_for=bad_val):
                with self.assertRaises(ValueError):
                    server_main.parse_valid_for_seconds(bad_val)

        user = config_module.UserConfig.model_construct(
            username="eve", valid_for="invalid"
        )
        with self.assertRaises(ValueError):
            server_main.sign_certificate(user, ca_key=self.ca_key)

    def test_ca_key_caching_and_passphrase(self) -> None:
        encrypted_path = Path(self.tempdir.name) / "ca_encrypted"
        self.ca_key.write_private_key(
            encrypted_path, format_name="pkcs8-pem", passphrase="secret-passphrase"
        )
        os.chmod(encrypted_path, 0o600)

        with mock.patch.dict(
            os.environ, {"CA_PRIVATE_KEY_PASSPHRASE": "secret-passphrase"}
        ):
            key1 = server_main.get_ca_private_key(encrypted_path)
            key2 = server_main.get_ca_private_key(encrypted_path)
            self.assertIs(key1, key2)


class TestServerHelpers(unittest.TestCase):
    def test_config_filter_matches_resolved_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            custom_cfg = Path(tmp) / "custom_settings.yml"
            other_cfg = Path(tmp) / "config.yaml"
            custom_cfg.write_text("default: {}\n")
            other_cfg.write_text("default: {}\n")

            flt = server_main.ConfigFilter(custom_cfg)
            self.assertTrue(flt(Change.modified, str(custom_cfg)))
            self.assertTrue(flt(Change.added, str(custom_cfg)))
            self.assertFalse(flt(Change.deleted, str(custom_cfg)))
            self.assertFalse(flt(Change.modified, str(other_cfg)))

    def test_key_file_permissions_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "key"
            key_file.write_text("dummy")

            os.chmod(key_file, 0o644)
            with self.assertLogs(server_main.logger, level="WARNING") as cm:
                server_main.check_key_file_permissions(key_file, "Test key")
            self.assertTrue(any("overly permissive" in msg for msg in cm.output))

            os.chmod(key_file, 0o600)
            with self.assertNoLogs(server_main.logger, level="WARNING"):
                server_main.check_key_file_permissions(key_file, "Test key")

    def test_rate_limiter_sliding_window_and_backoff(self) -> None:
        limiter = server_main.AuthRateLimiter(
            max_failures=3,
            window_seconds=60.0,
            base_lockout_seconds=10.0,
            max_lockout_seconds=40.0,
        )
        t = 1000.0
        self.assertFalse(limiter.is_blocked("1.2.3.4", now=t))
        self.assertEqual(limiter.record_failure("1.2.3.4", now=t), 0.0)
        self.assertEqual(limiter.record_failure("1.2.3.4", now=t + 1), 0.0)
        self.assertFalse(limiter.is_blocked("1.2.3.4", now=t + 1))

        # 3rd failure triggers 10s lockout
        self.assertEqual(limiter.record_failure("1.2.3.4", now=t + 2), 10.0)
        self.assertTrue(limiter.is_blocked("1.2.3.4", now=t + 5))
        self.assertFalse(limiter.is_blocked("1.2.3.4", now=t + 13))

        # 4th failure triggers exponential backoff (20s)
        self.assertEqual(limiter.record_failure("1.2.3.4", now=t + 14), 20.0)
        self.assertTrue(limiter.is_blocked("1.2.3.4", now=t + 30))

        # Success clears state
        limiter.record_success("1.2.3.4")
        self.assertFalse(limiter.is_blocked("1.2.3.4", now=t + 30))

    def test_connection_limiter(self) -> None:
        limiter = server_main.ConnectionLimiter(max_connections=2)
        self.assertTrue(limiter.acquire())
        self.assertTrue(limiter.acquire())
        self.assertFalse(limiter.acquire())
        self.assertEqual(limiter.active, 2)
        limiter.release()
        self.assertEqual(limiter.active, 1)
        self.assertTrue(limiter.acquire())

    def test_get_peer_ip_handles_none(self) -> None:
        conn = mock.Mock()
        conn.get_extra_info.return_value = None
        self.assertEqual(server_main._get_peer_ip(conn), "unknown")

        conn.get_extra_info.return_value = ("127.0.0.1", 55555)
        self.assertEqual(server_main._get_peer_ip(conn), "127.0.0.1")


class TestSSHServerEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tempdir.name)

        self.ca_key = asyncssh.generate_private_key("ssh-ed25519")
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")
        self.client_key = asyncssh.generate_private_key("ssh-ed25519")

        self.ca_key_path = self.tmp_path / "ca"
        self.host_key_path = self.tmp_path / "host"
        self.ca_key.write_private_key(self.ca_key_path)
        self.host_key.write_private_key(self.host_key_path)
        os.chmod(self.ca_key_path, 0o600)
        os.chmod(self.host_key_path, 0o600)

        # Build test AppConfig with password user & pubkey user inheriting defaults
        pw_user = config_module.UserConfig(username="alice")
        pw_user.password = pw_user.password_hash("correct-password")

        pk_user = config_module.UserConfig(
            username="bob",
            publickey=self.client_key.export_public_key().decode("utf-8").strip(),
        )

        self.app_config = config_module.AppConfig(
            default=config_module.DefaultConfig(
                extensions=["permit-pty"],
                principals=[],
                valid_for="1h",
            ),
            users={
                "alice": pw_user,
                "bob": pk_user,
            },
        )
        self.config_path = self.tmp_path / "config.yaml"
        self.app_config.save_to_yaml(self.config_path)

        self.rate_limiter = server_main.AuthRateLimiter(
            max_failures=3,
            window_seconds=60.0,
            base_lockout_seconds=30.0,
            max_lockout_seconds=60.0,
        )
        self.connection_limiter = server_main.ConnectionLimiter(max_connections=10)

        options = asyncssh.SSHServerConnectionOptions(
            server_factory=lambda: server_main.SSHCertSignerServer(
                app_config=self.app_config,
                rate_limiter=self.rate_limiter,
                connection_limiter=self.connection_limiter,
                ca_key=self.ca_key,
            ),
            server_host_keys=[self.host_key],
            agent_forwarding=True,
            connect_timeout="5s",
            login_timeout="10s",
        )
        self.server = await asyncssh.listen("127.0.0.1", 0, options=options)
        self.port = self.server.get_port()

        # Start ephemeral ssh-agent if available
        self.agent_proc = None
        self.agent_sock = str(self.tmp_path / "agent.sock")
        if shutil.which("ssh-agent"):
            self.agent_proc = subprocess.Popen(
                ["ssh-agent", "-D", "-a", self.agent_sock],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            for _ in range(50):
                if os.path.exists(self.agent_sock):
                    break
                await asyncio.sleep(0.05)

    async def asyncTearDown(self) -> None:
        self.server.close()
        await self.server.wait_closed()
        if self.agent_proc is not None:
            self.agent_proc.terminate()
            try:
                self.agent_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.agent_proc.kill()
        self.tempdir.cleanup()

    async def test_password_auth_with_agent_forwarding_signs_and_injects_cert(
        self,
    ) -> None:
        if self.agent_proc is None:
            self.skipTest("ssh-agent not available")

        async with asyncssh.connect(
            "127.0.0.1",
            port=self.port,
            username="alice",
            password="correct-password",
            known_hosts=None,
            agent_path=self.agent_sock,
            agent_forwarding=True,
            client_keys=None,
        ) as conn:
            result = await conn.run("", check=False)
            self.assertIn(server_main.SETTINGS.post_auth_banner.strip(), result.stdout)

        # Verify the signed certificate was added to the forwarded ssh-agent
        agent = await asyncssh.connect_agent(self.agent_sock)
        try:
            keys = await agent.get_keys()
            self.assertGreaterEqual(len(keys), 1)
            for key in keys:
                self.assertEqual(
                    key.get_comment(), server_main.SETTINGS.installation_id
                )
            algorithms = [key.get_algorithm() for key in keys]
            self.assertTrue(
                any("-cert-" in alg for alg in algorithms),
                f"Expected a certificate key in agent, got: {algorithms}",
            )
        finally:
            agent.close()

    async def test_pubkey_auth_with_agent_forwarding_succeeds(self) -> None:
        if self.agent_proc is None:
            self.skipTest("ssh-agent not available")

        async with asyncssh.connect(
            "127.0.0.1",
            port=self.port,
            username="bob",
            client_keys=[self.client_key],
            known_hosts=None,
            agent_path=self.agent_sock,
            agent_forwarding=True,
        ) as conn:
            result = await conn.run("", check=False)
            self.assertIn(server_main.SETTINGS.post_auth_banner.strip(), result.stdout)

    async def test_missing_agent_forwarding_handled_gracefully(self) -> None:
        async with asyncssh.connect(
            "127.0.0.1",
            port=self.port,
            username="alice",
            password="correct-password",
            known_hosts=None,
            agent_path=None,
            agent_forwarding=False,
            client_keys=None,
        ) as conn:
            result = await conn.run("", check=False)
            self.assertIn("ssh -A", result.stdout)

    async def test_unknown_user_rejected(self) -> None:
        with self.assertRaises(asyncssh.PermissionDenied):
            async with asyncssh.connect(
                "127.0.0.1",
                port=self.port,
                username="nonexistent",
                password="any-password",
                known_hosts=None,
                client_keys=None,
                agent_path=None,
            ):
                pass

    async def test_disable_password_auth_via_env(self) -> None:
        with mock.patch.dict(os.environ, {"ALLOW_PASSWORD_AUTH": "false"}):
            with self.assertRaises(asyncssh.PermissionDenied):
                async with asyncssh.connect(
                    "127.0.0.1",
                    port=self.port,
                    username="alice",
                    password="correct-password",
                    known_hosts=None,
                    client_keys=None,
                    agent_path=None,
                ):
                    pass

    async def test_rate_limiting_blocks_after_repeated_failures(self) -> None:
        for _ in range(3):
            with self.assertRaises(asyncssh.PermissionDenied):
                async with asyncssh.connect(
                    "127.0.0.1",
                    port=self.port,
                    username="alice",
                    password="wrong-password",
                    known_hosts=None,
                    client_keys=None,
                    agent_path=None,
                ):
                    pass

        self.assertTrue(self.rate_limiter.is_blocked("127.0.0.1"))
        # Next connection is immediately closed / rejected even with valid password
        with self.assertRaises((asyncssh.ConnectionLost, asyncssh.DisconnectError, asyncssh.PermissionDenied, OSError)):
            async with asyncssh.connect(
                "127.0.0.1",
                port=self.port,
                username="alice",
                password="correct-password",
                known_hosts=None,
                client_keys=None,
                agent_path=None,
            ):
                pass

    async def test_hot_reload_recovers_on_invalid_yaml(self) -> None:
        with mock.patch.object(server_main.SETTINGS, "config_file", self.config_path):
            entry = server_main.EntryPoint()
            self.assertIn("alice", entry.app_config.users)

            # Write malformed YAML and reload; previous config must be retained
            self.config_path.write_text(":::invalid: [yaml\n")
            with self.assertLogs(server_main.logger, level="ERROR"):
                await entry.reload_config()
            self.assertIn("alice", entry.app_config.users)

            # Write valid updated YAML and reload; new config must take effect
            updated = config_module.AppConfig(
                default=config_module.DefaultConfig(valid_for="2h"),
                users={"charlie": config_module.UserConfig(username="charlie")},
            )
            updated.save_to_yaml(self.config_path)
            await entry.reload_config()
            self.assertIn("charlie", entry.app_config.users)
            self.assertNotIn("alice", entry.app_config.users)


if __name__ == "__main__":
    unittest.main()
