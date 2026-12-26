import base64
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import asyncssh

from manager import ConfigManager
from web import OPENSSH_EXTENSIONS, create_app, main


def _basic_auth_header(username: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {token}"}


API_CSRF = {"X-Requested-With": "sshcert-ui"}


class TestWebApp(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.config_path = Path(self.temp_dir.name) / "config.yaml"
        self.manager = ConfigManager(self.config_path)
        self.app = create_app(self.config_path)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

        self.ed25519_key = (
            asyncssh.generate_private_key("ssh-ed25519")
            .export_public_key()
            .decode("utf-8")
            .strip()
        )
        self.ed25519_key_2 = (
            asyncssh.generate_private_key("ssh-ed25519")
            .export_public_key()
            .decode("utf-8")
            .strip()
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_index_serves_static_html(self) -> None:
        with self.client.get("/") as resp:
            self.assertEqual(resp.status_code, 200)
            self.assertIn("text/html", resp.content_type)
            body = resp.get_data(as_text=True)
            self.assertIn("sshcert configuration", body)
            self.assertIn("/static/app.js", body)

        with self.client.get("/static/app.js") as js_resp:
            self.assertEqual(js_resp.status_code, 200)

    def test_get_config_and_redacts_passwords(self) -> None:
        self.manager.update_defaults(
            principals=["ubuntu", "admin"],
            extensions=["permit-pty"],
            valid_for="12h",
        )
        created = self.manager.create_user(
            "alice",
            password="super-secret-password",
            publickey=self.ed25519_key,
            principals=["alice"],
        )
        self.assertIsNotNone(created.password)

        resp = self.client.get("/api/config")
        self.assertEqual(resp.status_code, 200)
        raw_text = resp.get_data(as_text=True)
        self.assertNotIn("super-secret-password", raw_text)
        self.assertNotIn("$scrypt$", raw_text)
        self.assertNotIn(created.password, raw_text)

        data = resp.get_json()
        self.assertEqual(data["default"]["principals"], ["ubuntu", "admin"])
        self.assertEqual(data["default"]["extensions"], ["permit-pty"])
        self.assertEqual(data["default"]["valid_for"], "12h")
        self.assertEqual(data["known_extensions"], list(OPENSSH_EXTENSIONS))

        alice = data["users"]["alice"]
        self.assertEqual(alice["raw"]["password"], "<redacted>")
        self.assertEqual(alice["effective"]["password"], "<redacted>")
        self.assertNotIn("extensions", alice["raw"])
        self.assertEqual(alice["effective"]["extensions"], ["permit-pty"])
        self.assertEqual(alice["effective"]["valid_for"], "12h")

    def test_defaults_get_put_and_validation_error(self) -> None:
        resp = self.client.get("/api/defaults")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("valid_for", resp.get_json())

        resp = self.client.put(
            "/api/defaults",
            json={
                "principals": ["ops", "deploy"],
                "extensions": ["permit-pty", "permit-agent-forwarding"],
                "valid_for": "8h",
            },
            headers=API_CSRF,
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["principals"], ["ops", "deploy"])
        self.assertEqual(
            data["extensions"], ["permit-pty", "permit-agent-forwarding"]
        )
        self.assertEqual(data["valid_for"], "8h")

        # Validation error -> 400 and leaves defaults unchanged
        resp = self.client.put(
            "/api/defaults",
            json={"valid_for": "999d"},
            headers=API_CSRF,
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("exceeds maximum allowed duration", resp.get_json()["error"])
        self.assertEqual(self.manager.get_defaults().valid_for, "8h")

        # Invalid/missing JSON -> 400
        resp = self.client.put(
            "/api/defaults",
            data="not-json",
            content_type="text/plain",
            headers=API_CSRF,
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("JSON object", resp.get_json()["error"])

    def test_users_create_list_get_and_errors(self) -> None:
        resp = self.client.post(
            "/api/users",
            json={
                "username": "bob",
                "password": "bob-password",
                "publickey": self.ed25519_key,
                "principals": ["bob", "wheel"],
                "extensions": list(OPENSSH_EXTENSIONS),
                "valid_for": "4h",
            },
            headers=API_CSRF,
        )
        self.assertEqual(resp.status_code, 201)
        created_json = resp.get_json()
        self.assertEqual(created_json["username"], "bob")
        self.assertEqual(created_json["raw"]["password"], "<redacted>")
        self.assertNotIn("bob-password", resp.get_data(as_text=True))

        user = self.manager.get_user("bob", include_defaults=False)
        self.assertTrue(user.password_verify("bob-password"))
        self.assertEqual(user.publickey, self.ed25519_key)
        self.assertEqual(user.principals, ["bob", "wheel"])
        self.assertEqual(user.extensions, list(OPENSSH_EXTENSIONS))
        self.assertEqual(user.valid_for, "4h")

        # GET /api/users
        list_resp = self.client.get("/api/users")
        self.assertEqual(list_resp.status_code, 200)
        self.assertIn("bob", list_resp.get_json())
        self.assertEqual(list_resp.get_json()["bob"]["raw"]["password"], "<redacted>")

        # GET /api/users/<username>
        get_resp = self.client.get("/api/users/bob")
        self.assertEqual(get_resp.status_code, 200)
        self.assertEqual(get_resp.get_json()["username"], "bob")
        self.assertEqual(get_resp.get_json()["raw"]["password"], "<redacted>")

        # GET unknown user -> 404
        missing_resp = self.client.get("/api/users/nobody")
        self.assertEqual(missing_resp.status_code, 404)
        self.assertIn("not found", missing_resp.get_json()["error"])

        # Duplicate user -> 409
        dup_resp = self.client.post(
            "/api/users",
            json={"username": "bob"},
            headers=API_CSRF,
        )
        self.assertEqual(dup_resp.status_code, 409)
        self.assertIn("already exists", dup_resp.get_json()["error"])

        # Invalid public key -> 400
        bad_key_resp = self.client.post(
            "/api/users",
            json={"username": "charlie", "publickey": "not-a-valid-key"},
            headers=API_CSRF,
        )
        self.assertEqual(bad_key_resp.status_code, 400)
        self.assertIn("Invalid public key", bad_key_resp.get_json()["error"])
        self.assertNotIn("charlie", self.manager.list_users())

    def test_patch_user_partial_explicit_empty_extensions_and_null_clear(self) -> None:
        self.manager.update_defaults(extensions=["permit-pty"])
        self.manager.create_user(
            "dana",
            password="initial-password",
            publickey=self.ed25519_key,
            principals=["dana"],
            extensions=["permit-pty"],
            valid_for="2h",
        )

        # Partial update: omit password (stays unchanged), set explicit extensions: []
        resp = self.client.patch(
            "/api/users/dana",
            json={
                "publickey": self.ed25519_key_2,
                "principals": ["dana", "admin"],
                "extensions": [],
                "valid_for": "6h",
            },
            headers=API_CSRF,
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["raw"]["extensions"], [])
        self.assertEqual(data["effective"]["extensions"], [])
        self.assertEqual(data["raw"]["password"], "<redacted>")

        user = self.manager.get_user("dana", include_defaults=False)
        self.assertTrue(user.password_verify("initial-password"))
        self.assertEqual(user.publickey, self.ed25519_key_2)
        self.assertEqual(user.principals, ["dana", "admin"])
        self.assertEqual(user.extensions, [])
        self.assertEqual(user.valid_for, "6h")

        # Update password explicitly
        resp = self.client.patch(
            "/api/users/dana",
            json={"password": "new-password"},
            headers=API_CSRF,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(
            self.manager.get_user("dana", include_defaults=False).password_verify(
                "new-password"
            )
        )

        # Clear every optional field with explicit null
        resp = self.client.patch(
            "/api/users/dana",
            json={
                "password": None,
                "publickey": None,
                "principals": None,
                "extensions": None,
                "valid_for": None,
            },
            headers=API_CSRF,
        )
        self.assertEqual(resp.status_code, 200)
        user = self.manager.get_user("dana", include_defaults=False)
        self.assertIsNone(user.password)
        self.assertIsNone(user.publickey)
        self.assertIsNone(user.principals)
        self.assertIsNone(user.extensions)
        self.assertIsNone(user.valid_for)

        # PATCH unknown user -> 404
        resp = self.client.patch(
            "/api/users/ghost",
            json={"valid_for": "1h"},
            headers=API_CSRF,
        )
        self.assertEqual(resp.status_code, 404)

    def test_delete_user_204_and_404(self) -> None:
        self.manager.create_user("eve")

        resp = self.client.delete("/api/users/eve", headers=API_CSRF)
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(resp.get_data(as_text=True), "")
        self.assertNotIn("eve", self.manager.list_users())

        # Deleting again -> 404
        resp = self.client.delete("/api/users/eve", headers=API_CSRF)
        self.assertEqual(resp.status_code, 404)
        self.assertIn("not found", resp.get_json()["error"])

    def test_csrf_header_required_on_mutating_api_requests(self) -> None:
        self.manager.create_user("frank")

        self.assertEqual(
            self.client.put("/api/defaults", json={"valid_for": "1d"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/api/users", json={"username": "mallory"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.patch("/api/users/frank", json={"valid_for": "2h"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.delete("/api/users/frank").status_code,
            403,
        )
        self.assertNotIn("mallory", self.manager.list_users())
        self.assertIn("frank", self.manager.list_users())

    def test_basic_auth_enforcement(self) -> None:
        env = {"SSHCERT_WEB_PASSWORD": "s3cr3t", "SSHCERT_WEB_USER": "ops"}
        with mock.patch.dict(os.environ, env, clear=False):
            # Missing credentials on / and /api/*
            resp = self.client.get("/")
            self.assertEqual(resp.status_code, 401)
            self.assertIn("Basic", resp.headers.get("WWW-Authenticate", ""))

            resp = self.client.get("/api/config")
            self.assertEqual(resp.status_code, 401)

            # Wrong credentials
            self.assertEqual(
                self.client.get("/", headers=_basic_auth_header("ops", "wrong")).status_code,
                401,
            )
            self.assertEqual(
                self.client.get(
                    "/api/config", headers=_basic_auth_header("admin", "s3cr3t")
                ).status_code,
                401,
            )

            # Correct credentials
            auth_headers = _basic_auth_header("ops", "s3cr3t")
            with self.client.get("/", headers=auth_headers) as ok_index:
                self.assertEqual(ok_index.status_code, 200)
            self.assertEqual(
                self.client.get("/api/config", headers=auth_headers).status_code, 200
            )
            resp = self.client.post(
                "/api/users",
                json={"username": "authed"},
                headers={**auth_headers, **API_CSRF},
            )
            self.assertEqual(resp.status_code, 201)
            self.assertIn("authed", self.manager.list_users())

    def test_main_warns_when_non_loopback_without_password(self) -> None:
        env = {"SSHCERT_WEB_HOST": "0.0.0.0", "SSHCERT_WEB_PORT": "5050"}
        with (
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch.object(os, "getenv", side_effect=lambda k, d=None: env.get(k, d)),
            mock.patch("web.create_app") as mock_create_app,
            self.assertLogs("web", level="WARNING") as logs,
        ):
            main()
            mock_create_app.return_value.run.assert_called_once_with(
                host="0.0.0.0", port=5050
            )
        self.assertTrue(any("SSHCERT_WEB_PASSWORD" in msg for msg in logs.output))


if __name__ == "__main__":
    unittest.main()
