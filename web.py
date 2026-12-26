"""JSON REST API and static UI server for managing sshcert configuration."""

from __future__ import annotations

import hmac
import logging
import os
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, request

from manager import (
    UNSET,
    ConfigLoadError,
    ConfigManager,
    ConfigManagerError,
    InvalidInputError,
    UserAlreadyExistsError,
    UserNotFoundError,
    serialize_user,
)

logger = logging.getLogger(__name__)

OPENSSH_EXTENSIONS: tuple[str, ...] = (
    "permit-X11-forwarding",
    "permit-agent-forwarding",
    "permit-port-forwarding",
    "permit-pty",
    "permit-user-rc",
)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _check_basic_auth() -> Response | None:
    expected_password = os.getenv("SSHCERT_WEB_PASSWORD")
    if not expected_password:
        return None
    expected_user = os.getenv("SSHCERT_WEB_USER", "admin")
    auth = request.authorization
    if (
        auth is None
        or auth.type != "basic"
        or auth.username is None
        or auth.password is None
        or not hmac.compare_digest(auth.username, expected_user)
        or not hmac.compare_digest(auth.password, expected_password)
    ):
        return Response(
            "Authentication required",
            401,
            {"WWW-Authenticate": 'Basic realm="sshcert"'},
        )
    return None


def _check_api_csrf() -> tuple[Response, int] | None:
    if (
        request.path.startswith("/api/")
        and request.method in MUTATING_METHODS
        and not request.headers.get("X-Requested-With", "").strip()
    ):
        return jsonify({"error": "Missing X-Requested-With header."}), 403
    return None


def _require_json_object() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise InvalidInputError("Request body must be a JSON object.")
    return data


def _user_payload(manager: ConfigManager, username: str) -> dict[str, Any]:
    raw = serialize_user(
        manager.get_user(username, include_defaults=False),
        redact_password=True,
    )
    effective = serialize_user(
        manager.get_user(username, include_defaults=True),
        redact_password=True,
    )
    return {"username": username, "raw": raw, "effective": effective}


def _all_users_payload(manager: ConfigManager) -> dict[str, dict[str, Any]]:
    raw_users = manager.list_users(include_defaults=False, redact_passwords=True)
    effective_users = manager.list_users(include_defaults=True, redact_passwords=True)
    return {
        username: {
            "raw": raw,
            "effective": effective_users.get(username, raw),
        }
        for username, raw in raw_users.items()
    }


def create_app(config_path: str | Path | None = None) -> Flask:
    """Create and configure the sshcert management Flask application."""
    app = Flask(__name__, static_folder="static")
    manager = ConfigManager(config_path or os.getenv("CONFIG_FILE", "config.yaml"))

    @app.before_request
    def _security_checks() -> Any:
        auth_resp = _check_basic_auth()
        if auth_resp is not None:
            return auth_resp
        return _check_api_csrf()

    @app.errorhandler(InvalidInputError)
    def _handle_invalid_input(exc: InvalidInputError) -> tuple[Response, int]:
        return jsonify({"error": str(exc)}), 400

    @app.errorhandler(UserNotFoundError)
    def _handle_not_found(exc: UserNotFoundError) -> tuple[Response, int]:
        return jsonify({"error": str(exc)}), 404

    @app.errorhandler(UserAlreadyExistsError)
    def _handle_conflict(exc: UserAlreadyExistsError) -> tuple[Response, int]:
        return jsonify({"error": str(exc)}), 409

    @app.errorhandler(ConfigLoadError)
    def _handle_load_error(exc: ConfigLoadError) -> tuple[Response, int]:
        return jsonify({"error": str(exc)}), 500

    @app.errorhandler(ConfigManagerError)
    def _handle_manager_error(exc: ConfigManagerError) -> tuple[Response, int]:
        return jsonify({"error": str(exc)}), 500

    @app.get("/")
    def index() -> Response:
        return app.send_static_file("index.html")

    @app.get("/api/config")
    def get_config() -> Response:
        defaults = manager.get_defaults().model_dump(exclude_none=True)
        return jsonify(
            {
                "config_path": str(manager.config_path),
                "default": defaults,
                "users": _all_users_payload(manager),
                "known_extensions": list(OPENSSH_EXTENSIONS),
            }
        )

    @app.get("/api/defaults")
    def get_defaults() -> Response:
        return jsonify(manager.get_defaults().model_dump(exclude_none=True))

    @app.put("/api/defaults")
    def update_defaults() -> Response:
        data = _require_json_object()
        updated = manager.update_defaults(
            principals=data.get("principals", UNSET),
            extensions=data.get("extensions", UNSET),
            valid_for=data.get("valid_for", UNSET),
        )
        return jsonify(updated.model_dump(exclude_none=True))

    @app.get("/api/users")
    def list_users() -> Response:
        return jsonify(_all_users_payload(manager))

    @app.post("/api/users")
    def create_user() -> tuple[Response, int]:
        data = _require_json_object()
        username = data.get("username", "")
        manager.create_user(
            username,
            password=data.get("password"),
            publickey=data.get("publickey"),
            principals=data.get("principals"),
            extensions=data.get("extensions"),
            valid_for=data.get("valid_for"),
        )
        return jsonify(_user_payload(manager, username)), 201

    @app.get("/api/users/<username>")
    def get_user(username: str) -> Response:
        return jsonify(_user_payload(manager, username))

    @app.patch("/api/users/<username>")
    def update_user(username: str) -> Response:
        data = _require_json_object()
        manager.update_user(
            username,
            password=data.get("password", UNSET),
            publickey=data.get("publickey", UNSET),
            principals=data.get("principals", UNSET),
            extensions=data.get("extensions", UNSET),
            valid_for=data.get("valid_for", UNSET),
        )
        return jsonify(_user_payload(manager, username))

    @app.delete("/api/users/<username>")
    def delete_user(username: str) -> tuple[str, int]:
        manager.delete_user(username)
        return "", 204

    return app


def main() -> None:
    """Run the sshcert configuration web server."""
    logging.basicConfig(level=logging.INFO)
    host = os.getenv("SSHCERT_WEB_HOST", "127.0.0.1")
    port = int(os.getenv("SSHCERT_WEB_PORT", "5000"))
    if host not in LOOPBACK_HOSTS and not os.getenv("SSHCERT_WEB_PASSWORD"):
        logger.warning(
            "Binding to non-loopback host '%s' without SSHCERT_WEB_PASSWORD set.",
            host,
        )
    app = create_app()
    app.run(host=host, port=port)


if __name__ == "__main__":
    main()
