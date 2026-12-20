"""Transport-agnostic SSH CA configuration management library.

Provides :class:`ConfigManager`, domain exceptions, validation helpers, and
serialization utilities decoupled from any CLI or web framework so that both
``cli.py`` and future HTTP APIs (e.g. FastAPI/Flask) can share the same
business logic safely across concurrent requests.
"""

from __future__ import annotations

from pathlib import Path
import threading
from typing import Any, Final

import asyncssh
from pydantic import ValidationError
import yaml

from config import AppConfig, DefaultConfig, UserConfig, _validate_publickey

REDACTED_PASSWORD: Final[str] = "<redacted>"


class _UnsetType:
    """Sentinel type distinguishing an omitted argument from an explicit ``None``."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNSET"


UNSET: Final[_UnsetType] = _UnsetType()


class ConfigManagerError(Exception):
    """Base exception for all configuration manager domain errors."""


class ConfigLoadError(ConfigManagerError):
    """Raised when the configuration file cannot be read or parsed."""


class UserAlreadyExistsError(ConfigManagerError):
    """Raised when attempting to create a user that already exists."""


class UserNotFoundError(ConfigManagerError):
    """Raised when a requested user does not exist."""


class InvalidInputError(ConfigManagerError):
    """Raised when caller-supplied input fails domain or schema validation."""


def parse_csv_values(value: str | None) -> list[str]:
    """Split a comma-separated string, stripping whitespace and dropping empty tokens."""
    if value is None:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def validate_public_key(key: str) -> str:
    """Validate and normalize an SSH public key string.

    Enforces syntax, rejects weak algorithms (e.g. DSA), and enforces minimum
    RSA key sizes via ``config._validate_publickey``.

    Raises:
        InvalidInputError: If the key is empty, malformed, or uses a disallowed algorithm.
    """
    try:
        return _validate_publickey(key)
    except (asyncssh.KeyImportError, ValueError, TypeError) as exc:
        raise InvalidInputError(f"Invalid public key: {exc}") from exc


def serialize_user(
    user: UserConfig, *, redact_password: bool = True
) -> dict[str, Any]:
    """Serialize a :class:`UserConfig` to a JSON/YAML-friendly dictionary.

    Omits ``username`` (which is the mapping key) and ``None`` fields, and
    optionally redacts the stored password hash.
    """
    data = user.model_dump(exclude={"username"}, exclude_none=True)
    if redact_password and data.get("password") is not None:
        data["password"] = REDACTED_PASSWORD
    return data


class ConfigManager:
    """Thread-safe CRUD manager for the SSH CA YAML configuration file.

    Every operation acquires an internal :class:`threading.RLock` and reloads
    the configuration from disk before reading or mutating so that external
    edits and concurrent web requests do not clobber one another.
    """

    def __init__(self, config_path: str | Path) -> None:
        self.config_path = Path(config_path)
        self._lock = threading.RLock()

    def load(self) -> AppConfig:
        """Load the configuration from disk, returning an empty AppConfig if missing.

        Raises:
            ConfigLoadError: If the file exists but cannot be read or fails
                YAML/Pydantic validation.
        """
        with self._lock:
            try:
                return AppConfig.load_config(self.config_path)
            except FileNotFoundError:
                return AppConfig()
            except (
                yaml.YAMLError,
                ValidationError,
                ValueError,
                TypeError,
                AttributeError,
                OSError,
            ) as exc:
                raise ConfigLoadError(
                    f"Failed to load configuration from '{self.config_path}': {exc}"
                ) from exc

    def save(self, config: AppConfig) -> None:
        """Atomically persist *config* to ``self.config_path`` with 0600 permissions."""
        with self._lock:
            config.save_to_yaml(self.config_path)

    def get_defaults(self) -> DefaultConfig:
        """Return a copy of the current default certificate configuration."""
        with self._lock:
            config = self.load()
            return config.default.model_copy(deep=True)

    def update_defaults(
        self,
        *,
        principals: list[str] | None | _UnsetType = UNSET,
        extensions: list[str] | None | _UnsetType = UNSET,
        valid_for: str | None | _UnsetType = UNSET,
    ) -> DefaultConfig:
        """Update default certificate settings and persist the configuration.

        Pass :data:`UNSET` (the default) to leave a field unchanged, or ``None``
        to reset that field to its :class:`DefaultConfig` default value.
        """
        with self._lock:
            config = self.load()
            data = config.default.model_dump()
            base_defaults = DefaultConfig()

            if principals is not UNSET:
                data["principals"] = (
                    list(base_defaults.principals)
                    if principals is None
                    else principals
                )
            if extensions is not UNSET:
                data["extensions"] = (
                    list(base_defaults.extensions)
                    if extensions is None
                    else extensions
                )
            if valid_for is not UNSET:
                data["valid_for"] = (
                    base_defaults.valid_for if valid_for is None else valid_for
                )

            try:
                updated_defaults = DefaultConfig.model_validate(data)
            except (ValidationError, ValueError) as exc:
                raise InvalidInputError(
                    f"Invalid default configuration: {exc}"
                ) from exc

            config.default = updated_defaults
            self.save(config)
            return updated_defaults.model_copy(deep=True)

    def export_config(self, *, redact_passwords: bool = True) -> dict[str, Any]:
        """Return the entire configuration as a JSON/YAML-serializable dictionary."""
        with self._lock:
            config = self.load()
            return {
                "default": config.default.model_dump(exclude_none=True),
                "users": {
                    username: serialize_user(
                        user, redact_password=redact_passwords
                    )
                    for username, user in config.users.items()
                },
            }

    def list_users(
        self,
        *,
        include_defaults: bool = False,
        redact_passwords: bool = True,
    ) -> dict[str, dict[str, Any]]:
        """Return all users as a mapping of username to serialized user dicts."""
        with self._lock:
            config = self.load()
            result: dict[str, dict[str, Any]] = {}
            for username in config.users:
                user = (
                    config.get_user_full_config(username)
                    if include_defaults
                    else config.users[username]
                )
                if user is not None:
                    result[username] = serialize_user(
                        user, redact_password=redact_passwords
                    )
            return result

    def get_user(
        self, username: str, *, include_defaults: bool = True
    ) -> UserConfig:
        """Retrieve a single user's configuration.

        Args:
            username: The username to look up.
            include_defaults: When ``True``, inherit unset fields from
                ``default``; when ``False``, return only user-level overrides.

        Raises:
            UserNotFoundError: If *username* does not exist.
        """
        with self._lock:
            config = self.load()
            user = (
                config.get_user_full_config(username)
                if include_defaults
                else config.get_user_config(username)
            )
            if user is None:
                raise UserNotFoundError(f"User '{username}' not found.")
            return user.model_copy(deep=True)

    def create_user(
        self,
        username: str,
        *,
        password: str | None = None,
        publickey: str | None = None,
        principals: list[str] | None = None,
        extensions: list[str] | None = None,
        valid_for: str | None = None,
    ) -> UserConfig:
        """Create a new user, hash any provided password, and persist to disk.

        Raises:
            UserAlreadyExistsError: If *username* already exists.
            InvalidInputError: If any field fails validation.
        """
        if not isinstance(username, str) or not username.strip():
            raise InvalidInputError("Username must be a non-empty string.")

        with self._lock:
            config = self.load()
            if config.get_user_config(username) is not None:
                raise UserAlreadyExistsError(
                    f"User '{username}' already exists."
                )

            if password is not None:
                if not isinstance(password, str) or not password:
                    raise InvalidInputError("Password cannot be empty.")

            validated_publickey = (
                validate_public_key(publickey)
                if publickey is not None
                else None
            )

            user_data: dict[str, Any] = {"username": username}
            if validated_publickey is not None:
                user_data["publickey"] = validated_publickey
            if principals is not None:
                user_data["principals"] = principals
            if extensions is not None:
                user_data["extensions"] = extensions
            if valid_for is not None:
                user_data["valid_for"] = valid_for

            try:
                new_user = UserConfig(**user_data)
            except (ValidationError, ValueError) as exc:
                raise InvalidInputError(
                    f"Invalid user configuration: {exc}"
                ) from exc

            if password is not None:
                new_user.password = new_user.password_hash(password)

            config.users[username] = new_user
            self.save(config)
            return new_user.model_copy(deep=True)

    def update_user(
        self,
        username: str,
        *,
        password: str | None | _UnsetType = UNSET,
        publickey: str | None | _UnsetType = UNSET,
        principals: list[str] | None | _UnsetType = UNSET,
        extensions: list[str] | None | _UnsetType = UNSET,
        valid_for: str | None | _UnsetType = UNSET,
    ) -> UserConfig:
        """Update an existing user's fields and persist to disk.

        Pass :data:`UNSET` (the default) to leave a field unchanged, or ``None``
        to explicitly clear that field.

        Raises:
            UserNotFoundError: If *username* does not exist.
            InvalidInputError: If any supplied value fails validation.
        """
        with self._lock:
            config = self.load()
            existing = config.get_user_config(username)
            if existing is None:
                raise UserNotFoundError(f"User '{username}' not found.")

            user_data = existing.model_dump()
            new_raw_password: str | None = None

            if password is not UNSET:
                if password is None:
                    user_data["password"] = None
                else:
                    if not isinstance(password, str) or not password:
                        raise InvalidInputError("Password cannot be empty.")
                    new_raw_password = password

            if publickey is not UNSET:
                user_data["publickey"] = (
                    None
                    if publickey is None
                    else validate_public_key(publickey)
                )

            if principals is not UNSET:
                user_data["principals"] = principals

            if extensions is not UNSET:
                user_data["extensions"] = extensions

            if valid_for is not UNSET:
                user_data["valid_for"] = valid_for

            try:
                updated_user = UserConfig(**user_data)
            except (ValidationError, ValueError) as exc:
                raise InvalidInputError(
                    f"Invalid user configuration: {exc}"
                ) from exc

            if new_raw_password is not None:
                updated_user.password = updated_user.password_hash(
                    new_raw_password
                )

            config.users[username] = updated_user
            self.save(config)
            return updated_user.model_copy(deep=True)

    def clear_user_fields(
        self,
        username: str,
        *,
        clear_password: bool = False,
        clear_publickey: bool = False,
        clear_principals: bool = False,
        clear_extensions: bool = False,
        clear_valid_for: bool = False,
    ) -> UserConfig:
        """Clear selected optional fields on an existing user and persist."""
        return self.update_user(
            username,
            password=None if clear_password else UNSET,
            publickey=None if clear_publickey else UNSET,
            principals=None if clear_principals else UNSET,
            extensions=None if clear_extensions else UNSET,
            valid_for=None if clear_valid_for else UNSET,
        )

    def delete_user(self, username: str) -> None:
        """Delete a user entry entirely and persist to disk.

        Raises:
            UserNotFoundError: If *username* does not exist.
        """
        with self._lock:
            config = self.load()
            if config.get_user_config(username) is None:
                raise UserNotFoundError(f"User '{username}' not found.")
            del config.users[username]
            self.save(config)
