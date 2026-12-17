import base64
import binascii
import hashlib
import hmac
import math
import os
from pathlib import Path
import tempfile
from typing import Dict, List, Optional

import asyncssh
import asyncssh.misc
from cryptography.hazmat.primitives.asymmetric import dsa, rsa
from pydantic import BaseModel, Field, ValidationInfo, field_validator
import yaml

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64
SCRYPT_SALT_LEN = 16
SCRYPT_MAXMEM = 64 * 1024 * 1024
SCRYPT_VERIFY_MAXMEM_LIMIT = 256 * 1024 * 1024

LEGACY_SCRYPT_N = 2**14
LEGACY_SCRYPT_R = 8
LEGACY_SCRYPT_P = 1
LEGACY_SCRYPT_SALT_LEN = 16
LEGACY_SCRYPT_DKLEN = 64

MAX_VALID_FOR_SECONDS: float = 30 * 86400
MIN_RSA_KEY_BITS = 2048


def parse_duration_seconds(value: str) -> float:
    """Parse an OpenSSH/asyncssh duration string into positive seconds."""
    if not isinstance(value, str):
        raise ValueError("Duration must be a string.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Duration must not be empty.")
    try:
        seconds = asyncssh.misc.parse_time_interval(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid duration '{value}': {exc}") from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError(f"Duration '{value}' must be positive.")
    return seconds


def validate_valid_for(
    value: str, max_seconds: float = MAX_VALID_FOR_SECONDS
) -> str:
    """Validate a certificate validity duration string against syntax and max cap."""
    seconds = parse_duration_seconds(value)
    if seconds > max_seconds:
        raise ValueError(
            f"Duration '{value}' ({int(seconds)}s) exceeds maximum allowed duration ({int(max_seconds)}s)."
        )
    return value.strip()


def _validate_principals_list(principals: List[str]) -> List[str]:
    cleaned: List[str] = []
    for principal in principals:
        if not isinstance(principal, str):
            raise ValueError("Each principal must be a string.")
        stripped = principal.strip()
        if not stripped:
            raise ValueError("Principals must not contain empty or whitespace-only values.")
        cleaned.append(stripped)
    return cleaned


def _validate_publickey(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("publickey must be a string.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("publickey must not be empty.")
    try:
        key = asyncssh.import_public_key(cleaned)
    except (asyncssh.KeyImportError, ValueError, TypeError) as exc:
        raise ValueError(f"Invalid SSH public key: {exc}") from exc

    algorithm = key.get_algorithm()
    pyca_key = getattr(key, "pyca_key", None)

    if algorithm == "ssh-dss" or isinstance(pyca_key, dsa.DSAPublicKey):
        raise ValueError("Weak public key algorithm 'ssh-dss' (DSA) is not allowed.")

    if algorithm == "ssh-rsa" or isinstance(pyca_key, rsa.RSAPublicKey):
        key_size = getattr(pyca_key, "key_size", None)
        if key_size is not None and key_size < MIN_RSA_KEY_BITS:
            raise ValueError(
                f"RSA public key size ({key_size} bits) is below the minimum of {MIN_RSA_KEY_BITS} bits."
            )

    return cleaned


class DefaultConfig(BaseModel):
    extensions: List[str] = Field(default_factory=list)
    principals: List[str] = Field(default_factory=list)
    valid_for: str = "1d"

    @field_validator("principals")
    @classmethod
    def check_principals(cls, value: List[str]) -> List[str]:
        return _validate_principals_list(value)

    @field_validator("valid_for")
    @classmethod
    def check_valid_for(cls, value: str, info: ValidationInfo) -> str:
        max_seconds = (info.context or {}).get(
            "max_valid_for_seconds", MAX_VALID_FOR_SECONDS
        )
        return validate_valid_for(value, max_seconds=max_seconds)


class UserConfig(BaseModel):
    username: str
    password: Optional[str] = None
    publickey: Optional[str] = None
    principals: Optional[List[str]] = None
    extensions: Optional[List[str]] = None
    valid_for: Optional[str] = None

    @field_validator("principals")
    @classmethod
    def check_principals(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        return _validate_principals_list(value)

    @field_validator("valid_for")
    @classmethod
    def check_valid_for(
        cls, value: Optional[str], info: ValidationInfo
    ) -> Optional[str]:
        if value is None:
            return None
        max_seconds = (info.context or {}).get(
            "max_valid_for_seconds", MAX_VALID_FOR_SECONDS
        )
        return validate_valid_for(value, max_seconds=max_seconds)

    @field_validator("publickey")
    @classmethod
    def check_publickey(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _validate_publickey(value)

    def password_hash(self, password: str) -> str:
        salt = os.urandom(SCRYPT_SALT_LEN)
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            maxmem=SCRYPT_MAXMEM,
            dklen=SCRYPT_DKLEN,
        )
        b64_salt = base64.b64encode(salt).decode("ascii")
        b64_digest = base64.b64encode(digest).decode("ascii")
        return f"$scrypt$n={SCRYPT_N},r={SCRYPT_R},p={SCRYPT_P}${b64_salt}${b64_digest}"

    def password_verify(self, password: str) -> bool:
        if not self.password or not isinstance(self.password, str):
            return False

        if self.password.startswith("$scrypt$"):
            return self._verify_versioned_scrypt(self.password, password)
        return self._verify_legacy_scrypt(self.password, password)

    @staticmethod
    def _verify_versioned_scrypt(stored: str, password: str) -> bool:
        parts = stored.split("$")
        if len(parts) != 5 or parts[0] != "" or parts[1] != "scrypt":
            return False

        params_str, b64_salt, b64_digest = parts[2], parts[3], parts[4]
        params: Dict[str, int] = {}
        try:
            for item in params_str.split(","):
                k, v = item.split("=", 1)
                params[k] = int(v)
        except ValueError:
            return False

        if set(params.keys()) != {"n", "r", "p"}:
            return False

        n, r, p = params["n"], params["r"], params["p"]
        if n < 2 or (n & (n - 1)) != 0 or r < 1 or p < 1:
            return False

        estimated_mem = 128 * n * r * p
        if estimated_mem > SCRYPT_VERIFY_MAXMEM_LIMIT:
            return False

        try:
            salt = base64.b64decode(b64_salt, validate=True)
            stored_digest = base64.b64decode(b64_digest, validate=True)
        except (binascii.Error, ValueError):
            return False

        if not salt or not stored_digest:
            return False

        maxmem = max(SCRYPT_MAXMEM, min(SCRYPT_VERIFY_MAXMEM_LIMIT * 2, estimated_mem * 2))
        try:
            computed_digest = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=n,
                r=r,
                p=p,
                maxmem=maxmem,
                dklen=len(stored_digest),
            )
        except ValueError:
            return False

        return hmac.compare_digest(computed_digest, stored_digest)

    @staticmethod
    def _verify_legacy_scrypt(stored: str, password: str) -> bool:
        try:
            decoded_hash = base64.b64decode(stored, validate=True)
        except (binascii.Error, ValueError):
            return False

        if len(decoded_hash) != LEGACY_SCRYPT_SALT_LEN + LEGACY_SCRYPT_DKLEN:
            return False

        recovered_salt = decoded_hash[:LEGACY_SCRYPT_SALT_LEN]
        stored_hashed_password = decoded_hash[LEGACY_SCRYPT_SALT_LEN:]

        try:
            computed_hashed_password = hashlib.scrypt(
                password.encode("utf-8"),
                salt=recovered_salt,
                n=LEGACY_SCRYPT_N,
                r=LEGACY_SCRYPT_R,
                p=LEGACY_SCRYPT_P,
                dklen=LEGACY_SCRYPT_DKLEN,
            )
        except ValueError:
            return False

        return hmac.compare_digest(computed_hashed_password, stored_hashed_password)


class AppConfig(BaseModel):
    default: DefaultConfig = Field(default_factory=DefaultConfig)
    users: Dict[str, UserConfig] = Field(default_factory=dict)

    def get_user_config(self, username: str) -> Optional[UserConfig]:
        if self.users and username in self.users:
            return self.users[username]
        return None

    def get_user_full_config(self, username: str) -> Optional[UserConfig]:
        if self.users and username in self.users:
            user_data = self.users[username].model_dump()
            default_data = self.default.model_dump()
            for key in ("principals", "extensions", "valid_for"):
                if user_data.get(key) is None:
                    user_data[key] = default_data.get(key)
            return UserConfig(**user_data)
        return None

    @classmethod
    def from_yaml(
        cls, yaml_path: str | Path, *, max_valid_for: Optional[str] = None
    ) -> "AppConfig":
        """Load configuration from YAML file and create AppConfig object."""
        with open(yaml_path, "r", encoding="utf-8") as file:
            config_data = yaml.safe_load(file)

        if config_data is None:
            config_data = {}
        elif not isinstance(config_data, dict):
            raise ValueError("Configuration YAML top-level structure must be a mapping.")

        context = None
        if max_valid_for is not None:
            context = {"max_valid_for_seconds": parse_duration_seconds(max_valid_for)}

        # Handle default section
        raw_default = config_data.get("default")
        if raw_default is None:
            default_data = {}
        elif not isinstance(raw_default, dict):
            raise ValueError("Configuration 'default' section must be a mapping.")
        else:
            default_data = raw_default
        default_config = DefaultConfig.model_validate(default_data, context=context)

        # Handle users section - a dictionary with username as key
        raw_users = config_data.get("users")
        if raw_users is None:
            users_data = {}
        elif not isinstance(raw_users, dict):
            raise ValueError("Configuration 'users' section must be a mapping.")
        else:
            users_data = raw_users

        users_config: Dict[str, UserConfig] = {}
        for username, user_data in users_data.items():
            if user_data is None:
                user_config_data: Dict[str, object] = {}
            elif not isinstance(user_data, dict):
                raise ValueError(
                    f"Configuration for user '{username}' must be a mapping."
                )
            else:
                user_config_data = dict(user_data)
            user_config_data["username"] = username
            users_config[username] = UserConfig.model_validate(
                user_config_data, context=context
            )

        return cls(default=default_config, users=users_config)

    def to_dict(self) -> dict:
        """Convert AppConfig object to dictionary."""
        return {
            "default": self.default.model_dump(exclude_none=True),
            "users": {
                username: user.model_dump(exclude={"username"}, exclude_none=True)
                for username, user in self.users.items()
            },
        }

    def save_to_yaml(self, yaml_path: str | Path) -> None:
        """Saves the configuration to the YAML file atomically with 0600 permissions."""
        target_path = Path(yaml_path)
        target_dir = target_path.parent
        if target_dir and str(target_dir) != ".":
            target_dir.mkdir(parents=True, exist_ok=True)

        temp_path: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=str(target_dir) or ".",
                delete=False,
                suffix=".tmp",
            ) as temp_file:
                temp_path = temp_file.name
                os.fchmod(temp_file.fileno(), 0o600)
                yaml.safe_dump(self.to_dict(), temp_file, default_flow_style=False)
                temp_file.flush()
                os.fsync(temp_file.fileno())
            os.replace(temp_path, target_path)
        except Exception:
            if temp_path and os.path.exists(temp_path):
                os.remove(temp_path)
            raise

    @classmethod
    def load_config(cls, config_filename: str | Path) -> "AppConfig":
        return cls.from_yaml(config_filename)
