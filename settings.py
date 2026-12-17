from ipaddress import IPv4Address
import logging
import math
import os
from pathlib import Path
import stat
from typing import Optional

import asyncssh.misc
from pydantic import Field, computed_field, field_validator
from pydantic.networks import IPvAnyAddress
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

__VERSION__ = "0.1.0"

VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})

# The pre-authentication banner text
PRE_AUTH_BANNER = """
   __________ __  __________________  ______
  / ___/ ___// / / / ____/ ____/ __ \\/_  __/
  \\__ \\\\__ \\/ /_/ / /   / __/ / /_/ / / /   
 ___/ /__/ / __  / /___/ /___/ _, _/ / /    
/____/____/_/ /_/\\____/_____/_/ |_| /_/     
                                            
==================================================
SSH Certificate Signing Server
==================================================
This server signs SSH certificates for authorized users.
Please contact system administrator for access.
==================================================
"""

POST_AUTH_BANNER = """
Signed SSH key added to your local agent. Bye
"""


DEFAULT_CONFIG = """
default:
  extensions:
  - permit-pty
  - permit-X11-forwarding
  - permit-agent-forwarding
  - permit-port-forwarding
  - permit-user-rc
  valid_for: 1d
"""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    installation_id: str = "homenet"
    config_file: Path = Path("config.yaml")
    ca_private_key_file: Path = Path("./keys/ca")
    host_private_key_file: Path = Path("./keys/hostfile")
    listen_address: IPvAnyAddress = IPv4Address("0.0.0.0")
    listen_port: int = Field(default=2222, ge=1, le=65535)
    pre_auth_banner: str = PRE_AUTH_BANNER
    post_auth_banner: str = POST_AUTH_BANNER
    server_version: str = f"SSHCert-v{__VERSION__}"
    log_level: str = "INFO"
    allow_password_auth: bool = True
    ca_private_key_passphrase: Optional[str] = None
    max_cert_valid_for: str = "24h"

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in VALID_LOG_LEVELS:
            raise ValueError(
                f"Invalid log_level '{value}'. Must be one of: {', '.join(sorted(VALID_LOG_LEVELS))}."
            )
        return normalized

    @field_validator("max_cert_valid_for")
    @classmethod
    def validate_max_cert_valid_for(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("max_cert_valid_for must not be empty.")
        try:
            seconds = asyncssh.misc.parse_time_interval(cleaned)
        except ValueError as exc:
            raise ValueError(
                f"Invalid max_cert_valid_for duration '{value}': {exc}"
            ) from exc
        if not math.isfinite(seconds) or seconds <= 0:
            raise ValueError(f"max_cert_valid_for duration '{value}' must be positive.")
        return cleaned

    @computed_field
    @property
    def config_directory(self) -> Path:
        return self.config_file.parent

    def ensure_config_file(self) -> Path:
        """Create the default config file (with 0600 permissions) if it does not exist."""
        path = self.config_file
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                fd = os.open(
                    path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                )
            except FileExistsError:
                return path
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(DEFAULT_CONFIG)
                handle.flush()
                os.fsync(handle.fileno())
        return path

    def validate_server_keys(self, *, strict_permissions: bool = False) -> None:
        """Verify that the CA and host private key files exist and check their permissions."""
        for label, key_path in (
            ("CA private key", self.ca_private_key_file),
            ("Host private key", self.host_private_key_file),
        ):
            if not key_path.exists() or not key_path.is_file():
                raise FileNotFoundError(f"{label} file not found: {key_path}")
            mode = stat.S_IMODE(key_path.stat().st_mode)
            if mode & 0o077:
                msg = (
                    f"{label} file '{key_path}' has overly permissive permissions "
                    f"({oct(mode)}); expected 0o600."
                )
                if strict_permissions:
                    raise PermissionError(msg)
                logger.warning(msg)


def get_settings() -> Settings:
    """Return a configured Settings instance."""
    return Settings()
