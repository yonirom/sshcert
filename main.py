import asyncio
import hashlib
import logging
import os
import secrets
import signal
import stat
import sys
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Deque, Dict, Optional, Tuple

import asyncssh
from asyncssh.connection import SSHServerConnectionOptions
from asyncssh.misc import parse_time_interval
from asyncssh.public_key import SSHKey, SSHOpenSSHCertificate
from pydantic import ValidationError
from watchfiles import Change, DefaultFilter, awatch
import yaml

import config as config_module
from settings import Settings

SETTINGS = Settings()


def _get_log_level() -> int:
    env_val = os.getenv("LOG_LEVEL")
    if env_val is not None and env_val.strip():
        level_value = env_val.strip()
    else:
        level_value = getattr(SETTINGS, "log_level", None) or "INFO"
    level_name = str(level_value).upper()
    return logging.getLevelNamesMapping().get(level_name, logging.INFO)


# Configure logging
logging.basicConfig(
    level=_get_log_level(),
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# Disable noisy watchfiles
logging.getLogger("watchfiles.main").setLevel(logging.INFO)

MISSING_AGENT_MESSAGE = (
    "\r\nSSH agent forwarding is not available.\r\n"
    "Please reconnect with agent forwarding enabled (e.g. `ssh -A`) "
    "to receive your signed SSH certificate.\r\n"
)

SIGNING_ERROR_MESSAGE = (
    "\r\nFailed to sign SSH certificate due to a server configuration error.\r\n"
    "Please contact your system administrator.\r\n"
)

_DUMMY_SALT = b"\x00" * 16

_EXTENSION_FLAGS = {
    "permit-X11-forwarding": "permit_x11_forwarding",
    "permit-agent-forwarding": "permit_agent_forwarding",
    "permit-port-forwarding": "permit_port_forwarding",
    "permit-pty": "permit_pty",
    "permit-user-rc": "permit_user_rc",
}

_ca_key_cache: Optional[Tuple[Path, int, SSHKey]] = None


def _get_allow_password_auth() -> bool:
    env_val = os.getenv("ALLOW_PASSWORD_AUTH")
    if env_val is not None and env_val.strip():
        return env_val.strip().lower() in {"1", "true", "yes", "on"}
    return bool(getattr(SETTINGS, "allow_password_auth", True))


def _get_ca_private_key_passphrase() -> Optional[str]:
    env_val = os.getenv("CA_PRIVATE_KEY_PASSPHRASE")
    if env_val is not None and env_val != "":
        return env_val
    passphrase = getattr(SETTINGS, "ca_private_key_passphrase", None)
    if passphrase is None:
        return None
    if hasattr(passphrase, "get_secret_value"):
        return passphrase.get_secret_value()
    return str(passphrase)


def _get_max_connections() -> int:
    env_val = os.getenv("MAX_CONNECTIONS")
    if env_val is not None and env_val.strip():
        try:
            return max(1, int(env_val.strip()))
        except ValueError:
            logger.warning(
                "Invalid MAX_CONNECTIONS value %r; defaulting to 100", env_val
            )
            return 100
    setting_val = getattr(SETTINGS, "max_connections", None)
    if setting_val is not None:
        return max(1, int(setting_val))
    return 100


def _get_peer_ip(conn: asyncssh.SSHServerConnection) -> str:
    peername = conn.get_extra_info("peername")
    if isinstance(peername, (tuple, list)) and peername:
        return str(peername[0])
    return "unknown"


def _dummy_password_verify(password: str) -> bool:
    hashlib.scrypt(password.encode("utf-8"), salt=_DUMMY_SALT, n=2**14, r=8, p=1)
    return False


def check_key_file_permissions(key_path: Path, label: str) -> None:
    """Warn if a private key file is readable/writable/executable by group or others."""
    try:
        mode = stat.S_IMODE(Path(key_path).stat().st_mode)
    except OSError as exc:
        logger.warning("Could not stat %s file '%s': %s", label, key_path, exc)
        return
    if mode & 0o077:
        logger.warning(
            "%s file '%s' has overly permissive permissions (%s); expected 0o600 or stricter.",
            label,
            key_path,
            oct(mode),
        )


def clear_ca_key_cache() -> None:
    """Clear the cached CA private key."""
    global _ca_key_cache
    _ca_key_cache = None


def get_ca_private_key(key_path: Optional[Path] = None) -> SSHKey:
    """Load and cache the CA private key, reloading if path or mtime changes."""
    global _ca_key_cache
    resolved_path = Path(key_path or SETTINGS.ca_private_key_file).resolve()
    mtime_ns = resolved_path.stat().st_mtime_ns
    if (
        _ca_key_cache is not None
        and _ca_key_cache[0] == resolved_path
        and _ca_key_cache[1] == mtime_ns
    ):
        return _ca_key_cache[2]

    passphrase = _get_ca_private_key_passphrase()
    ca_key = asyncssh.read_private_key(resolved_path, passphrase=passphrase)
    _ca_key_cache = (resolved_path, mtime_ns, ca_key)
    return ca_key


def parse_valid_for_seconds(valid_for: Optional[str]) -> int:
    """Validate and convert a certificate validity string into positive integer seconds."""
    if valid_for is None or not isinstance(valid_for, str) or not valid_for.strip():
        raise ValueError("Invalid valid_for duration: must be a non-empty string")
    try:
        seconds = parse_time_interval(valid_for.strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid valid_for duration {valid_for!r}: {exc}") from exc
    if seconds <= 0:
        raise ValueError(
            f"Invalid valid_for duration {valid_for!r}: must be greater than zero"
        )
    return max(1, int(seconds))


class AuthRateLimiter:
    """Per-IP sliding-window failed-authentication rate limiter with exponential backoff."""

    def __init__(
        self,
        max_failures: int = 5,
        window_seconds: float = 300.0,
        base_lockout_seconds: float = 15.0,
        max_lockout_seconds: float = 300.0,
        max_tracked_ips: int = 10000,
    ) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.base_lockout_seconds = base_lockout_seconds
        self.max_lockout_seconds = max_lockout_seconds
        self.max_tracked_ips = max_tracked_ips
        self._failures: Dict[str, Deque[float]] = {}
        self._blocked_until: Dict[str, float] = {}

    def _prune_ip(self, ip: str, now: float) -> None:
        attempts = self._failures.get(ip)
        if attempts is not None:
            cutoff = now - self.window_seconds
            while attempts and attempts[0] < cutoff:
                attempts.popleft()
            if not attempts:
                self._failures.pop(ip, None)
        blocked_until = self._blocked_until.get(ip)
        if blocked_until is not None and now >= blocked_until:
            self._blocked_until.pop(ip, None)

    def _prune_if_needed(self, now: float) -> None:
        if len(self._failures) <= self.max_tracked_ips:
            return
        for tracked_ip in list(self._failures.keys()):
            self._prune_ip(tracked_ip, now)

    def is_blocked(self, ip: str, now: Optional[float] = None) -> bool:
        current = time.monotonic() if now is None else now
        blocked_until = self._blocked_until.get(ip)
        if blocked_until is None:
            return False
        if current >= blocked_until:
            self._blocked_until.pop(ip, None)
            return False
        return True

    def record_failure(self, ip: str, now: Optional[float] = None) -> float:
        current = time.monotonic() if now is None else now
        self._prune_if_needed(current)
        self._prune_ip(ip, current)
        attempts = self._failures.setdefault(ip, deque())
        attempts.append(current)
        if len(attempts) >= self.max_failures:
            exponent = len(attempts) - self.max_failures
            lockout = min(
                self.base_lockout_seconds * (2**exponent),
                self.max_lockout_seconds,
            )
            self._blocked_until[ip] = current + lockout
            return lockout
        return 0.0

    def record_success(self, ip: str) -> None:
        self._failures.pop(ip, None)
        self._blocked_until.pop(ip, None)


class ConnectionLimiter:
    """Caps the number of concurrent active SSH connections."""

    def __init__(self, max_connections: int) -> None:
        self.max_connections = max(1, max_connections)
        self._active = 0

    @property
    def active(self) -> int:
        return self._active

    def acquire(self) -> bool:
        if self._active >= self.max_connections:
            return False
        self._active += 1
        return True

    def release(self) -> None:
        if self._active > 0:
            self._active -= 1


# 1. Define the session handler (the "server-side" session)
class SSHCertServerSession(asyncssh.SSHServerSession):
    def __init__(
        self,
        conn: asyncssh.SSHServerConnection,
        message: Optional[str] = None,
    ) -> None:
        super().__init__()
        self._conn = conn
        self._message = SETTINGS.post_auth_banner if message is None else message
        self._chan: Optional[asyncssh.SSHServerChannel] = None
        self._close_task: Optional[asyncio.Task] = None

    def connection_made(self, chan: asyncssh.SSHServerChannel):
        self._chan = chan

    def session_started(self) -> None:
        if self._chan is None:
            return
        self._chan.write(self._message)
        self._chan.write_eof()
        self._chan.close()
        self._close_task = asyncio.create_task(self._close_connection())

    async def _close_connection(self):
        try:
            if self._chan is not None:
                await self._chan.wait_closed()
        finally:
            self._conn.close()

    def shell_requested(self):
        # Allow shell requests
        return True

    def exec_requested(self, command: str) -> bool:
        # Allow exec requests so clients receive the banner and disconnect cleanly
        return True


class SSHCertSignerServer(asyncssh.SSHServer):
    def __init__(
        self,
        app_config: config_module.AppConfig,
        rate_limiter: Optional[AuthRateLimiter] = None,
        connection_limiter: Optional[ConnectionLimiter] = None,
        ca_key: Optional[SSHKey] = None,
    ):
        self.app_config: config_module.AppConfig = app_config
        self.user_config: Optional[config_module.UserConfig] = None
        self.user_found: bool = False
        self._username: str = ""
        self._peer_ip: str = "unknown"
        self._rate_limiter = rate_limiter
        self._connection_limiter = connection_limiter
        self._connection_acquired = False
        self._ca_key = ca_key

    def connection_made(self, conn: asyncssh.SSHServerConnection):
        self._conn = conn
        self._peer_ip = _get_peer_ip(conn)

        if self._connection_limiter is not None:
            if not self._connection_limiter.acquire():
                logger.warning(
                    "Rejecting connection from %s: max concurrent connections (%d) reached",
                    self._peer_ip,
                    self._connection_limiter.max_connections,
                )
                conn.close()
                return
            self._connection_acquired = True

        if self._rate_limiter is not None and self._rate_limiter.is_blocked(
            self._peer_ip
        ):
            logger.warning(
                "Rejecting connection from rate-limited peer %s", self._peer_ip
            )
            conn.close()
            return

        logger.info("Connection from %s", self._peer_ip)
        conn.send_auth_banner(SETTINGS.pre_auth_banner)

    async def begin_auth(self, username: str) -> bool:
        self._username = username
        self.user_found = False
        self.user_config = None
        user_config: Optional[config_module.UserConfig] = (
            self.app_config.get_user_full_config(username)
        )
        if user_config is not None:
            self.user_config = user_config
            self.user_found = True
        return True

    def password_auth_supported(self):
        return _get_allow_password_auth()

    def public_key_auth_supported(self):
        return True

    def kbdint_auth_supported(self):
        return False

    async def auth_completed(self) -> None:
        if self._rate_limiter is not None:
            self._rate_limiter.record_success(self._peer_ip)
        self._conn.set_extra_info(username=self._username)
        logger.info(
            "Authentication succeeded for user '%s' from %s",
            self._username,
            self._peer_ip,
        )
        await self._conn.create_agent_listener()

    async def session_requested(self) -> asyncssh.SSHServerSession:
        if self.user_config is None:
            logger.error("Session requested without resolved user configuration")
            return SSHCertServerSession(self._conn, message=SIGNING_ERROR_MESSAGE)

        try:
            agent_connection = await asyncssh.connect_agent(self._conn)
        except (asyncssh.ChannelOpenError, OSError, asyncssh.Error) as exc:
            logger.warning(
                "SSH agent forwarding unavailable for user '%s' from %s: %s",
                self._username,
                self._peer_ip,
                exc,
            )
            return SSHCertServerSession(self._conn, message=MISSING_AGENT_MESSAGE)

        try:
            lifetime = parse_valid_for_seconds(self.user_config.valid_for)
            key_pair = sign_certificate(self.user_config, ca_key=self._ca_key)

            keys = await agent_connection.get_keys()
            for key in keys:
                if key.get_comment() == SETTINGS.installation_id:
                    await agent_connection.remove_keys([key])

            await agent_connection.add_keys(key_pair, lifetime=lifetime)
        except ValueError as exc:
            logger.error(
                "Invalid certificate configuration for user '%s': %s",
                self._username,
                exc,
            )
            return SSHCertServerSession(self._conn, message=SIGNING_ERROR_MESSAGE)
        except (asyncssh.ChannelOpenError, OSError, asyncssh.Error) as exc:
            logger.warning(
                "SSH agent communication failed for user '%s' from %s: %s",
                self._username,
                self._peer_ip,
                exc,
            )
            return SSHCertServerSession(self._conn, message=MISSING_AGENT_MESSAGE)
        finally:
            agent_connection.close()

        return SSHCertServerSession(self._conn)

    async def validate_password(self, username: str, password: str) -> bool:
        if not _get_allow_password_auth():
            return False

        if self._rate_limiter is not None and self._rate_limiter.is_blocked(
            self._peer_ip
        ):
            logger.warning(
                "Blocked password auth attempt for user '%s' from rate-limited peer %s",
                username,
                self._peer_ip,
            )
            return False

        verified = False
        if (
            self.user_found
            and self.user_config is not None
            and self.user_config.password is not None
        ):
            try:
                verified = await asyncio.to_thread(
                    self.user_config.password_verify, password
                )
            except Exception as exc:
                logger.warning(
                    "Password verification error for user '%s': %s", username, exc
                )
                verified = False
        else:
            # Perform dummy scrypt work to mitigate username enumeration timing oracle
            await asyncio.to_thread(_dummy_password_verify, password)

        if verified:
            return True

        if self._rate_limiter is not None:
            self._rate_limiter.record_failure(self._peer_ip)
        logger.warning(
            "Failed password authentication attempt for user '%s' from %s",
            username,
            self._peer_ip,
        )
        return False

    async def validate_public_key(self, username: str, key: SSHKey) -> bool:
        if self._rate_limiter is not None and self._rate_limiter.is_blocked(
            self._peer_ip
        ):
            logger.warning(
                "Blocked public key auth attempt for user '%s' from rate-limited peer %s",
                username,
                self._peer_ip,
            )
            return False

        logger.debug(
            "Public key auth attempt for user '%s' from %s with key type: %s",
            username,
            self._peer_ip,
            key.algorithm,
        )

        if self.user_found and self.user_config is not None and self.user_config.publickey:
            try:
                user_key = asyncssh.import_public_key(self.user_config.publickey)
            except asyncssh.public_key.KeyImportError:
                logger.warning("Invalid public key in config for user '%s'", username)
            else:
                if key == user_key:
                    return True

        if self._rate_limiter is not None:
            self._rate_limiter.record_failure(self._peer_ip)
        return False

    def connection_lost(self, exc: Optional[Exception]) -> None:
        if self._connection_acquired and self._connection_limiter is not None:
            self._connection_limiter.release()
            self._connection_acquired = False

        if exc:
            logger.error("Connection lost from %s: %s", self._peer_ip, exc)
        else:
            logger.info("Connection closed from %s.", self._peer_ip)


def sign_certificate(
    user_config: config_module.UserConfig,
    ca_key: Optional[SSHKey] = None,
) -> Tuple[SSHKey, SSHOpenSSHCertificate]:
    lifetime_seconds = parse_valid_for_seconds(user_config.valid_for)
    new_user_key: SSHKey = asyncssh.generate_private_key("ssh-ed25519")
    ca: SSHKey = ca_key if ca_key is not None else get_ca_private_key()
    principals = user_config.principals or [user_config.username]

    serial = secrets.randbits(63) or 1
    key_id = f"{SETTINGS.installation_id}:{user_config.username}:{serial}"

    now_utc = datetime.now(timezone.utc)
    valid_after = now_utc - timedelta(seconds=30)
    valid_before = now_utc + timedelta(seconds=lifetime_seconds)

    requested_extensions = set(user_config.extensions or [])
    extension_kwargs = {
        kwarg: (ext_name in requested_extensions)
        for ext_name, kwarg in _EXTENSION_FLAGS.items()
    }

    user_certificate: SSHOpenSSHCertificate = ca.generate_user_certificate(
        new_user_key,
        key_id=key_id,
        serial=serial,
        principals=principals,
        valid_after=valid_after,
        valid_before=valid_before,
        **extension_kwargs,
    )
    new_user_key.set_comment(SETTINGS.installation_id)

    return new_user_key, user_certificate


class EntryPoint:
    def __init__(self) -> None:
        self.app_config: config_module.AppConfig
        self.rate_limiter = AuthRateLimiter()
        self.connection_limiter = ConnectionLimiter(_get_max_connections())
        self._stop_event = asyncio.Event()
        self._server: Optional[asyncssh.SSHAcceptor] = None
        self._ca_key: Optional[SSHKey] = None
        self.load_config()

    def request_shutdown(self) -> None:
        logger.info("Shutdown requested; stopping server...")
        self._stop_event.set()

    def load_config(self):
        self.app_config = config_module.AppConfig.load_config(SETTINGS.config_file)
        logger.info("Configuration loaded successfully")

    async def reload_config(self):
        try:
            new_config = config_module.AppConfig.load_config(SETTINGS.config_file)
        except (yaml.YAMLError, ValidationError, OSError, ValueError, TypeError, AttributeError) as exc:
            logger.error(
                "Failed to reload configuration from '%s'; keeping previous configuration: %s",
                SETTINGS.config_file,
                exc,
            )
            return
        self.app_config = new_config
        logger.info("Configuration reloaded successfully")

    async def monitor_conf_dir(
        self,
        directory: Path,
        stop_event: Optional[asyncio.Event] = None,
    ):
        event = stop_event or self._stop_event
        async for _ in awatch(
            directory,
            watch_filter=ConfigFilter(SETTINGS.config_file),
            recursive=False,
            force_polling=False,
            stop_event=event,
        ):
            await self.reload_config()

    async def start_server(self):
        """Start the SSH server and wait until shutdown is requested."""
        check_key_file_permissions(SETTINGS.ca_private_key_file, "CA private key")
        check_key_file_permissions(SETTINGS.host_private_key_file, "Host private key")
        self._ca_key = get_ca_private_key()

        options: asyncssh.SSHServerConnectionOptions = SSHServerConnectionOptions(
            server_factory=lambda: SSHCertSignerServer(
                app_config=self.app_config,
                rate_limiter=self.rate_limiter,
                connection_limiter=self.connection_limiter,
                ca_key=self._ca_key,
            ),
            server_version=SETTINGS.server_version,
            server_host_keys=SETTINGS.host_private_key_file,
            agent_forwarding=True,
            connect_timeout="5s",
            login_timeout="10s",
        )
        server = await asyncssh.listen(
            str(SETTINGS.listen_address),
            SETTINGS.listen_port,
            reuse_address=True,
            options=options,
        )
        self._server = server
        logger.info(
            "SSH server listening on %s:%s",
            SETTINGS.listen_address,
            SETTINGS.listen_port,
        )
        try:
            await self._stop_event.wait()
        finally:
            server.close()
            await server.wait_closed()


class ConfigFilter(DefaultFilter):
    def __init__(self, config_file: Optional[Path] = None) -> None:
        super().__init__()
        self._config_file = Path(config_file or SETTINGS.config_file).resolve()

    def __call__(self, change: Change, path: str) -> bool:
        return (
            super().__call__(change, path)
            and Path(path).resolve() == self._config_file
            and change in (Change.added, Change.modified)
        )


async def main():
    """Main function to start the SSH certificate signing server."""
    entry_point = EntryPoint()
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, entry_point.request_shutdown)
        except NotImplementedError:
            pass

    async with asyncio.TaskGroup() as tg:
        tg.create_task(entry_point.monitor_conf_dir(SETTINGS.config_directory))
        tg.create_task(entry_point.start_server())


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Server shutting down...")
    except Exception:
        logger.exception("Fatal server error")
        sys.exit(1)
