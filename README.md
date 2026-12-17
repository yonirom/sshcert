# sshcert

**Short-lived OpenSSH user certificates, minted on demand and injected straight into your local `ssh-agent`.**

`sshcert` is a lightweight SSH Certificate Authority (CA) signing server written in Python with [`asyncssh`](https://asyncssh.readthedocs.io/). Authenticate to `sshcert` over SSH with agent forwarding enabled (`ssh -A`), and it generates an ephemeral `ed25519` keypair in memory, signs a short-lived OpenSSH user certificate with your CA key, loads it into your local `ssh-agent`, and disconnects immediately.

## Table of Contents

- [What is `sshcert` & Why Use SSH Certificates?](#what-is-sshcert--why-use-ssh-certificates)
- [Architecture & End-to-End Flow](#architecture--end-to-end-flow)
- [Quick Start](#quick-start)
  - [1. Generate CA and Server Host Keys](#1-generate-ca-and-server-host-keys)
  - [2. Configure Target SSH Servers](#2-configure-target-ssh-servers)
  - [3. Create `config.yaml` and `.env`](#3-create-configyaml-and-env)
  - [4. Run `sshcert`](#4-run-sshcert)
  - [5. Request and Inspect a Certificate](#5-request-and-inspect-a-certificate)
- [Configuration Reference](#configuration-reference)
  - [Environment Variables & `.env`](#environment-variables--env)
  - [`config.yaml` Schema](#configyaml-schema)
  - [OpenSSH Certificate Extensions](#openssh-certificate-extensions)
- [Admin CLI Reference (`cli.py` / `sshcert-cli`)](#admin-cli-reference-clipy--sshcert-cli)
- [Security Model & Best Practices](#security-model--best-practices)
- [Troubleshooting & FAQ](#troubleshooting--faq)
- [Development & Testing](#development--testing)
- [License](#license)

---

## What is `sshcert` & Why Use SSH Certificates?

Managing static SSH public keys across a fleet of servers does not scale well:

- **`authorized_keys` sprawl**: Onboarding or offboarding a single engineer means touching `~/.ssh/authorized_keys` on every host.
- **Long-lived credentials**: Static SSH keys never expire on their own; a leaked laptop key remains valid until manually hunted down and removed.
- **Painful rotation & auditing**: Knowing who can access which Unix account—and revoking that access cleanly—becomes a chore.

**OpenSSH certificates** (supported natively by standard `sshd` since OpenSSH 5.4) solve this by introducing a lightweight Certificate Authority:

- **One CA key on target hosts**: Target servers only trust a single public key (`TrustedUserCAKeys /etc/ssh/ca.pub`). No more syncing per-user `authorized_keys` files.
- **Short-lived by default**: Certificates expire automatically (for example after `8h` or `1d`), shrinking the blast radius of a compromised workstation.
- **Zero client-side key juggling**: `sshcert` mints a fresh `ed25519` keypair in memory on every login and injects the key + signed certificate straight into your local `ssh-agent`, evicting any previous certificate from the same signer.
- **Fine-grained, auditable access**: Each certificate embeds allowed target usernames (`principals`), explicit session permissions (`extensions`), a unique 63-bit `serial`, and an audit-friendly `key_id`.

---

## Architecture & End-to-End Flow

```mermaid
sequenceDiagram
    actor User
    participant Agent as Local ssh-agent
    participant Signer as sshcert CA Server
    participant Target as Target SSH Server

    User->>Signer: ssh -A alice@sshcert -p 2222
    Signer-->>User: Pre-auth banner
    User->>Signer: Authenticate (public key or password)
    Signer->>Signer: Generate ephemeral ed25519 keypair in memory
    Signer->>Signer: Sign OpenSSH user cert with CA key<br/>(serial, key_id, principals, extensions, validity)
    Signer->>Agent: Query keys via forwarded ssh-agent channel
    Signer->>Agent: Evict previous key matching INSTALLATION_ID
    Signer->>Agent: Add new ephemeral key + cert (with lifetime)
    Signer-->>User: Post-auth banner & immediate disconnect
    User->>Target: ssh alice@target-host
    Target->>Agent: Verify cert signature via TrustedUserCAKeys
    Target-->>User: Access granted
```

### What happens under the hood

1. **Connect with agent forwarding**: The client connects to `sshcert` using `ssh -A` (forwarding their local `ssh-agent`). The server enforces concurrent connection limits (`MAX_CONNECTIONS`), per-IP failed-auth rate limits, and short handshake/login timeouts (`5s` connect, `10s` login).
2. **Authenticate**: `sshcert` looks up the user in `config.yaml` and verifies either their registered SSH public key or their `scrypt`-hashed password (when `ALLOW_PASSWORD_AUTH=true`).
3. **Mint ephemeral key & certificate**: On success, `sshcert` generates a brand-new `ssh-ed25519` keypair in memory and signs an OpenSSH user certificate with the cached CA private key:
   - **`serial`**: A cryptographically random 63-bit positive integer (`secrets.randbits(63) or 1`), uniquely identifying the certificate for logging and OpenSSH KRL revocation.
   - **`key_id`**: Formatted as `<INSTALLATION_ID>:<username>:<serial>` so target `sshd` logs clearly record which signer, user, and serial authenticated.
   - **`principals`**: Resolved from the user's `principals`, falling back to `default.principals`, and finally to `[<username>]` if both are empty.
   - **`extensions`**: Least-privilege by default—each of the 5 standard OpenSSH extensions is explicitly enabled **only** if listed in the user's effective `extensions`, and explicitly disabled otherwise.
   - **Validity window (UTC)**: `valid_after` is set to `now_utc - 30s` (30 seconds of clock-skew tolerance so certs work immediately across hosts with minor NTP drift), and `valid_before` is `now_utc + valid_for`.
4. **Rotate & expire in `ssh-agent`**: `sshcert` tags the ephemeral key comment with `INSTALLATION_ID`, removes any existing key in the forwarded `ssh-agent` with that comment, and adds the new `(key, certificate)` pair with `lifetime=<valid_for_seconds>` so `ssh-agent` automatically purges it upon expiry.
5. **Disconnect immediately**: `sshcert` prints `POST_AUTH_BANNER` and closes the connection—no shell or command is ever executed on the signing server.
6. **Hot-reload `config.yaml`**: In the background, `sshcert` watches `config.yaml` with `watchfiles` and reloads changes automatically with zero downtime. If an edited `config.yaml` contains invalid YAML or fails validation, `sshcert` logs an error and keeps serving the previous valid configuration.

---

## Quick Start

### 1. Generate CA and Server Host Keys

Create a `keys/` directory and generate two separate `ed25519` keypairs—one for your Certificate Authority (`keys/ca`) and one for the `sshcert` server's own SSH host identity (`keys/hostfile`):

```bash
mkdir -p keys

# 1. Certificate Authority keypair (optionally protect with a passphrase)
ssh-keygen -t ed25519 -f keys/ca -C "sshcert-ca"

# 2. SSH server host keypair (unencrypted so the server can start unattended)
ssh-keygen -t ed25519 -f keys/hostfile -N "" -C "sshcert-host"

# 3. Restrict private key permissions (sshcert warns if group/other bits are set)
chmod 600 keys/ca keys/hostfile
```

> **Important:** Distribute **only** `keys/ca.pub` to target servers. Keep `keys/ca` strictly private on the signing server. If you set a passphrase on `keys/ca`, supply it to `sshcert` via `CA_PRIVATE_KEY_PASSPHRASE`.

### 2. Configure Target SSH Servers

Copy `keys/ca.pub` to each target server and configure `sshd` to trust it:

```bash
# On each target server:
sudo install -m 644 ca.pub /etc/ssh/ca.pub
```

Add the following to `/etc/ssh/sshd_config` (or a drop-in file such as `/etc/ssh/sshd_config.d/sshcert.conf`):

```sshdconfig
TrustedUserCAKeys /etc/ssh/ca.pub
```

Validate the configuration and reload `sshd`:

```bash
sudo sshd -t && sudo systemctl reload sshd
```

#### How `principals` map to Linux usernames

By default, `sshd` checks whether the **target Linux username** you are logging in as (e.g., `ssh deploy@server`) appears in the certificate's `principals` list. For example:

- If Alice's certificate has `principals: [alice, deploy]`, she can run both `ssh alice@server` and `ssh deploy@server` (assuming those Unix accounts exist on `server`).
- If a user's `principals` list is empty (and `default.principals` is empty), `sshcert` automatically sets `principals: [<username>]`.

For role-based access (mapping logical principals like `prod-admin` or `ops` to a local Linux account like `ubuntu` or `root`), configure `AuthorizedPrincipalsFile` on the target server:

```sshdconfig
# /etc/ssh/sshd_config.d/sshcert.conf
TrustedUserCAKeys /etc/ssh/ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
```

Then list which certificate principals are allowed to log in as each local user—one principal per line:

```bash
sudo mkdir -p /etc/ssh/auth_principals
printf 'prod-admin\ndeploy\n' | sudo tee /etc/ssh/auth_principals/ubuntu
```

### 3. Create `config.yaml` and `.env`

Copy the example configuration file and customize it (or manage users with [`cli.py`](#admin-cli-reference-clipy--sshcert-cli)):

```bash
cp config.example.yaml config.yaml
chmod 600 config.yaml
```

Example `config.yaml`:

```yaml
default:
  extensions:
    - permit-pty
    - permit-port-forwarding
  valid_for: 8h

users:
  alice:
    publickey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePlaceholderKeyForAlice000000000000 alice@example.com"
    principals:
      - alice
      - deploy

  bob:
    # Generate a real hash via: uv run python cli.py create bob --password-stdin
    password: "$scrypt$n=32768,r=8,p=1$<salt>$<digest>"
    principals:
      - bob
    extensions:
      - permit-pty
      - permit-port-forwarding
      - permit-agent-forwarding
    valid_for: 4h

  # Example: explicitly disable ALL extensions (overrides default.extensions)
  tunnel_only:
    publickey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePlaceholderKeyForTunnel00000000000 tunnel@example.com"
    principals:
      - tunnel
    extensions: []
    valid_for: 1h
```

Key inheritance & reload behaviors:

- **Default inheritance**: Any user omitting `principals`, `extensions`, or `valid_for` (or setting them to `null`) inherits the value from `default`.
- **Explicit empty override**: Setting `extensions: []` on a user explicitly overrides `default.extensions` and grants **zero** extensions (e.g., for restricted accounts).
- **Automatic hot-reload**: Editing `config.yaml` (or running `cli.py`) reloads users and defaults automatically—no server restart required.

Optionally create a `.env` file to customize server settings:

```dotenv
INSTALLATION_ID=myorg-ca
LISTEN_ADDRESS=0.0.0.0
LISTEN_PORT=2222
LOG_LEVEL=INFO
ALLOW_PASSWORD_AUTH=true
# CA_PRIVATE_KEY_PASSPHRASE=your-ca-passphrase
```

### 4. Run `sshcert`

#### Option A: Run locally with `uv`

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/):

```bash
uv sync --frozen
uv run python main.py
```

By default, `sshcert` listens on `0.0.0.0:2222`, reads `config.yaml`, and loads keys from `./keys/ca` and `./keys/hostfile`.

> **Tip:** `pyproject.toml` also defines `[project.scripts]` entrypoints (`sshcert` and `sshcert-cli`) if you install the project as a package.

#### Option B: Run with Docker Compose

The included `docker-compose.yml` runs the hardened non-root image (`ghcr.io/yonirom/sshcert:latest`) with a read-only root filesystem, all Linux capabilities dropped, and a built-in TCP healthcheck.

Place your keys in `./keys/` (`ca` and `hostfile`), your config in `./config/config.yaml`, and an optional `.env` file in the project root, then start the service:

```bash
docker compose up -d
```

```yaml
# docker-compose.yml
services:
  sshcert:
    container_name: sshcert
    image: ghcr.io/yonirom/sshcert:latest
    ports:
      - "2222:2222"
    environment:
      - CONFIG_FILE=/config/config.yaml
      - CA_PRIVATE_KEY_FILE=/keys/ca
      - HOST_PRIVATE_KEY_FILE=/keys/hostfile
    volumes:
      - ./.env:/app/.env:ro
      - ./keys:/keys:ro
      - ./config:/config
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp
    restart: unless-stopped
```

### 5. Request and Inspect a Certificate

Ensure your local `ssh-agent` is running (`ssh-add -l`), then connect to `sshcert` with agent forwarding (`-A`):

```bash
ssh -A -p 2222 alice@your-sshcert-host
```

For daily use, add a dedicated host block to `~/.ssh/config` so `ForwardAgent yes` is scoped **only** to your signing server:

```sshconfig
Host cert
    HostName your-sshcert-host
    Port 2222
    User alice
    ForwardAgent yes
```

Now requesting or renewing a certificate is a single command:

```bash
ssh cert
```

Inspect the injected key and signed certificate in your local `ssh-agent`:

```bash
# List keys and certificates currently loaded in ssh-agent
ssh-add -L

# Inspect the certificate's serial, key_id, principals, extensions, and validity window
ssh-add -L | grep ssh-ed25519-cert | ssh-keygen -L -f -
```

You can now connect to any target host trusting your CA:

```bash
ssh alice@target-server
```

---

## Configuration Reference

### Environment Variables & `.env`

Settings are loaded from environment variables or a `.env` file via `pydantic-settings` (variable names are case-insensitive; unknown extra keys are ignored).

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `INSTALLATION_ID` | `str` | `homenet` | Key comment attached in `ssh-agent`, prefix of certificate `key_id` (`<id>:<user>:<serial>`), and identifier used to evict older certificates from this signer on renewal. |
| `CONFIG_FILE` | `Path` | `config.yaml` | Path to the YAML users/defaults configuration file. |
| `CA_PRIVATE_KEY_FILE` | `Path` | `./keys/ca` | Path to the CA private key used to sign user certificates. Cached in memory and reloaded automatically if file mtime changes. |
| `HOST_PRIVATE_KEY_FILE` | `Path` | `./keys/hostfile` | Path to the SSH server host private key. |
| `LISTEN_ADDRESS` | `IPv4/IPv6` | `0.0.0.0` | IP address the SSH server binds to. |
| `LISTEN_PORT` | `int` | `2222` | TCP port the SSH server listens on (`1`–`65535`). |
| `PRE_AUTH_BANNER` | `str` | *(built-in ASCII banner)* | Banner displayed to clients before authentication. |
| `POST_AUTH_BANNER` | `str` | `Signed SSH key added to your local agent. Bye` | Message printed after certificate injection, right before disconnecting. |
| `SERVER_VERSION` | `str` | `SSHCert-v0.1.0` | SSH server version string advertised during the protocol handshake. |
| `LOG_LEVEL` | `str` | `INFO` | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). |
| `ALLOW_PASSWORD_AUTH` | `bool` | `true` | Enables or disables SSH password authentication. Set to `false` to enforce public-key-only authentication. |
| `CA_PRIVATE_KEY_PASSPHRASE` | `str \| null` | `null` | Optional passphrase for decrypting an encrypted CA private key. |
| `MAX_CERT_VALID_FOR` | `str` | `24h` | Validated positive OpenSSH/asyncssh duration string for maximum certificate lifetime settings. |
| `MAX_CONNECTIONS` | `int` | `100` | Maximum concurrent active SSH connections (minimum `1`; read directly from the environment in `main.py`). |

### `config.yaml` Schema

#### `default` section

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `principals` | `list[str]` | `[]` | Default certificate principals (non-empty strings). |
| `extensions` | `list[str]` | `[]` | Default OpenSSH certificate extensions granted to users. |
| `valid_for` | `str` | `1d` | Default certificate lifetime (positive duration, e.g. `30m`, `8h`, `1d`, `7d`; max `30d` enforced by `config.py`). |

#### `users.<username>` section

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `password` | `str \| null` | `null` | `scrypt` password hash generated by `cli.py`. |
| `publickey` | `str \| null` | `null` | Authorized OpenSSH public key for authenticating to `sshcert`. Validated on load: rejects malformed keys, weak DSA (`ssh-dss`) keys, and RSA keys smaller than `2048` bits. |
| `principals` | `list[str] \| null` | *(inherits `default`)* | User-specific principals overriding `default.principals`. If empty in both user and `default`, defaults to `[<username>]`. |
| `extensions` | `list[str] \| null` | *(inherits `default`)* | User-specific extensions overriding `default.extensions`. Set `[]` explicitly to grant no extensions. |
| `valid_for` | `str \| null` | *(inherits `default`)* | User-specific certificate lifetime overriding `default.valid_for` (max `30d` enforced by `config.py`). |

### OpenSSH Certificate Extensions

`sshcert` applies **least-privilege defaults**: any extension **not** listed in the user's effective `extensions` list is explicitly set to `False` when signing the certificate.

| Extension | Effect on Target SSH Servers |
| --- | --- |
| `permit-pty` | Allows interactive terminal (PTY) allocation for shell sessions. |
| `permit-port-forwarding` | Allows local, remote, and dynamic TCP port forwarding (`-L`, `-R`, `-D`). |
| `permit-agent-forwarding` | Allows SSH agent forwarding (`-A`) on target hosts. |
| `permit-X11-forwarding` | Allows X11 GUI forwarding (`-X`, `-Y`). |
| `permit-user-rc` | Allows execution of `~/.ssh/rc` on login. |

---

## Admin CLI Reference (`cli.py` / `sshcert-cli`)

`cli.py` manages `config.yaml` safely—validating public keys, hashing passwords with OWASP-recommended `scrypt`, and writing updates **atomically with `0600` permissions** so a running `sshcert` instance hot-reloads cleanly.

```bash
uv run python cli.py [--config-file PATH] COMMAND [ARGS]...
```

- `--config-file` defaults to `config.yaml` and also honors the `CONFIG_FILE` environment variable.
- If the config file does not exist yet, `cli.py` initializes a fresh configuration and creates the file on save.

> **Security warning — `--password-stdin` vs `--password`:** Always prefer `--password-stdin`. Passing `--password` on the command line is deprecated because plaintext passwords leak into shell history and system process listings (`ps`).

> **Duration syntax (`--valid-for`):** Uses `asyncssh` / OpenSSH duration units (`s`, `m`, `h`, `d`, `w` — e.g. `30m`, `8h`, `1d`, `7d`). **Always include a unit**: bare numbers like `8` are interpreted as **8 seconds**, not 8 hours!

### `create` — Add a User

```bash
uv run python cli.py create <username> [OPTIONS]
```

| Option | Description |
| --- | --- |
| `--password-stdin` | Read password from stdin (hidden prompt with confirmation on a TTY, or read from a pipe non-interactively). Mutually exclusive with `--password`. |
| `--password TEXT` | *(Deprecated)* Pass password directly on the command line. |
| `--publickey TEXT` | SSH public key string (validated before saving). Mutually exclusive with `--publickey-file`. |
| `--publickey-file PATH` | Path to a `.pub` file containing the user's SSH public key (validated before saving). |
| `--principals TEXT` | Comma-separated list of principals (whitespace trimmed, empty items ignored). |
| `--extensions TEXT` | Comma-separated list of extensions (whitespace trimmed, empty items ignored). |
| `--valid-for TEXT` | Certificate validity duration (e.g., `30m`, `8h`, `1d`, `7d`). |

```bash
# Interactive hidden password prompt + public key file
uv run python cli.py create alice \
  --password-stdin \
  --publickey-file ~/.ssh/id_ed25519.pub \
  --principals alice,deploy \
  --extensions permit-pty,permit-port-forwarding \
  --valid-for 8h

# Non-interactive creation via piped stdin
printf '%s\n' "$USER_PASSWORD" | uv run python cli.py create ci_bot \
  --password-stdin \
  --principals deploy \
  --valid-for 30m
```

### `update` — Modify an Existing User

Accepts the same options as `create`. Provided options replace the corresponding fields; omitted options remain unchanged.

```bash
# Expand principals and shorten certificate lifetime
uv run python cli.py update alice --principals alice,deploy,ops --valid-for 4h

# Rotate password interactively
uv run python cli.py update alice --password-stdin

# Replace public key from file
uv run python cli.py update alice --publickey-file ./alice_new.pub
```

### `delete` — Remove a User or Clear Specific Overrides

- **Without field flags**: deletes the entire user (prompts for confirmation unless `-y` / `--yes` is passed).
- **With one or more field flags** (`--password`, `--publickey`, `--principals`, `--extensions`, `--valid-for`): clears only those fields so `principals`, `extensions`, and `valid_for` revert to `default`.

```bash
# Delete an entire user (interactive confirmation)
uv run python cli.py delete ci_bot

# Delete an entire user without prompting
uv run python cli.py delete ci_bot --yes

# Clear specific fields on a user (reverts extensions and valid_for to defaults)
uv run python cli.py delete alice --password --extensions --valid-for
```

### `show` — Inspect Configuration

Prints configuration as YAML. Stored password hashes are **always redacted** as `<redacted>`.

```bash
# Show defaults and all users
uv run python cli.py show all

# Show only the default section
uv run python cli.py show defaults

# Show the effective merged configuration for a specific user (with defaults applied)
uv run python cli.py show user alice
```

---

## Security Model & Best Practices

### Protecting the CA Private Key

Anyone who possesses `keys/ca` can sign valid certificates for **any principal** on every server trusting `ca.pub`.

- Encrypt `keys/ca` with a strong passphrase and supply it via `CA_PRIVATE_KEY_PASSPHRASE` (e.g., from a secret manager or locked-down `.env`).
- Enforce `chmod 600` on `keys/ca`, `keys/hostfile`, and `config.yaml`.
- Mount `./keys:/keys:ro` read-only in containers and restrict SSH/root access to the signing host.

### Built-in Defenses

- **OWASP-recommended `scrypt` password hashing**: New hashes use `scrypt` (`N=32768`, `r=8`, `p=1`, 16-byte random salt, 64-byte derived key) stored in versioned `$scrypt$n=32768,r=8,p=1$<salt>$<digest>` format, compared in constant time via `hmac.compare_digest` on a worker thread (legacy `N=16384` base64 hashes remain supported for verification).
- **Username-enumeration timing-oracle mitigation**: When password auth is attempted for an unknown user or a user without a password, `sshcert` performs dummy `scrypt` work before rejecting.
- **Per-IP failed-auth rate limiting**: 5 failed authentication attempts from an IP within a 5-minute sliding window trigger exponential backoff lockouts starting at 15 seconds and capping at 5 minutes (reset on successful auth).
- **Connection & timeout caps**: Enforces a concurrent connection cap (`MAX_CONNECTIONS`, default `100`) along with `5s` connect and `10s` login timeouts.
- **Strong key enforcement**: Public key validation rejects DSA (`ssh-dss`) keys and RSA keys smaller than 2048 bits.
- **Least-privilege extensions**: Unlisted OpenSSH certificate extensions are explicitly disabled.
- **KRL revocation support**: Every certificate receives a unique 63-bit random `serial` and structured `key_id`, enabling emergency revocation via OpenSSH Key Revocation Lists (`ssh-keygen -k`) if needed before a certificate expires.
- **Hardened container image**: Runs as non-root user `app` (`UID/GID 10001`, `/usr/sbin/nologin`); `docker-compose.yml` enables `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.

### Agent Forwarding (`ssh -A`) Trade-offs

Forwarding your `ssh-agent` (`ssh -A`) temporarily allows the remote host to request signatures from—and add keys to—your local agent while the connection is open.

- `sshcert` minimizes this window by injecting the signed certificate and **disconnecting immediately** (no interactive shell is ever spawned).
- **Never** set `ForwardAgent yes` globally (`Host *`) in `~/.ssh/config`. Scope it strictly to the dedicated `Host cert` block pointing at your trusted `sshcert` server.
- Prefer public-key authentication (or FIDO2/hardware keys) and set `ALLOW_PASSWORD_AUTH=false` if you don't need password logins.

---

## Troubleshooting & FAQ

### `SSH agent forwarding is not available`

You connected without `-A` (or `ForwardAgent yes`), or no local `ssh-agent` is running.

```bash
# Verify your local agent is running
eval "$(ssh-agent -s)"   # if SSH_AUTH_SOCK is unset
ssh-add -l

# Reconnect with -A
ssh -A -p 2222 alice@your-sshcert-host
```

### Target server rejects my certificate (`Permission denied (publickey)`)

Check the following in order:

1. **Confirm the cert is loaded and not expired**:
   ```bash
   ssh-add -L | grep ssh-ed25519-cert | ssh-keygen -L -f -
   ```
2. **Check `Principals`**: The target Unix username (or an entry in `AuthorizedPrincipalsFile`) must match one of the principals listed in the certificate.
3. **Check `sshd` configuration on the target host**:
   ```bash
   sudo sshd -T | grep -E 'trustedusercakeys|authorizedprincipalsfile'
   sudo journalctl -u sshd -n 50 --no-pager
   ```
4. **Verify CA public key match**: Compare the `Signing CA` fingerprint from `ssh-keygen -L` against `ssh-keygen -lf /etc/ssh/ca.pub` on the target host.

### My certificate expired in a few seconds! (`valid_for` syntax)

`valid_for` uses OpenSSH/`asyncssh` time intervals. A bare number without a unit suffix (like `8` or `24`) is parsed as **seconds**, not hours. Always include a unit such as `30m`, `8h`, `1d`, or `7d`.

### Warning: `... private key file has overly permissive permissions`

On startup, `sshcert` checks `CA_PRIVATE_KEY_FILE` and `HOST_PRIVATE_KEY_FILE` and logs a warning if group or world permission bits are set (`mode & 0o077`). Fix with:

```bash
chmod 600 keys/ca keys/hostfile
```

### What happens if I save a broken `config.yaml` while `sshcert` is running?

`sshcert` validates the reloaded YAML before swapping it in. If the file has a syntax error or fails schema validation (e.g., invalid `valid_for` or weak RSA key), `sshcert` logs an `ERROR` message and **continues running with the previous valid configuration** until you save a valid file.

### Server fails to start with a passphrase-protected CA key

If `keys/ca` was generated with a passphrase, set `CA_PRIVATE_KEY_PASSPHRASE` in your environment or `.env` file before starting `sshcert`.

---

## Development & Testing

Install dependencies (including dev tools) with [`uv`](https://docs.astral.sh/uv/):

```bash
uv sync --frozen
```

Run the full `unittest` suite (`test_cli.py`, `test_config.py`, `test_server.py`):

```bash
uv run python -m unittest discover -v -p "test_*.py"
```

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
