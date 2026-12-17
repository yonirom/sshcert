# sshcert

**sshcert** is a lightweight SSH Certificate Authority (CA) signing server written in Python with [`asyncssh`](https://asyncssh.readthedocs.io/). Authenticate to `sshcert` over SSH with agent forwarding enabled, and it mints an ephemeral `ed25519` keypair, signs a short-lived OpenSSH user certificate with your CA key, injects it directly into your local `ssh-agent`, and disconnects.

## Why SSH Certificates?

Managing static SSH keys across a fleet of servers does not scale cleanly:

- **No `authorized_keys` sprawl**: Target servers only need to trust a single CA public key (`TrustedUserCAKeys`). Adding, modifying, or offboarding users happens in one place.
- **Short-lived credentials by default**: Certificates expire automatically (e.g., after `8h` or `1d`), limiting the blast radius of a compromised laptop or session without manual key rotation.
- **Zero client-side key juggling**: Ephemeral keys and signed certificates live only in memory inside your local `ssh-agent` and are replaced automatically on every renewal.
- **Fine-grained access control**: Each certificate encodes allowed Unix usernames (`principals`) and OpenSSH session capabilities (`extensions`).

---

## How It Works

```mermaid
sequenceDiagram
    actor User
    participant Agent as Local ssh-agent
    participant Signer as sshcert Server
    participant Target as Target SSH Server

    User->>Signer: ssh -A user@sshcert -p 2222
    Signer-->>User: Pre-auth banner
    User->>Signer: Authenticate (public key or password)
    Signer->>Signer: Generate ephemeral ed25519 keypair
    Signer->>Signer: Sign user cert with CA private key<br/>(principals, extensions, valid_for)
    Signer->>Agent: Query keys via forwarded agent
    Signer->>Agent: Evict previous key matching installation_id
    Signer->>Agent: Inject new ephemeral key + signed cert
    Signer-->>User: Post-auth banner & disconnect
    User->>Target: ssh target-host
    Target->>Agent: Verify certificate against TrustedUserCAKeys
    Target-->>User: Access granted
```

1. **Connect with agent forwarding**: The user connects to `sshcert` with `ssh -A` (forwarding their local `ssh-agent`).
2. **Authenticate**: `sshcert` authenticates the user against `config.yaml` using their registered SSH public key or scrypt-hashed password.
3. **Generate & sign**: On success, `sshcert` generates a fresh ephemeral `ssh-ed25519` keypair in memory and signs a user certificate with the CA private key, applying the user's effective `principals`, `extensions`, and `valid_for` lifetime.
4. **Rotate in `ssh-agent`**: `sshcert` connects back through the forwarded agent channel, removes any existing key whose comment matches `INSTALLATION_ID`, and adds the new ephemeral key and certificate (tagged with `INSTALLATION_ID`).
5. **Disconnect**: `sshcert` prints the post-auth banner and closes the connection immediately (no shell is spawned).
6. **Access target hosts**: The user connects to any SSH server configured with `TrustedUserCAKeys`; `sshd` verifies the CA signature, principal, and validity window automatically.

---

## Quick Start

### 1. Generate CA and Server Host Keys

Create a `keys/` directory and generate two separate `ed25519` keypairs—one for your Certificate Authority (`ca`) and one for the `sshcert` server's own SSH host identity (`hostfile`):

```bash
mkdir -p keys

# Certificate Authority keypair (keep keys/ca strictly private)
ssh-keygen -t ed25519 -f keys/ca -C "sshcert-ca"

# SSH server host keypair
ssh-keygen -t ed25519 -f keys/hostfile -N "" -C "sshcert-host"

# Lock down private key permissions
chmod 600 keys/ca keys/hostfile
```

> **Note:** Distribute **only** `keys/ca.pub` to target servers. Never copy the `keys/ca` private key off the signing host.

### 2. Configure Target SSH Servers

Copy `keys/ca.pub` to each target host (for example, `/etc/ssh/ca.pub`) and configure `sshd` to trust it:

```bash
# On each target server:
sudo install -m 644 ca.pub /etc/ssh/ca.pub
```

Add the following line to `/etc/ssh/sshd_config` (or a drop-in file under `/etc/ssh/sshd_config.d/sshcert.conf`):

```sshdconfig
TrustedUserCAKeys /etc/ssh/ca.pub
```

Validate the configuration and reload `sshd`:

```bash
sudo sshd -t && sudo systemctl reload sshd
```

### 3. Configure `config.yaml`

Create a `config.yaml` defining global defaults under `default` and individual accounts under `users` (or let `cli.py` create and manage it for you):

```yaml
default:
  extensions:
    - permit-pty
    - permit-port-forwarding
  valid_for: 8h

users:
  alice:
    publickey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePlaceholderKeyForAlice0000000000000 alice@example.com"
    principals:
      - alice
      - deploy
  bob:
    password: "<generated-by-cli.py>"
    publickey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePlaceholderKeyForBob000000000000000 bob@example.com"
    principals:
      - bob
      - admin
    extensions:
      - permit-pty
      - permit-port-forwarding
      - permit-agent-forwarding
    valid_for: 4h
```

Key behaviors:
- **Default inheritance**: Any user omitting `principals`, `extensions`, or `valid_for` inherits from `default`. If `principals` is empty in both the user entry and `default`, the username itself is used as the sole principal.
- **Automatic hot-reload**: `sshcert` watches `config.yaml` via `watchfiles` and reloads changes automatically—no server restart required when adding, updating, or removing users.

### 4. Run `sshcert`

#### Option A: Run locally with `uv`

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/):

```bash
uv sync --frozen
uv run python main.py
```

By default, `sshcert` listens on `0.0.0.0:2222`, reads `config.yaml`, and loads keys from `./keys/ca` and `./keys/hostfile`.

#### Option B: Run with Docker Compose

Prepare your `./keys` directory (containing `ca` and `hostfile`), `./config/config.yaml`, and an optional `.env` file, then start the container:

```yaml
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
    restart: unless-stopped
```

```bash
docker compose up -d
```

### 5. Obtain and Verify a Certificate

Ensure your local `ssh-agent` is running, then connect with agent forwarding (`-A`):

```bash
ssh -A -p 2222 alice@your-sshcert-host
```

For convenience, add a host alias to `~/.ssh/config` so you only ever forward your agent to the trusted signing server:

```sshconfig
Host cert
    HostName your-sshcert-host
    Port 2222
    User alice
    ForwardAgent yes
```

Then request or refresh a certificate with:

```bash
ssh cert
```

Verify that the certificate is loaded in your local `ssh-agent` and inspect its principals, extensions, and validity window:

```bash
# List keys and certificates currently in ssh-agent
ssh-add -L

# Inspect the signed certificate details
ssh-add -L | grep ssh-ed25519-cert | ssh-keygen -L -f -
```

You can now SSH directly into any target server that trusts your CA:

```bash
ssh alice@target-server
```

---

## Configuration Reference

### Environment Variables / `.env`

Settings are loaded from environment variables or a `.env` file via `pydantic-settings` (environment variable names are case-insensitive).

| Variable | Default | Description |
| --- | --- | --- |
| `INSTALLATION_ID` | `homenet` | Identifier attached as the key comment in `ssh-agent` and used to evict previously issued certificates from this signer on renewal. |
| `CONFIG_FILE` | `config.yaml` | Path to the YAML user/defaults configuration file. Created with default values if missing. |
| `CA_PRIVATE_KEY_FILE` | `./keys/ca` | Path to the CA private key used to sign user certificates. |
| `HOST_PRIVATE_KEY_FILE` | `./keys/hostfile` | Path to the SSH server host private key. |
| `LISTEN_ADDRESS` | `0.0.0.0` | IP address the SSH server binds to. |
| `LISTEN_PORT` | `2222` | TCP port the SSH server listens on (`1`–`65535`). |
| `PRE_AUTH_BANNER` | *(built-in ASCII banner)* | Banner displayed to clients before authentication. |
| `POST_AUTH_BANNER` | `Signed SSH key added to your local agent. Bye` | Message printed after the certificate is injected, right before disconnecting. |
| `SERVER_VERSION` | `SSHCert-v0.1` | SSH server version string advertised during the handshake. |

### `config.yaml` Schema

#### `default` section

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `principals` | `list[str]` | `[]` | Default certificate principals (allowed target Unix usernames). |
| `extensions` | `list[str]` | `[]` | Default OpenSSH certificate extensions granted to users. |
| `valid_for` | `str` | `1d` | Default certificate lifetime (e.g., `30m`, `8h`, `1d`, `7d`). |

#### `users.<username>` section

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `password` | `str \| null` | `null` | Scrypt password hash generated by `cli.py`. |
| `publickey` | `str \| null` | `null` | Authorized OpenSSH public key for authenticating to `sshcert`. |
| `principals` | `list[str]` | *(inherits `default`)* | User-specific principals overriding `default.principals`. |
| `extensions` | `list[str]` | *(inherits `default`)* | User-specific extensions overriding `default.extensions`. |
| `valid_for` | `str` | *(inherits `default`)* | User-specific certificate lifetime overriding `default.valid_for`. |

### Supported OpenSSH Certificate Extensions

OpenSSH defines the following standard user certificate extensions:

| Extension | Effect |
| --- | --- |
| `permit-pty` | Allows interactive terminal (PTY) allocation for shell sessions. |
| `permit-port-forwarding` | Allows local/remote TCP port forwarding (`-L`, `-R`, `-D`). |
| `permit-agent-forwarding` | Allows SSH agent forwarding (`-A`) on target hosts. |
| `permit-X11-forwarding` | Allows X11 GUI forwarding (`-X`, `-Y`). |
| `permit-user-rc` | Allows execution of `~/.ssh/rc` on login. |

---

## Admin CLI Reference (`cli.py`)

`cli.py` manages users in `config.yaml` safely—validating public keys, hashing passwords with `scrypt`, and writing updates atomically so the running server hot-reloads cleanly.

```bash
uv run python cli.py [--config-file PATH] COMMAND [ARGS]...
```

The config path defaults to `config.yaml` and can also be set via the `CONFIG_FILE` environment variable.

### `create` — Add a User

```bash
uv run python cli.py create <username> [OPTIONS]
```

| Option | Description |
| --- | --- |
| `--password-stdin` | Read password from stdin. Prompts interactively with hidden input & confirmation on a TTY, or reads from a pipe non-interactively. |
| `--password TEXT` | *(Deprecated)* Pass password directly on the command line. |
| `--publickey TEXT` | SSH public key string (validated before saving). |
| `--publickey-file PATH` | Path to a `.pub` file containing the user's SSH public key (validated before saving). |
| `--principals TEXT` | Comma-separated list of principals (whitespace trimmed, empty entries ignored). |
| `--extensions TEXT` | Comma-separated list of extensions (whitespace trimmed, empty entries ignored). |
| `--valid-for TEXT` | Certificate validity duration (e.g., `30m`, `8h`, `1d`, `7d`). |

> **Security warning — `--password-stdin` vs `--password`:** Avoid `--password` on the command line, as plaintext passwords are exposed in shell history and process listings (`ps`). Always prefer `--password-stdin`.

> **Duration syntax (`--valid-for`):** Uses `asyncssh` duration units such as `30m`, `8h`, `1d`, `7d`. **Always include a unit**—bare numbers (like `8`) are interpreted as **seconds**, not hours or days.

**Examples:**

```bash
# Create a user with an interactive hidden password prompt and a public key file
uv run python cli.py create alice \
  --password-stdin \
  --publickey-file ~/.ssh/id_ed25519.pub \
  --principals alice,deploy \
  --extensions permit-pty,permit-port-forwarding \
  --valid-for 8h

# Create a user non-interactively by piping a password via stdin
printf '%s\n' "$USER_PASSWORD" | uv run python cli.py create ci_bot \
  --password-stdin \
  --principals deploy \
  --valid-for 30m
```

### `update` — Modify an Existing User

Accepts the same options as `create`. Any option provided replaces that field on the user; omitted options are left unchanged.

```bash
# Update principals and shorten certificate lifetime
uv run python cli.py update alice --principals alice,deploy,ops --valid-for 4h

# Rotate a user's password interactively
uv run python cli.py update alice --password-stdin

# Replace a user's public key from a file
uv run python cli.py update alice --publickey-file ./alice_new.pub
```

### `delete` — Remove a User or Clear Specific Fields

Without field flags, `delete` removes the entire user (prompting for confirmation unless `-y` / `--yes` is given). With one or more field flags, it clears only those fields on the user so overrides revert to `default`.

```bash
# Delete an entire user (interactive confirmation)
uv run python cli.py delete ci_bot

# Delete an entire user without confirmation
uv run python cli.py delete ci_bot --yes

# Clear only specific fields (password, publickey, principals, extensions, valid-for)
uv run python cli.py delete alice --password --extensions --valid-for
```

### `show` — Inspect Configuration

Displays configuration as YAML. Stored password hashes are always redacted as `<redacted>`.

```bash
# Show defaults and all users
uv run python cli.py show all

# Show only the default section
uv run python cli.py show defaults

# Show the effective configuration for a user (merged with defaults)
uv run python cli.py show user alice
```

---

## Security Best Practices

- **Protect the CA private key**: Anyone with `keys/ca` can mint certificates for any principal on every server trusting `ca.pub`. Keep `keys/ca` on a hardened host with `chmod 600`, mount it read-only (`:ro`) in Docker, and restrict host access.
- **Keep certificate lifetimes short**: OpenSSH user certificates are stateless—removing a user from `config.yaml` prevents *new* certificates from being issued, but existing certificates remain valid until they expire (unless revoked via an OpenSSH KRL). Prefer lifetimes like `4h`–`12h` for interactive users and `15m`–`1h` for automation.
- **Apply least-privilege extensions**: Only grant extensions a user actually needs. Most interactive users only need `permit-pty` (and optionally `permit-port-forwarding`). Avoid granting `permit-agent-forwarding`, `permit-X11-forwarding`, or `permit-user-rc` unless required.
- **Scope agent forwarding tightly**: `ssh -A` grants the remote server access to your local `ssh-agent` for the duration of the connection. Only enable `ForwardAgent yes` on the dedicated `~/.ssh/config` host block for your trusted `sshcert` server—never globally (`Host *`).
- **Prefer public-key authentication**: Use SSH public keys (or hardware-backed keys such as FIDO2/YubiKey) to authenticate to `sshcert` rather than passwords whenever possible, and keep `config.yaml` readable only by the service user (`chmod 600 config.yaml`).

---

## Development & Testing

Install dependencies with [`uv`](https://docs.astral.sh/uv/):

```bash
uv sync --frozen
```

Run the `unittest` test suite:

```bash
uv run python -m unittest discover -v -p "test_*.py"
```

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
