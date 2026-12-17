import sys
import asyncssh
import click
import yaml
from pydantic import ValidationError
from config import AppConfig, UserConfig


def _parse_csv(value: str) -> list[str]:
    """Split a comma-separated string, stripping whitespace and dropping empty tokens."""
    return [item.strip() for item in value.split(",") if item.strip()]


def _resolve_password(
    ctx: click.Context, password: str | None, password_stdin: bool
) -> str | None:
    """Resolve and validate password from --password or --password-stdin."""
    if password is not None and password_stdin:
        click.echo(
            "Error: --password and --password-stdin are mutually exclusive.", err=True
        )
        ctx.exit(1)

    if password is not None:
        click.echo(
            "Warning: Passing --password on the command line is insecure and deprecated; "
            "use --password-stdin instead.",
            err=True,
        )
        if not password:
            click.echo("Error: Password cannot be empty.", err=True)
            ctx.exit(1)
        return password

    if password_stdin:
        if sys.stdin.isatty():
            password = click.prompt(
                "Password", hide_input=True, confirmation_prompt=True
            )
        else:
            password = sys.stdin.read().rstrip("\r\n")
        if not password:
            click.echo("Error: Password cannot be empty.", err=True)
            ctx.exit(1)
        return password

    return None


def _resolve_publickey(
    ctx: click.Context, publickey: str | None, publickey_file: str | None
) -> str | None:
    """Resolve and validate an SSH public key from --publickey or --publickey-file."""
    if publickey is not None and publickey_file is not None:
        click.echo(
            "Error: --publickey and --publickey-file are mutually exclusive.", err=True
        )
        ctx.exit(1)

    if publickey_file is not None:
        try:
            with open(publickey_file, "r") as f:
                publickey = f.read().strip()
        except FileNotFoundError:
            click.echo(
                f"Error: Public key file not found at '{publickey_file}'.", err=True
            )
            ctx.exit(1)
        except OSError as e:
            click.echo(
                f"Error: Could not read public key file '{publickey_file}': {e}",
                err=True,
            )
            ctx.exit(1)

    if publickey is not None:
        publickey = publickey.strip()
        try:
            asyncssh.import_public_key(publickey)
        except (asyncssh.KeyImportError, ValueError) as e:
            click.echo(f"Error: Invalid public key: {e}", err=True)
            ctx.exit(1)
        return publickey

    return None


@click.group()
@click.option(
    "--config-file",
    default="config.yaml",
    envvar="CONFIG_FILE",
    show_default=True,
    help="Path to the configuration file.",
)
@click.pass_context
def cli(ctx, config_file):
    """A CLI to manage the sshcertsigner configuration."""
    try:
        config = AppConfig.load_config(config_file)
    except FileNotFoundError:
        config = AppConfig()  # Create a new config if the file doesn't exist
    except (
        yaml.YAMLError,
        ValidationError,
        ValueError,
        TypeError,
        AttributeError,
    ) as e:
        click.echo(
            f"Error: Failed to load configuration from '{config_file}': {e}", err=True
        )
        ctx.exit(1)
    ctx.obj = {"CONFIG_FILE": config_file, "CONFIG": config}


@cli.command()
@click.argument("username")
@click.option("--password", help="User password (deprecated; use --password-stdin).")
@click.option("--password-stdin", is_flag=True, help="Read password from stdin.")
@click.option("--publickey", help="User public key.")
@click.option("--publickey-file", help="File to read user public key from.")
@click.option("--principals", help="Comma-separated list of principals.")
@click.option("--extensions", help="Comma-separated list of extensions.")
@click.option("--valid-for", type=str, help="Validity duration (e.g., 8h, 1d, 7d).")
@click.pass_context
def create(
    ctx,
    username,
    password,
    password_stdin,
    publickey,
    publickey_file,
    principals,
    extensions,
    valid_for,
):
    """Create a new user entry."""
    config: AppConfig = ctx.obj["CONFIG"]
    config_file = ctx.obj["CONFIG_FILE"]

    if config.get_user_config(username):
        click.echo(f"Error: User '{username}' already exists.", err=True)
        ctx.exit(1)

    resolved_password = _resolve_password(ctx, password, password_stdin)
    resolved_publickey = _resolve_publickey(ctx, publickey, publickey_file)

    user_data = {"username": username}
    if resolved_publickey is not None:
        user_data["publickey"] = resolved_publickey
    if principals is not None:
        user_data["principals"] = _parse_csv(principals)
    if extensions is not None:
        user_data["extensions"] = _parse_csv(extensions)
    if valid_for is not None:
        user_data["valid_for"] = valid_for

    try:
        new_user = UserConfig(**user_data)
    except (ValidationError, ValueError) as e:
        click.echo(f"Error: Invalid user configuration: {e}", err=True)
        ctx.exit(1)

    if resolved_password is not None:
        new_user.password = new_user.password_hash(resolved_password)

    config.users[username] = new_user
    try:
        config.save_to_yaml(config_file)
        click.echo(f"User '{username}' created successfully.")
    except Exception as e:
        click.echo(f"Error saving configuration: {e}", err=True)
        ctx.exit(1)


@cli.command()
@click.argument("username")
@click.option(
    "--password", help="New user password (deprecated; use --password-stdin)."
)
@click.option("--password-stdin", is_flag=True, help="Read password from stdin.")
@click.option("--publickey", help="New user public key.")
@click.option("--publickey-file", help="File to read new user public key from.")
@click.option("--principals", help="New comma-separated list of principals.")
@click.option("--extensions", help="New comma-separated list of extensions.")
@click.option(
    "--valid-for", type=str, help="New validity duration (e.g., 8h, 1d, 7d)."
)
@click.pass_context
def update(
    ctx,
    username,
    password,
    password_stdin,
    publickey,
    publickey_file,
    principals,
    extensions,
    valid_for,
):
    """Update an existing user entry."""
    config: AppConfig = ctx.obj["CONFIG"]
    config_file = ctx.obj["CONFIG_FILE"]

    user = config.get_user_config(username)
    if not user:
        click.echo(f"Error: User '{username}' not found.", err=True)
        ctx.exit(1)

    resolved_password = _resolve_password(ctx, password, password_stdin)
    resolved_publickey = _resolve_publickey(ctx, publickey, publickey_file)

    if resolved_password is not None:
        user.password = user.password_hash(resolved_password)
    if resolved_publickey is not None:
        user.publickey = resolved_publickey
    if principals is not None:
        user.principals = _parse_csv(principals)
    if extensions is not None:
        user.extensions = _parse_csv(extensions)
    if valid_for is not None:
        user.valid_for = valid_for

    try:
        config.save_to_yaml(config_file)
        click.echo(f"User '{username}' updated successfully.")
    except Exception as e:
        click.echo(f"Error saving configuration: {e}", err=True)
        ctx.exit(1)


@cli.command()
@click.argument("username")
@click.option(
    "--password", "delete_password", is_flag=True, help="Delete password for the user."
)
@click.option(
    "--publickey",
    "delete_publickey",
    is_flag=True,
    help="Delete public key for the user.",
)
@click.option(
    "--principals",
    "delete_principals",
    is_flag=True,
    help="Clear principals override for the user.",
)
@click.option(
    "--extensions",
    "delete_extensions",
    is_flag=True,
    help="Clear extensions override for the user.",
)
@click.option(
    "--valid-for",
    "delete_valid_for",
    is_flag=True,
    help="Clear validity duration override for the user.",
)
@click.option(
    "-y",
    "--yes",
    is_flag=True,
    help="Skip confirmation prompt when deleting an entire user.",
)
@click.pass_context
def delete(
    ctx,
    username,
    delete_password,
    delete_publickey,
    delete_principals,
    delete_extensions,
    delete_valid_for,
    yes,
):
    """Delete a user entry or specific user keys."""
    config: AppConfig = ctx.obj["CONFIG"]
    config_file = ctx.obj["CONFIG_FILE"]

    user = config.get_user_config(username)
    if not user:
        click.echo(f"Error: User '{username}' not found.", err=True)
        ctx.exit(1)

    keys_to_delete = any(
        [
            delete_password,
            delete_publickey,
            delete_principals,
            delete_extensions,
            delete_valid_for,
        ]
    )

    if not keys_to_delete:
        if not yes:
            click.confirm(
                f"Are you sure you want to delete user '{username}'?", abort=True
            )
        del config.users[username]
        try:
            config.save_to_yaml(config_file)
            click.echo(f"User '{username}' deleted successfully.")
        except Exception as e:
            click.echo(f"Error saving configuration: {e}", err=True)
            ctx.exit(1)
        return

    if delete_password:
        user.password = None
        click.echo(f"Password for user '{username}' deleted.")
    if delete_publickey:
        user.publickey = None
        click.echo(f"Public key for user '{username}' deleted.")
    if delete_principals:
        user.principals = None
        click.echo(f"Principals for user '{username}' cleared.")
    if delete_extensions:
        user.extensions = None
        click.echo(f"Extensions for user '{username}' cleared.")
    if delete_valid_for:
        user.valid_for = None
        click.echo(f"Validity duration for user '{username}' cleared.")

    try:
        config.save_to_yaml(config_file)
        click.echo(f"User '{username}' updated successfully.")
    except Exception as e:
        click.echo(f"Error saving configuration: {e}", err=True)
        ctx.exit(1)


@cli.group()
def show():
    """Show configuration."""
    pass


@show.command(name="all")
@click.pass_context
def show_all(ctx):
    """Show the entire configuration."""
    config: AppConfig = ctx.obj["CONFIG"]
    data = config.to_dict()
    for user_dict in data.get("users", {}).values():
        if user_dict.get("password") is not None:
            user_dict["password"] = "<redacted>"
    click.echo(yaml.dump(data, default_flow_style=False))


@show.command(name="defaults")
@click.pass_context
def show_defaults(ctx):
    """Show the default configuration."""
    config: AppConfig = ctx.obj["CONFIG"]
    defaults = config.default.model_dump(exclude_none=True)
    if defaults:
        click.echo(yaml.dump({"default": defaults}, default_flow_style=False))
    else:
        click.echo("No default configuration found.")


@show.command(name="user")
@click.argument("username")
@click.pass_context
def show_user(ctx, username):
    """Show configuration for a specific user."""
    config: AppConfig = ctx.obj["CONFIG"]
    user_config = config.get_user_full_config(username)
    if not user_config:
        click.echo(f"Error: User '{username}' not found.", err=True)
        ctx.exit(1)
    user_dict = user_config.model_dump(exclude={"username"}, exclude_none=True)
    if user_dict.get("password") is not None:
        user_dict["password"] = "<redacted>"
    click.echo(yaml.dump({username: user_dict}, default_flow_style=False))


if __name__ == "__main__":
    cli()
