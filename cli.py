import sys

import click
import yaml

from manager import (
    UNSET,
    ConfigLoadError,
    ConfigManager,
    ConfigManagerError,
    parse_csv_values,
    serialize_user,
)


def _resolve_password(
    ctx: click.Context, password: str | None, password_stdin: bool
) -> str | None:
    """Resolve CLI password input from --password or --password-stdin."""
    if password is not None and password_stdin:
        click.echo(
            "Error: --password and --password-stdin are mutually exclusive.",
            err=True,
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


def _resolve_publickey_input(
    ctx: click.Context, publickey: str | None, publickey_file: str | None
) -> str | None:
    """Resolve raw public key text from --publickey or --publickey-file."""
    if publickey is not None and publickey_file is not None:
        click.echo(
            "Error: --publickey and --publickey-file are mutually exclusive.",
            err=True,
        )
        ctx.exit(1)

    if publickey_file is not None:
        try:
            with open(publickey_file, "r", encoding="utf-8") as f:
                return f.read().strip()
        except FileNotFoundError:
            click.echo(
                f"Error: Public key file not found at '{publickey_file}'.",
                err=True,
            )
            ctx.exit(1)
        except OSError as e:
            click.echo(
                f"Error: Could not read public key file '{publickey_file}': {e}",
                err=True,
            )
            ctx.exit(1)

    return publickey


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
    manager = ConfigManager(config_file)
    try:
        manager.load()
    except ConfigLoadError as e:
        click.echo(f"Error: {e}", err=True)
        ctx.exit(1)
    ctx.obj = {"MANAGER": manager}


@cli.command()
@click.argument("username")
@click.option(
    "--password", help="User password (deprecated; use --password-stdin)."
)
@click.option("--password-stdin", is_flag=True, help="Read password from stdin.")
@click.option("--publickey", help="User public key.")
@click.option("--publickey-file", help="File to read user public key from.")
@click.option("--principals", help="Comma-separated list of principals.")
@click.option("--extensions", help="Comma-separated list of extensions.")
@click.option(
    "--valid-for", type=str, help="Validity duration (e.g., 8h, 1d, 7d)."
)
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
    manager: ConfigManager = ctx.obj["MANAGER"]

    resolved_password = _resolve_password(ctx, password, password_stdin)
    resolved_publickey = _resolve_publickey_input(
        ctx, publickey, publickey_file
    )

    try:
        manager.create_user(
            username,
            password=resolved_password,
            publickey=resolved_publickey,
            principals=parse_csv_values(principals)
            if principals is not None
            else None,
            extensions=parse_csv_values(extensions)
            if extensions is not None
            else None,
            valid_for=valid_for,
        )
    except ConfigManagerError as e:
        click.echo(f"Error: {e}", err=True)
        ctx.exit(1)
    except Exception as e:
        click.echo(f"Error saving configuration: {e}", err=True)
        ctx.exit(1)

    click.echo(f"User '{username}' created successfully.")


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
    manager: ConfigManager = ctx.obj["MANAGER"]

    resolved_password = _resolve_password(ctx, password, password_stdin)
    resolved_publickey = _resolve_publickey_input(
        ctx, publickey, publickey_file
    )

    try:
        manager.update_user(
            username,
            password=resolved_password
            if resolved_password is not None
            else UNSET,
            publickey=resolved_publickey
            if resolved_publickey is not None
            else UNSET,
            principals=parse_csv_values(principals)
            if principals is not None
            else UNSET,
            extensions=parse_csv_values(extensions)
            if extensions is not None
            else UNSET,
            valid_for=valid_for if valid_for is not None else UNSET,
        )
    except ConfigManagerError as e:
        click.echo(f"Error: {e}", err=True)
        ctx.exit(1)
    except Exception as e:
        click.echo(f"Error saving configuration: {e}", err=True)
        ctx.exit(1)

    click.echo(f"User '{username}' updated successfully.")


@cli.command()
@click.argument("username")
@click.option(
    "--password",
    "delete_password",
    is_flag=True,
    help="Delete password for the user.",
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
    manager: ConfigManager = ctx.obj["MANAGER"]

    try:
        manager.get_user(username, include_defaults=False)
    except ConfigManagerError as e:
        click.echo(f"Error: {e}", err=True)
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
                f"Are you sure you want to delete user '{username}'?",
                abort=True,
            )
        try:
            manager.delete_user(username)
        except ConfigManagerError as e:
            click.echo(f"Error: {e}", err=True)
            ctx.exit(1)
        except Exception as e:
            click.echo(f"Error saving configuration: {e}", err=True)
            ctx.exit(1)
        click.echo(f"User '{username}' deleted successfully.")
        return

    try:
        manager.clear_user_fields(
            username,
            clear_password=delete_password,
            clear_publickey=delete_publickey,
            clear_principals=delete_principals,
            clear_extensions=delete_extensions,
            clear_valid_for=delete_valid_for,
        )
    except ConfigManagerError as e:
        click.echo(f"Error: {e}", err=True)
        ctx.exit(1)
    except Exception as e:
        click.echo(f"Error saving configuration: {e}", err=True)
        ctx.exit(1)

    if delete_password:
        click.echo(f"Password for user '{username}' deleted.")
    if delete_publickey:
        click.echo(f"Public key for user '{username}' deleted.")
    if delete_principals:
        click.echo(f"Principals for user '{username}' cleared.")
    if delete_extensions:
        click.echo(f"Extensions for user '{username}' cleared.")
    if delete_valid_for:
        click.echo(f"Validity duration for user '{username}' cleared.")
    click.echo(f"User '{username}' updated successfully.")


@cli.group()
def show():
    """Show configuration."""
    pass


@show.command(name="all")
@click.pass_context
def show_all(ctx):
    """Show the entire configuration."""
    manager: ConfigManager = ctx.obj["MANAGER"]
    try:
        data = manager.export_config(redact_passwords=True)
    except ConfigManagerError as e:
        click.echo(f"Error: {e}", err=True)
        ctx.exit(1)
    click.echo(yaml.dump(data, default_flow_style=False))


@show.command(name="defaults")
@click.pass_context
def show_defaults(ctx):
    """Show the default configuration."""
    manager: ConfigManager = ctx.obj["MANAGER"]
    try:
        defaults = manager.get_defaults().model_dump(exclude_none=True)
    except ConfigManagerError as e:
        click.echo(f"Error: {e}", err=True)
        ctx.exit(1)
    if defaults:
        click.echo(yaml.dump({"default": defaults}, default_flow_style=False))
    else:
        click.echo("No default configuration found.")


@show.command(name="user")
@click.argument("username")
@click.pass_context
def show_user(ctx, username):
    """Show configuration for a specific user."""
    manager: ConfigManager = ctx.obj["MANAGER"]
    try:
        user_config = manager.get_user(username, include_defaults=True)
    except ConfigManagerError as e:
        click.echo(f"Error: {e}", err=True)
        ctx.exit(1)
    user_dict = serialize_user(user_config, redact_password=True)
    click.echo(yaml.dump({username: user_dict}, default_flow_style=False))


if __name__ == "__main__":
    cli()
