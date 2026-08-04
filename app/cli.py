"""CLI tool for client management.

Usage:
    python -m app.cli create-client --name "Acme Corp" --email "admin@acme.com" --balance 100
    python -m app.cli add-credits --email "admin@acme.com" --amount 50
    python -m app.cli list-clients
"""

import asyncio
import sys
from uuid import uuid4

import click

from app.core import generate_api_key, get_session_context
from app.models import Client
from app.services import BillingService

# =============================================================================
# CLI GROUP
# =============================================================================


@click.group()
@click.version_option(version="1.0.0", prog_name="timestamp-api-cli")
def cli() -> None:
    """Timestamp API - Client Management CLI.

    Manage clients, API keys, and prepaid balances.
    """
    pass


# =============================================================================
# CREATE CLIENT
# =============================================================================


@cli.command("create-client")
@click.option("--name", required=True, help="Client organization name")
@click.option("--email", required=True, help="Contact email (unique)")
@click.option(
    "--balance",
    default=0.0,
    type=float,
    help="Initial prepaid balance in euros (default: 0)",
)
@click.option(
    "--price",
    default=0.05,
    type=float,
    help="Price per event in euros (default: 0.05)",
)
def create_client(name: str, email: str, balance: float, price: float) -> None:
    """Create a new client with API key.

    The API key is shown ONCE - save it immediately!

    Example:
        python -m app.cli create-client --name "Acme Corp" --email "admin@acme.com" --balance 100
    """
    asyncio.run(_create_client_async(name, email, balance, price))


async def _create_client_async(name: str, email: str, balance: float, price: float) -> None:
    """Async implementation of create-client."""
    from sqlmodel import select

    async with get_session_context() as session:
        # Check if email already exists
        stmt = select(Client).where(Client.email == email)
        result = await session.execute(stmt)
        existing = result.scalar_one_or_none()

        if existing:
            click.secho(f"❌ Error: Client with email '{email}' already exists", fg="red")
            sys.exit(1)

        # Generate client ID and API key
        client_id = uuid4()
        full_key, prefix, key_hash, salt = generate_api_key(str(client_id))

        # Create client
        client = Client(
            id=client_id,
            name=name,
            email=email,
            api_key_prefix=prefix,
            api_key_hash=key_hash,
            api_key_salt=salt,
            prepaid_balance=int(balance * 100),  # Convert to cents
            price_per_event_cents=int(price * 100),
        )

        session.add(client)

        # Output
        click.echo()
        click.secho("✅ Client created successfully!", fg="green", bold=True)
        click.echo()
        click.echo(f"   Name:    {name}")
        click.echo(f"   Email:   {email}")
        click.echo(f"   ID:      {client_id}")
        click.echo(f"   Balance: {balance:.2f}€")
        click.echo(f"   Price:   {price:.2f}€ per event")
        click.echo()
        click.secho("🔑 API Key:", fg="yellow", bold=True)
        click.secho(f"   {full_key}", fg="cyan", bold=True)
        click.echo()
        click.secho("⚠️  IMPORTANT: Save this key now! It cannot be recovered.", fg="yellow")
        click.echo()


# =============================================================================
# ADD CREDITS
# =============================================================================


@cli.command("add-credits")
@click.option("--email", required=True, help="Client email")
@click.option("--amount", required=True, type=float, help="Amount to add in euros")
@click.option("--description", default="Credit added via CLI", help="Transaction description")
def add_credits(email: str, amount: float, description: str) -> None:
    """Add prepaid credits to a client.

    Example:
        python -m app.cli add-credits --email "admin@acme.com" --amount 50
    """
    if amount <= 0:
        click.secho("❌ Error: Amount must be positive", fg="red")
        sys.exit(1)

    asyncio.run(_add_credits_async(email, amount, description))


async def _add_credits_async(email: str, amount: float, description: str) -> None:
    """Async implementation of add-credits."""
    from sqlmodel import select

    async with get_session_context() as session:
        # Find client by email
        stmt = select(Client).where(Client.email == email)
        result = await session.execute(stmt)
        client = result.scalar_one_or_none()

        if client is None:
            click.secho(f"❌ Error: Client with email '{email}' not found", fg="red")
            sys.exit(1)

        # Get balance before
        balance_before = client.prepaid_balance / 100

        # Add credits
        billing_service = BillingService(session)
        await billing_service.add_credit(client, amount, description)

        # Output
        click.echo()
        click.secho("✅ Credits added successfully!", fg="green", bold=True)
        click.echo()
        click.echo(f"   Client:  {client.name} ({email})")
        click.echo(f"   Added:   +{amount:.2f}€")
        click.echo(f"   Before:  {balance_before:.2f}€")
        click.echo(f"   After:   {client.prepaid_balance / 100:.2f}€")
        click.echo()


# =============================================================================
# LIST CLIENTS
# =============================================================================


@cli.command("list-clients")
@click.option("--active-only", is_flag=True, help="Show only active clients")
def list_clients(active_only: bool) -> None:
    """List all clients.

    Example:
        python -m app.cli list-clients
        python -m app.cli list-clients --active-only
    """
    asyncio.run(_list_clients_async(active_only))


async def _list_clients_async(active_only: bool) -> None:
    """Async implementation of list-clients."""
    from sqlmodel import col, select

    async with get_session_context() as session:
        stmt = select(Client).order_by(col(Client.created_at).desc())
        if active_only:
            stmt = stmt.where(Client.is_active == True)  # noqa: E712

        result = await session.execute(stmt)
        clients = result.scalars().all()

        if not clients:
            click.echo("No clients found.")
            return

        click.echo()
        click.secho(
            f"{'ID':<36}  {'Name':<25}  {'Email':<30}  {'Balance':>10}  {'Status':<8}", bold=True
        )
        click.echo("-" * 120)

        for client in clients:
            status = (
                click.style("Active", fg="green")
                if client.is_active
                else click.style("Inactive", fg="red")
            )
            balance = f"{client.prepaid_balance / 100:.2f}€"
            click.echo(
                f"{str(client.id):<36}  {client.name[:25]:<25}  {client.email[:30]:<30}  {balance:>10}  {status}"
            )

        click.echo()
        click.echo(f"Total: {len(clients)} client(s)")
        click.echo()


# =============================================================================
# DEACTIVATE CLIENT
# =============================================================================


@cli.command("deactivate-client")
@click.option("--email", required=True, help="Client email")
@click.confirmation_option(prompt="Are you sure you want to deactivate this client?")
def deactivate_client(email: str) -> None:
    """Deactivate a client (revoke API access).

    Example:
        python -m app.cli deactivate-client --email "admin@acme.com"
    """
    asyncio.run(_deactivate_client_async(email))


async def _deactivate_client_async(email: str) -> None:
    """Async implementation of deactivate-client."""
    from sqlmodel import select

    async with get_session_context() as session:
        stmt = select(Client).where(Client.email == email)
        result = await session.execute(stmt)
        client = result.scalar_one_or_none()

        if client is None:
            click.secho(f"❌ Error: Client with email '{email}' not found", fg="red")
            sys.exit(1)

        if not client.is_active:
            click.secho(f"⚠️  Client '{email}' is already inactive", fg="yellow")
            return

        client.is_active = False
        session.add(client)

        click.echo()
        click.secho(f"✅ Client '{client.name}' has been deactivated", fg="green")
        click.echo("   API key is now invalid.")
        click.echo()


# =============================================================================
# REACTIVATE CLIENT
# =============================================================================


@cli.command("reactivate-client")
@click.option("--email", required=True, help="Client email")
def reactivate_client(email: str) -> None:
    """Reactivate a deactivated client.

    Example:
        python -m app.cli reactivate-client --email "admin@acme.com"
    """
    asyncio.run(_reactivate_client_async(email))


async def _reactivate_client_async(email: str) -> None:
    """Async implementation of reactivate-client."""
    from sqlmodel import select

    async with get_session_context() as session:
        stmt = select(Client).where(Client.email == email)
        result = await session.execute(stmt)
        client = result.scalar_one_or_none()

        if client is None:
            click.secho(f"❌ Error: Client with email '{email}' not found", fg="red")
            sys.exit(1)

        if client.is_active:
            click.secho(f"⚠️  Client '{email}' is already active", fg="yellow")
            return

        client.is_active = True
        session.add(client)

        click.echo()
        click.secho(f"✅ Client '{client.name}' has been reactivated", fg="green")
        click.echo("   API key is now valid again.")
        click.echo()


# =============================================================================
# MAIN ENTRY POINT
# =============================================================================


def main() -> None:
    """Entry point for CLI."""
    cli()


if __name__ == "__main__":
    main()
