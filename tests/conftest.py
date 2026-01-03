"""Pytest fixtures for Timestamp API tests."""

import asyncio
import os
from collections.abc import AsyncGenerator, Generator
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlmodel import SQLModel

from app.crypto import Ed25519Signer, Hasher

# Generate test Ed25519 keypair BEFORE importing app
_TEST_PRIVATE_KEY, _TEST_PUBLIC_KEY = Ed25519Signer.generate_keypair()

# Set environment variables BEFORE importing app
os.environ.setdefault("ED25519_PRIVATE_KEY_B64", _TEST_PRIVATE_KEY)
os.environ.setdefault("ED25519_KEY_ID", "test-key-001")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("S3_ENDPOINT_URL", "http://localhost:9000")
os.environ.setdefault("S3_ACCESS_KEY", "minioadmin")
os.environ.setdefault("S3_SECRET_KEY", "minioadmin")
os.environ.setdefault("S3_BUCKET_NAME", "test-attestations")

# Now import app-related modules
from app.core import generate_api_key, get_session
from app.main import app
from app.models import Client

# Use in-memory SQLite for tests
TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest.fixture(scope="session")
def event_loop() -> Generator[asyncio.AbstractEventLoop, None, None]:
    """Create an event loop for the test session."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture(scope="function")
async def async_engine():
    """Create async engine for tests."""
    engine = create_async_engine(
        TEST_DATABASE_URL,
        echo=False,
        future=True,
    )

    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)

    yield engine

    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.drop_all)

    await engine.dispose()


@pytest_asyncio.fixture(scope="function")
async def async_session(async_engine) -> AsyncGenerator[AsyncSession, None]:
    """Create async session for tests."""
    async_session_maker = async_sessionmaker(
        async_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    async with async_session_maker() as session:
        yield session


@pytest_asyncio.fixture(scope="function")
async def test_client(async_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    """Create test client with overridden database session."""

    async def override_get_session():
        yield async_session

    app.dependency_overrides[get_session] = override_get_session

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        yield client

    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def test_client_with_auth(
    async_session: AsyncSession,
    test_client: AsyncClient,
) -> AsyncGenerator[tuple[AsyncClient, Client, str], None]:
    """Create test client with an authenticated client."""
    # Create a test client in database
    client_id = uuid4()
    api_key, prefix, key_hash, salt = generate_api_key(str(client_id))

    db_client = Client(
        id=client_id,
        name="Test Client",
        email="test@example.com",
        api_key_prefix=prefix,
        api_key_hash=key_hash,
        api_key_salt=salt,
        prepaid_balance=10000,  # 100€
        price_per_event_cents=5,  # 0.05€
    )

    async_session.add(db_client)
    await async_session.commit()
    await async_session.refresh(db_client)

    yield test_client, db_client, api_key


@pytest.fixture
def ed25519_keypair() -> tuple[str, str]:
    """Generate Ed25519 keypair for tests."""
    return Ed25519Signer.generate_keypair()


@pytest.fixture
def signer(ed25519_keypair: tuple[str, str]) -> Ed25519Signer:
    """Create Ed25519 signer with test keys."""
    private_key, _ = ed25519_keypair
    return Ed25519Signer(private_key, key_id="test-key-001")


@pytest.fixture
def sample_input_hash() -> str:
    """Generate a sample SHA-256 hash."""
    return Hasher.sha256("test document content")


@pytest.fixture
def sample_attestation_data(sample_input_hash: str) -> dict[str, Any]:
    """Generate sample attestation data."""
    return {
        "version": "1.0",
        "proof_id": str(uuid4()),
        "client_id": str(uuid4()),
        "input_hash": sample_input_hash,
        "timestamp_utc": "2025-01-02T12:00:00.000000Z",
        "event_type": "CREATION",
        "api_version": "v1",
        "proof_chain_hash": Hasher.sha256("chain_data"),
    }
