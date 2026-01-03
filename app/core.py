"""Core application infrastructure: config, security, and database.

This module provides:
- Settings: Pydantic-based configuration from environment
- Database: Async SQLAlchemy session management
- Security: API key authentication and generation
"""

import secrets
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from functools import lru_cache
from typing import Annotated, Any, Literal

from fastapi import Depends, Header, HTTPException, Request, status
from pydantic import Field, computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlmodel import SQLModel, select

from app.crypto import Hasher
from app.models import Client


# =============================================================================
# CONFIGURATION
# =============================================================================


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # -------------------------------------------------------------------------
    # Application
    # -------------------------------------------------------------------------
    app_name: str = Field(default="Timestamp API", description="Application name")
    app_version: str = Field(default="1.0.0", description="Application version")
    debug: bool = Field(default=False, description="Debug mode")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO", description="Logging level"
    )

    # -------------------------------------------------------------------------
    # Database
    # -------------------------------------------------------------------------
    database_url: str = Field(
        default="postgresql+asyncpg://timestamp_user:timestamp_pass@localhost:5432/timestamp_db",
        description="Async database URL",
    )
    database_url_sync: str = Field(
        default="postgresql://timestamp_user:timestamp_pass@localhost:5432/timestamp_db",
        description="Sync database URL for Alembic",
    )

    # -------------------------------------------------------------------------
    # Ed25519 Signing
    # -------------------------------------------------------------------------
    ed25519_private_key_b64: str = Field(
        default="",
        description="Base64-encoded Ed25519 private key (32 bytes)",
    )
    ed25519_key_id: str = Field(
        default="key-2025-01",
        description="Key identifier for signature metadata",
    )

    # -------------------------------------------------------------------------
    # S3 / MinIO Storage
    # -------------------------------------------------------------------------
    s3_endpoint_url: str = Field(
        default="http://localhost:9000",
        description="S3-compatible endpoint URL",
    )
    s3_access_key: str = Field(default="minioadmin", description="S3 access key")
    s3_secret_key: str = Field(default="minioadmin", description="S3 secret key")
    s3_bucket_name: str = Field(default="attestations", description="S3 bucket name")
    s3_region: str = Field(default="us-east-1", description="S3 region")

    # -------------------------------------------------------------------------
    # Rate Limiting
    # -------------------------------------------------------------------------
    rate_limit_per_minute: int = Field(
        default=60, description="Rate limit per minute per client"
    )
    rate_limit_per_hour: int = Field(
        default=1000, description="Rate limit per hour per client"
    )

    # -------------------------------------------------------------------------
    # Security
    # -------------------------------------------------------------------------
    cors_origins: str = Field(
        default="http://localhost:3000",
        description="Comma-separated list of allowed CORS origins",
    )
    api_key_hash_iterations: int = Field(
        default=100000, description="PBKDF2 iterations for API key hashing"
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def cors_origins_list(self) -> list[str]:
        """Parse CORS origins into a list."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()


# =============================================================================
# DATABASE
# =============================================================================


def _create_engine() -> Any:
    """Create async engine with appropriate settings."""
    settings = get_settings()

    # Configure engine parameters based on database type
    engine_kwargs: dict[str, Any] = {
        "echo": settings.debug,
    }

    if settings.database_url.startswith("sqlite"):
        # SQLite: use StaticPool for in-memory or simple file-based
        from sqlalchemy.pool import StaticPool

        engine_kwargs["poolclass"] = StaticPool
        engine_kwargs["connect_args"] = {"check_same_thread": False}
    else:
        # PostgreSQL: use connection pooling
        engine_kwargs["pool_pre_ping"] = True
        engine_kwargs["pool_size"] = 10
        engine_kwargs["max_overflow"] = 20

    return create_async_engine(settings.database_url, **engine_kwargs)


# Create engine lazily
_engine = None
_async_session_maker = None


def get_engine() -> Any:
    """Get or create the database engine."""
    global _engine
    if _engine is None:
        _engine = _create_engine()
    return _engine


def get_session_maker() -> async_sessionmaker[AsyncSession]:
    """Get or create the session maker."""
    global _async_session_maker
    if _async_session_maker is None:
        _async_session_maker = async_sessionmaker(
            get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autocommit=False,
            autoflush=False,
        )
    return _async_session_maker


async def init_db() -> None:
    """Initialize database tables (for development only, use Alembic in production)."""
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """Dependency to get database session."""
    session_maker = get_session_maker()
    async with session_maker() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


@asynccontextmanager
async def get_session_context() -> AsyncGenerator[AsyncSession, None]:
    """Context manager for database sessions (for use outside request context)."""
    session_maker = get_session_maker()
    async with session_maker() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


# =============================================================================
# SECURITY - API KEY AUTHENTICATION
# =============================================================================


async def get_client_by_api_key(
    session: AsyncSession,
    api_key: str,
) -> Client | None:
    """Look up a client by API key.

    Args:
        session: Database session
        api_key: The API key to look up

    Returns:
        Client if found and key valid, None otherwise
    """
    # API keys are prefixed with client ID for efficient lookup
    # Format: {client_id_prefix}_{random_key}
    if "_" not in api_key:
        return None

    prefix, _ = api_key.split("_", 1)

    # Find clients with matching prefix
    stmt = select(Client).where(
        Client.api_key_prefix == prefix,
        Client.is_active == True,  # noqa: E712
    )
    result = await session.execute(stmt)
    client = result.scalar_one_or_none()

    if client is None:
        return None

    # Verify the full key hash
    if not Hasher.verify_api_key(api_key, client.api_key_hash, client.api_key_salt):
        return None

    return client


async def authenticate_client(
    request: Request,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    session: AsyncSession = Depends(get_session),
) -> Client:
    """Authenticate request via API key header.

    Args:
        request: FastAPI request
        x_api_key: API key from X-API-Key header
        session: Database session

    Returns:
        Authenticated Client

    Raises:
        HTTPException: If authentication fails
    """
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    client = await get_client_by_api_key(session, x_api_key)

    if client is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    # Store client in request state for rate limiting
    request.state.client = client

    return client


def generate_api_key(client_id: str) -> tuple[str, str, str, bytes]:
    """Generate a new API key for a client.

    Args:
        client_id: The client's UUID

    Returns:
        Tuple of (full_api_key, prefix, hash, salt)
        - full_api_key: The key to give to the client (show ONCE)
        - prefix: First 8 chars of client_id (for lookup)
        - hash: The hash to store in database
        - salt: The salt used for hashing
    """
    # Create prefix from client ID (first 8 chars)
    prefix = client_id[:8]

    # Generate random key part (32 bytes = 64 hex chars)
    random_part = secrets.token_hex(32)

    # Full API key
    full_key = f"{prefix}_{random_part}"

    # Hash for storage
    key_hash, salt = Hasher.hash_api_key(full_key)

    return full_key, prefix, key_hash, salt


# Type alias for dependency injection
AuthenticatedClient = Annotated[Client, Depends(authenticate_client)]


# =============================================================================
# EXPORTS
# =============================================================================

__all__ = [
    # Config
    "Settings",
    "get_settings",
    # Database
    "get_engine",
    "get_session_maker",
    "init_db",
    "get_session",
    "get_session_context",
    # Security
    "get_client_by_api_key",
    "authenticate_client",
    "generate_api_key",
    "AuthenticatedClient",
]
