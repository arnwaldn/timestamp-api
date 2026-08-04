"""Database models and API schemas.

This module contains:
- SQLModel ORM models: Client, Proof, BillingEvent
- Pydantic schemas: Request/Response models for API endpoints
"""

import re
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

import sqlalchemy as sa
from pydantic import BaseModel, Field, field_validator
from sqlmodel import Field as SQLField
from sqlmodel import Relationship, SQLModel


def _utcnow() -> datetime:
    """Return current UTC datetime (timezone-aware)."""
    return datetime.now(UTC)


# SHA-256 hex pattern (64 lowercase hex characters)
SHA256_HEX_PATTERN = re.compile(r"^[a-f0-9]{64}$")


# =============================================================================
# ENUMS
# =============================================================================


class EventType(StrEnum):
    """Type of proof event."""

    CREATION = "CREATION"  # Initial timestamp
    # Future: RENEWAL, TRANSFER, etc.


class BillingEventType(StrEnum):
    """Type of billing event."""

    PROOF_CREATED = "PROOF_CREATED"  # Charge for timestamp creation
    CREDIT_ADDED = "CREDIT_ADDED"  # Prepaid balance added
    REFUND = "REFUND"  # Refund issued
    ADJUSTMENT = "ADJUSTMENT"  # Manual adjustment


# =============================================================================
# CLIENT MODEL
# =============================================================================


class ClientBase(SQLModel):
    """Base client fields."""

    name: str = SQLField(max_length=255, description="Client organization name")
    email: str = SQLField(max_length=255, unique=True, index=True, description="Contact email")
    is_active: bool = SQLField(default=True, description="Whether client can make API calls")


class Client(ClientBase, table=True):
    """Client table - stores API consumer information.

    API keys are stored as hashes with salt, never in plain text.
    The prefix allows efficient lookup without exposing the full key.
    """

    __tablename__ = "clients"

    id: UUID = SQLField(default_factory=uuid4, primary_key=True)

    # API Key authentication (hashed, NEVER plain text)
    api_key_prefix: str = SQLField(
        max_length=8,
        index=True,
        description="First 8 chars of API key for efficient lookup",
    )
    api_key_hash: str = SQLField(max_length=128, description="PBKDF2-SHA256 hash of API key")
    api_key_salt: bytes = SQLField(description="Random salt for API key hashing")

    # Billing
    prepaid_balance: int = SQLField(
        default=0,
        ge=0,
        description="Prepaid balance in cents (0.01€ units)",
    )
    price_per_event_cents: int = SQLField(
        default=5,  # 0.05€ = 5 cents
        ge=1,
        description="Price per timestamp event in cents",
    )

    # Timestamps
    created_at: datetime = SQLField(
        default_factory=_utcnow,
        sa_type=sa.DateTime(timezone=True),  # type: ignore[call-overload]
    )
    updated_at: datetime = SQLField(
        default_factory=_utcnow,
        sa_type=sa.DateTime(timezone=True),  # type: ignore[call-overload]
    )

    # Relationships
    proofs: list["Proof"] = Relationship(back_populates="client")
    billing_events: list["BillingEvent"] = Relationship(back_populates="client")


class ClientCreate(SQLModel):
    """Schema for creating a new client."""

    name: str = SQLField(max_length=255)
    email: str = SQLField(max_length=255)
    prepaid_balance_euros: float = SQLField(
        default=0.0,
        ge=0,
        description="Initial prepaid balance in euros",
    )


class ClientRead(SQLModel):
    """Schema for reading client info (excludes sensitive data)."""

    id: UUID
    name: str
    email: str
    is_active: bool
    prepaid_balance_euros: float
    price_per_event_euros: float
    created_at: datetime

    @classmethod
    def from_client(cls, client: Client) -> "ClientRead":
        """Create from Client model, converting cents to euros."""
        return cls(
            id=client.id,
            name=client.name,
            email=client.email,
            is_active=client.is_active,
            prepaid_balance_euros=client.prepaid_balance / 100,
            price_per_event_euros=client.price_per_event_cents / 100,
            created_at=client.created_at,
        )


class ClientBalance(SQLModel):
    """Schema for client balance info."""

    client_id: UUID
    prepaid_balance_euros: float
    price_per_event_euros: float
    estimated_remaining_events: int


# =============================================================================
# PROOF MODEL
# =============================================================================


class ProofBase(SQLModel):
    """Base proof fields."""

    input_hash: str = SQLField(
        max_length=64,
        min_length=64,
        index=True,
        description="SHA-256 hash of the document (64 hex chars)",
    )
    event_type: EventType = SQLField(default=EventType.CREATION)
    metadata_json: str | None = SQLField(
        default=None,
        max_length=4096,
        description="Optional JSON metadata provided by client",
    )


class Proof(ProofBase, table=True):
    """Proof table - Immutable timestamp records.

    This table is APPEND-ONLY. UPDATE and DELETE operations
    are blocked by database triggers to ensure immutability.

    The proof_chain_hash links each proof to the previous one,
    creating a tamper-evident chain similar to blockchain.
    """

    __tablename__ = "proofs"

    id: UUID = SQLField(default_factory=uuid4, primary_key=True)
    client_id: UUID = SQLField(foreign_key="clients.id", index=True)

    # Timestamp (UTC, microsecond precision)
    timestamp_utc: datetime = SQLField(
        default_factory=_utcnow,
        sa_type=sa.DateTime(timezone=True),  # type: ignore[call-overload]
        description="Exact UTC timestamp of proof creation",
    )

    # Chain integrity
    proof_chain_hash: str = SQLField(
        max_length=64,
        min_length=64,
        index=True,
        description="SHA-256 chain hash linking to previous proof",
    )
    previous_proof_id: UUID | None = SQLField(
        default=None,
        foreign_key="proofs.id",
        description="Reference to previous proof in chain (null for genesis)",
    )

    # Attestation storage reference
    attestation_url: str | None = SQLField(
        default=None,
        max_length=512,
        description="S3/MinIO URL of signed JSON attestation",
    )

    # API version for future compatibility
    api_version: str = SQLField(default="v1", max_length=10)

    # Relationships
    client: "Client" = Relationship(back_populates="proofs")


class ProofCreate(SQLModel):
    """Schema for creating a new proof."""

    input_hash: str = SQLField(
        min_length=64,
        max_length=64,
        description="SHA-256 hash of the document (64 lowercase hex chars)",
    )
    event_type: EventType = SQLField(default=EventType.CREATION)
    metadata_json: str | None = SQLField(
        default=None,
        max_length=4096,
        description="Optional JSON metadata (max 4KB)",
    )

    @field_validator("input_hash")
    @classmethod
    def validate_input_hash(cls, v: str) -> str:
        """Validate that input_hash is a valid SHA-256 hex string."""
        if not SHA256_HEX_PATTERN.match(v):
            raise ValueError("input_hash must be 64 lowercase hexadecimal characters")
        return v


class ProofRead(SQLModel):
    """Schema for reading a proof."""

    id: UUID
    client_id: UUID
    input_hash: str
    timestamp_utc: datetime
    event_type: EventType
    proof_chain_hash: str
    previous_proof_id: UUID | None
    attestation_url: str | None
    api_version: str


class ProofCreated(SQLModel):
    """Schema returned after proof creation."""

    id: UUID
    input_hash: str
    timestamp_utc: datetime
    proof_chain_hash: str
    attestation_url: str
    message: str = "Proof created successfully"


# =============================================================================
# BILLING EVENT MODEL
# =============================================================================


class BillingEvent(SQLModel, table=True):
    """Billing events table - Immutable transaction log.

    Like proofs, this table is APPEND-ONLY for audit compliance.
    All monetary operations are logged here.
    """

    __tablename__ = "billing_events"

    id: UUID = SQLField(default_factory=uuid4, primary_key=True)
    client_id: UUID = SQLField(foreign_key="clients.id", index=True)

    # Event details
    event_type: BillingEventType = SQLField(index=True)
    amount_cents: int = SQLField(description="Amount in cents (positive=credit, negative=debit)")
    balance_after_cents: int = SQLField(description="Client balance after this event")

    # Reference to related proof (if applicable)
    proof_id: UUID | None = SQLField(default=None, foreign_key="proofs.id")

    # Metadata
    description: str = SQLField(max_length=255, default="")
    created_at: datetime = SQLField(
        default_factory=_utcnow,
        sa_type=sa.DateTime(timezone=True),  # type: ignore[call-overload]
    )

    # Relationships
    client: "Client" = Relationship(back_populates="billing_events")


class BillingEventRead(SQLModel):
    """Schema for reading billing events."""

    id: UUID
    client_id: UUID
    event_type: BillingEventType
    amount_euros: float
    balance_after_euros: float
    proof_id: UUID | None
    description: str
    created_at: datetime

    @classmethod
    def from_event(cls, event: BillingEvent) -> "BillingEventRead":
        """Create from BillingEvent model, converting cents to euros."""
        return cls(
            id=event.id,
            client_id=event.client_id,
            event_type=event.event_type,
            amount_euros=event.amount_cents / 100,
            balance_after_euros=event.balance_after_cents / 100,
            proof_id=event.proof_id,
            description=event.description,
            created_at=event.created_at,
        )


# =============================================================================
# API SCHEMAS
# =============================================================================


class VerifyRequest(BaseModel):
    """Request schema for public verification endpoint."""

    proof_id: UUID = Field(description="The proof ID to verify")
    input_hash: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[a-f0-9]{64}$",
        description="SHA-256 hash to verify against",
    )


class VerifyResponse(BaseModel):
    """Response schema for verification."""

    valid: bool = Field(description="Whether the proof is valid")
    proof_id: UUID
    input_hash: str
    timestamp_utc: datetime | None = Field(
        default=None,
        description="Original timestamp (if valid)",
    )
    proof_chain_hash: str | None = Field(
        default=None,
        description="Chain hash (if valid)",
    )
    message: str = Field(description="Human-readable result message")


class AttestationSignature(BaseModel):
    """Embedded signature in attestation."""

    algorithm: str = Field(default="Ed25519")
    key_id: str
    value: str = Field(description="Base64-encoded signature")


class Attestation(BaseModel):
    """Complete signed attestation format."""

    version: str = Field(default="1.0")
    proof_id: UUID
    client_id: UUID
    input_hash: str
    timestamp_utc: str = Field(description="ISO 8601 format")
    event_type: str
    api_version: str
    proof_chain_hash: str
    signature: AttestationSignature


class ErrorResponse(BaseModel):
    """Standard error response."""

    error: str = Field(description="Error type")
    detail: str = Field(description="Error message")
    request_id: str | None = Field(default=None, description="Request ID for debugging")


class ValidationErrorDetail(BaseModel):
    """Detail for validation errors."""

    loc: list[str | int] = Field(description="Location of the error")
    msg: str = Field(description="Error message")
    type: str = Field(description="Error type")


class ValidationErrorResponse(BaseModel):
    """Validation error response (422)."""

    error: str = "validation_error"
    detail: list[ValidationErrorDetail]


class HealthResponse(BaseModel):
    """Health check response."""

    status: str = Field(default="healthy")
    version: str
    timestamp: datetime


class StatusResponse(BaseModel):
    """API status response."""

    status: str = "operational"
    version: str
    public_key: str = Field(description="Ed25519 public key for signature verification")
    key_id: str = Field(description="Key identifier")


# =============================================================================
# EXPORTS
# =============================================================================

__all__ = [
    # Enums
    "EventType",
    "BillingEventType",
    # Client
    "Client",
    "ClientBase",
    "ClientCreate",
    "ClientRead",
    "ClientBalance",
    # Proof
    "Proof",
    "ProofBase",
    "ProofCreate",
    "ProofRead",
    "ProofCreated",
    # Billing
    "BillingEvent",
    "BillingEventRead",
    # API Schemas
    "VerifyRequest",
    "VerifyResponse",
    "Attestation",
    "AttestationSignature",
    "ErrorResponse",
    "ValidationErrorDetail",
    "ValidationErrorResponse",
    "HealthResponse",
    "StatusResponse",
]
