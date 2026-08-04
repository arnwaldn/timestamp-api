"""Business logic services: Billing, Attestation, and Proof management.

This module provides:
- BillingService: Prepaid balance and usage tracking
- AttestationService: Ed25519 signed attestation documents
- ProofService: Core timestamp proof creation and verification
"""

import logging
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import col, select

from app.core import get_settings
from app.crypto import Ed25519Signer, Hasher
from app.models import (
    BillingEvent,
    BillingEventType,
    Client,
    Proof,
    ProofCreate,
)
from app.storage import S3Client, get_s3_client

logger = logging.getLogger(__name__)


# =============================================================================
# BILLING SERVICE
# =============================================================================


class InsufficientBalanceError(Exception):
    """Raised when client doesn't have enough prepaid balance."""

    pass


class BillingService:
    """Service for managing client billing and prepaid balances.

    All transactions are logged to billing_events for audit compliance.
    The billing_events table is append-only.
    """

    def __init__(self, session: AsyncSession):
        """Initialize with database session."""
        self._session = session

    async def check_balance(self, client: Client) -> bool:
        """Check if client has sufficient balance for one event.

        Args:
            client: The client to check

        Returns:
            True if client can afford one more event
        """
        return client.prepaid_balance >= client.price_per_event_cents

    async def charge_for_proof(
        self,
        client: Client,
        proof_id: UUID,
    ) -> BillingEvent:
        """Charge client for a proof creation.

        Args:
            client: The client to charge
            proof_id: The proof being charged for

        Returns:
            The billing event record

        Raises:
            InsufficientBalanceError: If client doesn't have enough balance
        """
        if not await self.check_balance(client):
            logger.warning(f"Insufficient balance for client {client.id}")
            raise InsufficientBalanceError(
                f"Insufficient balance. Required: {client.price_per_event_cents / 100:.2f}€, "
                f"Available: {client.prepaid_balance / 100:.2f}€"
            )

        # Deduct from balance
        amount = -client.price_per_event_cents
        client.prepaid_balance += amount  # negative, so this deducts

        # Create billing event
        billing_event = BillingEvent(
            client_id=client.id,
            event_type=BillingEventType.PROOF_CREATED,
            amount_cents=amount,
            balance_after_cents=client.prepaid_balance,
            proof_id=proof_id,
            description=f"Timestamp proof creation: {proof_id}",
        )

        self._session.add(billing_event)
        self._session.add(client)  # Update client balance

        logger.info(
            f"Charged client {client.id}: {abs(amount) / 100:.2f}€, "
            f"new balance: {client.prepaid_balance / 100:.2f}€"
        )

        return billing_event

    async def add_credit(
        self,
        client: Client,
        amount_euros: float,
        description: str = "Credit added",
    ) -> BillingEvent:
        """Add credit to client's prepaid balance.

        Args:
            client: The client to credit
            amount_euros: Amount in euros to add
            description: Description for the transaction

        Returns:
            The billing event record
        """
        amount_cents = int(amount_euros * 100)

        if amount_cents <= 0:
            raise ValueError("Amount must be positive")

        client.prepaid_balance += amount_cents

        billing_event = BillingEvent(
            client_id=client.id,
            event_type=BillingEventType.CREDIT_ADDED,
            amount_cents=amount_cents,
            balance_after_cents=client.prepaid_balance,
            description=description,
        )

        self._session.add(billing_event)
        self._session.add(client)

        logger.info(
            f"Added {amount_euros:.2f}€ credit to client {client.id}, "
            f"new balance: {client.prepaid_balance / 100:.2f}€"
        )

        return billing_event

    async def get_billing_history(
        self,
        client_id: UUID,
        limit: int = 50,
        offset: int = 0,
    ) -> list[BillingEvent]:
        """Get billing history for a client.

        Args:
            client_id: The client ID
            limit: Maximum records to return
            offset: Offset for pagination

        Returns:
            List of billing events
        """
        stmt = (
            select(BillingEvent)
            .where(BillingEvent.client_id == client_id)
            .order_by(col(BillingEvent.created_at).desc())
            .offset(offset)
            .limit(limit)
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def get_balance_info(self, client: Client) -> dict[str, Any]:
        """Get detailed balance information.

        Args:
            client: The client

        Returns:
            Dict with balance details
        """
        estimated_events = (
            client.prepaid_balance // client.price_per_event_cents
            if client.price_per_event_cents > 0
            else 0
        )

        return {
            "client_id": client.id,
            "prepaid_balance_euros": client.prepaid_balance / 100,
            "price_per_event_euros": client.price_per_event_cents / 100,
            "estimated_remaining_events": estimated_events,
        }


# =============================================================================
# ATTESTATION SERVICE
# =============================================================================


class AttestationService:
    """Service for creating signed attestation documents.

    Attestations are JSON documents containing all proof metadata,
    signed with Ed25519 for cryptographic verification.

    The signature covers the entire attestation content (except the
    signature field itself), making any tampering detectable.
    """

    VERSION = "1.0"

    def __init__(
        self,
        signer: Ed25519Signer | None = None,
        s3_client: S3Client | None = None,
    ):
        """Initialize attestation service.

        Args:
            signer: Ed25519 signer (created from settings if not provided)
            s3_client: S3 client for storage (created from settings if not provided)
        """
        settings = get_settings()

        if signer is None:
            if not settings.ed25519_private_key_b64:
                raise ValueError("ED25519_PRIVATE_KEY_B64 must be set in environment")
            self._signer = Ed25519Signer(
                settings.ed25519_private_key_b64,
                settings.ed25519_key_id,
            )
        else:
            self._signer = signer

        self._s3_client = s3_client or get_s3_client()

    @property
    def public_key(self) -> str:
        """Get the public key for verification."""
        return self._signer.public_key_b64

    @property
    def key_id(self) -> str:
        """Get the key identifier."""
        return self._signer.key_id

    def create_attestation_data(self, proof: Proof) -> dict[str, Any]:
        """Create the attestation data (unsigned).

        Args:
            proof: The proof to create attestation for

        Returns:
            Attestation dictionary without signature
        """
        return {
            "version": self.VERSION,
            "proof_id": str(proof.id),
            "client_id": str(proof.client_id),
            "input_hash": proof.input_hash,
            "timestamp_utc": proof.timestamp_utc.isoformat() + "Z",
            "event_type": proof.event_type.value,
            "api_version": proof.api_version,
            "proof_chain_hash": proof.proof_chain_hash,
        }

    def sign_attestation(self, attestation_data: dict[str, Any]) -> dict[str, Any]:
        """Sign an attestation.

        Args:
            attestation_data: Attestation data without signature

        Returns:
            Attestation with signature field added
        """
        return self._signer.sign_attestation(attestation_data)

    async def create_and_store_attestation(self, proof: Proof) -> str:
        """Create, sign, and store attestation for a proof.

        Args:
            proof: The proof to create attestation for

        Returns:
            URL of the stored attestation

        Raises:
            Exception: If signing or storage fails
        """
        # Create attestation data
        attestation_data = self.create_attestation_data(proof)

        # Sign it
        signed_attestation = self.sign_attestation(attestation_data)

        # Upload to S3
        url = await self._s3_client.upload_attestation(proof.id, signed_attestation)

        logger.info(f"Created attestation for proof {proof.id}: {url}")
        return url

    async def get_attestation(self, proof_id: UUID) -> dict[str, Any] | None:
        """Retrieve a stored attestation.

        Args:
            proof_id: The proof UUID

        Returns:
            Attestation dictionary or None if not found
        """
        return await self._s3_client.get_attestation(proof_id)

    def verify_attestation(self, attestation: dict[str, Any]) -> bool:
        """Verify an attestation's signature.

        Args:
            attestation: The complete attestation with signature

        Returns:
            True if signature is valid
        """
        if "signature" not in attestation:
            return False

        signature = attestation["signature"]
        if signature.get("algorithm") != "Ed25519":
            return False

        # Extract data without signature
        data = {k: v for k, v in attestation.items() if k != "signature"}

        # Verify
        return self._signer.verify(data, signature["value"])

    @classmethod
    def verify_with_public_key(
        cls,
        attestation: dict[str, Any],
        public_key_b64: str,
    ) -> bool:
        """Verify attestation using a public key (for public verification).

        Args:
            attestation: The complete attestation with signature
            public_key_b64: Base64-encoded public key

        Returns:
            True if signature is valid
        """
        if "signature" not in attestation:
            return False

        signature = attestation["signature"]
        if signature.get("algorithm") != "Ed25519":
            return False

        # Extract data without signature
        data = {k: v for k, v in attestation.items() if k != "signature"}

        return Ed25519Signer.verify_with_public_key(data, signature["value"], public_key_b64)


# =============================================================================
# PROOF SERVICE
# =============================================================================


class ProofService:
    """Service for creating and managing timestamp proofs.

    This is the core business logic layer that orchestrates:
    - Proof creation with chain integrity
    - Billing (prepaid balance deduction)
    - Attestation generation and storage

    All operations are atomic - if any step fails, the entire
    operation is rolled back.
    """

    def __init__(
        self,
        session: AsyncSession,
        attestation_service: AttestationService | None = None,
    ):
        """Initialize proof service.

        Args:
            session: Database session
            attestation_service: Optional attestation service (created if not provided)
        """
        self._session = session
        self._attestation_service = attestation_service or AttestationService()
        self._billing_service = BillingService(session)

    async def get_latest_proof(self, client_id: UUID) -> Proof | None:
        """Get the most recent proof for chain linking.

        Args:
            client_id: The client ID

        Returns:
            Most recent proof or None if no proofs exist
        """
        stmt = (
            select(Proof)
            .where(Proof.client_id == client_id)
            .order_by(col(Proof.timestamp_utc).desc())
            .limit(1)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_proof(
        self,
        client: Client,
        proof_data: ProofCreate,
    ) -> Proof:
        """Create a new timestamp proof.

        This is the main entry point for proof creation. It:
        1. Validates the input hash format
        2. Checks client has sufficient balance
        3. Computes chain hash (linking to previous proof)
        4. Creates proof record
        5. Deducts from client balance
        6. Creates and stores signed attestation

        Args:
            client: Authenticated client
            proof_data: Proof creation request

        Returns:
            The created proof with attestation URL

        Raises:
            ValueError: If input_hash is invalid
            InsufficientBalanceError: If client can't afford the operation
        """
        # Validate input hash format
        if not Hasher.validate_sha256(proof_data.input_hash):
            raise ValueError("input_hash must be a valid SHA-256 hash (64 lowercase hex chars)")

        # Check balance BEFORE any state changes
        if not await self._billing_service.check_balance(client):
            raise InsufficientBalanceError(
                f"Insufficient balance. Required: {client.price_per_event_cents / 100:.2f}€"
            )

        # Get latest proof for chain linking
        previous_proof = await self.get_latest_proof(client.id)

        # Create timestamp (authoritative)
        timestamp_utc = datetime.now(UTC)

        # Compute chain hash
        previous_chain_hash = previous_proof.proof_chain_hash if previous_proof else None
        proof_chain_hash = Hasher.compute_chain_hash(
            input_hash=proof_data.input_hash,
            timestamp_utc=timestamp_utc.isoformat(),
            previous_chain_hash=previous_chain_hash,
        )

        # Create proof record
        proof = Proof(
            client_id=client.id,
            input_hash=proof_data.input_hash,
            event_type=proof_data.event_type,
            timestamp_utc=timestamp_utc,
            proof_chain_hash=proof_chain_hash,
            previous_proof_id=previous_proof.id if previous_proof else None,
            metadata_json=proof_data.metadata_json,
            api_version="v1",
        )

        self._session.add(proof)

        # Flush to get proof.id (needed for billing event)
        await self._session.flush()

        # Charge client
        await self._billing_service.charge_for_proof(client, proof.id)

        # Create and store attestation
        attestation_url = await self._attestation_service.create_and_store_attestation(proof)
        proof.attestation_url = attestation_url

        logger.info(
            f"Created proof {proof.id} for client {client.id}, "
            f"input_hash={proof.input_hash[:16]}..."
        )

        return proof

    async def get_proof(
        self,
        proof_id: UUID,
        client_id: UUID | None = None,
    ) -> Proof | None:
        """Get a proof by ID.

        Args:
            proof_id: The proof UUID
            client_id: Optional client ID to restrict access

        Returns:
            Proof if found (and owned by client if specified)
        """
        stmt = select(Proof).where(Proof.id == proof_id)

        if client_id is not None:
            stmt = stmt.where(Proof.client_id == client_id)

        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_proof_by_input_hash(
        self,
        input_hash: str,
        client_id: UUID | None = None,
    ) -> list[Proof]:
        """Find proofs by input hash.

        Multiple proofs can exist for the same hash (e.g., different clients,
        or same document timestamped multiple times).

        Args:
            input_hash: The SHA-256 hash to search for
            client_id: Optional client ID to filter by

        Returns:
            List of matching proofs
        """
        stmt = select(Proof).where(Proof.input_hash == input_hash)

        if client_id is not None:
            stmt = stmt.where(Proof.client_id == client_id)

        stmt = stmt.order_by(col(Proof.timestamp_utc).desc())

        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def verify_proof(
        self,
        proof_id: UUID,
        input_hash: str,
    ) -> dict[str, Any]:
        """Verify a proof's integrity and input hash.

        Args:
            proof_id: The proof to verify
            input_hash: The hash to verify against

        Returns:
            Verification result dict
        """
        proof = await self.get_proof(proof_id)

        if proof is None:
            return {
                "valid": False,
                "proof_id": proof_id,
                "input_hash": input_hash,
                "message": "Proof not found",
            }

        # Check input hash matches
        if proof.input_hash != input_hash:
            return {
                "valid": False,
                "proof_id": proof_id,
                "input_hash": input_hash,
                "message": "Input hash does not match proof record",
            }

        # Optionally verify chain integrity
        # (Could add chain verification here for extra security)

        return {
            "valid": True,
            "proof_id": proof_id,
            "input_hash": input_hash,
            "timestamp_utc": proof.timestamp_utc,
            "proof_chain_hash": proof.proof_chain_hash,
            "message": "Proof verified successfully",
        }

    async def list_proofs(
        self,
        client_id: UUID,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Proof]:
        """List proofs for a client.

        Args:
            client_id: The client ID
            limit: Maximum proofs to return
            offset: Offset for pagination

        Returns:
            List of proofs
        """
        stmt = (
            select(Proof)
            .where(Proof.client_id == client_id)
            .order_by(col(Proof.timestamp_utc).desc())
            .offset(offset)
            .limit(limit)
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())


# =============================================================================
# EXPORTS
# =============================================================================

__all__ = [
    # Billing
    "InsufficientBalanceError",
    "BillingService",
    # Attestation
    "AttestationService",
    # Proof
    "ProofService",
]
