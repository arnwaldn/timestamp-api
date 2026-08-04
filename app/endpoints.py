"""API endpoints: Proofs, Clients, Verification, and Status.

This module contains all FastAPI routes for the Timestamp API:
- /api/v1/proofs: Create and retrieve timestamp proofs
- /api/v1/client: Balance and billing information
- /api/v1/verify: Public proof verification (no auth)
- /status: API status and public key (no auth)
"""

import logging
import re
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import AuthenticatedClient, get_session, get_settings
from app.models import (
    BillingEventRead,
    ClientBalance,
    ClientRead,
    ProofCreate,
    ProofCreated,
    ProofRead,
    StatusResponse,
    VerifyRequest,
    VerifyResponse,
)
from app.services import (
    AttestationService,
    BillingService,
    InsufficientBalanceError,
    ProofService,
)

logger = logging.getLogger(__name__)


# =============================================================================
# ROUTERS
# =============================================================================

proofs_router = APIRouter(prefix="/proofs")
client_router = APIRouter(prefix="/client")
verify_router = APIRouter(prefix="/verify")
status_router = APIRouter()


# =============================================================================
# PROOFS ENDPOINTS
# =============================================================================


@proofs_router.post(
    "",
    response_model=ProofCreated,
    status_code=status.HTTP_201_CREATED,
    summary="Create timestamp proof",
    description="""
Create a new timestamp proof for a document hash.

The input_hash should be the SHA-256 hash of your document (64 lowercase hex characters).
You compute this locally - the actual document is NEVER sent to our API.

Each proof creation costs 0.05€ from your prepaid balance.

Returns the proof ID, timestamp, chain hash, and attestation URL.
    """,
    responses={
        201: {"description": "Proof created successfully"},
        400: {"description": "Invalid input hash format"},
        401: {"description": "Invalid or missing API key"},
        402: {"description": "Insufficient prepaid balance"},
        429: {"description": "Rate limit exceeded"},
    },
)
async def create_proof(
    proof_data: ProofCreate,
    client: AuthenticatedClient,
    session: AsyncSession = Depends(get_session),
) -> ProofCreated:
    """Create a new timestamp proof."""
    service = ProofService(session)

    try:
        proof = await service.create_proof(client, proof_data)

        return ProofCreated(
            id=proof.id,
            input_hash=proof.input_hash,
            timestamp_utc=proof.timestamp_utc,
            proof_chain_hash=proof.proof_chain_hash,
            attestation_url=proof.attestation_url or "",
            message="Proof created successfully",
        )

    except InsufficientBalanceError as e:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=str(e),
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )


@proofs_router.get(
    "/{proof_id}",
    response_model=ProofRead,
    summary="Get proof by ID",
    description="Retrieve a specific proof by its UUID.",
    responses={
        200: {"description": "Proof found"},
        401: {"description": "Invalid or missing API key"},
        404: {"description": "Proof not found"},
    },
)
async def get_proof(
    proof_id: UUID,
    client: AuthenticatedClient,
    session: AsyncSession = Depends(get_session),
) -> ProofRead:
    """Get a specific proof."""
    service = ProofService(session)
    proof = await service.get_proof(proof_id, client_id=client.id)

    if proof is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Proof {proof_id} not found",
        )

    return ProofRead(
        id=proof.id,
        client_id=proof.client_id,
        input_hash=proof.input_hash,
        timestamp_utc=proof.timestamp_utc,
        event_type=proof.event_type,
        proof_chain_hash=proof.proof_chain_hash,
        previous_proof_id=proof.previous_proof_id,
        attestation_url=proof.attestation_url,
        api_version=proof.api_version,
    )


@proofs_router.get(
    "/{proof_id}/attestation",
    summary="Get proof attestation",
    description="Retrieve the signed JSON attestation for a proof.",
    responses={
        200: {"description": "Attestation JSON"},
        401: {"description": "Invalid or missing API key"},
        404: {"description": "Proof or attestation not found"},
    },
)
async def get_attestation(
    proof_id: UUID,
    client: AuthenticatedClient,
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    """Get the signed attestation for a proof."""
    service = ProofService(session)
    proof = await service.get_proof(proof_id, client_id=client.id)

    if proof is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Proof {proof_id} not found",
        )

    # Get attestation from storage
    attestation_service = AttestationService()
    attestation = await attestation_service.get_attestation(proof_id)

    if attestation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Attestation for proof {proof_id} not found",
        )

    return attestation


@proofs_router.get(
    "",
    response_model=list[ProofRead],
    summary="List proofs",
    description="List all proofs for the authenticated client.",
    responses={
        200: {"description": "List of proofs"},
        401: {"description": "Invalid or missing API key"},
    },
)
async def list_proofs(
    client: AuthenticatedClient,
    session: AsyncSession = Depends(get_session),
    limit: int = Query(default=50, ge=1, le=100, description="Max proofs to return"),
    offset: int = Query(default=0, ge=0, description="Offset for pagination"),
) -> list[ProofRead]:
    """List proofs for the authenticated client."""
    service = ProofService(session)
    proofs = await service.list_proofs(client.id, limit=limit, offset=offset)

    return [
        ProofRead(
            id=p.id,
            client_id=p.client_id,
            input_hash=p.input_hash,
            timestamp_utc=p.timestamp_utc,
            event_type=p.event_type,
            proof_chain_hash=p.proof_chain_hash,
            previous_proof_id=p.previous_proof_id,
            attestation_url=p.attestation_url,
            api_version=p.api_version,
        )
        for p in proofs
    ]


@proofs_router.get(
    "/search/by-hash/{input_hash}",
    response_model=list[ProofRead],
    summary="Search proofs by input hash",
    description="Find all proofs for a specific document hash.",
    responses={
        200: {"description": "List of matching proofs"},
        401: {"description": "Invalid or missing API key"},
    },
)
async def search_by_hash(
    input_hash: str,
    client: AuthenticatedClient,
    session: AsyncSession = Depends(get_session),
) -> list[ProofRead]:
    """Search proofs by input hash."""
    service = ProofService(session)
    proofs = await service.get_proof_by_input_hash(input_hash, client_id=client.id)

    return [
        ProofRead(
            id=p.id,
            client_id=p.client_id,
            input_hash=p.input_hash,
            timestamp_utc=p.timestamp_utc,
            event_type=p.event_type,
            proof_chain_hash=p.proof_chain_hash,
            previous_proof_id=p.previous_proof_id,
            attestation_url=p.attestation_url,
            api_version=p.api_version,
        )
        for p in proofs
    ]


# =============================================================================
# CLIENT ENDPOINTS
# =============================================================================


@client_router.get(
    "/me",
    response_model=ClientRead,
    summary="Get client info",
    description="Get information about the authenticated client.",
    responses={
        200: {"description": "Client information"},
        401: {"description": "Invalid or missing API key"},
    },
)
async def get_client_info(
    client: AuthenticatedClient,
) -> ClientRead:
    """Get authenticated client information."""
    return ClientRead.from_client(client)


@client_router.get(
    "/balance",
    response_model=ClientBalance,
    summary="Get client balance",
    description="Get prepaid balance and pricing information.",
    responses={
        200: {"description": "Balance information"},
        401: {"description": "Invalid or missing API key"},
    },
)
async def get_balance(
    client: AuthenticatedClient,
    session: AsyncSession = Depends(get_session),
) -> ClientBalance:
    """Get client balance information."""
    service = BillingService(session)
    info = await service.get_balance_info(client)

    return ClientBalance(
        client_id=info["client_id"],
        prepaid_balance_euros=info["prepaid_balance_euros"],
        price_per_event_euros=info["price_per_event_euros"],
        estimated_remaining_events=info["estimated_remaining_events"],
    )


@client_router.get(
    "/billing",
    response_model=list[BillingEventRead],
    summary="Get billing history",
    description="Get billing transaction history.",
    responses={
        200: {"description": "List of billing events"},
        401: {"description": "Invalid or missing API key"},
    },
)
async def get_billing_history(
    client: AuthenticatedClient,
    session: AsyncSession = Depends(get_session),
    limit: int = Query(default=50, ge=1, le=100, description="Max events to return"),
    offset: int = Query(default=0, ge=0, description="Offset for pagination"),
) -> list[BillingEventRead]:
    """Get billing history for the authenticated client."""
    service = BillingService(session)
    events = await service.get_billing_history(client.id, limit=limit, offset=offset)

    return [BillingEventRead.from_event(e) for e in events]


# =============================================================================
# VERIFY ENDPOINTS (PUBLIC)
# =============================================================================


@verify_router.post(
    "",
    response_model=VerifyResponse,
    summary="Verify a proof (public)",
    description="""
Verify a timestamp proof without authentication.

This endpoint is PUBLIC - anyone can verify proofs.

Provide the proof_id and the input_hash you want to verify.
The API will confirm if the hash matches the stored proof.

This allows third parties to independently verify your timestamps
without needing API access.
    """,
    responses={
        200: {"description": "Verification result"},
        400: {"description": "Invalid request format"},
    },
)
async def verify_proof(
    request: VerifyRequest,
    session: AsyncSession = Depends(get_session),
) -> VerifyResponse:
    """Verify a timestamp proof (public endpoint)."""
    service = ProofService(session)
    result = await service.verify_proof(request.proof_id, request.input_hash)

    return VerifyResponse(
        valid=result["valid"],
        proof_id=result["proof_id"],
        input_hash=result["input_hash"],
        timestamp_utc=result.get("timestamp_utc"),
        proof_chain_hash=result.get("proof_chain_hash"),
        message=result["message"],
    )


@verify_router.get(
    "/{proof_id}/{input_hash}",
    response_model=VerifyResponse,
    summary="Verify a proof via GET (public)",
    description="""
Verify a timestamp proof using a simple GET request.

This is a convenience endpoint for easy verification via URL.
The proof_id and input_hash are provided as path parameters.
    """,
    responses={
        200: {"description": "Verification result"},
        400: {"description": "Invalid hash format"},
    },
)
async def verify_proof_get(
    proof_id: UUID,
    input_hash: str,
    session: AsyncSession = Depends(get_session),
) -> VerifyResponse:
    """Verify a timestamp proof via GET (public endpoint)."""
    # Validate hash format
    if not re.match(r"^[a-f0-9]{64}$", input_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="input_hash must be 64 lowercase hex characters",
        )

    service = ProofService(session)
    result = await service.verify_proof(proof_id, input_hash)

    return VerifyResponse(
        valid=result["valid"],
        proof_id=result["proof_id"],
        input_hash=result["input_hash"],
        timestamp_utc=result.get("timestamp_utc"),
        proof_chain_hash=result.get("proof_chain_hash"),
        message=result["message"],
    )


# =============================================================================
# STATUS ENDPOINTS (PUBLIC)
# =============================================================================


@status_router.get(
    "/status",
    response_model=StatusResponse,
    summary="API status (public)",
    description="""
Get API status and public key information.

This endpoint is PUBLIC - no authentication required.

Returns:
- API operational status
- API version
- Ed25519 public key for signature verification
- Key identifier

Use the public key to independently verify attestation signatures.
    """,
    responses={
        200: {"description": "API status"},
    },
)
async def get_status() -> StatusResponse:
    """Get API status and public key."""
    settings = get_settings()

    try:
        attestation_service = AttestationService()
        public_key = attestation_service.public_key
        key_id = attestation_service.key_id
    except Exception as e:
        logger.error(f"Failed to get attestation service: {e}")
        public_key = "unavailable"
        key_id = "unavailable"

    return StatusResponse(
        status="operational",
        version=settings.app_version,
        public_key=public_key,
        key_id=key_id,
    )


# =============================================================================
# EXPORTS
# =============================================================================

__all__ = [
    "proofs_router",
    "client_router",
    "verify_router",
    "status_router",
]
