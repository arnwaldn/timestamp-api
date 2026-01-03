"""Tests for service layer."""

from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from app.crypto import Ed25519Signer, Hasher
from app.models import BillingEventType, Client, EventType, Proof
from app.services import AttestationService, BillingService, InsufficientBalanceError


class TestBillingService:
    """Tests for billing service."""

    @pytest.mark.asyncio
    async def test_check_balance_sufficient(self, async_session):
        """Test balance check with sufficient funds."""
        client = Client(
            id=uuid4(),
            name="Test",
            email="test@test.com",
            api_key_prefix="test1234",
            api_key_hash="hash",
            api_key_salt=b"salt",
            prepaid_balance=1000,
            price_per_event_cents=5,
        )

        service = BillingService(async_session)
        assert await service.check_balance(client) is True

    @pytest.mark.asyncio
    async def test_check_balance_insufficient(self, async_session):
        """Test balance check with insufficient funds."""
        client = Client(
            id=uuid4(),
            name="Test",
            email="test@test.com",
            api_key_prefix="test1234",
            api_key_hash="hash",
            api_key_salt=b"salt",
            prepaid_balance=3,  # Less than 5 cents
            price_per_event_cents=5,
        )

        service = BillingService(async_session)
        assert await service.check_balance(client) is False

    @pytest.mark.asyncio
    async def test_charge_for_proof(self, async_session):
        """Test charging for proof creation."""
        client = Client(
            id=uuid4(),
            name="Test",
            email="test@test.com",
            api_key_prefix="test1234",
            api_key_hash="hash",
            api_key_salt=b"salt",
            prepaid_balance=100,
            price_per_event_cents=5,
        )
        async_session.add(client)
        await async_session.commit()

        service = BillingService(async_session)
        proof_id = uuid4()

        event = await service.charge_for_proof(client, proof_id)

        assert event.event_type == BillingEventType.PROOF_CREATED
        assert event.amount_cents == -5
        assert event.balance_after_cents == 95
        assert event.proof_id == proof_id

    @pytest.mark.asyncio
    async def test_charge_insufficient_balance(self, async_session):
        """Test charging with insufficient balance raises error."""
        client = Client(
            id=uuid4(),
            name="Test",
            email="test@test.com",
            api_key_prefix="test1234",
            api_key_hash="hash",
            api_key_salt=b"salt",
            prepaid_balance=3,
            price_per_event_cents=5,
        )

        service = BillingService(async_session)

        with pytest.raises(InsufficientBalanceError):
            await service.charge_for_proof(client, uuid4())

    @pytest.mark.asyncio
    async def test_add_credit(self, async_session):
        """Test adding credit to balance."""
        client = Client(
            id=uuid4(),
            name="Test",
            email="test@test.com",
            api_key_prefix="test1234",
            api_key_hash="hash",
            api_key_salt=b"salt",
            prepaid_balance=100,
            price_per_event_cents=5,
        )
        async_session.add(client)
        await async_session.commit()

        service = BillingService(async_session)
        event = await service.add_credit(client, 50.0, "Test credit")

        assert event.event_type == BillingEventType.CREDIT_ADDED
        assert event.amount_cents == 5000  # 50€ in cents
        assert event.balance_after_cents == 5100  # 100 + 5000
        assert client.prepaid_balance == 5100

    @pytest.mark.asyncio
    async def test_get_balance_info(self, async_session):
        """Test getting balance info."""
        client = Client(
            id=uuid4(),
            name="Test",
            email="test@test.com",
            api_key_prefix="test1234",
            api_key_hash="hash",
            api_key_salt=b"salt",
            prepaid_balance=1000,
            price_per_event_cents=5,
        )

        service = BillingService(async_session)
        info = await service.get_balance_info(client)

        assert info["prepaid_balance_euros"] == 10.0
        assert info["price_per_event_euros"] == 0.05
        assert info["estimated_remaining_events"] == 200


class TestAttestationService:
    """Tests for attestation service."""

    def test_create_attestation_data(self, signer: Ed25519Signer):
        """Test attestation data creation."""
        from datetime import datetime

        proof = MagicMock(spec=Proof)
        proof.id = uuid4()
        proof.client_id = uuid4()
        proof.input_hash = "a" * 64
        proof.timestamp_utc = datetime(2025, 1, 2, 12, 0, 0)
        proof.event_type = EventType.CREATION
        proof.api_version = "v1"
        proof.proof_chain_hash = "b" * 64

        with patch("app.services.get_s3_client"):
            service = AttestationService(signer=signer)
            data = service.create_attestation_data(proof)

        assert data["version"] == "1.0"
        assert data["proof_id"] == str(proof.id)
        assert data["client_id"] == str(proof.client_id)
        assert data["input_hash"] == proof.input_hash
        assert data["event_type"] == "CREATION"
        assert data["proof_chain_hash"] == proof.proof_chain_hash

    def test_sign_attestation(self, signer: Ed25519Signer, sample_attestation_data):
        """Test attestation signing."""
        with patch("app.services.get_s3_client"):
            service = AttestationService(signer=signer)
            signed = service.sign_attestation(sample_attestation_data)

        assert "signature" in signed
        assert signed["signature"]["algorithm"] == "Ed25519"
        assert service.verify_attestation(signed) is True

    def test_verify_attestation_invalid(self, signer: Ed25519Signer, sample_attestation_data):
        """Test attestation verification with invalid signature."""
        with patch("app.services.get_s3_client"):
            service = AttestationService(signer=signer)
            signed = service.sign_attestation(sample_attestation_data)

        # Tamper with data
        signed["input_hash"] = "c" * 64
        assert service.verify_attestation(signed) is False

    def test_verify_attestation_missing_signature(self, signer: Ed25519Signer):
        """Test verification fails without signature."""
        with patch("app.services.get_s3_client"):
            service = AttestationService(signer=signer)

        data = {"test": "data"}
        assert service.verify_attestation(data) is False


class TestHasherIntegration:
    """Integration tests for hasher with other components."""

    def test_chain_hash_integrity(self):
        """Test chain hash maintains integrity across proofs."""
        input_hash1 = Hasher.sha256("document 1")
        input_hash2 = Hasher.sha256("document 2")
        input_hash3 = Hasher.sha256("document 3")

        timestamp1 = "2025-01-01T10:00:00"
        timestamp2 = "2025-01-01T10:01:00"
        timestamp3 = "2025-01-01T10:02:00"

        # Build chain
        chain1 = Hasher.compute_chain_hash(input_hash1, timestamp1)
        chain2 = Hasher.compute_chain_hash(input_hash2, timestamp2, chain1)
        chain3 = Hasher.compute_chain_hash(input_hash3, timestamp3, chain2)

        # All should be unique
        assert len({chain1, chain2, chain3}) == 3

        # Verify chain
        assert Hasher.verify_chain_hash(input_hash1, timestamp1, None, chain1)
        assert Hasher.verify_chain_hash(input_hash2, timestamp2, chain1, chain2)
        assert Hasher.verify_chain_hash(input_hash3, timestamp3, chain2, chain3)

        # Tampering detection
        assert not Hasher.verify_chain_hash(input_hash2, timestamp2, "tampered", chain2)
