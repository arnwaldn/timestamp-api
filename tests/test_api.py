"""Tests for API endpoints."""

import pytest
from httpx import AsyncClient

from app.models import Client


class TestHealthEndpoint:
    """Tests for health check endpoint."""

    @pytest.mark.asyncio
    async def test_health_check(self, test_client: AsyncClient):
        """Test health check returns healthy status."""
        response = await test_client.get("/health")
        assert response.status_code == 200

        data = response.json()
        assert data["status"] == "healthy"
        assert "version" in data
        assert "timestamp" in data


class TestStatusEndpoint:
    """Tests for public status endpoint."""

    @pytest.mark.asyncio
    async def test_status_endpoint(self, test_client: AsyncClient):
        """Test status endpoint returns public key info."""
        response = await test_client.get("/api/v1/status")
        assert response.status_code == 200

        data = response.json()
        assert data["status"] == "operational"
        assert "version" in data
        assert "public_key" in data
        assert "key_id" in data


class TestVerifyEndpoint:
    """Tests for public verify endpoint."""

    @pytest.mark.asyncio
    async def test_verify_nonexistent_proof(self, test_client: AsyncClient):
        """Test verification of non-existent proof."""
        response = await test_client.post(
            "/api/v1/verify",
            json={
                "proof_id": "00000000-0000-0000-0000-000000000000",
                "input_hash": "a" * 64,
            },
        )
        assert response.status_code == 200

        data = response.json()
        assert data["valid"] is False
        assert "not found" in data["message"].lower()

    @pytest.mark.asyncio
    async def test_verify_get_endpoint(self, test_client: AsyncClient):
        """Test GET verification endpoint."""
        proof_id = "00000000-0000-0000-0000-000000000000"
        input_hash = "a" * 64

        response = await test_client.get(f"/api/v1/verify/{proof_id}/{input_hash}")
        assert response.status_code == 200

        data = response.json()
        assert data["valid"] is False

    @pytest.mark.asyncio
    async def test_verify_invalid_hash_format(self, test_client: AsyncClient):
        """Test verification rejects invalid hash format."""
        response = await test_client.get(
            "/api/v1/verify/00000000-0000-0000-0000-000000000000/invalid_hash"
        )
        assert response.status_code == 400


class TestProofsEndpoint:
    """Tests for proofs endpoints (authenticated)."""

    @pytest.mark.asyncio
    async def test_create_proof_unauthorized(self, test_client: AsyncClient):
        """Test proof creation without API key."""
        response = await test_client.post(
            "/api/v1/proofs",
            json={"input_hash": "a" * 64},
        )
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_create_proof_invalid_api_key(self, test_client: AsyncClient):
        """Test proof creation with invalid API key."""
        response = await test_client.post(
            "/api/v1/proofs",
            json={"input_hash": "a" * 64},
            headers={"X-API-Key": "invalid_key"},
        )
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_list_proofs_unauthorized(self, test_client: AsyncClient):
        """Test listing proofs without API key."""
        response = await test_client.get("/api/v1/proofs")
        assert response.status_code == 401


class TestClientEndpoint:
    """Tests for client endpoints."""

    @pytest.mark.asyncio
    async def test_get_client_info_unauthorized(self, test_client: AsyncClient):
        """Test getting client info without API key."""
        response = await test_client.get("/api/v1/client/me")
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_get_balance_unauthorized(self, test_client: AsyncClient):
        """Test getting balance without API key."""
        response = await test_client.get("/api/v1/client/balance")
        assert response.status_code == 401


class TestAuthenticatedEndpoints:
    """Tests for authenticated endpoints (with valid API key)."""

    @pytest.mark.asyncio
    async def test_get_client_info(
        self,
        test_client_with_auth: tuple[AsyncClient, Client, str],
    ):
        """Test getting client info with valid API key."""
        client, db_client, api_key = test_client_with_auth

        response = await client.get(
            "/api/v1/client/me",
            headers={"X-API-Key": api_key},
        )
        assert response.status_code == 200

        data = response.json()
        assert data["name"] == "Test Client"
        assert data["email"] == "test@example.com"
        assert data["is_active"] is True

    @pytest.mark.asyncio
    async def test_get_balance(
        self,
        test_client_with_auth: tuple[AsyncClient, Client, str],
    ):
        """Test getting balance with valid API key."""
        client, db_client, api_key = test_client_with_auth

        response = await client.get(
            "/api/v1/client/balance",
            headers={"X-API-Key": api_key},
        )
        assert response.status_code == 200

        data = response.json()
        assert data["prepaid_balance_euros"] == 100.0  # 10000 cents
        assert data["price_per_event_euros"] == 0.05  # 5 cents
        assert data["estimated_remaining_events"] == 2000  # 10000 / 5

    @pytest.mark.asyncio
    async def test_list_proofs_empty(
        self,
        test_client_with_auth: tuple[AsyncClient, Client, str],
    ):
        """Test listing proofs when none exist."""
        client, db_client, api_key = test_client_with_auth

        response = await client.get(
            "/api/v1/proofs",
            headers={"X-API-Key": api_key},
        )
        assert response.status_code == 200
        assert response.json() == []


class TestValidation:
    """Tests for input validation."""

    @pytest.mark.asyncio
    async def test_proof_invalid_hash_length(
        self,
        test_client_with_auth: tuple[AsyncClient, Client, str],
    ):
        """Test proof creation with invalid hash length."""
        client, _, api_key = test_client_with_auth

        response = await client.post(
            "/api/v1/proofs",
            json={"input_hash": "abc123"},  # Too short
            headers={"X-API-Key": api_key},
        )
        assert response.status_code == 422  # Validation error

    @pytest.mark.asyncio
    async def test_proof_invalid_hash_chars(
        self,
        test_client_with_auth: tuple[AsyncClient, Client, str],
    ):
        """Test proof creation with invalid hash characters."""
        client, _, api_key = test_client_with_auth

        response = await client.post(
            "/api/v1/proofs",
            json={"input_hash": "G" * 64},  # Invalid hex
            headers={"X-API-Key": api_key},
        )
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_verify_invalid_uuid(self, test_client: AsyncClient):
        """Test verification with invalid UUID."""
        response = await test_client.post(
            "/api/v1/verify",
            json={
                "proof_id": "not-a-uuid",
                "input_hash": "a" * 64,
            },
        )
        assert response.status_code == 422
