"""Tests for cryptographic modules."""

import base64
from typing import Any

import pytest

from app.crypto import Ed25519Signer, Hasher


class TestHasher:
    """Tests for SHA-256 hasher."""

    def test_sha256_string(self):
        """Test SHA-256 hashing of string."""
        result = Hasher.sha256("hello world")
        assert len(result) == 64
        assert result == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

    def test_sha256_bytes(self):
        """Test SHA-256 hashing of bytes."""
        result = Hasher.sha256(b"hello world")
        assert len(result) == 64
        assert result == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

    def test_validate_sha256_valid(self):
        """Test validation of valid SHA-256 hash."""
        valid_hash = "a" * 64
        assert Hasher.validate_sha256(valid_hash) is True

    def test_validate_sha256_invalid_length(self):
        """Test validation rejects wrong length."""
        assert Hasher.validate_sha256("a" * 63) is False
        assert Hasher.validate_sha256("a" * 65) is False

    def test_validate_sha256_invalid_chars(self):
        """Test validation rejects invalid characters."""
        assert Hasher.validate_sha256("G" * 64) is False  # Invalid hex
        assert Hasher.validate_sha256("A" * 64) is False  # Uppercase

    def test_compute_chain_hash(self):
        """Test chain hash computation."""
        input_hash = "a" * 64
        timestamp = "2025-01-02T12:00:00"

        # First hash (no previous)
        hash1 = Hasher.compute_chain_hash(input_hash, timestamp)
        assert len(hash1) == 64

        # Second hash (with previous)
        hash2 = Hasher.compute_chain_hash(input_hash, timestamp, hash1)
        assert len(hash2) == 64
        assert hash2 != hash1  # Different due to chain

    def test_verify_chain_hash(self):
        """Test chain hash verification."""
        input_hash = "a" * 64
        timestamp = "2025-01-02T12:00:00"

        chain_hash = Hasher.compute_chain_hash(input_hash, timestamp)

        assert Hasher.verify_chain_hash(input_hash, timestamp, None, chain_hash) is True
        assert Hasher.verify_chain_hash(input_hash, timestamp, None, "b" * 64) is False

    def test_hash_api_key(self):
        """Test API key hashing."""
        api_key = "test_api_key_12345"
        hash1, salt = Hasher.hash_api_key(api_key)

        assert len(hash1) == 64
        assert len(salt) == 32

        # Same key + salt = same hash
        hash2, _ = Hasher.hash_api_key(api_key, salt)
        assert hash1 == hash2

    def test_verify_api_key(self):
        """Test API key verification."""
        api_key = "test_api_key_12345"
        stored_hash, salt = Hasher.hash_api_key(api_key)

        assert Hasher.verify_api_key(api_key, stored_hash, salt) is True
        assert Hasher.verify_api_key("wrong_key", stored_hash, salt) is False


class TestEd25519Signer:
    """Tests for Ed25519 signer."""

    def test_generate_keypair(self):
        """Test keypair generation."""
        private_b64, public_b64 = Ed25519Signer.generate_keypair()

        # Verify they're valid base64
        private_bytes = base64.b64decode(private_b64)
        public_bytes = base64.b64decode(public_b64)

        assert len(private_bytes) == 32
        assert len(public_bytes) == 32

    def test_signer_init(self, signer: Ed25519Signer):
        """Test signer initialization."""
        assert signer.key_id == "test-key-001"
        assert len(signer.public_key_b64) > 0

    def test_signer_invalid_key(self):
        """Test signer rejects invalid key."""
        with pytest.raises(ValueError):
            Ed25519Signer("")

        with pytest.raises(ValueError):
            Ed25519Signer("not_valid_base64!!!")

        # Wrong length
        short_key = base64.b64encode(b"short").decode()
        with pytest.raises(ValueError):
            Ed25519Signer(short_key)

    def test_sign_and_verify(self, signer: Ed25519Signer):
        """Test signing and verification."""
        data = {"test": "data", "number": 42}

        sig_info = signer.sign(data)

        assert sig_info.algorithm == "Ed25519"
        assert sig_info.key_id == "test-key-001"
        assert len(sig_info.value) > 0

        # Verify signature
        assert signer.verify(data, sig_info.value) is True

    def test_verify_fails_with_modified_data(self, signer: Ed25519Signer):
        """Test verification fails when data is modified."""
        data = {"test": "data"}
        sig_info = signer.sign(data)

        # Modify data
        modified_data = {"test": "modified"}
        assert signer.verify(modified_data, sig_info.value) is False

    def test_sign_attestation(
        self,
        signer: Ed25519Signer,
        sample_attestation_data: dict[str, Any],
    ):
        """Test attestation signing."""
        signed = signer.sign_attestation(sample_attestation_data)

        assert "signature" in signed
        assert signed["signature"]["algorithm"] == "Ed25519"
        assert signed["signature"]["key_id"] == "test-key-001"
        assert len(signed["signature"]["value"]) > 0

        # All original fields preserved
        for key in sample_attestation_data:
            assert signed[key] == sample_attestation_data[key]

    def test_verify_with_public_key(self, ed25519_keypair: tuple[str, str]):
        """Test verification using only public key."""
        private_b64, public_b64 = ed25519_keypair
        signer = Ed25519Signer(private_b64)

        data = {"message": "test"}
        sig_info = signer.sign(data)

        # Verify using class method with public key
        assert (
            Ed25519Signer.verify_with_public_key(data, sig_info.value, public_b64)
            is True
        )

        # Fails with wrong public key
        _, other_public = Ed25519Signer.generate_keypair()
        assert (
            Ed25519Signer.verify_with_public_key(data, sig_info.value, other_public)
            is False
        )

    def test_deterministic_signatures(self, signer: Ed25519Signer):
        """Test that Ed25519 signatures are deterministic."""
        data = {"test": "data"}

        sig1 = signer.sign(data)
        sig2 = signer.sign(data)

        # Ed25519 is deterministic - same input = same signature
        assert sig1.value == sig2.value

    def test_canonical_json_ordering(self, signer: Ed25519Signer):
        """Test that JSON canonicalization produces consistent results."""
        # Same data, different key order
        data1 = {"b": 2, "a": 1}
        data2 = {"a": 1, "b": 2}

        sig1 = signer.sign(data1)
        sig2 = signer.sign(data2)

        # Should produce same signature due to sort_keys=True
        assert sig1.value == sig2.value
