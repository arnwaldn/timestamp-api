"""Cryptographic utilities: SHA-256 hashing and Ed25519 signatures.

This module provides:
- Hasher: SHA-256 hashing for proof chain integrity and API key storage
- Ed25519Signer: Deterministic digital signatures for attestations
"""

import base64
import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Regex pattern for valid SHA-256 hex string (64 lowercase hex chars)
SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")


# =============================================================================
# SHA-256 HASHING
# =============================================================================


class Hasher:
    """SHA-256 hasher for input validation and proof chain integrity.

    The proof chain hash ensures tamper-evidence by linking each proof
    to the previous one, creating an immutable chain.

    Chain hash formula:
        proof_chain_hash = SHA256(input_hash || timestamp_utc || previous_proof_chain_hash)

    Where:
        - input_hash: The document hash provided by the client
        - timestamp_utc: ISO 8601 timestamp of proof creation
        - previous_proof_chain_hash: Chain hash of the previous proof (or "GENESIS" for first)
    """

    GENESIS_HASH = "0" * 64  # Genesis marker for first proof in chain
    ALGORITHM = "SHA-256"

    @staticmethod
    def sha256(data: str | bytes) -> str:
        """Compute SHA-256 hash of data.

        Args:
            data: String or bytes to hash

        Returns:
            64-character lowercase hex string
        """
        if isinstance(data, str):
            data = data.encode("utf-8")
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def validate_sha256(value: str) -> bool:
        """Validate that a string is a valid SHA-256 hex hash.

        Args:
            value: String to validate

        Returns:
            True if valid 64-char lowercase hex, False otherwise
        """
        return bool(SHA256_PATTERN.match(value))

    @classmethod
    def compute_chain_hash(
        cls,
        input_hash: str,
        timestamp_utc: str,
        previous_chain_hash: str | None = None,
    ) -> str:
        """Compute the proof chain hash.

        Args:
            input_hash: SHA-256 hash of the original document
            timestamp_utc: ISO 8601 timestamp string
            previous_chain_hash: Chain hash of previous proof (None for first)

        Returns:
            64-character lowercase hex chain hash
        """
        prev_hash = previous_chain_hash or cls.GENESIS_HASH
        data = f"{input_hash}|{timestamp_utc}|{prev_hash}"
        return cls.sha256(data)

    @classmethod
    def verify_chain_hash(
        cls,
        input_hash: str,
        timestamp_utc: str,
        previous_chain_hash: str | None,
        expected_chain_hash: str,
    ) -> bool:
        """Verify that a chain hash is correct.

        Args:
            input_hash: SHA-256 hash of the original document
            timestamp_utc: ISO 8601 timestamp string
            previous_chain_hash: Chain hash of previous proof (None for first)
            expected_chain_hash: The chain hash to verify

        Returns:
            True if the computed hash matches expected, False otherwise
        """
        computed = cls.compute_chain_hash(input_hash, timestamp_utc, previous_chain_hash)
        return computed == expected_chain_hash

    @staticmethod
    def hash_api_key(api_key: str, salt: bytes | None = None) -> tuple[str, bytes]:
        """Hash an API key for storage.

        Uses PBKDF2-SHA256 with 100,000 iterations for secure API key storage.
        API keys should NEVER be stored in plain text.

        Args:
            api_key: The API key to hash
            salt: Optional salt (generated if not provided)

        Returns:
            Tuple of (hex_hash, salt_bytes)
        """
        if salt is None:
            salt = secrets.token_bytes(32)

        key_hash = hashlib.pbkdf2_hmac(
            "sha256",
            api_key.encode("utf-8"),
            salt,
            iterations=100000,
        )
        return key_hash.hex(), salt

    @staticmethod
    def verify_api_key(api_key: str, stored_hash: str, salt: bytes) -> bool:
        """Verify an API key against stored hash.

        Args:
            api_key: The API key to verify
            stored_hash: The stored hex hash
            salt: The salt used when hashing

        Returns:
            True if the key matches, False otherwise
        """
        computed_hash = hashlib.pbkdf2_hmac(
            "sha256",
            api_key.encode("utf-8"),
            salt,
            iterations=100000,
        )
        return computed_hash.hex() == stored_hash

    @staticmethod
    def hash_dict(data: dict[str, Any]) -> str:
        """Hash a dictionary by converting to canonical JSON.

        Args:
            data: Dictionary to hash

        Returns:
            SHA-256 hex hash
        """
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# =============================================================================
# ED25519 DIGITAL SIGNATURES
# =============================================================================


@dataclass(frozen=True)
class SignatureInfo:
    """Information about a signature."""

    algorithm: str
    key_id: str
    value: str  # Base64-encoded signature


class Ed25519Signer:
    """Ed25519 signer for creating and verifying attestation signatures.

    Ed25519 is chosen over ECDSA P-256 for several reasons:
    - Deterministic signatures (no RNG vulnerability)
    - Faster verification
    - Smaller signatures (64 bytes vs 70-72 bytes)
    - Simpler implementation, fewer security pitfalls
    """

    ALGORITHM = "Ed25519"

    def __init__(self, private_key_b64: str, key_id: str = "key-2025-01") -> None:
        """Initialize signer with base64-encoded private key.

        Args:
            private_key_b64: Base64-encoded 32-byte Ed25519 private key
            key_id: Identifier for this key (for key rotation support)
        """
        if not private_key_b64:
            raise ValueError("Private key cannot be empty")

        try:
            key_bytes = base64.b64decode(private_key_b64)
            if len(key_bytes) != 32:
                raise ValueError(f"Private key must be 32 bytes, got {len(key_bytes)}")
            self._private_key = Ed25519PrivateKey.from_private_bytes(key_bytes)
        except Exception as e:
            raise ValueError(f"Invalid Ed25519 private key: {e}") from e

        self._public_key = self._private_key.public_key()
        self._key_id = key_id

    @property
    def public_key_b64(self) -> str:
        """Get base64-encoded public key for verification."""
        return base64.b64encode(self._public_key.public_bytes_raw()).decode("ascii")

    @property
    def key_id(self) -> str:
        """Get key identifier."""
        return self._key_id

    def _canonicalize(self, data: dict[str, Any]) -> bytes:
        """Convert data to canonical JSON bytes for signing.

        Uses sorted keys and compact separators for deterministic output.
        """
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(self, data: dict[str, Any]) -> SignatureInfo:
        """Sign data and return signature info.

        Args:
            data: Dictionary to sign (will be JSON-serialized)

        Returns:
            SignatureInfo with algorithm, key_id, and base64 signature value
        """
        message = self._canonicalize(data)
        signature_bytes = self._private_key.sign(message)
        signature_b64 = base64.b64encode(signature_bytes).decode("ascii")

        return SignatureInfo(
            algorithm=self.ALGORITHM,
            key_id=self._key_id,
            value=signature_b64,
        )

    def sign_attestation(self, attestation_data: dict[str, Any]) -> dict[str, Any]:
        """Sign attestation and return complete attestation with embedded signature.

        Args:
            attestation_data: Attestation data without signature field

        Returns:
            Complete attestation with signature field added
        """
        sig_info = self.sign(attestation_data)
        return {
            **attestation_data,
            "signature": {
                "algorithm": sig_info.algorithm,
                "key_id": sig_info.key_id,
                "value": sig_info.value,
            },
        }

    def verify(self, data: dict[str, Any], signature_b64: str) -> bool:
        """Verify a signature against data.

        Args:
            data: Original data that was signed
            signature_b64: Base64-encoded signature

        Returns:
            True if signature is valid, False otherwise
        """
        try:
            message = self._canonicalize(data)
            signature_bytes = base64.b64decode(signature_b64)
            self._public_key.verify(signature_bytes, message)
            return True
        except Exception:
            return False

    @classmethod
    def verify_with_public_key(
        cls,
        data: dict[str, Any],
        signature_b64: str,
        public_key_b64: str,
    ) -> bool:
        """Verify signature using a public key (for public verification endpoint).

        Args:
            data: Original data that was signed
            signature_b64: Base64-encoded signature
            public_key_b64: Base64-encoded public key

        Returns:
            True if signature is valid, False otherwise
        """
        try:
            public_key_bytes = base64.b64decode(public_key_b64)
            public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
            message = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
            signature_bytes = base64.b64decode(signature_b64)
            public_key.verify(signature_bytes, message)
            return True
        except Exception:
            return False

    @staticmethod
    def generate_keypair() -> tuple[str, str]:
        """Generate a new Ed25519 keypair.

        Returns:
            Tuple of (private_key_b64, public_key_b64)
        """
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()

        private_b64 = base64.b64encode(private_key.private_bytes_raw()).decode("ascii")
        public_b64 = base64.b64encode(public_key.public_bytes_raw()).decode("ascii")

        return private_b64, public_b64


# =============================================================================
# EXPORTS
# =============================================================================

__all__ = ["Hasher", "Ed25519Signer", "SignatureInfo", "SHA256_PATTERN"]
