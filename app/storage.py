"""S3/MinIO client for storing signed attestation JSON files.

This module provides S3-compatible storage for attestation files.
Attestations are immutable JSON documents stored with long-term caching.
"""

import json
import logging
from functools import lru_cache
from typing import Any
from uuid import UUID

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from app.core import get_settings

logger = logging.getLogger(__name__)


# =============================================================================
# S3 CLIENT
# =============================================================================


class S3Client:
    """S3-compatible storage client for attestation files.

    Attestations are stored as signed JSON files in MinIO/S3.
    Files are named by proof_id for easy retrieval.

    File structure:
        attestations/{proof_id}.json
    """

    def __init__(
        self,
        endpoint_url: str | None = None,
        access_key: str | None = None,
        secret_key: str | None = None,
        bucket_name: str | None = None,
        region: str | None = None,
    ):
        """Initialize S3 client.

        If parameters are not provided, they are loaded from settings.
        """
        settings = get_settings()

        self._endpoint_url = endpoint_url or settings.s3_endpoint_url
        self._access_key = access_key or settings.s3_access_key
        self._secret_key = secret_key or settings.s3_secret_key
        self._bucket_name = bucket_name or settings.s3_bucket_name
        self._region = region or settings.s3_region

        # Create S3 client with custom config
        self._client = boto3.client(
            "s3",
            endpoint_url=self._endpoint_url,
            aws_access_key_id=self._access_key,
            aws_secret_access_key=self._secret_key,
            region_name=self._region,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
            ),
        )

    @property
    def bucket_name(self) -> str:
        """Get the bucket name."""
        return self._bucket_name

    def _get_key(self, proof_id: UUID) -> str:
        """Generate S3 key for a proof attestation."""
        return f"attestations/{proof_id}.json"

    async def upload_attestation(
        self,
        proof_id: UUID,
        attestation: dict[str, Any],
    ) -> str:
        """Upload signed attestation JSON to S3.

        Args:
            proof_id: The proof UUID
            attestation: The signed attestation dictionary

        Returns:
            Public URL of the uploaded file

        Raises:
            Exception: If upload fails
        """
        key = self._get_key(proof_id)
        content = json.dumps(attestation, indent=2, ensure_ascii=False)

        try:
            self._client.put_object(
                Bucket=self._bucket_name,
                Key=key,
                Body=content.encode("utf-8"),
                ContentType="application/json",
                # Cache for 1 year (immutable content)
                CacheControl="public, max-age=31536000, immutable",
            )

            # Generate URL
            url = f"{self._endpoint_url}/{self._bucket_name}/{key}"
            logger.info(f"Uploaded attestation for proof {proof_id}")
            return url

        except ClientError as e:
            logger.error(f"Failed to upload attestation {proof_id}: {e}")
            raise

    async def get_attestation(self, proof_id: UUID) -> dict[str, Any] | None:
        """Retrieve attestation JSON from S3.

        Args:
            proof_id: The proof UUID

        Returns:
            Attestation dictionary or None if not found
        """
        key = self._get_key(proof_id)

        try:
            response = self._client.get_object(
                Bucket=self._bucket_name,
                Key=key,
            )
            content = response["Body"].read().decode("utf-8")
            attestation: dict[str, Any] = json.loads(content)
            return attestation

        except ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchKey":
                logger.warning(f"Attestation not found: {proof_id}")
                return None
            logger.error(f"Failed to get attestation {proof_id}: {e}")
            raise

    async def delete_attestation(self, proof_id: UUID) -> bool:
        """Delete attestation from S3 (admin only, should rarely be used).

        Args:
            proof_id: The proof UUID

        Returns:
            True if deleted, False if not found
        """
        key = self._get_key(proof_id)

        try:
            self._client.delete_object(
                Bucket=self._bucket_name,
                Key=key,
            )
            logger.info(f"Deleted attestation for proof {proof_id}")
            return True

        except ClientError as e:
            logger.error(f"Failed to delete attestation {proof_id}: {e}")
            return False

    async def attestation_exists(self, proof_id: UUID) -> bool:
        """Check if attestation exists in S3.

        Args:
            proof_id: The proof UUID

        Returns:
            True if exists, False otherwise
        """
        key = self._get_key(proof_id)

        try:
            self._client.head_object(
                Bucket=self._bucket_name,
                Key=key,
            )
            return True

        except ClientError as e:
            if e.response["Error"]["Code"] == "404":
                return False
            raise

    def get_attestation_url(self, proof_id: UUID) -> str:
        """Get the URL for an attestation (without checking existence).

        Args:
            proof_id: The proof UUID

        Returns:
            URL where the attestation should be available
        """
        key = self._get_key(proof_id)
        return f"{self._endpoint_url}/{self._bucket_name}/{key}"


# =============================================================================
# FACTORY
# =============================================================================


@lru_cache
def get_s3_client() -> S3Client:
    """Get cached S3 client instance."""
    return S3Client()


# =============================================================================
# EXPORTS
# =============================================================================

__all__ = ["S3Client", "get_s3_client"]
