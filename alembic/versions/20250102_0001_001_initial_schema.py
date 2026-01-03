"""Initial schema with append-only triggers.

Revision ID: 001_initial_schema
Revises:
Create Date: 2025-01-02

This migration creates:
- clients table (API consumers)
- proofs table (immutable timestamp records)
- billing_events table (transaction log)
- Append-only triggers for proofs and billing_events
"""

from typing import Sequence, Union

import sqlalchemy as sa
import sqlmodel
from alembic import op

# revision identifiers
revision: str = "001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # =========================================================================
    # CLIENTS TABLE
    # =========================================================================
    op.create_table(
        "clients",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sqlmodel.sql.sqltypes.AutoString(length=255), nullable=False),
        sa.Column("email", sqlmodel.sql.sqltypes.AutoString(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, default=True),
        sa.Column("api_key_prefix", sqlmodel.sql.sqltypes.AutoString(length=8), nullable=False),
        sa.Column("api_key_hash", sqlmodel.sql.sqltypes.AutoString(length=128), nullable=False),
        sa.Column("api_key_salt", sa.LargeBinary(), nullable=False),
        sa.Column("prepaid_balance", sa.Integer(), nullable=False, default=0),
        sa.Column("price_per_event_cents", sa.Integer(), nullable=False, default=5),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_clients_email", "clients", ["email"], unique=True)
    op.create_index("ix_clients_api_key_prefix", "clients", ["api_key_prefix"], unique=False)

    # =========================================================================
    # PROOFS TABLE (APPEND-ONLY)
    # =========================================================================
    op.create_table(
        "proofs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("input_hash", sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
        sa.Column("event_type", sqlmodel.sql.sqltypes.AutoString(length=20), nullable=False),
        sa.Column("timestamp_utc", sa.DateTime(), nullable=False),
        sa.Column("proof_chain_hash", sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
        sa.Column("previous_proof_id", sa.Uuid(), nullable=True),
        sa.Column("attestation_url", sqlmodel.sql.sqltypes.AutoString(length=512), nullable=True),
        sa.Column("metadata_json", sqlmodel.sql.sqltypes.AutoString(length=4096), nullable=True),
        sa.Column("api_version", sqlmodel.sql.sqltypes.AutoString(length=10), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"]),
        sa.ForeignKeyConstraint(["previous_proof_id"], ["proofs.id"]),
    )
    op.create_index("ix_proofs_client_id", "proofs", ["client_id"], unique=False)
    op.create_index("ix_proofs_input_hash", "proofs", ["input_hash"], unique=False)
    op.create_index("ix_proofs_proof_chain_hash", "proofs", ["proof_chain_hash"], unique=False)
    op.create_index("ix_proofs_timestamp_utc", "proofs", ["timestamp_utc"], unique=False)

    # =========================================================================
    # BILLING_EVENTS TABLE (APPEND-ONLY)
    # =========================================================================
    op.create_table(
        "billing_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("client_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sqlmodel.sql.sqltypes.AutoString(length=20), nullable=False),
        sa.Column("amount_cents", sa.Integer(), nullable=False),
        sa.Column("balance_after_cents", sa.Integer(), nullable=False),
        sa.Column("proof_id", sa.Uuid(), nullable=True),
        sa.Column("description", sqlmodel.sql.sqltypes.AutoString(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"]),
        sa.ForeignKeyConstraint(["proof_id"], ["proofs.id"]),
    )
    op.create_index("ix_billing_events_client_id", "billing_events", ["client_id"], unique=False)
    op.create_index("ix_billing_events_event_type", "billing_events", ["event_type"], unique=False)

    # =========================================================================
    # APPEND-ONLY TRIGGERS
    # These triggers prevent UPDATE and DELETE operations on immutable tables.
    # This is critical for maintaining proof integrity and audit compliance.
    # =========================================================================

    # Function to block all modifications (used for billing_events)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_modification()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'This table is append-only. % operations are not allowed.',
                TG_OP;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    # Smart function for proofs - allows ONE attestation_url update only
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_proof_modification()
        RETURNS TRIGGER AS $$
        BEGIN
            -- Allow updating attestation_url if it was NULL (two-phase commit)
            IF OLD.attestation_url IS NULL AND NEW.attestation_url IS NOT NULL THEN
                -- Only allow if ALL other fields are unchanged
                IF OLD.id = NEW.id
                   AND OLD.client_id = NEW.client_id
                   AND OLD.input_hash = NEW.input_hash
                   AND OLD.timestamp_utc = NEW.timestamp_utc
                   AND OLD.event_type = NEW.event_type
                   AND OLD.proof_chain_hash = NEW.proof_chain_hash
                   AND OLD.previous_proof_id IS NOT DISTINCT FROM NEW.previous_proof_id
                   AND OLD.metadata_json IS NOT DISTINCT FROM NEW.metadata_json
                   AND OLD.api_version = NEW.api_version
                THEN
                    RETURN NEW;
                END IF;
            END IF;

            RAISE EXCEPTION 'VIOLATION WORM: Proofs are immutable. Only attestation_url can be set once.';
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    # Trigger for proofs table - smart UPDATE (allows attestation_url only)
    op.execute(
        """
        CREATE TRIGGER proofs_prevent_update
            BEFORE UPDATE ON proofs
            FOR EACH ROW
            EXECUTE FUNCTION prevent_proof_modification();
        """
    )

    # Trigger for proofs table - block DELETE
    op.execute(
        """
        CREATE TRIGGER proofs_prevent_delete
            BEFORE DELETE ON proofs
            FOR EACH ROW
            EXECUTE FUNCTION prevent_modification();
        """
    )

    # Trigger for billing_events table - block UPDATE
    op.execute(
        """
        CREATE TRIGGER billing_events_prevent_update
            BEFORE UPDATE ON billing_events
            FOR EACH ROW
            EXECUTE FUNCTION prevent_modification();
        """
    )

    # Trigger for billing_events table - block DELETE
    op.execute(
        """
        CREATE TRIGGER billing_events_prevent_delete
            BEFORE DELETE ON billing_events
            FOR EACH ROW
            EXECUTE FUNCTION prevent_modification();
        """
    )


def downgrade() -> None:
    # Remove triggers first
    op.execute("DROP TRIGGER IF EXISTS proofs_prevent_update ON proofs;")
    op.execute("DROP TRIGGER IF EXISTS proofs_prevent_delete ON proofs;")
    op.execute("DROP TRIGGER IF EXISTS billing_events_prevent_update ON billing_events;")
    op.execute("DROP TRIGGER IF EXISTS billing_events_prevent_delete ON billing_events;")
    op.execute("DROP FUNCTION IF EXISTS prevent_proof_modification();")
    op.execute("DROP FUNCTION IF EXISTS prevent_modification();")

    # Drop tables
    op.drop_table("billing_events")
    op.drop_table("proofs")
    op.drop_table("clients")
