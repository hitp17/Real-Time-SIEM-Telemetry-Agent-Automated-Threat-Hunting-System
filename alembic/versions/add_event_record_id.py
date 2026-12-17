"""add event record id

Revision ID: c7a91d2e4f10
Revises: bf8b1c36c1e3
Create Date: 2026-08-11
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.

revision: str = "c7a91d2e4f10"

down_revision: Union[str, Sequence[str], None] = "bf8b1c36c1e3"

branch_labels: Union[str, Sequence[str], None] = None

depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:

    # --------------------------------------------------
    # 1. Add record_id temporarily as nullable
    # --------------------------------------------------

    op.add_column(
        "security_events",
        sa.Column(
            "record_id",
            sa.Integer(),
            nullable=True,
        ),
    )

    # --------------------------------------------------
    # 2. Give existing events temporary IDs
    # --------------------------------------------------

    op.execute(
        """
        UPDATE security_events
        SET record_id = id
        WHERE record_id IS NULL
        """
    )

    # --------------------------------------------------
    # 3. Make record_id mandatory
    # --------------------------------------------------

    op.alter_column(
        "security_events",
        "record_id",
        existing_type=sa.Integer(),
        nullable=False,
    )

    # --------------------------------------------------
    # 4. Create index
    # --------------------------------------------------

    op.create_index(
        "ix_security_events_record_id",
        "security_events",
        ["record_id"],
        unique=False,
    )


def downgrade() -> None:

    # --------------------------------------------------
    # Remove index
    # --------------------------------------------------

    op.drop_index(
        "ix_security_events_record_id",
        table_name="security_events",
    )

    # --------------------------------------------------
    # Remove column
    # --------------------------------------------------

    op.drop_column(
        "security_events",
        "record_id",
    )