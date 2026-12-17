"""secure agent api key storage

Revision ID: 7149571a24ce
Revises: 3048cbe44ee9
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# Revision identifiers
revision: str = "7149571a24ce"

down_revision: Union[str, Sequence[str], None] = "3048cbe44ee9"

branch_labels: Union[str, Sequence[str], None] = None

depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """
    Add API-key hash column.

    IMPORTANT:
    This is nullable initially because existing agents
    already exist in the database.
    """

    op.add_column(
        "agents",
        sa.Column(
            "api_key_hash",
            sa.String(length=256),
            nullable=True,
        ),
    )


def downgrade() -> None:
    """
    Remove API-key hash column.
    """

    op.drop_column(
        "agents",
        "api_key_hash",
    )