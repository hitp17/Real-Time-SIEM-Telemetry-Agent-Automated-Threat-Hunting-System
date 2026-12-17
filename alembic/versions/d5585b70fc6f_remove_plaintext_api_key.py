"""remove plaintext api key

Revision ID: d5585b70fc6f
Revises: 52119680f7fb
Create Date: 2026-08-11 09:09:39.128103

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd5585b70fc6f'
down_revision: Union[str, Sequence[str], None] = '52119680f7fb'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:

    # All existing agents must have a hash before
    # the column becomes NOT NULL.
    op.alter_column(
        "agents",
        "api_key_hash",
        existing_type=sa.String(length=256),
        nullable=False,
    )

    # Remove plaintext API key storage.
    op.drop_column(
        "agents",
        "api_key",
    )


def downgrade() -> None:

    # We intentionally do not restore plaintext
    # API-key values.
    op.add_column(
        "agents",
        sa.Column(
            "api_key",
            sa.String(length=128),
            nullable=True,
        ),
    )
