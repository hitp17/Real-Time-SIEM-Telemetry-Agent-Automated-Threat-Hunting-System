"""add security event analysis fields

Revision ID: c9182f70f8c8
Revises: ed053f04cfde
Create Date: 2026-08-13 10:19:31.038037

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c9182f70f8c8"
down_revision: Union[str, Sequence[str], None] = "ed053f04cfde"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:

    op.add_column(
        "security_events",
        sa.Column(
            "severity",
            sa.String(length=20),
            nullable=False,
            server_default="low",
        ),
    )

    op.add_column(
        "security_events",
        sa.Column(
            "is_suspicious",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )

    op.add_column(
        "security_events",
        sa.Column(
            "analysis_reason",
            sa.Text(),
            nullable=True,
        ),
    )

    op.create_index(
        "ix_security_events_severity",
        "security_events",
        ["severity"],
    )

    op.create_index(
        "ix_security_events_is_suspicious",
        "security_events",
        ["is_suspicious"],
    )


def downgrade() -> None:

    op.drop_index(
        "ix_security_events_is_suspicious",
        table_name="security_events",
    )

    op.drop_index(
        "ix_security_events_severity",
        table_name="security_events",
    )

    op.drop_column(
        "security_events",
        "analysis_reason",
    )

    op.drop_column(
        "security_events",
        "is_suspicious",
    )

    op.drop_column(
        "security_events",
        "severity",
    )