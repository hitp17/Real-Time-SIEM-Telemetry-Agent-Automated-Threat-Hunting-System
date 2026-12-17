"""replace plaintext api key with hash

Revision ID: 54b5c0a6eb50
Revises: 7149571a24ce
Create Date: 2026-08-09 17:14:38.046982

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.engine.reflection import Inspector

revision = "a1cd98uhj965"
down_revision = "54b5c0a6eb50"
branch_labels = None
depends_on = None


def upgrade():
    conn = op.get_bind()
    inspector = Inspector.from_engine(conn)
    columns = [col["name"] for col in inspector.get_columns("agents")]

    # Only add column if it does not exist in the table
    if "api_key_hash" not in columns:
        op.add_column(
            "agents",
            sa.Column("api_key_hash", sa.String(length=256), nullable=True),
        )


def downgrade():
    conn = op.get_bind()
    inspector = Inspector.from_engine(conn)
    columns = [col["name"] for col in inspector.get_columns("agents")]

    if "api_key_hash" in columns:
        op.drop_column("agents", "api_key_hash")