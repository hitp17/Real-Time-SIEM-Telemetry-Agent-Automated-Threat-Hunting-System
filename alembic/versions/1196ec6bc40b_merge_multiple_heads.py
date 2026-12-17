"""merge multiple heads

Revision ID: 1196ec6bc40b
Revises: 77e2cca0a604
Create Date: 2026-08-09 17:37:10.085004

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '1196ec6bc40b'
down_revision: Union[str, Sequence[str], None] = '77e2cca0a604'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
