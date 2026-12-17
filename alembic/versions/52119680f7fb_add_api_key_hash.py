"""add api key hash

Revision ID: 52119680f7fb
Revises: 1196ec6bc40b
Create Date: 2026-08-09 17:38:25.844905

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '52119680f7fb'
down_revision: Union[str, Sequence[str], None] = '1196ec6bc40b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
