
"""merge multiple heads

Revision ID: 77e2cca0a604
Revises: a1cd98uhj965, 7149571a24ce
Create Date: 2026-08-09 17:35:26.702303

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '77e2cca0a604'
down_revision: Union[str, Sequence[str], None] = ('a1cd98uhj965', '7149571a24ce')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
