"""User security columns: token versioning, lockout, password metadata.

Revision ID: 20261127_user_security
Revises: 20260726_enterprise
"""

import sqlalchemy as sa
from alembic import op

revision = "20261127_user_security"
down_revision = "20260726_enterprise"
branch_labels = None
depends_on = None

COLUMNS = (
    sa.Column("token_version", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("failed_login_count", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("locked_until", sa.Float(), nullable=True),
    sa.Column("password_changed_at", sa.Float(), nullable=True),
    sa.Column("must_change_password", sa.Integer(), nullable=False, server_default="0"),
)


def upgrade():
    # The baseline revision runs create_all, so a fresh database may already
    # have these columns; only add what is missing.
    inspector = sa.inspect(op.get_bind())
    if "users" not in inspector.get_table_names():
        return
    existing = {column["name"] for column in inspector.get_columns("users")}
    with op.batch_alter_table("users") as batch:
        for column in COLUMNS:
            if column.name not in existing:
                batch.add_column(column.copy())


def downgrade():
    # Security/audit data is never destructively downgraded implicitly.
    pass
