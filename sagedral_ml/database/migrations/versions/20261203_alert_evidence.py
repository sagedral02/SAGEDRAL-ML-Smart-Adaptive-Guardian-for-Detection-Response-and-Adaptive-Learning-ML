"""Alert detection evidence: ML class/confidence/model version, signature sub-score, behaviour flag.

Revision ID: 20261203_alert_evidence
Revises: 20261127_user_security
"""

import sqlalchemy as sa
from alembic import op

revision = "20261203_alert_evidence"
down_revision = "20261127_user_security"
branch_labels = None
depends_on = None

COLUMNS = (
    sa.Column("ml_attack_class", sa.String(50), nullable=True),
    sa.Column("ml_confidence", sa.Float(), nullable=True),
    sa.Column("ml_model_version", sa.String(100), nullable=True),
    sa.Column("signature_score", sa.Float(), nullable=True),
    sa.Column("behavioral", sa.Integer(), nullable=True),
)


def upgrade():
    # The baseline revision runs create_all, so a fresh database may already
    # have these columns; only add what is missing.
    inspector = sa.inspect(op.get_bind())
    if "alerts" not in inspector.get_table_names():
        return
    existing = {column["name"] for column in inspector.get_columns("alerts")}
    with op.batch_alter_table("alerts") as batch:
        for column in COLUMNS:
            if column.name not in existing:
                batch.add_column(column.copy())


def downgrade():
    # Forensic evidence is never destructively downgraded implicitly.
    pass
