"""add_user_email_otps

Revision ID: b2c3d4e5f6a7
Revises: a1b6e8344499
Create Date: 2026-11-19 01:22:00.000000

"""
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = 'b2c3d4e5f6a7'
down_revision = 'a1b6e8344499'
branch_labels = None
depends_on = None

def create_table_if_not_exists(table_name, *args, **kwargs):
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if not insp.has_table(table_name):
        op.create_table(table_name, *args, **kwargs)

def ensure_user_id_index(table_name='user_email_otps', column_name='user_id', index_name='ix_user_email_otps_user_id'):
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if insp.has_table(table_name):
        indexes = insp.get_indexes(table_name)
        already_indexed = any(column_name in idx.get('column_names', []) for idx in indexes)
        if not already_indexed:
            op.create_index(index_name, table_name, [column_name], unique=False)

def upgrade():
    create_table_if_not_exists(
        'user_email_otps',
        sa.Column('otp_id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False, index=True),
        sa.Column('session_nonce', sa.String(length=64), nullable=False),
        sa.Column('otp_hash', sa.String(length=255), nullable=False),
        sa.Column('ip_address', sa.String(length=45), nullable=True),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('used', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('used_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.user_id'], ),
        sa.PrimaryKeyConstraint('otp_id')
    )
    ensure_user_id_index()

def downgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if insp.has_table('user_email_otps'):
        # Drop the table directly so MySQL/InnoDB removes the foreign key and its
        # backing user_id index atomically without triggering MySQL Error 1553.
        op.drop_table('user_email_otps')
