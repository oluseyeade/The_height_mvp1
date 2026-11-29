"""add_superadmin_totp_mfa

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-11-27 16:00:00.000000

Additive migration introducing Super Admin Google Authenticator TOTP
credentials (`superadmin_totp_credentials`), single-use hashed recovery codes
(`superadmin_recovery_codes`), and nullable `session_nonce` / `ip_address`
binding columns on `superadmin_otps`.

Downgrade is intentionally non-destructive for authenticator credentials and
recovery codes to prevent accidental loss of live Super Admin MFA state.
"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'd4e5f6a7b8c9'
down_revision = 'c3d4e5f6a7b8'
branch_labels = None
depends_on = None


def _has_table(insp, table_name):
    return insp.has_table(table_name)


def _has_column(insp, table_name, column_name):
    if not insp.has_table(table_name):
        return False
    return any(col['name'] == column_name for col in insp.get_columns(table_name))


def _has_index(insp, table_name, index_name):
    if not insp.has_table(table_name):
        return False
    return any(idx['name'] == index_name for idx in insp.get_indexes(table_name))


def upgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)

    # 1. Additive nullable columns on existing superadmin_otps table
    if _has_table(insp, 'superadmin_otps'):
        if not _has_column(insp, 'superadmin_otps', 'session_nonce'):
            op.add_column('superadmin_otps', sa.Column('session_nonce', sa.String(length=64), nullable=True))
        if not _has_column(insp, 'superadmin_otps', 'ip_address'):
            op.add_column('superadmin_otps', sa.Column('ip_address', sa.String(length=45), nullable=True))

    # 2. Dedicated Super Admin TOTP credential table
    expected_totp_cols = {
        'credential_id', 'user_id', 'encrypted_secret', 'pending_encrypted_secret',
        'pending_secret_created_at', 'is_enrolled', 'enrolled_at', 'last_accepted_counter',
        'failed_attempts', 'locked_until', 'mfa_challenge_hash', 'mfa_challenge_expires_at',
        'created_at', 'updated_at',
    }
    if not _has_table(insp, 'superadmin_totp_credentials'):
        op.create_table(
            'superadmin_totp_credentials',
            sa.Column('credential_id', sa.Integer(), nullable=False),
            sa.Column('user_id', sa.Integer(), nullable=False),
            sa.Column('encrypted_secret', sa.Text(), nullable=True),
            sa.Column('pending_encrypted_secret', sa.Text(), nullable=True),
            sa.Column('pending_secret_created_at', sa.DateTime(), nullable=True),
            sa.Column('is_enrolled', sa.Boolean(), nullable=False, server_default=sa.text('0')),
            sa.Column('enrolled_at', sa.DateTime(), nullable=True),
            sa.Column('last_accepted_counter', sa.BigInteger(), nullable=True),
            sa.Column('failed_attempts', sa.Integer(), nullable=False, server_default=sa.text('0')),
            sa.Column('locked_until', sa.DateTime(), nullable=True),
            sa.Column('mfa_challenge_hash', sa.String(length=64), nullable=True),
            sa.Column('mfa_challenge_expires_at', sa.DateTime(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=False),
            sa.Column('updated_at', sa.DateTime(), nullable=False),
            sa.ForeignKeyConstraint(['user_id'], ['users.user_id']),
            sa.PrimaryKeyConstraint('credential_id'),
        )
        op.create_index(
            'ix_superadmin_totp_credentials_user_id',
            'superadmin_totp_credentials',
            ['user_id'],
            unique=True,
        )
    else:
        existing_totp_cols = {c['name'] for c in insp.get_columns('superadmin_totp_credentials')}
        missing_totp_cols = sorted(expected_totp_cols - existing_totp_cols)
        if missing_totp_cols:
            raise RuntimeError(
                f"Partial schema detected for 'superadmin_totp_credentials': missing columns {missing_totp_cols}"
            )
        if not _has_index(insp, 'superadmin_totp_credentials', 'ix_superadmin_totp_credentials_user_id'):
            op.create_index(
                'ix_superadmin_totp_credentials_user_id',
                'superadmin_totp_credentials',
                ['user_id'],
                unique=True,
            )

    # 3. Dedicated Super Admin hashed single-use recovery codes table
    expected_recovery_cols = {'code_id', 'user_id', 'code_hash', 'used', 'used_at', 'created_at'}
    if not _has_table(insp, 'superadmin_recovery_codes'):
        op.create_table(
            'superadmin_recovery_codes',
            sa.Column('code_id', sa.Integer(), nullable=False),
            sa.Column('user_id', sa.Integer(), nullable=False),
            sa.Column('code_hash', sa.String(length=255), nullable=False),
            sa.Column('used', sa.Boolean(), nullable=False, server_default=sa.text('0')),
            sa.Column('used_at', sa.DateTime(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=False),
            sa.ForeignKeyConstraint(['user_id'], ['users.user_id']),
            sa.PrimaryKeyConstraint('code_id'),
        )
        op.create_index(
            'ix_superadmin_recovery_codes_user_id',
            'superadmin_recovery_codes',
            ['user_id'],
            unique=False,
        )
    else:
        existing_recovery_cols = {c['name'] for c in insp.get_columns('superadmin_recovery_codes')}
        missing_recovery_cols = sorted(expected_recovery_cols - existing_recovery_cols)
        if missing_recovery_cols:
            raise RuntimeError(
                f"Partial schema detected for 'superadmin_recovery_codes': missing columns {missing_recovery_cols}"
            )
        if not _has_index(insp, 'superadmin_recovery_codes', 'ix_superadmin_recovery_codes_user_id'):
            op.create_index(
                'ix_superadmin_recovery_codes_user_id',
                'superadmin_recovery_codes',
                ['user_id'],
                unique=False,
            )


def downgrade():
    # Intentionally non-destructive: do NOT drop superadmin_totp_credentials,
    # superadmin_recovery_codes, or superadmin_otps columns so live authenticator
    # credentials and audit history are never destroyed by an accidental downgrade.
    pass
