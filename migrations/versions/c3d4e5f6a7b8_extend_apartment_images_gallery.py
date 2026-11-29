"""extend_apartment_images_gallery

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-11-25 11:05:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c3d4e5f6a7b8'
down_revision = 'b2c3d4e5f6a7'
branch_labels = None
depends_on = None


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
    table_name = 'apartment_images'

    if not insp.has_table(table_name):
        return

    if not _has_column(insp, table_name, 'category'):
        op.add_column(
            table_name,
            sa.Column('category', sa.String(length=30), nullable=False, server_default='other')
        )

    if not _has_column(insp, table_name, 'is_published'):
        op.add_column(
            table_name,
            sa.Column('is_published', sa.Boolean(), nullable=False, server_default=sa.true())
        )

    if not _has_column(insp, table_name, 'updated_at'):
        op.add_column(
            table_name,
            sa.Column('updated_at', sa.DateTime(), nullable=True)
        )

    # Refresh inspector after adding columns before creating composite index
    insp = sa.inspect(bind)
    if not _has_index(insp, table_name, 'ix_apartment_images_apt_pub_order'):
        op.create_index(
            'ix_apartment_images_apt_pub_order',
            table_name,
            ['apartment_id', 'is_published', 'sort_order'],
            unique=False
        )


def _has_other_leading_column_index(insp, table_name, column_name, exclude_index_name):
    if not insp.has_table(table_name):
        return False
    for idx in insp.get_indexes(table_name):
        if idx.get('name') == exclude_index_name:
            continue
        cols = idx.get('column_names') or []
        if cols and cols[0] == column_name:
            return True
    return False


def downgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    table_name = 'apartment_images'
    composite_idx = 'ix_apartment_images_apt_pub_order'

    if not insp.has_table(table_name):
        return

    if _has_index(insp, table_name, composite_idx):
        # On MySQL/InnoDB, creating ix_apartment_images_apt_pub_order replaces the implicit
        # FK-supporting index on apartment_id. Recreate the original single-column apartment_id
        # index BEFORE dropping the composite index so FOREIGN KEY (apartment_id) remains
        # supported without disabling foreign-key checks (prevents MySQL Error 1553).
        if bind.dialect.name in ('mysql', 'mariadb') and not _has_other_leading_column_index(
            insp, table_name, 'apartment_id', composite_idx
        ):
            op.create_index('apartment_id', table_name, ['apartment_id'], unique=False)
        op.drop_index(composite_idx, table_name=table_name)

    insp = sa.inspect(bind)
    if _has_column(insp, table_name, 'updated_at'):
        op.drop_column(table_name, 'updated_at')
    if _has_column(insp, table_name, 'is_published'):
        op.drop_column(table_name, 'is_published')
    if _has_column(insp, table_name, 'category'):
        op.drop_column(table_name, 'category')
