//! Voucher product to Access Group mapping store methods.

use super::*;

impl PgStore {
    pub async fn list_voucher_products(&self) -> Result<Vec<VoucherProductRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT provider_id, product_id, access_group_id, created_at, updated_at
             FROM voucher_products
             ORDER BY provider_id, product_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(VoucherProductRecord {
                    provider_id: u16::try_from(row.try_get::<i32, _>("provider_id")?)
                        .map_err(|_| StoreError::Corrupt("voucher provider out of range"))?,
                    product_id: u16::try_from(row.try_get::<i32, _>("product_id")?)
                        .map_err(|_| StoreError::Corrupt("voucher product out of range"))?,
                    access_group_id: row.try_get("access_group_id")?,
                    created_at: u64_from_i64(row.try_get("created_at")?)?,
                    updated_at: u64_from_i64(row.try_get("updated_at")?)?,
                })
            })
            .collect()
    }

    pub async fn set_voucher_product(
        &self,
        provider_id: u16,
        product_id: u16,
        access_group_id: &str,
        now: u64,
    ) -> Result<VoucherProductRecord, StoreError> {
        crate::id::validate_storage_ident(access_group_id)
            .map_err(|_| StoreError::Conflict("invalid access group id"))?;
        let mut tx = self.pool.begin().await?;
        // Lock the mapping row before the Access Group so this write shares
        // redemption's `voucher_products -> access_groups` lock order. A
        // concurrent redemption holds the mapping row FOR SHARE while it reads
        // the group, so taking the group first could deadlock.
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT access_group_id FROM voucher_products
             WHERE provider_id = $1 AND product_id = $2
             FOR UPDATE",
        )
        .bind(i32::from(provider_id))
        .bind(i32::from(product_id))
        .fetch_optional(&mut *tx)
        .await?;
        let _ = existing;
        match access_groups::lock_access_group_tx(&mut tx, access_group_id).await? {
            None => return Err(StoreError::Conflict("access group not found")),
            Some(false) => return Err(StoreError::Conflict("access group is disabled")),
            Some(true) => {}
        }
        let now_i = now_i64(now)?;
        let row = sqlx::query(
            "INSERT INTO voucher_products
                (provider_id, product_id, access_group_id, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $4)
             ON CONFLICT (provider_id, product_id) DO UPDATE SET
                access_group_id = EXCLUDED.access_group_id,
                updated_at = EXCLUDED.updated_at
             RETURNING created_at, updated_at",
        )
        .bind(i32::from(provider_id))
        .bind(i32::from(product_id))
        .bind(access_group_id)
        .bind(now_i)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(VoucherProductRecord {
            provider_id,
            product_id,
            access_group_id: access_group_id.to_owned(),
            created_at: u64_from_i64(row.try_get("created_at")?)?,
            updated_at: u64_from_i64(row.try_get("updated_at")?)?,
        })
    }

    pub async fn delete_voucher_product(
        &self,
        provider_id: u16,
        product_id: u16,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let _ = sqlx::query(
            "SELECT access_group_id FROM voucher_products
             WHERE provider_id = $1 AND product_id = $2
             FOR UPDATE",
        )
        .bind(i32::from(provider_id))
        .bind(i32::from(product_id))
        .fetch_optional(&mut *tx)
        .await?;
        let result =
            sqlx::query("DELETE FROM voucher_products WHERE provider_id = $1 AND product_id = $2")
                .bind(i32::from(provider_id))
                .bind(i32::from(product_id))
                .execute(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn voucher_product(
        &self,
        provider_id: u16,
        product_id: u16,
    ) -> Result<Option<VoucherProductRecord>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let product = snapshot.voucher_product(provider_id, product_id).await?;
        snapshot.finish().await?;
        Ok(product)
    }
}

pub(super) async fn voucher_product_tx(
    tx: &mut Transaction<'_, Postgres>,
    provider_id: u16,
    product_id: u16,
) -> Result<Option<VoucherProductRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT provider_id, product_id, access_group_id, created_at, updated_at
         FROM voucher_products WHERE provider_id = $1 AND product_id = $2",
    )
    .bind(i32::from(provider_id))
    .bind(i32::from(product_id))
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(VoucherProductRecord {
        provider_id,
        product_id,
        access_group_id: row.try_get("access_group_id")?,
        created_at: u64_from_i64(row.try_get("created_at")?)?,
        updated_at: u64_from_i64(row.try_get("updated_at")?)?,
    }))
}
