//! Provisioning template store methods.

use super::*;

impl PgStore {
    pub async fn list_provisioning_templates(
        &self,
    ) -> Result<Vec<ProvisioningTemplateRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT template_id, access_group_id, name, description, enabled, quota_gb,
                    duration_h, device_limit, burnable, created_at, updated_at
             FROM provisioning_templates ORDER BY created_at, template_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(ProvisioningTemplateRecord {
                    template_id: row.try_get("template_id")?,
                    access_group_id: row.try_get("access_group_id")?,
                    name: row.try_get("name")?,
                    description: row.try_get("description")?,
                    enabled: row.try_get("enabled")?,
                    quota_gb: u64_from_i64(row.try_get("quota_gb")?)?,
                    duration_h: u16::try_from(row.try_get::<i32, _>("duration_h")?)
                        .map_err(|_| StoreError::Corrupt("template duration out of range"))?,
                    device_limit: u8::try_from(row.try_get::<i32, _>("device_limit")?)
                        .map_err(|_| StoreError::Corrupt("template device limit out of range"))?,
                    burnable: row.try_get("burnable")?,
                    created_at: u64_from_i64(row.try_get("created_at")?)?,
                    updated_at: u64_from_i64(row.try_get("updated_at")?)?,
                })
            })
            .collect()
    }

    pub async fn upsert_provisioning_template(
        &self,
        input: ProvisioningTemplateInput,
        now: u64,
    ) -> Result<ProvisioningTemplateRecord, StoreError> {
        let id = input
            .template_id
            .clone()
            .unwrap_or_else(|| crate::id::new().to_string());
        let mut tx = self.pool.begin().await?;
        let group_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM access_groups WHERE access_group_id = $1)",
        )
        .bind(&input.access_group_id)
        .fetch_one(&mut *tx)
        .await?;
        if !group_exists {
            return Err(StoreError::Conflict("access group not found"));
        }
        let now = i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?;
        let row = sqlx::query(
            "INSERT INTO provisioning_templates
                (template_id, access_group_id, name, description, enabled, quota_gb,
                 duration_h, device_limit, burnable, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)
             ON CONFLICT (template_id) DO UPDATE SET
                access_group_id = EXCLUDED.access_group_id,
                name = EXCLUDED.name,
                description = EXCLUDED.description,
                enabled = EXCLUDED.enabled,
                quota_gb = EXCLUDED.quota_gb,
                duration_h = EXCLUDED.duration_h,
                device_limit = EXCLUDED.device_limit,
                burnable = EXCLUDED.burnable,
                updated_at = EXCLUDED.updated_at
             RETURNING created_at, updated_at",
        )
        .bind(&id)
        .bind(&input.access_group_id)
        .bind(&input.name)
        .bind(&input.description)
        .bind(input.enabled)
        .bind(i64::try_from(input.quota_gb).unwrap_or(i64::MAX))
        .bind(i32::from(input.duration_h))
        .bind(i32::from(input.device_limit))
        .bind(input.burnable)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ProvisioningTemplateRecord {
            template_id: id,
            access_group_id: input.access_group_id,
            name: input.name,
            description: input.description,
            enabled: input.enabled,
            quota_gb: input.quota_gb,
            duration_h: input.duration_h,
            device_limit: input.device_limit,
            burnable: input.burnable,
            created_at: u64_from_i64(row.try_get("created_at")?)?,
            updated_at: u64_from_i64(row.try_get("updated_at")?)?,
        })
    }

    pub async fn delete_provisioning_template(&self, template_id: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM provisioning_templates WHERE template_id = $1")
            .bind(template_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
