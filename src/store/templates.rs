//! Provisioning template store methods.

use crate::billing::Quota;

use super::*;

pub(super) struct AppliedTemplateTerms {
    pub access_group_id: String,
    pub quota_terms: Option<Quota>,
}

/// Load a provisioning template and resolve its quota terms inside a
/// transaction. Used by both single and batch application paths so they apply
/// identical validation and defaults.
pub(super) async fn load_template_for_apply_tx(
    tx: &mut Transaction<'_, Postgres>,
    template_id: &str,
) -> Result<AppliedTemplateTerms, StoreError> {
    let group_id: Option<String> = sqlx::query_scalar(
        "SELECT access_group_id FROM provisioning_templates WHERE template_id = $1",
    )
    .bind(template_id)
    .fetch_optional(&mut **tx)
    .await?;
    let group_id = group_id.ok_or(StoreError::Conflict("provisioning template not found"))?;
    match super::access_groups::lock_access_group_tx(tx, &group_id).await? {
        Some(true) => {}
        Some(false) => return Err(StoreError::Conflict("access group is disabled")),
        None => return Err(StoreError::Conflict("access group not found")),
    }
    let template = sqlx::query(
        "SELECT pt.access_group_id, pt.quota_gb, pt.duration_h, pt.device_limit,
                pt.burnable, pt.enabled
         FROM provisioning_templates pt
         WHERE pt.template_id = $1
         FOR SHARE OF pt",
    )
    .bind(template_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(StoreError::Conflict("provisioning template not found"))?;
    let locked_group: String = template.try_get("access_group_id")?;
    if locked_group != group_id {
        return Err(StoreError::Conflict(
            "provisioning template changed while applying",
        ));
    }
    let enabled: bool = template.try_get("enabled")?;
    if !enabled {
        return Err(StoreError::Conflict("provisioning template is disabled"));
    }
    let quota_gb = u64_from_i64(template.try_get("quota_gb")?)?;
    let duration_h = u16::try_from(template.try_get::<i32, _>("duration_h")?)
        .map_err(|_| StoreError::Corrupt("template duration out of range"))?;
    let device_limit = u8::try_from(template.try_get::<i32, _>("device_limit")?)
        .map_err(|_| StoreError::Corrupt("template device limit out of range"))?;
    let burnable: bool = template.try_get("burnable")?;
    let quota_terms = if quota_gb > 0 {
        let gb = u32::try_from(quota_gb)
            .map_err(|_| StoreError::Corrupt("template quota is too large"))?;
        Some(Quota {
            gb,
            schedule: None,
            duration_h: if duration_h == 0 { 720 } else { duration_h },
            device_limit,
            priority: 0,
            burnable,
        })
    } else {
        None
    };
    Ok(AppliedTemplateTerms {
        access_group_id: locked_group,
        quota_terms,
    })
}

/// Load the inbound and enabled-outbound id lists for an Access Group.
pub(super) async fn template_access_lists_tx(
    tx: &mut Transaction<'_, Postgres>,
    access_group_id: &str,
) -> Result<(Vec<String>, Vec<String>), StoreError> {
    let inbound_ids: Vec<String> = sqlx::query_scalar(
        "SELECT inbound_id FROM access_group_inbounds
         WHERE access_group_id = $1 ORDER BY inbound_id",
    )
    .bind(access_group_id)
    .fetch_all(&mut **tx)
    .await?;
    let outbound_ids: Vec<String> = sqlx::query_scalar(
        "SELECT ago.outbound_id
         FROM access_group_outbounds ago
         JOIN outbounds o ON o.id = ago.outbound_id AND o.enabled
         WHERE ago.access_group_id = $1
         ORDER BY ago.outbound_id",
    )
    .bind(access_group_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok((inbound_ids, outbound_ids))
}

pub(super) async fn provisioning_template_tx(
    tx: &mut Transaction<'_, Postgres>,
    template_id: &str,
) -> Result<Option<ProvisioningTemplateRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT template_id, access_group_id, name, description, enabled, quota_gb,
                duration_h, device_limit, burnable, created_at, updated_at
         FROM provisioning_templates WHERE template_id = $1",
    )
    .bind(template_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(ProvisioningTemplateRecord {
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
    }))
}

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
        crate::id::validate_storage_ident(&id)
            .map_err(|_| StoreError::Conflict("invalid template id"))?;
        let mut tx = self.pool.begin().await?;
        let locked_group: Option<String> = sqlx::query_scalar(
            "SELECT access_group_id FROM access_groups
             WHERE access_group_id = $1 FOR UPDATE",
        )
        .bind(&input.access_group_id)
        .fetch_optional(&mut *tx)
        .await?;
        if locked_group.is_none() {
            return Err(StoreError::Conflict("access group not found"));
        }
        let now = now_i64(now)?;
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
        let mut tx = self.pool.begin().await?;
        let exists: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM provisioning_templates WHERE template_id = $1 FOR UPDATE",
        )
        .bind(template_id)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_some() {
            sqlx::query("DELETE FROM provisioning_templates WHERE template_id = $1")
                .bind(template_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
