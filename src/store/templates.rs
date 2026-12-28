//! Provisioning template store methods.

use crate::billing::Quota;

use super::*;

pub(super) struct AppliedTemplateTerms {
    pub access_group_id: String,
    pub quota_terms: Option<Quota>,
}

fn decode_optional_u64(
    row: &sqlx::postgres::PgRow,
    column: &str,
) -> Result<Option<u64>, StoreError> {
    let value: Option<i64> = row.try_get(column)?;
    value.map(u64_from_i64).transpose()
}

pub(super) fn decode_template_row(
    row: &sqlx::postgres::PgRow,
) -> Result<ProvisioningTemplateRecord, StoreError> {
    Ok(ProvisioningTemplateRecord {
        template_id: row.try_get("template_id")?,
        access_group_id: row.try_get("access_group_id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        enabled: row.try_get("enabled")?,
        quota_bytes: decode_optional_u64(row, "quota_bytes")?,
        validity_seconds: decode_optional_u64(row, "validity_seconds")?,
        burnable: row.try_get("burnable")?,
        created_at: u64_from_i64(row.try_get("created_at")?)?,
        updated_at: u64_from_i64(row.try_get("updated_at")?)?,
    })
}

/// Load a provisioning template and resolve its quota terms inside a
/// transaction. Used by both single and batch application paths so they apply
/// identical validation and defaults.
///
/// `quota_bytes` is NULL for access-only templates, 0 for unlimited data, and
/// positive for a byte allowance. `validity_seconds` is relative to `now` and
/// is converted into the quota's absolute expiry timestamp here.
pub(super) async fn load_template_for_apply_tx(
    tx: &mut Transaction<'_, Postgres>,
    template_id: &str,
    now: u64,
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
        "SELECT pt.access_group_id, pt.quota_bytes, pt.validity_seconds,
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
    let quota_bytes = decode_optional_u64(&template, "quota_bytes")?;
    let validity_seconds = decode_optional_u64(&template, "validity_seconds")?;
    let burnable: bool = template.try_get("burnable")?;
    let quota_terms = quota_bytes.map(|bytes| Quota {
        bytes: (bytes > 0).then_some(bytes),
        expires_at: validity_seconds
            .filter(|seconds| *seconds > 0)
            .map(|seconds| now.saturating_add(seconds)),
        schedule: None,
        priority: 0,
        burnable,
    });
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
        "SELECT template_id, access_group_id, name, description, enabled, quota_bytes,
                validity_seconds, burnable, created_at, updated_at
         FROM provisioning_templates WHERE template_id = $1",
    )
    .bind(template_id)
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(decode_template_row).transpose()
}

impl PgStore {
    pub async fn list_provisioning_templates(
        &self,
    ) -> Result<Vec<ProvisioningTemplateRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT template_id, access_group_id, name, description, enabled, quota_bytes,
                    validity_seconds, burnable, created_at, updated_at
             FROM provisioning_templates ORDER BY created_at, template_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_template_row).collect()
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
        let quota_bytes = input
            .quota_bytes
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StoreError::Corrupt("template quota out of range"))?;
        let validity_seconds = input
            .validity_seconds
            .filter(|seconds| *seconds > 0)
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StoreError::Corrupt("template validity out of range"))?;
        let row = sqlx::query(
            "INSERT INTO provisioning_templates
                (template_id, access_group_id, name, description, enabled, quota_bytes,
                 validity_seconds, burnable, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
             ON CONFLICT (template_id) DO UPDATE SET
                access_group_id = EXCLUDED.access_group_id,
                name = EXCLUDED.name,
                description = EXCLUDED.description,
                enabled = EXCLUDED.enabled,
                quota_bytes = EXCLUDED.quota_bytes,
                validity_seconds = EXCLUDED.validity_seconds,
                burnable = EXCLUDED.burnable,
                updated_at = EXCLUDED.updated_at
             RETURNING created_at, updated_at",
        )
        .bind(&id)
        .bind(&input.access_group_id)
        .bind(&input.name)
        .bind(&input.description)
        .bind(input.enabled)
        .bind(quota_bytes)
        .bind(validity_seconds)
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
            quota_bytes: input.quota_bytes,
            validity_seconds: input.validity_seconds.filter(|seconds| *seconds > 0),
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
