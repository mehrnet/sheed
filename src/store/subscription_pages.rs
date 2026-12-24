//! Admin-managed subscription page templates, settings, and per-user overrides.

use super::*;

#[derive(Debug, Clone)]
pub struct SubscriptionTemplateRecord {
    pub template_id: String,
    pub name: String,
    pub description: String,
    pub content: String,
    pub enabled: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct SubscriptionPageSettings {
    pub default_template_id: Option<String>,
    pub settings: serde_json::Value,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct SubscriptionUserPage {
    pub user_id: u64,
    pub template_id: Option<String>,
    pub settings: serde_json::Value,
    pub updated_at: u64,
}

impl PgStore {
    pub async fn subscription_templates(
        &self,
    ) -> Result<Vec<SubscriptionTemplateRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT template_id, name, description, content, enabled, created_at, updated_at
             FROM subscription_templates ORDER BY name, template_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(subscription_template_from_row).collect()
    }

    pub async fn subscription_template(
        &self,
        template_id: &str,
    ) -> Result<Option<SubscriptionTemplateRecord>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let template = snapshot.subscription_template(template_id).await?;
        snapshot.finish().await?;
        Ok(template)
    }

    pub async fn create_subscription_template(
        &self,
        name: &str,
        description: &str,
        content: &str,
        enabled: bool,
        now: u64,
    ) -> Result<SubscriptionTemplateRecord, StoreError> {
        let template_id = crate::id::new().to_string();
        let row = sqlx::query(
            "INSERT INTO subscription_templates
                 (template_id, name, description, content, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $6)
             RETURNING template_id, name, description, content, enabled, created_at, updated_at",
        )
        .bind(&template_id)
        .bind(name)
        .bind(description)
        .bind(content)
        .bind(enabled)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await?;
        subscription_template_from_row(&row)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_subscription_template(
        &self,
        template_id: &str,
        name: Option<&str>,
        description: Option<&str>,
        content: Option<&str>,
        enabled: Option<bool>,
        now: u64,
    ) -> Result<Option<SubscriptionTemplateRecord>, StoreError> {
        let row = sqlx::query(
            "UPDATE subscription_templates
             SET name = COALESCE($2, name),
                 description = COALESCE($3, description),
                 content = COALESCE($4, content),
                 enabled = COALESCE($5, enabled),
                 updated_at = $6
             WHERE template_id = $1
             RETURNING template_id, name, description, content, enabled, created_at, updated_at",
        )
        .bind(template_id)
        .bind(name)
        .bind(description)
        .bind(content)
        .bind(enabled)
        .bind(now_i64(now)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(subscription_template_from_row).transpose()
    }

    pub async fn delete_subscription_template(
        &self,
        template_id: &str,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM subscription_templates WHERE template_id = $1")
            .bind(template_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn subscription_page_settings(&self) -> Result<SubscriptionPageSettings, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let settings = snapshot.subscription_page_settings().await?;
        snapshot.finish().await?;
        Ok(settings)
    }

    pub async fn update_subscription_page_settings(
        &self,
        default_template_id: Option<&str>,
        settings: Option<&serde_json::Value>,
        now: u64,
    ) -> Result<SubscriptionPageSettings, StoreError> {
        if let Some(template_id) = default_template_id.filter(|value| !value.is_empty()) {
            crate::id::validate_storage_ident(template_id)
                .map_err(|_| StoreError::Conflict("invalid template id"))?;
        }
        let row = sqlx::query(
            "UPDATE subscription_page_settings
             SET default_template_id = CASE
                     WHEN $1::text IS NULL THEN default_template_id
                     WHEN $1 = '' THEN NULL
                     ELSE $1
                 END,
                 settings = COALESCE($2, settings),
                 updated_at = $3
             WHERE singleton
             RETURNING default_template_id, settings, updated_at",
        )
        .bind(default_template_id)
        .bind(settings.cloned())
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await?;
        let updated_at: i64 = row.try_get("updated_at")?;
        Ok(SubscriptionPageSettings {
            default_template_id: row.try_get("default_template_id")?,
            settings: row.try_get("settings")?,
            updated_at: u64_from_i64(updated_at)?,
        })
    }

    pub async fn subscription_user_page(
        &self,
        user_id: u64,
    ) -> Result<Option<SubscriptionUserPage>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let page = snapshot.subscription_user_page(user_id).await?;
        snapshot.finish().await?;
        Ok(page)
    }

    pub async fn set_subscription_user_page(
        &self,
        user_id: u64,
        template_id: Option<&str>,
        settings: Option<&serde_json::Value>,
        now: u64,
    ) -> Result<SubscriptionUserPage, StoreError> {
        if let Some(template_id) = template_id.filter(|value| !value.is_empty()) {
            crate::id::validate_storage_ident(template_id)
                .map_err(|_| StoreError::Conflict("invalid template id"))?;
        }
        let row = sqlx::query(
            "INSERT INTO subscription_user_pages (user_id, template_id, settings, updated_at)
             VALUES ($1, NULLIF($2, ''), COALESCE($3, '{}'::jsonb), $4)
             ON CONFLICT (user_id) DO UPDATE SET
                 template_id = CASE
                     WHEN $2::text IS NULL THEN subscription_user_pages.template_id
                     WHEN $2 = '' THEN NULL
                     ELSE $2
                 END,
                 settings = COALESCE($3, subscription_user_pages.settings),
                 updated_at = $4
             RETURNING user_id, template_id, settings, updated_at",
        )
        .bind(id_i64(user_id)?)
        .bind(template_id)
        .bind(settings.cloned())
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await?;
        subscription_user_page_from_row(&row)
    }

    pub async fn delete_subscription_user_page(&self, user_id: u64) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM subscription_user_pages WHERE user_id = $1")
            .bind(id_i64(user_id)?)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn subscription_template_from_row(row: &PgRow) -> Result<SubscriptionTemplateRecord, StoreError> {
    let created_at: i64 = row.try_get("created_at")?;
    let updated_at: i64 = row.try_get("updated_at")?;
    Ok(SubscriptionTemplateRecord {
        template_id: row.try_get("template_id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        content: row.try_get("content")?,
        enabled: row.try_get("enabled")?,
        created_at: u64_from_i64(created_at)?,
        updated_at: u64_from_i64(updated_at)?,
    })
}

fn subscription_user_page_from_row(row: &PgRow) -> Result<SubscriptionUserPage, StoreError> {
    let user_id: i64 = row.try_get("user_id")?;
    let updated_at: i64 = row.try_get("updated_at")?;
    Ok(SubscriptionUserPage {
        user_id: u64_from_i64(user_id)?,
        template_id: row.try_get("template_id")?,
        settings: row.try_get("settings")?,
        updated_at: u64_from_i64(updated_at)?,
    })
}

pub(super) async fn subscription_page_settings_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<SubscriptionPageSettings, StoreError> {
    let row = sqlx::query(
        "SELECT default_template_id, settings, updated_at
         FROM subscription_page_settings WHERE singleton",
    )
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(SubscriptionPageSettings {
            default_template_id: None,
            settings: serde_json::json!({}),
            updated_at: 0,
        });
    };
    let updated_at: i64 = row.try_get("updated_at")?;
    Ok(SubscriptionPageSettings {
        default_template_id: row.try_get("default_template_id")?,
        settings: row.try_get("settings")?,
        updated_at: u64_from_i64(updated_at)?,
    })
}

pub(super) async fn subscription_user_page_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: u64,
) -> Result<Option<SubscriptionUserPage>, StoreError> {
    let row = sqlx::query(
        "SELECT user_id, template_id, settings, updated_at
         FROM subscription_user_pages WHERE user_id = $1",
    )
    .bind(id_i64(user_id)?)
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref()
        .map(subscription_user_page_from_row)
        .transpose()
}

pub(super) async fn subscription_template_tx(
    tx: &mut Transaction<'_, Postgres>,
    template_id: &str,
) -> Result<Option<SubscriptionTemplateRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT template_id, name, description, content, enabled, created_at, updated_at
         FROM subscription_templates WHERE template_id = $1",
    )
    .bind(template_id)
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(subscription_template_from_row).transpose()
}
