//! Compact subscription-page projection for replica nodes.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use sheed_replica::{
    MAX_DELTA_PACKAGES, MAX_DELTA_PAGES, ReplicaPackage, ReplicaPage, ReplicaProjection,
    ReplicaTemplate, token_hash,
};

use super::*;

const MAX_CHANGES_PER_DELTA: usize = 1024;

#[derive(Debug, Clone)]
pub enum ReplicaUpdate {
    Unchanged { generation: u64 },
    Snapshot(ReplicaProjection),
    Delta(ReplicaDeltaData),
}

#[derive(Debug, Clone)]
pub struct ReplicaDeltaData {
    pub from_generation: u64,
    pub generation: u64,
    pub pages: Vec<ReplicaPage>,
    pub packages: Vec<ReplicaPackage>,
    pub deletes: Vec<String>,
}

impl PgStore {
    pub async fn replica_generation(&self) -> Result<u64, StoreError> {
        let revision: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(revision), 0) FROM replica_changes")
                .fetch_one(&self.pool)
                .await?;
        u64_from_i64(revision)
    }

    /// Build the complete projection. Used for a first sync or when a delta
    /// would be larger than one bounded message.
    pub async fn replica_projection(&self) -> Result<ReplicaProjection, StoreError> {
        let generation = self.replica_generation().await?;
        let context = self.replica_context().await?;
        let packages = self.replica_packages(None, None, None).await?;
        let user_ids = packages
            .iter()
            .filter_map(|package| i64::try_from(package.user_id).ok())
            .collect::<BTreeSet<_>>();
        let pages = self.replica_pages(&context, &user_ids).await?;
        Ok(ReplicaProjection {
            generation,
            templates: context.templates.into_values().collect(),
            pages,
            packages,
        })
    }

    /// Return no-op, a bounded delta, or a full snapshot when changes are too
    /// broad to express safely in one control message.
    pub async fn replica_update(&self, after: u64) -> Result<ReplicaUpdate, StoreError> {
        let generation = self.replica_generation().await?;
        if after >= generation {
            return Ok(ReplicaUpdate::Unchanged { generation });
        }
        let rows = sqlx::query(
            "SELECT revision, kind, key FROM replica_changes
             WHERE revision > $1 ORDER BY revision LIMIT $2",
        )
        .bind(id_i64(after)?)
        .bind((MAX_CHANGES_PER_DELTA + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        if rows.len() > MAX_CHANGES_PER_DELTA {
            return Ok(ReplicaUpdate::Snapshot(self.replica_projection().await?));
        }

        let mut package_ids = BTreeSet::new();
        let mut subscription_ids = BTreeSet::new();
        let mut user_ids = BTreeSet::new();
        for row in &rows {
            let kind: String = row.try_get("kind")?;
            let key: String = row.try_get("key")?;
            match kind.as_str() {
                "package" => {
                    package_ids.insert(key);
                }
                "subscription" => {
                    subscription_ids.insert(
                        key.parse::<i64>()
                            .map_err(|_| StoreError::Corrupt("replica subscription key"))?,
                    );
                }
                "user" => {
                    user_ids.insert(
                        key.parse::<i64>()
                            .map_err(|_| StoreError::Corrupt("replica user key"))?,
                    );
                }
                // A template or default-settings change can affect every page.
                "template" | "default" => {
                    return Ok(ReplicaUpdate::Snapshot(self.replica_projection().await?));
                }
                _ => {}
            }
        }

        let context = self.replica_context().await?;
        let packages = self
            .replica_packages(Some(&package_ids), Some(&subscription_ids), None)
            .await?;
        for package in &packages {
            user_ids.insert(i64::try_from(package.user_id).unwrap_or(i64::MAX));
        }
        let pages = self.replica_pages(&context, &user_ids).await?;
        if packages.len() > MAX_DELTA_PACKAGES || pages.len() > MAX_DELTA_PAGES {
            return Ok(ReplicaUpdate::Snapshot(self.replica_projection().await?));
        }
        let present = packages
            .iter()
            .map(|package| package.package_id.as_str())
            .collect::<BTreeSet<_>>();
        let deletes = package_ids
            .into_iter()
            .filter(|package_id| !present.contains(package_id.as_str()))
            .collect();
        Ok(ReplicaUpdate::Delta(ReplicaDeltaData {
            from_generation: after,
            generation,
            pages,
            packages,
            deletes,
        }))
    }

    async fn replica_packages(
        &self,
        package_ids: Option<&BTreeSet<String>>,
        subscription_ids: Option<&BTreeSet<i64>>,
        user_ids: Option<&BTreeSet<i64>>,
    ) -> Result<Vec<ReplicaPackage>, StoreError> {
        let package_ids = package_ids
            .filter(|ids| !ids.is_empty())
            .map(|ids| ids.iter().cloned().collect::<Vec<_>>());
        let subscription_ids = subscription_ids
            .filter(|ids| !ids.is_empty())
            .map(|ids| ids.iter().copied().collect::<Vec<_>>());
        let user_ids = user_ids
            .filter(|ids| !ids.is_empty())
            .map(|ids| ids.iter().copied().collect::<Vec<_>>());
        let rows = sqlx::query(
            "SELECT p.package_id, p.token, p.name, p.description, p.quota_gb,
                    p.duration_h, p.device_limit, p.burnable, p.created_at,
                    p.subscription_id, s.user_id, s.name AS subscription_name
             FROM packages p
             JOIN subscriptions s ON s.id = p.subscription_id
             WHERE p.revoked = FALSE
               AND ($1::text[] IS NULL OR p.package_id = ANY($1))
               AND ($2::bigint[] IS NULL OR p.subscription_id = ANY($2))
               AND ($3::bigint[] IS NULL OR s.user_id = ANY($3))
             ORDER BY p.created_at, p.package_id",
        )
        .bind(&package_ids)
        .bind(&subscription_ids)
        .bind(&user_ids)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(replica_package_from_row).collect()
    }

    async fn replica_context(&self) -> Result<ReplicaContext, StoreError> {
        let template_rows =
            sqlx::query("SELECT template_id, name, content, enabled FROM subscription_templates")
                .fetch_all(&self.pool)
                .await?;
        let mut templates = BTreeMap::new();
        for row in &template_rows {
            let template = ReplicaTemplate {
                template_id: row.try_get("template_id")?,
                name: row.try_get("name")?,
                content: row.try_get("content")?,
                enabled: row.try_get("enabled")?,
            };
            templates.insert(template.template_id.clone(), template);
        }
        let defaults = sqlx::query(
            "SELECT default_template_id, settings FROM subscription_page_settings
             WHERE singleton = TRUE",
        )
        .fetch_optional(&self.pool)
        .await?;
        let (default_template, default_settings) = match defaults {
            Some(row) => (
                row.try_get::<Option<String>, _>("default_template_id")?,
                row.try_get::<Value, _>("settings")?,
            ),
            None => (None, json!({})),
        };
        Ok(ReplicaContext {
            templates,
            default_template,
            default_settings,
        })
    }

    async fn replica_pages(
        &self,
        context: &ReplicaContext,
        user_ids: &BTreeSet<i64>,
    ) -> Result<Vec<ReplicaPage>, StoreError> {
        if user_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = user_ids.iter().copied().collect::<Vec<_>>();
        let rows = sqlx::query(
            "SELECT user_id, template_id, settings FROM subscription_user_pages
             WHERE user_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        let mut overrides = BTreeMap::new();
        for row in &rows {
            overrides.insert(
                row.try_get::<i64, _>("user_id")?,
                (
                    row.try_get::<Option<String>, _>("template_id")?,
                    row.try_get::<Value, _>("settings")?,
                ),
            );
        }
        let mut pages = Vec::with_capacity(user_ids.len());
        for user_id in user_ids {
            let (template_id, settings) = overrides
                .remove(user_id)
                .unwrap_or_else(|| (None, json!({})));
            let resolved = template_id
                .filter(|id| {
                    context
                        .templates
                        .get(id)
                        .is_some_and(|template| template.enabled)
                })
                .or_else(|| {
                    context.default_template.clone().filter(|id| {
                        context
                            .templates
                            .get(id)
                            .is_some_and(|template| template.enabled)
                    })
                });
            pages.push(ReplicaPage {
                user_id: u64::try_from(*user_id)
                    .map_err(|_| StoreError::Corrupt("negative replica user"))?,
                template_id: resolved,
                settings: serde_json::to_string(&merge_settings(
                    &context.default_settings,
                    &settings,
                ))
                .map_err(|_| StoreError::Corrupt("replica settings"))?,
            });
        }
        Ok(pages)
    }
}

struct ReplicaContext {
    templates: BTreeMap<String, ReplicaTemplate>,
    default_template: Option<String>,
    default_settings: Value,
}

fn replica_package_from_row(row: &sqlx::postgres::PgRow) -> Result<ReplicaPackage, StoreError> {
    let token: String = row.try_get("token")?;
    Ok(ReplicaPackage {
        package_id: row.try_get("package_id")?,
        token_hash: token_hash(&token),
        subscription_id: u64_from_i64(row.try_get("subscription_id")?)?,
        user_id: u64_from_i64(row.try_get("user_id")?)?,
        subscription_name: row.try_get("subscription_name")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        quota_gb: u64::try_from(row.try_get::<i64, _>("quota_gb")?)
            .map_err(|_| StoreError::Corrupt("negative replica quota"))?,
        duration_h: u16::try_from(row.try_get::<i32, _>("duration_h")?)
            .map_err(|_| StoreError::Corrupt("replica duration"))?,
        device_limit: u8::try_from(row.try_get::<i32, _>("device_limit")?)
            .map_err(|_| StoreError::Corrupt("replica device limit"))?,
        burnable: row.try_get("burnable")?,
        created_at: u64_from_i64(row.try_get("created_at")?)?,
    })
}

fn merge_settings(base: &Value, override_value: &Value) -> Value {
    match (base, override_value) {
        (Value::Object(base), Value::Object(override_map)) => {
            let mut merged = base.clone();
            for (key, value) in override_map {
                let next = merged
                    .get(key)
                    .map(|current| merge_settings(current, value))
                    .unwrap_or_else(|| value.clone());
                merged.insert(key.clone(), next);
            }
            Value::Object(merged)
        }
        (_, Value::Null) => base.clone(),
        (_, value) => value.clone(),
    }
}
