//! Compact subscription-page projection for replica nodes.

use std::collections::{BTreeMap, BTreeSet};

use crate::replica::{
    MAX_DELTA_PAGES, MAX_DELTA_SUBSCRIPTIONS, MAX_SNAPSHOT_PAGES, MAX_SNAPSHOT_SUBSCRIPTIONS,
    MAX_SNAPSHOT_TEMPLATES, ReplicaPage, ReplicaProjection, ReplicaSubscription, ReplicaTemplate,
    token_hash,
};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};

use super::*;

const MAX_CHANGES_PER_DELTA: usize = 1024;

#[derive(Debug, Clone)]
pub enum ReplicaUpdate {
    Unchanged { generation: u64 },
    Snapshot(ReplicaProjection),
    Delta(ReplicaDeltaData),
}

/// Snapshot/delta decision without eagerly building the full projection.
#[derive(Debug, Clone)]
pub enum ReplicaRefresh {
    Unchanged { generation: u64 },
    Snapshot,
    Delta(ReplicaDeltaData),
}

#[derive(Debug, Clone)]
pub struct ReplicaDeltaData {
    pub from_generation: u64,
    pub generation: u64,
    pub pages: Vec<ReplicaPage>,
    pub subscriptions: Vec<ReplicaSubscription>,
    pub deletes: Vec<u64>,
}

impl PgStore {
    pub async fn replica_generation(&self) -> Result<u64, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let generation = snapshot.replica_generation().await?;
        snapshot.finish().await?;
        Ok(generation)
    }

    /// Build the complete projection. Used for a first sync or when a delta
    /// would be larger than one bounded message.
    pub async fn replica_projection(&self) -> Result<ReplicaProjection, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let projection = snapshot.replica_projection().await?;
        snapshot.finish().await?;
        Ok(projection)
    }

    /// Return no-op, a bounded delta, or a full snapshot when changes are too
    /// broad to express safely in one control message.
    pub async fn replica_update(&self, after: u64) -> Result<ReplicaUpdate, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let update = snapshot.replica_update(after).await?;
        snapshot.finish().await?;
        Ok(update)
    }

    /// Decide whether a replica needs a snapshot without building it.
    pub async fn replica_refresh(&self, after: u64) -> Result<ReplicaRefresh, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let refresh = snapshot.replica_refresh(after).await?;
        snapshot.finish().await?;
        Ok(refresh)
    }
}

pub(super) async fn replica_generation_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<u64, StoreError> {
    let revision: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(revision), 0) FROM replica_changes")
            .fetch_one(&mut **tx)
            .await?;
    u64_from_i64(revision)
}

pub(super) async fn replica_projection_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<ReplicaProjection, StoreError> {
    let generation = replica_generation_tx(tx).await?;
    let context = replica_context_tx(tx).await?;
    let subscriptions = replica_subscriptions_tx(tx, None).await?;
    let user_ids = subscriptions
        .iter()
        .filter_map(|subscription| i64::try_from(subscription.user_id).ok())
        .collect::<BTreeSet<_>>();
    let pages = replica_pages_tx(tx, &context, &user_ids).await?;
    if subscriptions.len() > MAX_SNAPSHOT_SUBSCRIPTIONS
        || pages.len() > MAX_SNAPSHOT_PAGES
        || context.templates.len() > MAX_SNAPSHOT_TEMPLATES
    {
        return Err(StoreError::Conflict(
            "replica projection exceeds snapshot limits",
        ));
    }
    Ok(ReplicaProjection {
        generation,
        templates: context.templates.into_values().collect(),
        pages,
        subscriptions,
    })
}

pub(super) async fn replica_update_tx(
    tx: &mut Transaction<'_, Postgres>,
    after: u64,
) -> Result<ReplicaUpdate, StoreError> {
    let refresh = replica_refresh_tx(tx, after).await?;
    Ok(match refresh {
        ReplicaRefresh::Unchanged { generation } => ReplicaUpdate::Unchanged { generation },
        ReplicaRefresh::Snapshot => ReplicaUpdate::Snapshot(replica_projection_tx(tx).await?),
        ReplicaRefresh::Delta(delta) => ReplicaUpdate::Delta(delta),
    })
}

pub(super) async fn replica_refresh_tx(
    tx: &mut Transaction<'_, Postgres>,
    after: u64,
) -> Result<ReplicaRefresh, StoreError> {
    let generation = replica_generation_tx(tx).await?;
    if after >= generation {
        return Ok(ReplicaRefresh::Unchanged { generation });
    }
    let rows = sqlx::query(
        "SELECT revision, kind, key FROM replica_changes
         WHERE revision > $1 ORDER BY revision LIMIT $2",
    )
    .bind(id_i64(after)?)
    .bind((MAX_CHANGES_PER_DELTA + 1) as i64)
    .fetch_all(&mut **tx)
    .await?;
    if rows.len() > MAX_CHANGES_PER_DELTA {
        return Ok(ReplicaRefresh::Snapshot);
    }

    let mut subscription_ids = BTreeSet::new();
    let mut user_ids = BTreeSet::new();
    for row in &rows {
        let kind: String = row.try_get("kind")?;
        let key: String = row.try_get("key")?;
        match kind.as_str() {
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
            // A template, default-settings, or reset change can affect
            // every page; force a fresh projection.
            "template" | "default" | "reset" => {
                return Ok(ReplicaRefresh::Snapshot);
            }
            _ => {}
        }
    }

    let context = replica_context_tx(tx).await?;
    let subscriptions = replica_subscriptions_tx(
        tx,
        (!subscription_ids.is_empty()).then_some(&subscription_ids),
    )
    .await?;
    for subscription in &subscriptions {
        user_ids.insert(i64::try_from(subscription.user_id).unwrap_or(i64::MAX));
    }
    let pages = replica_pages_tx(tx, &context, &user_ids).await?;
    if subscriptions.len() > MAX_DELTA_SUBSCRIPTIONS || pages.len() > MAX_DELTA_PAGES {
        return Ok(ReplicaRefresh::Snapshot);
    }
    let present = subscriptions
        .iter()
        .map(|subscription| subscription.subscription_id)
        .collect::<BTreeSet<_>>();
    let deletes = subscription_ids
        .into_iter()
        .filter_map(|id| u64::try_from(id).ok())
        .filter(|id| !present.contains(id))
        .collect();
    Ok(ReplicaRefresh::Delta(ReplicaDeltaData {
        from_generation: after,
        generation,
        pages,
        subscriptions,
        deletes,
    }))
}

async fn replica_subscriptions_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_ids: Option<&BTreeSet<i64>>,
) -> Result<Vec<ReplicaSubscription>, StoreError> {
    let subscription_ids = subscription_ids
        .filter(|ids| !ids.is_empty())
        .map(|ids| ids.iter().copied().collect::<Vec<_>>());
    let rows = sqlx::query(
        "SELECT s.id, s.subscription_token, s.user_id, s.name, s.access_group_id,
                COALESCE(ag.name, '') AS access_group_name,
                COALESCE(ag.description, '') AS access_group_description,
                s.updated_at
         FROM subscriptions s
         LEFT JOIN access_groups ag ON ag.access_group_id = s.access_group_id
         WHERE s.subscription_token IS NOT NULL
           AND ($1::bigint[] IS NULL OR s.id = ANY($1))
         ORDER BY s.id
         LIMIT $2",
    )
    .bind(&subscription_ids)
    .bind((MAX_SNAPSHOT_SUBSCRIPTIONS + 1) as i64)
    .fetch_all(&mut **tx)
    .await?;
    if rows.len() > MAX_SNAPSHOT_SUBSCRIPTIONS {
        return Err(StoreError::Conflict(
            "replica projection exceeds subscription limit",
        ));
    }
    rows.iter().map(replica_subscription_from_row).collect()
}

async fn replica_context_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<ReplicaContext, StoreError> {
    let template_rows = sqlx::query(
        "SELECT template_id, name, content, enabled FROM subscription_templates LIMIT $1",
    )
    .bind((MAX_SNAPSHOT_TEMPLATES + 1) as i64)
    .fetch_all(&mut **tx)
    .await?;
    if template_rows.len() > MAX_SNAPSHOT_TEMPLATES {
        return Err(StoreError::Conflict(
            "replica projection exceeds template limit",
        ));
    }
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
    .fetch_optional(&mut **tx)
    .await?;
    let (default_template, stored_settings) = match defaults {
        Some(row) => (
            row.try_get::<Option<String>, _>("default_template_id")?,
            row.try_get::<Value, _>("settings")?,
        ),
        None => (None, json!({})),
    };
    let default_settings = crate::panel::subscription_page::effective_settings(&stored_settings);
    Ok(ReplicaContext {
        templates,
        default_template,
        default_settings,
    })
}

async fn replica_pages_tx(
    tx: &mut Transaction<'_, Postgres>,
    context: &ReplicaContext,
    user_ids: &BTreeSet<i64>,
) -> Result<Vec<ReplicaPage>, StoreError> {
    if user_ids.is_empty() {
        return Ok(Vec::new());
    }
    if user_ids.len() > MAX_SNAPSHOT_PAGES {
        return Err(StoreError::Conflict(
            "replica projection exceeds page limit",
        ));
    }
    let ids = user_ids.iter().copied().collect::<Vec<_>>();
    let rows = sqlx::query(
        "SELECT user_id, template_id, settings FROM subscription_user_pages
         WHERE user_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(&mut **tx)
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
            settings: serde_json::to_string(&merge_settings(&context.default_settings, &settings))
                .map_err(|_| StoreError::Corrupt("replica settings"))?,
        });
    }
    Ok(pages)
}

struct ReplicaContext {
    templates: BTreeMap<String, ReplicaTemplate>,
    default_template: Option<String>,
    default_settings: Value,
}

fn replica_subscription_from_row(
    row: &sqlx::postgres::PgRow,
) -> Result<ReplicaSubscription, StoreError> {
    let token: String = row.try_get("subscription_token")?;
    Ok(ReplicaSubscription {
        subscription_id: u64_from_i64(row.try_get("id")?)?,
        token_hash: token_hash(&token),
        user_id: u64_from_i64(row.try_get("user_id")?)?,
        name: row.try_get("name")?,
        access_group_id: row.try_get("access_group_id")?,
        access_group_name: row.try_get("access_group_name")?,
        access_group_description: row.try_get("access_group_description")?,
        created_at: u64_from_i64(row.try_get("updated_at")?)?,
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
