//! Software update settings, cached release metadata, and update jobs.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::update::{ReleaseAsset, ReleaseInfo};

use super::*;

impl PgStore {
    pub async fn update_settings(&self) -> Result<UpdateSettings, StoreError> {
        let row = sqlx::query(
            "SELECT mirror_url, latest_version, latest_tag, release_url, published_at,
                    checked_at, release_assets, updated_at
             FROM update_settings
             WHERE singleton = TRUE",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(UpdateSettings {
                mirror_url: None,
                latest: None,
                checked_at: None,
                updated_at: 0,
            });
        };
        decode_update_settings(&row)
    }

    pub async fn set_update_mirror(
        &self,
        mirror_url: Option<&str>,
        now: u64,
    ) -> Result<UpdateSettings, StoreError> {
        sqlx::query(
            "INSERT INTO update_settings (singleton, mirror_url, updated_at)
             VALUES (TRUE, $1, $2)
             ON CONFLICT (singleton) DO UPDATE SET
                mirror_url = EXCLUDED.mirror_url,
                updated_at = EXCLUDED.updated_at",
        )
        .bind(mirror_url)
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        self.update_settings().await
    }

    pub async fn cache_latest_release(
        &self,
        release: &ReleaseInfo,
        now: u64,
    ) -> Result<UpdateSettings, StoreError> {
        let assets = serde_json::to_value(&release.assets)
            .map_err(|_| StoreError::Corrupt("release assets are not JSON"))?;
        sqlx::query(
            "INSERT INTO update_settings (
                 singleton, latest_version, latest_tag, release_url, published_at,
                 checked_at, release_assets, updated_at
             )
             VALUES (TRUE, $1, $2, $3, $4, $5, $6, $5)
             ON CONFLICT (singleton) DO UPDATE SET
                latest_version = EXCLUDED.latest_version,
                latest_tag = EXCLUDED.latest_tag,
                release_url = EXCLUDED.release_url,
                published_at = EXCLUDED.published_at,
                checked_at = EXCLUDED.checked_at,
                release_assets = EXCLUDED.release_assets,
                updated_at = EXCLUDED.updated_at",
        )
        .bind(&release.version)
        .bind(&release.tag)
        .bind(&release.html_url)
        .bind(&release.published_at)
        .bind(now_i64(now)?)
        .bind(&assets)
        .execute(&self.pool)
        .await?;
        self.update_settings().await
    }

    pub async fn create_update_job(
        &self,
        input: &NewUpdateJob,
        now: u64,
    ) -> Result<UpdateJob, StoreError> {
        let result = sqlx::query(
            "INSERT INTO update_jobs (
                 target, node_id, from_version, target_version, status, progress,
                 message, asset_name, source_url, requested_by, request_id,
                 created_at, updated_at
             )
             VALUES ($1, $2, $3, $4, 'queued', 0, $5, $6, $7, $8, $9, $10, $10)
             RETURNING id, target, node_id, from_version, target_version, status,
                       progress, message, error, asset_name, source_url, bytes_total,
                       bytes_downloaded, requested_by, request_id, created_at,
                       started_at, finished_at, updated_at",
        )
        .bind(&input.target)
        .bind(&input.node_id)
        .bind(&input.from_version)
        .bind(&input.target_version)
        .bind(Some("Queued"))
        .bind(&input.asset_name)
        .bind(&input.source_url)
        .bind(&input.requested_by)
        .bind(&input.request_id)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await;
        match result {
            Ok(row) => decode_update_job(&row),
            Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("23505") => Err(
                StoreError::Conflict("an update is already in progress for this target"),
            ),
            Err(error) => Err(error.into()),
        }
    }

    pub async fn update_update_job(
        &self,
        id: u64,
        patch: UpdateJobPatch<'_>,
        now: u64,
    ) -> Result<Option<UpdateJob>, StoreError> {
        let row = sqlx::query(
            "UPDATE update_jobs SET
                status = COALESCE($2, status),
                progress = COALESCE($3, progress),
                message = COALESCE($4, message),
                error = COALESCE($5, error),
                bytes_total = COALESCE($6, bytes_total),
                bytes_downloaded = COALESCE($7, bytes_downloaded),
                started_at = CASE WHEN $8 AND started_at IS NULL THEN $10 ELSE started_at END,
                finished_at = CASE WHEN $9 THEN $10 ELSE finished_at END,
                updated_at = $10
             WHERE id = $1
             RETURNING id, target, node_id, from_version, target_version, status,
                       progress, message, error, asset_name, source_url, bytes_total,
                       bytes_downloaded, requested_by, request_id, created_at,
                       started_at, finished_at, updated_at",
        )
        .bind(id_i64(id)?)
        .bind(patch.status)
        .bind(patch.progress.map(i32::from))
        .bind(patch.message)
        .bind(patch.error)
        .bind(
            patch
                .bytes_total
                .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
        )
        .bind(
            patch
                .bytes_downloaded
                .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
        )
        .bind(patch.started)
        .bind(patch.finished)
        .bind(now_i64(now)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_update_job).transpose()
    }

    pub async fn update_job(&self, id: u64) -> Result<Option<UpdateJob>, StoreError> {
        let row = sqlx::query(
            "SELECT id, target, node_id, from_version, target_version, status,
                    progress, message, error, asset_name, source_url, bytes_total,
                    bytes_downloaded, requested_by, request_id, created_at,
                    started_at, finished_at, updated_at
             FROM update_jobs WHERE id = $1",
        )
        .bind(id_i64(id)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_update_job).transpose()
    }

    pub async fn latest_update_job(
        &self,
        target: &str,
        node_id: Option<&str>,
    ) -> Result<Option<UpdateJob>, StoreError> {
        let row = sqlx::query(
            "SELECT id, target, node_id, from_version, target_version, status,
                    progress, message, error, asset_name, source_url, bytes_total,
                    bytes_downloaded, requested_by, request_id, created_at,
                    started_at, finished_at, updated_at
             FROM update_jobs
             WHERE target = $1 AND node_id IS NOT DISTINCT FROM $2
             ORDER BY created_at DESC, id DESC
             LIMIT 1",
        )
        .bind(target)
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_update_job).transpose()
    }

    pub async fn latest_node_update_jobs(&self) -> Result<BTreeMap<String, UpdateJob>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM (
                SELECT DISTINCT ON (node_id)
                       id, target, node_id, from_version, target_version, status,
                       progress, message, error, asset_name, source_url, bytes_total,
                       bytes_downloaded, requested_by, request_id, created_at,
                       started_at, finished_at, updated_at
                FROM update_jobs
                WHERE target = 'node' AND node_id IS NOT NULL
                ORDER BY node_id, created_at DESC, id DESC
             ) latest
             ORDER BY node_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = BTreeMap::new();
        for row in &rows {
            let job = decode_update_job(row)?;
            if let Some(node_id) = &job.node_id {
                out.insert(node_id.clone(), job);
            }
        }
        Ok(out)
    }

    /// Persist the software version a node advertised in Hello.
    pub async fn record_node_software_version(
        &self,
        node_id: Id,
        software_version: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE nodes
             SET software_version = $2, software_version_at = $3
             WHERE id = $1 AND software_version IS DISTINCT FROM $2",
        )
        .bind(node_id.to_string())
        .bind(software_version)
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Finish active node update jobs whose target version has been reached by
    /// a node reconnecting after restart.
    pub async fn complete_node_update_jobs_for_version(
        &self,
        node_id: Id,
        reported_version: Option<&str>,
        now: u64,
    ) -> Result<u64, StoreError> {
        let Some(reported_version) = reported_version else {
            return Ok(0);
        };
        let rows = sqlx::query(
            "SELECT id, target_version FROM update_jobs
             WHERE target = 'node' AND node_id = $1
               AND status NOT IN ('completed', 'failed')",
        )
        .bind(node_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        let mut completed = 0u64;
        for row in rows {
            let id: i64 = row.try_get("id")?;
            let target_version: String = row.try_get("target_version")?;
            if crate::update::compare_versions(&target_version, reported_version)
                == Ordering::Greater
            {
                continue;
            }
            let patch = UpdateJobPatch {
                status: Some("completed"),
                progress: Some(100),
                message: Some("Node reported the updated version"),
                finished: true,
                ..UpdateJobPatch::default()
            };
            if self
                .update_update_job(u64_from_i64(id)?, patch, now)
                .await?
                .is_some()
            {
                completed = completed.saturating_add(1);
            }
        }
        Ok(completed)
    }

    /// Apply a progress report from the node executing an update job.
    pub async fn apply_node_update_progress(
        &self,
        input: NodeUpdateProgressInput<'_>,
    ) -> Result<Option<UpdateJob>, StoreError> {
        let finished = matches!(input.status, "completed" | "failed");
        let row = sqlx::query(
            "UPDATE update_jobs SET
                status = $3,
                progress = $4,
                message = COALESCE($5, message),
                error = COALESCE($6, error),
                bytes_downloaded = $7,
                bytes_total = COALESCE($8, bytes_total),
                started_at = COALESCE(started_at, $9),
                finished_at = CASE WHEN $10 THEN $9 ELSE finished_at END,
                updated_at = $9
             WHERE id = $1 AND target = 'node' AND node_id = $2
               AND status NOT IN ('completed', 'failed')
             RETURNING id, target, node_id, from_version, target_version, status,
                       progress, message, error, asset_name, source_url, bytes_total,
                       bytes_downloaded, requested_by, request_id, created_at,
                       started_at, finished_at, updated_at",
        )
        .bind(id_i64(input.job_id)?)
        .bind(input.node_id.to_string())
        .bind(input.status)
        .bind(i32::from(input.progress.min(100)))
        .bind(input.message)
        .bind(input.error)
        .bind(i64::try_from(input.bytes_downloaded).unwrap_or(i64::MAX))
        .bind(
            input
                .bytes_total
                .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
        )
        .bind(now_i64(input.now)?)
        .bind(finished)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_update_job).transpose()
    }
}

fn decode_update_settings(row: &sqlx::postgres::PgRow) -> Result<UpdateSettings, StoreError> {
    let mirror_url: Option<String> = row.try_get("mirror_url")?;
    let latest_version: Option<String> = row.try_get("latest_version")?;
    let latest_tag: Option<String> = row.try_get("latest_tag")?;
    let release_url: Option<String> = row.try_get("release_url")?;
    let published_at: Option<String> = row.try_get("published_at")?;
    let checked_at: Option<i64> = row.try_get("checked_at")?;
    let assets: Option<serde_json::Value> = row.try_get("release_assets")?;
    let updated_at: i64 = row.try_get("updated_at")?;
    let latest = match (latest_version, latest_tag, release_url) {
        (Some(version), Some(tag), Some(html_url)) => Some(ReleaseInfo {
            version,
            tag,
            html_url,
            published_at,
            assets: assets
                .map(serde_json::from_value::<Vec<ReleaseAsset>>)
                .transpose()
                .map_err(|_| StoreError::Corrupt("invalid release assets cache"))?
                .unwrap_or_default(),
        }),
        _ => None,
    };
    Ok(UpdateSettings {
        mirror_url,
        latest,
        checked_at: checked_at.map(u64_from_i64).transpose()?,
        updated_at: u64_from_i64(updated_at)?,
    })
}

fn decode_update_job(row: &sqlx::postgres::PgRow) -> Result<UpdateJob, StoreError> {
    let id: i64 = row.try_get("id")?;
    let progress: i32 = row.try_get("progress")?;
    let bytes_total: Option<i64> = row.try_get("bytes_total")?;
    let bytes_downloaded: i64 = row.try_get("bytes_downloaded")?;
    let created_at: i64 = row.try_get("created_at")?;
    let started_at: Option<i64> = row.try_get("started_at")?;
    let finished_at: Option<i64> = row.try_get("finished_at")?;
    let updated_at: i64 = row.try_get("updated_at")?;
    Ok(UpdateJob {
        id: u64_from_i64(id)?,
        target: row.try_get("target")?,
        node_id: row.try_get("node_id")?,
        from_version: row.try_get("from_version")?,
        target_version: row.try_get("target_version")?,
        status: row.try_get("status")?,
        progress: u8::try_from(progress.clamp(0, 100)).unwrap_or(0),
        message: row.try_get("message")?,
        error: row.try_get("error")?,
        asset_name: row.try_get("asset_name")?,
        source_url: row.try_get("source_url")?,
        bytes_total: bytes_total.map(u64_from_i64).transpose()?,
        bytes_downloaded: u64_from_i64(bytes_downloaded)?,
        requested_by: row.try_get("requested_by")?,
        request_id: row.try_get("request_id")?,
        created_at: u64_from_i64(created_at)?,
        started_at: started_at.map(u64_from_i64).transpose()?,
        finished_at: finished_at.map(u64_from_i64).transpose()?,
        updated_at: u64_from_i64(updated_at)?,
    })
}
