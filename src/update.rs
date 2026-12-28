//! Shared software-update helpers for the panel and node binaries.
//!
//! Official releases live in `mehrnet/sheed` GitHub releases. Asset names are
//! deterministic (`sheed-panel-linux-amd64`, `SHA256SUMS-linux-amd64`, ...), and
//! every downloaded binary is verified against its release checksum before it
//! is installed. An optional mirror URL rewrites the asset download base while
//! leaving the GitHub release metadata endpoint as the source of truth.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

pub const VERSION: &str = env!("SHEED_VERSION");
pub const PANEL_COMPONENT: &str = "sheed-panel";
pub const NODE_COMPONENT: &str = "sheed-node";
pub const RELEASES_API_BASE: &str = "https://api.github.com/repos/mehrnet/sheed/releases";
pub const DEFAULT_DOWNLOAD_BASE: &str = "https://github.com/mehrnet/sheed/releases/download";
pub const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_CHECKSUM_BYTES: usize = 64 * 1024;
pub const MAX_MIRROR_BYTES: usize = 512;
const MAX_RELEASE_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub download_url: String,
    pub size: u64,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub tag: String,
    pub version: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformAsset {
    pub binary: String,
    pub checksums: String,
    pub arch: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub target_version: String,
    pub binary: String,
    pub sha256: String,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub failed: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub job_id: Option<u64>,
    #[serde(default)]
    pub failure_notified: bool,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

pub fn build_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(format!("sheed/{VERSION}"))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .redirect(reqwest::redirect::Policy::limited(10))
        .build()
        .context("building HTTP client")
}

pub fn normalize_version(value: &str) -> String {
    let value = value.trim();
    value
        .strip_prefix('v')
        .or_else(|| value.strip_prefix('V'))
        .unwrap_or(value)
        .to_owned()
}

pub fn compare_versions(left: &str, right: &str) -> Ordering {
    let left = normalize_version(left);
    let right = normalize_version(right);
    let (left_core, left_pre) = split_prerelease(&left);
    let (right_core, right_pre) = split_prerelease(&right);
    let numeric = compare_numeric_cores(left_core, right_core);
    if numeric != Ordering::Equal {
        return numeric;
    }
    match (left_pre, right_pre) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(left), Some(right)) => compare_prerelease(left, right),
    }
}

fn split_prerelease(value: &str) -> (&str, Option<&str>) {
    let value = value.split('+').next().unwrap_or(value);
    match value.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (value, None),
    }
}

fn compare_numeric_cores(left: &str, right: &str) -> Ordering {
    let mut left_parts = left.split('.');
    let mut right_parts = right.split('.');
    for _ in 0..8 {
        let left = left_parts.next();
        let right = right_parts.next();
        if left.is_none() && right.is_none() {
            return Ordering::Equal;
        }
        let left = parse_numeric_part(left.unwrap_or("0"));
        let right = parse_numeric_part(right.unwrap_or("0"));
        match left.cmp(&right) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

fn parse_numeric_part(value: &str) -> u64 {
    let digits: String = value.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap_or(0)
}

fn compare_prerelease(left: &str, right: &str) -> Ordering {
    let mut left_parts = left.split('.');
    let mut right_parts = right.split('.');
    loop {
        match (left_parts.next(), right_parts.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(left), Some(right)) => {
                let ordering = if left.chars().all(|ch| ch.is_ascii_digit())
                    && right.chars().all(|ch| ch.is_ascii_digit())
                {
                    parse_numeric_part(left).cmp(&parse_numeric_part(right))
                } else {
                    left.cmp(right)
                };
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
        }
    }
}

pub fn update_available(current: &str, latest: &str) -> bool {
    compare_versions(current, latest) == Ordering::Less
}

pub fn parse_software_version(software_version: &str, component: &str) -> Option<String> {
    let rest = software_version
        .strip_prefix(component)?
        .strip_prefix('/')?;
    let version = rest.split('+').next()?.trim();
    if version.is_empty() || version.len() > 64 {
        return None;
    }
    Some(normalize_version(version))
}

pub fn platform_asset(component: &str, os: &str, arch: &str) -> Option<PlatformAsset> {
    if !os.eq_ignore_ascii_case("linux") {
        return None;
    }
    let arch = match arch.to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => "amd64",
        "aarch64" | "arm64" => "arm64",
        _ => return None,
    };
    Some(PlatformAsset {
        binary: format!("{component}-linux-{arch}"),
        checksums: format!("SHA256SUMS-linux-{arch}"),
        arch,
    })
}

pub fn current_platform_asset(component: &str) -> Option<PlatformAsset> {
    platform_asset(component, std::env::consts::OS, std::env::consts::ARCH)
}

pub fn asset<'a>(release: &'a ReleaseInfo, name: &str) -> Option<&'a ReleaseAsset> {
    release.assets.iter().find(|asset| asset.name == name)
}

pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit())
}

pub fn validate_mirror_url(value: Option<&str>) -> std::result::Result<Option<String>, String> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if value.len() > MAX_MIRROR_BYTES {
        return Err(format!(
            "mirror URL must be at most {MAX_MIRROR_BYTES} characters"
        ));
    }
    if value
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("mirror URL must not contain whitespace or control characters".into());
    }
    for (start, _) in value.match_indices('{') {
        let rest = &value[start..];
        let end = rest
            .find('}')
            .ok_or_else(|| "mirror URL has an unclosed placeholder".to_owned())?;
        let name = &rest[1..end];
        if !matches!(name, "tag" | "version" | "asset") {
            return Err(format!(
                "mirror URL placeholder {{{name}}} is not supported; use {{tag}}, {{version}}, or {{asset}}"
            ));
        }
    }
    let replaced = value
        .replace("{tag}", "v0")
        .replace("{version}", "0")
        .replace("{asset}", "asset");
    crate::url_util::validate_public_url(&replaced)
        .map_err(|reason| format!("invalid mirror URL: {reason}"))?;
    Ok(Some(value.to_owned()))
}

pub fn resolve_asset_url(mirror: Option<&str>, tag: &str, asset_name: &str) -> String {
    let Some(mirror) = mirror.map(str::trim).filter(|value| !value.is_empty()) else {
        return format!(
            "{DEFAULT_DOWNLOAD_BASE}/{}/{}",
            tag.trim_matches('/'),
            asset_name
        );
    };
    if mirror.contains("{tag}") || mirror.contains("{version}") || mirror.contains("{asset}") {
        return mirror
            .replace("{tag}", tag)
            .replace("{version}", &normalize_version(tag))
            .replace("{asset}", asset_name);
    }
    format!(
        "{}/{}/{}",
        mirror.trim_end_matches('/'),
        tag.trim_matches('/'),
        asset_name
    )
}

fn validate_download_url(url: &str) -> Result<()> {
    if url.is_empty() || url.len() > 2048 {
        bail!("download URL has an invalid length");
    }
    if url.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        bail!("download URL contains whitespace or control characters");
    }
    let parsed = reqwest::Url::parse(url).context("invalid download URL")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("download URL must use http or https");
    }
    if parsed.host_str().is_none() {
        bail!("download URL is missing a host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("download URL must not contain userinfo");
    }
    Ok(())
}

pub fn parse_checksum_file(text: &str, asset_name: &str) -> Option<String> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next() else {
            continue;
        };
        let name = name.trim_start_matches('*');
        let name = name.rsplit('/').next().unwrap_or(name);
        if name == asset_name && valid_sha256(hash) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub async fn fetch_release(client: &reqwest::Client, tag: Option<&str>) -> Result<ReleaseInfo> {
    let url = match tag {
        None => format!("{RELEASES_API_BASE}/latest"),
        Some(tag) => {
            let raw = tag.trim();
            if raw.is_empty() || raw.len() > 64 {
                bail!("release version is empty or too long");
            }
            if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
                bail!("release version contains invalid characters");
            }
            let tag = if raw.starts_with('v') || raw.starts_with('V') {
                raw.to_owned()
            } else {
                format!("v{raw}")
            };
            format!(
                "{RELEASES_API_BASE}/tags/{}",
                crate::url_util::percent_encode(&tag)
            )
        }
    };
    let response = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("GitHub releases API returned {status}");
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RELEASE_RESPONSE_BYTES)
    {
        bail!("GitHub release response is too large");
    }
    let parsed: GithubRelease = response
        .json()
        .await
        .context("decoding GitHub release response")?;
    normalize_release(parsed)
}

fn normalize_release(release: GithubRelease) -> Result<ReleaseInfo> {
    let tag = release.tag_name.trim().to_owned();
    if tag.is_empty()
        || tag.len() > 64
        || tag.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        bail!("release has an invalid tag");
    }
    let version = normalize_version(&tag);
    if version.is_empty() {
        bail!("release tag has no version");
    }
    let html_url = release
        .html_url
        .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
        .unwrap_or_else(|| format!("https://github.com/mehrnet/sheed/releases/tag/{tag}"));
    let mut assets = Vec::new();
    for asset in release.assets {
        let name = asset.name.trim();
        if name.is_empty() || name.len() > 160 || name.contains('/') {
            continue;
        }
        if !valid_download_url(&asset.browser_download_url) {
            continue;
        }
        let sha256 = asset.digest.as_deref().and_then(parse_digest);
        assets.push(ReleaseAsset {
            name: name.to_owned(),
            download_url: asset.browser_download_url,
            size: asset.size,
            sha256,
        });
    }
    assets.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(ReleaseInfo {
        tag,
        version,
        html_url,
        published_at: release.published_at,
        assets,
    })
}

fn valid_download_url(value: &str) -> bool {
    value.len() <= 2048 && validate_download_url(value).is_ok()
}

fn parse_digest(value: &str) -> Option<String> {
    let digest = value.trim().strip_prefix("sha256:")?.trim();
    let digest = digest.to_ascii_lowercase();
    valid_sha256(&digest).then_some(digest)
}

pub async fn fetch_checksum(
    client: &reqwest::Client,
    mirror: Option<&str>,
    tag: &str,
    checksums_asset: &str,
    binary_asset: &str,
) -> Result<String> {
    let url = resolve_asset_url(mirror, tag, checksums_asset);
    validate_download_url(&url)?;
    let response = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("checksum download returned {status}");
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_CHECKSUM_BYTES as u64)
    {
        bail!("checksum file is too large");
    }
    let bytes = response
        .bytes()
        .await
        .context("reading checksum response body")?;
    if bytes.len() > MAX_CHECKSUM_BYTES {
        bail!("checksum file is too large");
    }
    let text = std::str::from_utf8(&bytes).context("checksum file is not UTF-8")?;
    parse_checksum_file(text, binary_asset)
        .ok_or_else(|| anyhow!("checksum file does not contain {binary_asset}"))
}

pub async fn expected_sha256(
    client: &reqwest::Client,
    mirror: Option<&str>,
    release: &ReleaseInfo,
    platform: &PlatformAsset,
) -> Result<String> {
    let asset = asset(release, &platform.binary)
        .ok_or_else(|| anyhow!("release {} has no {} asset", release.tag, platform.binary))?;
    if let Some(digest) = &asset.sha256
        && valid_sha256(digest)
    {
        return Ok(digest.to_ascii_lowercase());
    }
    fetch_checksum(
        client,
        mirror,
        &release.tag,
        &platform.checksums,
        &platform.binary,
    )
    .await
}

pub async fn download_verified<F>(
    client: &reqwest::Client,
    url: &str,
    expected_sha256: &str,
    dest: &Path,
    max_bytes: u64,
    mut on_progress: F,
) -> Result<u64>
where
    F: FnMut(u64, u64),
{
    validate_download_url(url)?;
    if !valid_sha256(expected_sha256) {
        bail!("expected checksum is not a SHA-256 digest");
    }
    let expected_sha256 = expected_sha256.to_ascii_lowercase();
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let file_name = dest
        .file_name()
        .ok_or_else(|| anyhow!("download destination has no file name"))?;
    let partial = dest.with_file_name(format!(
        ".{}.part-{}",
        file_name.to_string_lossy(),
        std::process::id()
    ));
    let result = download_to_partial(
        client,
        url,
        &expected_sha256,
        dest,
        &partial,
        max_bytes,
        &mut on_progress,
    )
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&partial).await;
    }
    result
}

async fn download_to_partial<F>(
    client: &reqwest::Client,
    url: &str,
    expected_sha256: &str,
    dest: &Path,
    partial: &Path,
    max_bytes: u64,
    on_progress: &mut F,
) -> Result<u64>
where
    F: FnMut(u64, u64),
{
    let mut response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("download returned {status}");
    }
    let total = response.content_length().unwrap_or(0);
    if total > max_bytes {
        bail!("download exceeds the {max_bytes} byte limit");
    }
    let mut file = tokio::io::BufWriter::new(
        tokio::fs::File::create(partial)
            .await
            .with_context(|| format!("creating {}", partial.display()))?,
    );
    let mut hasher = Sha256::new();
    let mut downloaded = 0u64;
    on_progress(0, total);
    while let Some(chunk) = response.chunk().await.context("reading download stream")? {
        downloaded = downloaded
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| anyhow!("download size overflow"))?;
        if downloaded > max_bytes {
            bail!("download exceeds the {max_bytes} byte limit");
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .context("writing downloaded binary")?;
        on_progress(downloaded, total);
    }
    file.flush().await.context("flushing downloaded binary")?;
    let file = file.into_inner();
    file.sync_all().await.context("syncing downloaded binary")?;
    drop(file);
    let digest = hex::encode(hasher.finalize());
    if digest != expected_sha256 {
        bail!("checksum mismatch: expected {expected_sha256}, got {digest}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(partial, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("marking {} executable", partial.display()))?;
    }
    std::fs::rename(partial, dest).with_context(|| format!("installing {}", dest.display()))?;
    if let Some(parent) = dest.parent()
        && let Ok(directory) = std::fs::File::open(parent)
    {
        let _ = directory.sync_all();
    }
    Ok(downloaded)
}

pub async fn sha256_file(path: &Path) -> Result<String> {
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .await
            .with_context(|| format!("reading {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub async fn verify_binary_version(path: &Path, expected_version: &str) -> Result<()> {
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(path)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| anyhow!("{} --version timed out", path.display()))?
    .with_context(|| format!("running {} --version", path.display()))?;
    if !output.status.success() {
        bail!("{} --version failed", path.display());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let text = format!("{stdout}{stderr}");
    let expected = normalize_version(expected_version);
    if !text.contains(&expected) {
        bail!(
            "{} reported unexpected version output: {}",
            path.display(),
            text.trim()
        );
    }
    Ok(())
}

pub fn pending_update_path(updates_dir: &Path) -> PathBuf {
    updates_dir.join("pending.json")
}

pub fn staged_binary_path(updates_dir: &Path, component: &str, version: &str) -> PathBuf {
    updates_dir.join(format!("{component}-{}", normalize_version(version)))
}

pub fn read_pending_update(updates_dir: &Path) -> Result<Option<PendingUpdate>> {
    let path = pending_update_path(updates_dir);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .with_context(|| format!("parsing {}", path.display()))
}

pub fn write_pending_update(updates_dir: &Path, pending: &PendingUpdate) -> Result<()> {
    crate::config_fs::ensure_dirs(&[updates_dir.to_path_buf()])?;
    let bytes = serde_json::to_vec_pretty(pending)?;
    let path = pending_update_path(updates_dir);
    crate::config_fs::write_private(&path, &bytes)?;
    Ok(())
}

pub fn remove_pending_update(updates_dir: &Path) {
    let _ = std::fs::remove_file(pending_update_path(updates_dir));
}

#[cfg(unix)]
pub fn exec_binary(path: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let error = std::process::Command::new(path).args(args).exec();
    Err(error).with_context(|| format!("executing {}", path.display()))
}

#[cfg(not(unix))]
pub fn exec_binary(_path: &Path) -> Result<()> {
    bail!("in-place self-update is only supported on Unix")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically_and_respect_prereleases() {
        assert!(update_available("0.1.4", "0.1.5"));
        assert!(update_available("v0.1.9", "0.1.10"));
        assert!(!update_available("0.2.0", "0.1.9"));
        assert!(!update_available("0.1.5", "0.1.5"));
        assert!(update_available("0.1.5-rc.1", "0.1.5"));
        assert!(!update_available("0.1.5", "0.1.5-rc.1"));
    }

    #[test]
    fn mirrors_support_base_paths_and_templates() {
        let mirror = validate_mirror_url(Some("https://mirror.example/sheed/releases/download"))
            .unwrap()
            .unwrap();
        assert_eq!(
            resolve_asset_url(Some(&mirror), "v0.1.5", "sheed-node-linux-amd64"),
            "https://mirror.example/sheed/releases/download/v0.1.5/sheed-node-linux-amd64"
        );
        let mirror = validate_mirror_url(Some("https://mirror.example/{version}/{asset}")).unwrap();
        assert_eq!(
            resolve_asset_url(mirror.as_deref(), "v0.1.5", "sha"),
            "https://mirror.example/0.1.5/sha"
        );
        assert!(validate_mirror_url(Some("ftp://mirror.example")).is_err());
        assert!(validate_mirror_url(Some("https://mirror.example/{unknown}")).is_err());
    }

    #[test]
    fn checksums_and_asset_versions_parse() {
        let hash = "a".repeat(64);
        let text = format!(
            "{hash}  *sheed-panel-linux-amd64\n{}  other\n",
            "b".repeat(64)
        );
        assert_eq!(
            parse_checksum_file(&text, "sheed-panel-linux-amd64").as_deref(),
            Some(hash.as_str())
        );
        assert!(parse_checksum_file(&text, "missing").is_none());
        let platform = platform_asset("sheed-node", "linux", "x86_64").unwrap();
        assert_eq!(platform.binary, "sheed-node-linux-amd64");
        assert_eq!(platform.checksums, "SHA256SUMS-linux-amd64");
        assert_eq!(
            parse_software_version("sheed-node/0.1.5+update1", "sheed-node").as_deref(),
            Some("0.1.5")
        );
    }
}
