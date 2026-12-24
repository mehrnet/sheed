//! Compact subscription-page projection and snapshot codec for replica nodes.
//!
//! A replica never receives the panel ledger. It receives user page settings,
//! templates, and subscription display metadata keyed by a hash of the public
//! subscription token.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const REPLICA_FEATURE: &str = "+replica2";
pub const REPLICA_LEGACY_FEATURE: &str = "+replica1";
pub const REPLICA_PROTOCOL_VERSION: u32 = 2;
pub const MAX_CHUNK_BYTES: usize = 256 * 1024;
pub const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_DELTA_SUBSCRIPTIONS: usize = 512;
pub const MAX_DELTA_PAGES: usize = 256;
pub const MAX_DELTA_TEMPLATES: usize = 64;
pub const MAX_DELTA_DELETES: usize = 1024;
pub const MAX_RECORD_BYTES: usize = 2 * 1024 * 1024;
/// Whole-projection ceilings so a full snapshot cannot materialize or decode
/// an unbounded number of records or decompressed bytes.
pub const MAX_SNAPSHOT_TEMPLATES: usize = 4_096;
pub const MAX_SNAPSHOT_PAGES: usize = 200_000;
pub const MAX_SNAPSHOT_SUBSCRIPTIONS: usize = 1_000_000;
pub const MAX_SNAPSHOT_RECORDS: usize =
    MAX_SNAPSHOT_TEMPLATES + MAX_SNAPSHOT_PAGES + MAX_SNAPSHOT_SUBSCRIPTIONS + 1;
pub const MAX_DECODED_SNAPSHOT_BYTES: u64 = MAX_SNAPSHOT_BYTES;
pub const SNAPSHOT_MAGIC: &[u8; 5] = b"SHRP2";
pub const SNAPSHOT_MAGIC_V2: &[u8; 5] = b"SHRP3";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaTemplate {
    pub template_id: String,
    pub name: String,
    pub content: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaPage {
    pub user_id: u64,
    /// Resolved template for this user, if any.
    pub template_id: Option<String>,
    /// Pre-serialized JSON settings object.
    pub settings: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaSubscription {
    pub subscription_id: u64,
    /// SHA-256 of the public token. The token itself never leaves the panel.
    pub token_hash: String,
    pub user_id: u64,
    pub name: Option<String>,
    pub access_group_id: Option<String>,
    pub access_group_name: String,
    pub access_group_description: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaProjection {
    pub generation: u64,
    pub templates: Vec<ReplicaTemplate>,
    pub pages: Vec<ReplicaPage>,
    pub subscriptions: Vec<ReplicaSubscription>,
}

/// Explicit v2 replica projection contract.
///
/// Live quota usage, entitlement-derived profiles, and voucher redemption
/// state remain panel-only. A replica may only cache public page shell
/// metadata and templates. The booleans are part of the wire contract so an
/// accidental future projection change must bump the protocol and be reviewed
/// instead of overloading existing snapshot fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaContract {
    pub protocol_version: u32,
    pub live_data: bool,
    pub voucher_state: bool,
    pub profiles: bool,
}

impl ReplicaContract {
    pub fn panel_only() -> Self {
        Self {
            protocol_version: REPLICA_PROTOCOL_VERSION,
            live_data: false,
            voucher_state: false,
            profiles: false,
        }
    }

    pub fn legacy_v1() -> Self {
        Self {
            protocol_version: 1,
            live_data: false,
            voucher_state: false,
            profiles: false,
        }
    }

    pub fn validate(&self) -> Result<(), ReplicaError> {
        if self.protocol_version != 1 && self.protocol_version != REPLICA_PROTOCOL_VERSION {
            return Err(ReplicaError::Invalid(
                "unsupported replica protocol version",
            ));
        }
        if self.live_data || self.voucher_state || self.profiles {
            return Err(ReplicaError::Invalid(
                "replica contract exposes panel-only data",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaManifest {
    pub generation: u64,
    pub total_bytes: u64,
    pub sha256: String,
    pub lease_until: u64,
    pub upstream_url: String,
    pub min_generation: u64,
    /// Byte offset where this stream starts when resuming a partial snapshot.
    pub resume_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaManifestV2 {
    pub generation: u64,
    pub total_bytes: u64,
    pub sha256: String,
    pub lease_until: u64,
    pub upstream_url: String,
    pub min_generation: u64,
    /// Byte offset where this stream starts when resuming a partial snapshot.
    pub resume_offset: u64,
    pub contract: ReplicaContract,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaChunk {
    pub generation: u64,
    pub offset: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaAck {
    pub generation: u64,
    pub next_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaHello {
    pub have_generation: u64,
    /// Generation and byte offset of an incomplete snapshot, if any.
    pub resume_generation: u64,
    pub resume_offset: u64,
}

/// Result of applying one replica snapshot chunk to the local store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicaChunkOutcome {
    Partial,
    Complete,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaDelta {
    pub from_generation: u64,
    pub generation: u64,
    pub templates: Vec<ReplicaTemplate>,
    pub pages: Vec<ReplicaPage>,
    pub subscriptions: Vec<ReplicaSubscription>,
    /// Subscription ids whose token is no longer served.
    pub deletes: Vec<u64>,
    pub lease_until: u64,
    pub upstream_url: String,
    pub min_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaDeltaV2 {
    pub from_generation: u64,
    pub generation: u64,
    pub templates: Vec<ReplicaTemplate>,
    pub pages: Vec<ReplicaPage>,
    pub subscriptions: Vec<ReplicaSubscription>,
    /// Subscription ids whose token is no longer served.
    pub deletes: Vec<u64>,
    pub lease_until: u64,
    pub upstream_url: String,
    pub min_generation: u64,
    pub contract: ReplicaContract,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaLease {
    pub generation: u64,
    pub lease_until: u64,
    pub upstream_url: String,
    pub min_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotRecord {
    Template(ReplicaTemplate),
    Page(ReplicaPage),
    Subscription(ReplicaSubscription),
    /// Version-2 snapshot header carrying the explicit projection contract.
    Contract(ReplicaContract),
}

#[derive(Debug, thiserror::Error)]
pub enum ReplicaError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("codec error: {0}")]
    Codec(#[from] postcard::Error),
    #[error("invalid snapshot: {0}")]
    Invalid(&'static str),
    #[error("snapshot record is too large")]
    RecordTooLarge,
    #[error("replica snapshot exceeds maximum size")]
    SnapshotTooLarge,
    #[error("replica apply error: {0}")]
    Apply(String),
}

pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Whether a value is a lower- or upper-case 64-character SHA-256 digest.
pub fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Validate a snapshot payload size against the protocol ceiling.
pub fn validate_snapshot_size(total_bytes: u64) -> Result<(), ReplicaError> {
    if total_bytes == 0 || total_bytes > MAX_SNAPSHOT_BYTES {
        return Err(ReplicaError::Invalid("snapshot size out of range"));
    }
    Ok(())
}

/// Encode a legacy v1 projection as a zstd-compressed stream of bounded records.
pub fn encode_snapshot(projection: &ReplicaProjection) -> Result<Vec<u8>, ReplicaError> {
    encode_snapshot_with_limits(
        projection,
        None,
        MAX_SNAPSHOT_BYTES,
        MAX_DECODED_SNAPSHOT_BYTES,
        MAX_SNAPSHOT_RECORDS,
    )
}

/// Encode a v2 projection carrying the explicit panel-only contract.
pub fn encode_snapshot_v2(
    projection: &ReplicaProjection,
    contract: ReplicaContract,
) -> Result<Vec<u8>, ReplicaError> {
    contract.validate()?;
    if contract.protocol_version != REPLICA_PROTOCOL_VERSION {
        return Err(ReplicaError::Invalid(
            "replica v2 snapshot requires a v2 contract",
        ));
    }
    encode_snapshot_with_limits(
        projection,
        Some(contract),
        MAX_SNAPSHOT_BYTES,
        MAX_DECODED_SNAPSHOT_BYTES,
        MAX_SNAPSHOT_RECORDS,
    )
}

fn validate_projection_limits(projection: &ReplicaProjection) -> Result<(), ReplicaError> {
    if projection.templates.len() > MAX_SNAPSHOT_TEMPLATES
        || projection.pages.len() > MAX_SNAPSHOT_PAGES
        || projection.subscriptions.len() > MAX_SNAPSHOT_SUBSCRIPTIONS
    {
        return Err(ReplicaError::SnapshotTooLarge);
    }
    Ok(())
}

fn encode_snapshot_with_limits(
    projection: &ReplicaProjection,
    contract: Option<ReplicaContract>,
    max_compressed_bytes: u64,
    max_decoded_bytes: u64,
    max_records: usize,
) -> Result<Vec<u8>, ReplicaError> {
    validate_projection_limits(projection)?;
    let max_compressed_bytes = usize::try_from(max_compressed_bytes).unwrap_or(usize::MAX);
    let mut writer = BoundedVecWriter::new(max_compressed_bytes);
    let encode_result = (|| -> Result<(), ReplicaError> {
        let mut encoder = zstd::Encoder::new(&mut writer, 3)?;
        let magic = if contract.is_some() {
            SNAPSHOT_MAGIC_V2
        } else {
            SNAPSHOT_MAGIC
        };
        encoder.write_all(magic)?;
        let mut decoded = magic.len() as u64;
        let mut records = 0usize;
        if let Some(contract) = contract {
            write_record_budget(
                &mut encoder,
                &SnapshotRecord::Contract(contract),
                &mut decoded,
                max_decoded_bytes,
                &mut records,
                max_records,
            )?;
        }
        for template in &projection.templates {
            write_record_budget(
                &mut encoder,
                &SnapshotRecord::Template(template.clone()),
                &mut decoded,
                max_decoded_bytes,
                &mut records,
                max_records,
            )?;
        }
        for page in &projection.pages {
            write_record_budget(
                &mut encoder,
                &SnapshotRecord::Page(page.clone()),
                &mut decoded,
                max_decoded_bytes,
                &mut records,
                max_records,
            )?;
        }
        for subscription in &projection.subscriptions {
            write_record_budget(
                &mut encoder,
                &SnapshotRecord::Subscription(subscription.clone()),
                &mut decoded,
                max_decoded_bytes,
                &mut records,
                max_records,
            )?;
        }
        encoder.finish()?;
        Ok(())
    })();
    if writer.exceeded {
        return Err(ReplicaError::SnapshotTooLarge);
    }
    encode_result?;
    let output = writer.into_inner();
    validate_snapshot_size(output.len() as u64)?;
    Ok(output)
}

struct BoundedVecWriter {
    inner: Vec<u8>,
    max_bytes: usize,
    exceeded: bool,
}

impl BoundedVecWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            inner: Vec::new(),
            max_bytes,
            exceeded: false,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.inner
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.inner.len().saturating_add(buf.len()) > self.max_bytes {
            self.exceeded = true;
            return Err(std::io::Error::other(
                "replica snapshot exceeds maximum size",
            ));
        }
        self.inner.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Decode one record at a time so replica apply memory stays O(record).
pub fn decode_snapshot<R: Read>(
    reader: R,
    apply: impl FnMut(SnapshotRecord) -> Result<(), ReplicaError>,
) -> Result<(), ReplicaError> {
    decode_snapshot_versioned(reader, |_| Ok(()), apply)
}

/// Decode v1 or v2 snapshot records, surfacing the v2 contract before records.
pub fn decode_snapshot_versioned<R: Read>(
    reader: R,
    on_contract: impl FnMut(ReplicaContract) -> Result<(), ReplicaError>,
    apply: impl FnMut(SnapshotRecord) -> Result<(), ReplicaError>,
) -> Result<(), ReplicaError> {
    decode_snapshot_versioned_with_limits(
        reader,
        MAX_DECODED_SNAPSHOT_BYTES,
        MAX_SNAPSHOT_RECORDS,
        on_contract,
        apply,
    )
}

fn decode_snapshot_versioned_with_limits<R: Read>(
    reader: R,
    max_decoded_bytes: u64,
    max_records: usize,
    mut on_contract: impl FnMut(ReplicaContract) -> Result<(), ReplicaError>,
    mut apply: impl FnMut(SnapshotRecord) -> Result<(), ReplicaError>,
) -> Result<(), ReplicaError> {
    let mut decoder = zstd::Decoder::new(reader)?;
    let mut magic = [0u8; 5];
    decoder.read_exact(&mut magic)?;
    let version = match &magic {
        m if m == SNAPSHOT_MAGIC => 1,
        m if m == SNAPSHOT_MAGIC_V2 => 2,
        _ => return Err(ReplicaError::Invalid("bad snapshot magic")),
    };
    let mut total_decoded = magic.len() as u64;
    let mut records = 0usize;
    let mut saw_contract = false;
    while let Some(length) = read_length(&mut decoder)? {
        if length > MAX_RECORD_BYTES {
            return Err(ReplicaError::RecordTooLarge);
        }
        records = records
            .checked_add(1)
            .filter(|count| *count <= max_records)
            .ok_or(ReplicaError::SnapshotTooLarge)?;
        total_decoded = total_decoded
            .checked_add(4)
            .and_then(|total| total.checked_add(length as u64))
            .filter(|total| *total <= max_decoded_bytes)
            .ok_or(ReplicaError::SnapshotTooLarge)?;
        let mut bytes = vec![0u8; length];
        decoder.read_exact(&mut bytes)?;
        let record: SnapshotRecord = postcard::from_bytes(&bytes)?;
        match record {
            SnapshotRecord::Contract(contract) => {
                if version != 2 || saw_contract {
                    return Err(ReplicaError::Invalid("unexpected replica contract record"));
                }
                contract.validate()?;
                if contract.protocol_version != REPLICA_PROTOCOL_VERSION {
                    return Err(ReplicaError::Invalid(
                        "replica v2 contract version mismatch",
                    ));
                }
                on_contract(contract)?;
                saw_contract = true;
            }
            record => {
                if version == 2 && !saw_contract {
                    return Err(ReplicaError::Invalid(
                        "replica v2 snapshot is missing its contract record",
                    ));
                }
                apply(record)?;
            }
        }
    }
    if version == 2 && !saw_contract {
        return Err(ReplicaError::Invalid(
            "replica v2 snapshot is missing its contract record",
        ));
    }
    Ok(())
}

fn write_record_budget<W: Write>(
    writer: &mut W,
    record: &SnapshotRecord,
    decoded: &mut u64,
    max_decoded_bytes: u64,
    records: &mut usize,
    max_records: usize,
) -> Result<(), ReplicaError> {
    *records = records
        .checked_add(1)
        .filter(|count| *count <= max_records)
        .ok_or(ReplicaError::SnapshotTooLarge)?;
    let bytes = postcard::to_stdvec(record)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(ReplicaError::RecordTooLarge);
    }
    *decoded = decoded
        .checked_add(4)
        .and_then(|total| total.checked_add(bytes.len() as u64))
        .filter(|total| *total <= max_decoded_bytes)
        .ok_or(ReplicaError::SnapshotTooLarge)?;
    writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
    writer.write_all(&bytes)?;
    Ok(())
}

fn read_length<R: Read>(reader: &mut R) -> Result<Option<usize>, ReplicaError> {
    let mut first = [0u8; 1];
    match reader.read(&mut first) {
        Ok(0) => return Ok(None),
        Ok(1) => {}
        Ok(_) => return Err(ReplicaError::Invalid("read returned more than one byte")),
        Err(error) => return Err(error.into()),
    }
    let mut rest = [0u8; 3];
    reader.read_exact(&mut rest)?;
    let length = u32::from_le_bytes([first[0], rest[0], rest[1], rest[2]]) as usize;
    Ok(Some(length))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_roundtrips_record_by_record() {
        let projection = ReplicaProjection {
            generation: 9,
            templates: vec![ReplicaTemplate {
                template_id: "t1".into(),
                name: "Default".into(),
                content: "<p>{{ name }}</p>".into(),
                enabled: true,
            }],
            pages: vec![ReplicaPage {
                user_id: 1,
                template_id: Some("t1".into()),
                settings: r#"{"title":"Replica"}"#.into(),
            }],
            subscriptions: vec![ReplicaSubscription {
                subscription_id: 1,
                token_hash: token_hash("secret"),
                user_id: 1,
                name: Some("main".into()),
                access_group_id: Some("eco".into()),
                access_group_name: "Eco".into(),
                access_group_description: "Desc".into(),
                created_at: 3,
            }],
        };
        let bytes = encode_snapshot(&projection).unwrap();
        let mut records = Vec::new();
        decode_snapshot(bytes.as_slice(), |record| {
            records.push(record);
            Ok(())
        })
        .unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(
            records[0],
            SnapshotRecord::Template(projection.templates[0].clone())
        );
        assert_eq!(
            records[1],
            SnapshotRecord::Page(projection.pages[0].clone())
        );
        assert_eq!(
            records[2],
            SnapshotRecord::Subscription(projection.subscriptions[0].clone())
        );
    }

    #[test]
    fn token_hashes_are_stable_and_opaque() {
        assert_eq!(token_hash("abc"), token_hash("abc"));
        assert_ne!(token_hash("abc"), token_hash("abd"));
        assert_eq!(token_hash("abc").len(), 64);
    }

    #[test]
    fn v2_snapshot_carries_explicit_panel_only_contract() {
        let projection = ReplicaProjection {
            generation: 3,
            templates: vec![ReplicaTemplate {
                template_id: "t1".into(),
                name: "Default".into(),
                content: "<p>{{ name }}</p>".into(),
                enabled: true,
            }],
            pages: Vec::new(),
            subscriptions: Vec::new(),
        };
        let contract = ReplicaContract::panel_only();
        assert!(contract.validate().is_ok());
        let bytes = encode_snapshot_v2(&projection, contract).unwrap();
        let mut seen_contract = None;
        let mut records = 0usize;
        decode_snapshot_versioned(
            bytes.as_slice(),
            |contract| {
                seen_contract = Some(contract);
                Ok(())
            },
            |record| {
                assert!(!matches!(record, SnapshotRecord::Contract(_)));
                records += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen_contract, Some(contract));
        assert_eq!(records, 1);

        let mut exposed = contract;
        exposed.live_data = true;
        assert!(encode_snapshot_v2(&projection, exposed).is_err());
        assert!(exposed.validate().is_err());
        let mut future = contract;
        future.protocol_version = REPLICA_PROTOCOL_VERSION + 1;
        assert!(future.validate().is_err());
        assert!(ReplicaContract::legacy_v1().validate().is_ok());
    }

    #[test]
    fn snapshot_size_guard_enforces_protocol_bounds() {
        assert!(validate_snapshot_size(1).is_ok());
        assert!(validate_snapshot_size(MAX_SNAPSHOT_BYTES).is_ok());
        assert!(validate_snapshot_size(0).is_err());
        assert!(validate_snapshot_size(MAX_SNAPSHOT_BYTES + 1).is_err());
    }

    #[test]
    fn snapshot_encoder_aborts_before_exceeding_the_bound() {
        let projection = ReplicaProjection {
            generation: 1,
            templates: vec![ReplicaTemplate {
                template_id: "t1".into(),
                name: "Default".into(),
                content: "<p>{{ name }}</p>".into(),
                enabled: true,
            }],
            pages: Vec::new(),
            subscriptions: vec![ReplicaSubscription {
                subscription_id: 1,
                token_hash: token_hash("token"),
                user_id: 1,
                name: Some("Name".into()),
                access_group_id: Some("ag".into()),
                access_group_name: "Plan".into(),
                access_group_description: "Desc".into(),
                created_at: 1,
            }],
        };
        assert!(
            encode_snapshot_with_limits(
                &projection,
                None,
                256 * 1024,
                MAX_DECODED_SNAPSHOT_BYTES,
                MAX_SNAPSHOT_RECORDS
            )
            .is_ok()
        );
        assert!(matches!(
            encode_snapshot_with_limits(
                &projection,
                None,
                16,
                MAX_DECODED_SNAPSHOT_BYTES,
                MAX_SNAPSHOT_RECORDS
            ),
            Err(ReplicaError::SnapshotTooLarge)
        ));
    }

    #[test]
    fn snapshot_decoder_enforces_decoded_byte_and_record_budgets() {
        let projection = ReplicaProjection {
            generation: 1,
            templates: vec![ReplicaTemplate {
                template_id: "t1".into(),
                name: "Default".into(),
                content: "<p>{{ name }}</p>".into(),
                enabled: true,
            }],
            pages: Vec::new(),
            subscriptions: Vec::new(),
        };
        let bytes = encode_snapshot(&projection).unwrap();
        let over_bytes = decode_snapshot_versioned_with_limits(
            bytes.as_slice(),
            8,
            MAX_SNAPSHOT_RECORDS,
            |_| Ok(()),
            |_| Ok(()),
        );
        assert!(matches!(over_bytes, Err(ReplicaError::SnapshotTooLarge)));
        let over_records = decode_snapshot_versioned_with_limits(
            bytes.as_slice(),
            MAX_DECODED_SNAPSHOT_BYTES,
            0,
            |_| Ok(()),
            |_| Ok(()),
        );
        assert!(matches!(over_records, Err(ReplicaError::SnapshotTooLarge)));
        assert!(
            decode_snapshot_versioned_with_limits(
                bytes.as_slice(),
                MAX_DECODED_SNAPSHOT_BYTES,
                1,
                |_| Ok(()),
                |_| Ok(()),
            )
            .is_ok()
        );
    }

    #[test]
    fn snapshot_encoder_enforces_projection_and_decoded_budgets() {
        let projection = ReplicaProjection {
            generation: 1,
            templates: vec![ReplicaTemplate {
                template_id: "t1".into(),
                name: "Default".into(),
                content: "<p>{{ name }}</p>".into(),
                enabled: true,
            }],
            pages: Vec::new(),
            subscriptions: Vec::new(),
        };
        assert!(matches!(
            encode_snapshot_with_limits(
                &projection,
                None,
                MAX_SNAPSHOT_BYTES,
                8,
                MAX_SNAPSHOT_RECORDS
            ),
            Err(ReplicaError::SnapshotTooLarge)
        ));
        assert!(matches!(
            encode_snapshot_with_limits(
                &projection,
                None,
                MAX_SNAPSHOT_BYTES,
                MAX_DECODED_SNAPSHOT_BYTES,
                0
            ),
            Err(ReplicaError::SnapshotTooLarge)
        ));
        let mut too_many = projection.clone();
        too_many.templates = (0..=MAX_SNAPSHOT_TEMPLATES)
            .map(|index| ReplicaTemplate {
                template_id: index.to_string(),
                name: String::new(),
                content: String::new(),
                enabled: true,
            })
            .collect();
        assert!(matches!(
            encode_snapshot(&too_many),
            Err(ReplicaError::SnapshotTooLarge)
        ));
    }

    #[test]
    fn rejects_bad_magic() {
        let bytes = zstd::encode_all(b"XXXXX".as_slice(), 1).unwrap();
        assert!(decode_snapshot(bytes.as_slice(), |_| Ok(())).is_err());
    }
}
