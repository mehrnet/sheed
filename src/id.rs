//! Machine-appointed, opaque identifiers.
//!
//! sheed never asks a human to choose a numeric node/panel/resource id. New
//! entities get a ULID: 128 bits, lexicographically sortable by creation time,
//! and rendered as 26 Crockford Base32 characters.
//!
//! IDs are opaque. Do not parse meaning out of them. The type is conveyed by
//! the field or the API route, not by the id value.

use serde::{Deserialize, Serialize};

/// A machine-appointed identifier.
pub type Id = ulid::Ulid;

/// Validate an identifier used in filesystem paths and query keys.
pub fn validate_storage_ident(value: &str) -> Result<(), &'static str> {
    if value.is_empty() || value.len() > 128 {
        return Err("identifier must be between 1 and 128 characters");
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
    {
        return Err("identifier may contain only ASCII letters, digits, '-' or '_'");
    }
    Ok(())
}

/// Generate a new identifier.
pub fn new() -> Id {
    ulid::Ulid::new()
}

/// Parse an identifier supplied by a client.
pub fn parse(value: &str) -> Result<Id, IdError> {
    ulid::Ulid::from_string(value.trim()).map_err(|_| IdError::Invalid(value.to_owned()))
}

#[derive(Debug, thiserror::Error)]
pub enum IdError {
    #[error("invalid sheed id: {0}")]
    Invalid(String),
}

/// Optional explicit wrapper for config files. It serializes as the same
/// 26-character string as [`Id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MachineId(pub Id);

impl MachineId {
    pub fn new() -> Self {
        Self(new())
    }
}

impl Default for MachineId {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Display for MachineId {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl core::str::FromStr for MachineId {
    type Err = IdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse(value).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_opaque_sortable_strings() {
        let first = Id::from_parts(1, 0);
        let second = Id::from_parts(2, 0);
        assert_eq!(first.to_string().len(), 26);
        assert!(first < second);
        assert_eq!(parse(&first.to_string()).unwrap(), first);
        assert!(parse("5").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn machine_id_is_a_string_in_json() {
        let id = MachineId::new();
        let value = serde_json::to_string(&id).unwrap();
        assert_eq!(value, format!("\"{id}\""));
        let parsed: MachineId = serde_json::from_str(&value).unwrap();
        assert_eq!(parsed, id);
    }
}
