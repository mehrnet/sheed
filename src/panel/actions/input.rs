//! Typed access to normalized action bodies.
//!
//! HTTP action execution validates and applies defaults from the manifest before
//! handlers run. These methods centralize the remaining type/range extraction so
//! handlers do not each implement their own JSON parsing rules.

use serde_json::{Map, Value};

use super::ActionError;

pub(crate) trait ActionInput {
    fn get_str(&self, name: &str) -> Result<&str, ActionError>;
    fn get_optional_string(&self, name: &str) -> Result<Option<String>, ActionError>;
    fn get_u64(&self, name: &str) -> Result<u64, ActionError>;
    fn get_id(&self, name: &str) -> Result<crate::id::Id, ActionError>;
    fn get_string_ids(&self, name: &str) -> Result<Vec<String>, ActionError>;
    fn get_node_ids(&self) -> Result<Vec<crate::id::Id>, ActionError>;
}

impl ActionInput for Map<String, Value> {
    fn get_str(&self, name: &str) -> Result<&str, ActionError> {
        self.get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| ActionError::bad_request(format!("`{name}` is required")))
    }

    fn get_optional_string(&self, name: &str) -> Result<Option<String>, ActionError> {
        match self.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(value)) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    Ok(None)
                } else if trimmed.chars().count() > 200 {
                    Err(ActionError::bad_request(format!(
                        "`{name}` must be at most 200 characters"
                    )))
                } else {
                    Ok(Some(trimmed.to_owned()))
                }
            }
            Some(_) => Err(ActionError::bad_request(format!(
                "`{name}` must be a string"
            ))),
        }
    }

    fn get_u64(&self, name: &str) -> Result<u64, ActionError> {
        self.get(name).and_then(Value::as_u64).ok_or_else(|| {
            ActionError::bad_request(format!("`{name}` must be a non-negative integer"))
        })
    }

    fn get_id(&self, name: &str) -> Result<crate::id::Id, ActionError> {
        let text = self.get_str(name)?;
        crate::id::parse(text).map_err(|_| {
            ActionError::bad_request(format!(
                "`{name}` must be a 26-character machine-appointed ULID"
            ))
        })
    }

    fn get_string_ids(&self, name: &str) -> Result<Vec<String>, ActionError> {
        parse_id_strings(self, name, |value| Ok(value.to_owned()))
    }

    fn get_node_ids(&self) -> Result<Vec<crate::id::Id>, ActionError> {
        let value = self
            .get("node_ids")
            .ok_or_else(|| ActionError::bad_request("`node_ids` is required"))?;
        let array = value
            .as_array()
            .ok_or_else(|| ActionError::bad_request("`node_ids` must be an array of node ULIDs"))?;
        if array.len() > 1000 {
            return Err(ActionError::bad_request(
                "`node_ids` may contain at most 1000 nodes",
            ));
        }
        let mut ids = std::collections::BTreeSet::new();
        for value in array {
            let text = value
                .as_str()
                .ok_or_else(|| ActionError::bad_request("`node_ids` must contain strings"))?;
            let id = crate::id::parse(text).map_err(|_| {
                ActionError::bad_request(
                    "`node_ids` entries must be 26-character machine-appointed ULIDs",
                )
            })?;
            ids.insert(id);
        }
        Ok(ids.into_iter().collect())
    }
}

fn parse_id_strings<T>(
    input: &Map<String, Value>,
    name: &str,
    parse: impl Fn(&str) -> Result<T, ActionError>,
) -> Result<Vec<T>, ActionError>
where
    T: Ord,
{
    let value = input
        .get(name)
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` is required")))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` must be an array")))?;
    if array.len() > 1000 {
        return Err(ActionError::bad_request(format!(
            "`{name}` may contain at most 1000 entries"
        )));
    }
    let mut ids = std::collections::BTreeSet::new();
    for value in array {
        let text = value
            .as_str()
            .ok_or_else(|| ActionError::bad_request(format!("`{name}` must contain strings")))?
            .trim();
        if text.is_empty() || text.chars().count() > 200 {
            return Err(ActionError::bad_request(format!(
                "`{name}` entries must be 1-200 characters"
            )));
        }
        ids.insert(parse(text)?);
    }
    Ok(ids.into_iter().collect())
}
