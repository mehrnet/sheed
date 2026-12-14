//! Shared action-manifest contract.
//!
//! The master's HTTP API is the single source of truth for capabilities,
//! fields, labels, permissions, and confirmation dialogs. `sheed-panel` and the
//! web shell only render and execute actions from this manifest, so they
//! cannot drift apart.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const MANIFEST_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u16,
    pub generated_at: u64,
    pub principal: Principal,
    pub navigation: Vec<NavItem>,
    pub actions: Vec<ActionSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub user_id: u64,
    pub username: String,
    pub role: String,
    pub permissions: Vec<String>,
    #[serde(default)]
    pub own_permissions: Vec<String>,
}

impl Principal {
    pub fn can_all(&self, permission: &str) -> bool {
        self.permissions
            .iter()
            .any(|candidate| candidate == "*" || candidate == permission)
    }

    pub fn can_own(&self, permission: &str) -> bool {
        self.own_permissions
            .iter()
            .any(|candidate| candidate == permission)
    }

    pub fn can(&self, permission: &str) -> bool {
        self.can_all(permission) || self.can_own(permission)
    }

    pub fn is_owner(&self) -> bool {
        self.role == "owner" && self.permissions.iter().any(|permission| permission == "*")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NavItem {
    pub id: String,
    pub label: String,
    pub icon: String,
    pub order: u32,
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionSpec {
    pub id: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub method: String,
    pub path: String,
    pub permissions: Vec<String>,
    pub fields: Vec<Field>,
    pub confirm: Option<Confirm>,
    pub danger: DangerLevel,
    pub result: String,
    /// Read-only actions are safe to retry. Mutations should carry an
    /// idempotency key once the API supports replay caches.
    pub safe: bool,
    /// The web shell may request a non-mutating preview for this action.
    pub previewable: bool,
    /// Journal a read even though the action is safe.
    pub audit_read: bool,
}

impl ActionSpec {
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
        category: impl Into<String>,
        permissions: Vec<String>,
        fields: Vec<Field>,
    ) -> Self {
        let id = id.into();
        Self {
            path: format!("/api/v1/actions/{id}"),
            id,
            title: title.into(),
            description: description.into(),
            category: category.into(),
            method: "POST".into(),
            permissions,
            fields,
            confirm: None,
            danger: DangerLevel::Normal,
            result: "JSON object".into(),
            safe: false,
            previewable: false,
            audit_read: false,
        }
    }

    pub fn safe(mut self) -> Self {
        self.safe = true;
        self
    }

    pub fn previewable(mut self) -> Self {
        self.previewable = true;
        self
    }

    pub fn audit_read(mut self) -> Self {
        self.audit_read = true;
        self
    }

    pub fn confirm(mut self, confirm: Confirm) -> Self {
        self.confirm = Some(confirm);
        self
    }

    pub fn danger(mut self, danger: DangerLevel) -> Self {
        self.danger = danger;
        self
    }

    pub fn result(mut self, description: impl Into<String>) -> Self {
        self.result = description.into();
        self
    }

    pub fn can(&self, principal: &Principal) -> bool {
        self.permissions
            .iter()
            .all(|permission| principal.can(permission))
    }

    /// Validate and normalize a flat JSON request body against the manifest.
    pub fn validate_input(&self, input: &Value) -> Result<Map<String, Value>, String> {
        let object = input
            .as_object()
            .ok_or_else(|| "request body must be a JSON object".to_owned())?;
        let known: BTreeSet<&str> = self
            .fields
            .iter()
            .map(|field| field.name.as_str())
            .collect();
        for key in object.keys() {
            if !known.contains(key.as_str()) {
                return Err(format!("unknown field `{key}`"));
            }
        }

        let mut normalized = Map::new();
        for field in &self.fields {
            let value = object
                .get(&field.name)
                .filter(|value| !value.is_null())
                .cloned()
                .or_else(|| field.default.clone());
            match value {
                Some(value) => {
                    field.validate(&value)?;
                    normalized.insert(field.name.clone(), value);
                }
                None if field.required => {
                    return Err(format!("`{}` is required", field.label));
                }
                None => {}
            }
        }
        Ok(normalized)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub label: String,
    pub description: String,
    #[serde(rename = "type")]
    pub kind: FieldKind,
    pub required: bool,
    pub default: Option<Value>,
    pub choices: Vec<Choice>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub placeholder: Option<String>,
    pub advanced: bool,
}

impl Field {
    pub fn new(name: impl Into<String>, label: impl Into<String>, kind: FieldKind) -> Self {
        Self {
            name: name.into(),
            label: label.into(),
            description: String::new(),
            kind,
            required: false,
            default: None,
            choices: Vec::new(),
            min: None,
            max: None,
            placeholder: None,
            advanced: false,
        }
    }

    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    pub fn default_value(mut self, value: impl Into<Value>) -> Self {
        self.default = Some(value.into());
        self
    }

    pub fn choices(
        mut self,
        choices: impl IntoIterator<Item = (&'static str, &'static str)>,
    ) -> Self {
        self.choices = choices
            .into_iter()
            .map(|(value, label)| Choice {
                value: value.into(),
                label: label.into(),
            })
            .collect();
        self
    }

    pub fn min(mut self, min: i64) -> Self {
        self.min = Some(min);
        self
    }

    pub fn max(mut self, max: i64) -> Self {
        self.max = Some(max);
        self
    }

    pub fn placeholder(mut self, placeholder: impl Into<String>) -> Self {
        self.placeholder = Some(placeholder.into());
        self
    }

    pub fn advanced(mut self) -> Self {
        self.advanced = true;
        self
    }

    pub fn validate(&self, value: &Value) -> Result<(), String> {
        match self.kind {
            FieldKind::String | FieldKind::Text | FieldKind::Secret => {
                if !value.is_string() {
                    return Err(format!("`{}` must be a string", self.label));
                }
            }
            FieldKind::Integer => {
                let number = value
                    .as_i64()
                    .ok_or_else(|| format!("`{}` must be an integer", self.label))?;
                if let Some(min) = self.min
                    && number < min
                {
                    return Err(format!("`{}` must be at least {min}", self.label));
                }
                if let Some(max) = self.max
                    && number > max
                {
                    return Err(format!("`{}` must be at most {max}", self.label));
                }
            }
            FieldKind::Boolean => {
                if !value.is_boolean() {
                    return Err(format!("`{}` must be true or false", self.label));
                }
            }
            FieldKind::Select => {
                let selected = value
                    .as_str()
                    .ok_or_else(|| format!("`{}` must be a string", self.label))?;
                if !self.choices.iter().any(|choice| choice.value == selected) {
                    return Err(format!("`{}` has an invalid choice", self.label));
                }
            }
            FieldKind::MultiSelect => {
                let selected = value
                    .as_array()
                    .ok_or_else(|| format!("`{}` must be an array", self.label))?;
                for item in selected {
                    let item = item
                        .as_str()
                        .ok_or_else(|| format!("`{}` must contain strings", self.label))?;
                    if !self.choices.iter().any(|choice| choice.value == item) {
                        return Err(format!("`{}` has an invalid choice", self.label));
                    }
                }
            }
            FieldKind::Json => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    String,
    Text,
    Secret,
    Integer,
    Boolean,
    Select,
    MultiSelect,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choice {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirm {
    pub title: String,
    pub body: String,
    pub confirm_label: String,
    pub danger: DangerLevel,
}

impl Confirm {
    pub fn new(title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
            confirm_label: "Confirm".into(),
            danger: DangerLevel::Warning,
        }
    }

    pub fn confirm_label(mut self, label: impl Into<String>) -> Self {
        self.confirm_label = label.into();
        self
    }

    pub fn danger(mut self, danger: DangerLevel) -> Self {
        self.danger = danger;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DangerLevel {
    Normal,
    Warning,
    Danger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub error: ApiError,
}

impl ApiErrorBody {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error: ApiError {
                code: code.into(),
                message: message.into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action() -> ActionSpec {
        ActionSpec::new(
            "subscription.adjust",
            "Adjust allowance",
            "Adds an allowance to a subscription.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("subscription_id", "Subscription", FieldKind::Integer).required(),
                Field::new("amount", "Amount", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("note", "Note", FieldKind::String),
                Field::new("mode", "Mode", FieldKind::Select)
                    .choices([("manual", "Manual"), ("adjustment", "Adjustment")])
                    .default_value("manual"),
                Field::new("tags", "Tags", FieldKind::MultiSelect)
                    .choices([("alpha", "Alpha"), ("beta", "Beta")]),
            ],
        )
    }

    #[test]
    fn validates_and_applies_defaults() {
        let input =
            serde_json::json!({"subscription_id": 7, "amount": 500, "tags": ["alpha", "beta"]});
        let normalized = action().validate_input(&input).unwrap();
        assert_eq!(normalized["subscription_id"], 7);
        assert_eq!(normalized["mode"], "manual");
        assert_eq!(normalized["tags"], serde_json::json!(["alpha", "beta"]));
        assert!(!normalized.contains_key("note"));
    }

    #[test]
    fn rejects_missing_unknown_and_invalid_fields() {
        let action = action();
        assert!(
            action
                .validate_input(&serde_json::json!({"amount": 1}))
                .is_err()
        );
        assert!(
            action
                .validate_input(&serde_json::json!({
                    "subscription_id": 1,
                    "amount": 1,
                    "bogus": true
                }))
                .is_err()
        );
        assert!(
            action
                .validate_input(&serde_json::json!({"subscription_id": 1, "amount": 0}))
                .is_err()
        );
        assert!(
            action
                .validate_input(&serde_json::json!({
                    "subscription_id": 1,
                    "amount": 1,
                    "mode": "automatic"
                }))
                .is_err()
        );
        assert!(
            action
                .validate_input(&serde_json::json!({
                    "subscription_id": 1,
                    "amount": 1,
                    "tags": "alpha"
                }))
                .is_err()
        );
        assert!(
            action
                .validate_input(&serde_json::json!({
                    "subscription_id": 1,
                    "amount": 1,
                    "tags": ["alpha", "gamma"]
                }))
                .is_err()
        );
        assert!(
            action
                .validate_input(&serde_json::json!({
                    "subscription_id": 1,
                    "amount": 1,
                    "tags": ["alpha", 7]
                }))
                .is_err()
        );
        assert!(
            action
                .validate_input(&serde_json::json!({
                    "subscription_id": "one",
                    "amount": 1
                }))
                .is_err()
        );
    }

    #[test]
    fn principal_permissions_and_action_filtering() {
        let owner = Principal {
            user_id: 1,
            username: "root".into(),
            role: "owner".into(),
            permissions: vec!["*".into()],
            own_permissions: Vec::new(),
        };
        let admin = Principal {
            user_id: 2,
            username: "ops".into(),
            role: "admin".into(),
            permissions: vec!["subscriptions.read".into()],
            own_permissions: Vec::new(),
        };
        let action = action();
        assert!(action.can(&owner));
        assert!(!action.can(&admin));
        assert!(owner.is_owner());
        assert!(admin.can("subscriptions.read"));
        assert!(!admin.can("subscriptions.write"));
    }

    #[test]
    fn null_is_treated_as_absent() {
        let input = serde_json::json!({
            "subscription_id": 7,
            "amount": 500,
            "note": null
        });
        let normalized = action().validate_input(&input).unwrap();
        assert!(!normalized.contains_key("note"));
    }
}
