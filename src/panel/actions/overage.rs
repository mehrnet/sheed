//! Overusage decoration for subscription snapshots.

use crate::billing::SubscriptionSnapshot;
use serde_json::{Value, json};

use super::ActionError;

pub(super) fn snapshot_with_overage(
    overage: &std::collections::BTreeMap<u64, u64>,
    snapshot: SubscriptionSnapshot,
) -> Result<(Value, u64), ActionError> {
    let mut value =
        serde_json::to_value(snapshot).map_err(|error| ActionError::internal(error.to_string()))?;
    let mut total = 0u64;
    if let Some(quotas) = value.get_mut("quotas").and_then(Value::as_array_mut) {
        for quota in quotas {
            let quota_id = quota.get("id").and_then(Value::as_u64).unwrap_or(u64::MAX);
            let over = overage.get(&quota_id).copied().unwrap_or(0);
            total = total.saturating_add(over);
            quota["overage_bytes"] = json!(over);
            let net = quota
                .get("remaining_bytes")
                .and_then(Value::as_u64)
                .map(|remaining| {
                    (i128::from(remaining) - i128::from(over))
                        .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                        as i64
                });
            quota["net_remaining_bytes"] = json!(net);
        }
    }
    Ok((value, total))
}
