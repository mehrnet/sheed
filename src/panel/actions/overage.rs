//! Overusage decoration for subscription snapshots.

use crate::billing::SubscriptionSnapshot;
use serde_json::{Value, json};

use super::{ActionError, ApiState, store_error};

pub(super) async fn snapshot(
    state: &ApiState,
    subscription_id: u64,
    snapshot: SubscriptionSnapshot,
) -> Result<(Value, u64), ActionError> {
    let overage = state
        .store
        .quota_overage(subscription_id)
        .await
        .map_err(store_error)?;
    let mut value =
        serde_json::to_value(snapshot).map_err(|error| ActionError::internal(error.to_string()))?;
    let mut total = 0u64;
    if let Some(quotas) = value.get_mut("quotas").and_then(Value::as_array_mut) {
        for quota in quotas {
            let quota_id = quota.get("id").and_then(Value::as_u64).unwrap_or(u64::MAX);
            let over = overage.get(&quota_id).copied().unwrap_or(0);
            let remaining = quota
                .get("remaining_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            total = total.saturating_add(over);
            let net = i128::from(remaining) - i128::from(over);
            quota["overage_bytes"] = json!(over);
            quota["net_remaining_bytes"] =
                json!(net.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64);
        }
    }
    Ok((value, total))
}
