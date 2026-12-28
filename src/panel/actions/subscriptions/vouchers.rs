use super::*;

pub(crate) fn voucher_product_json(product: crate::store::VoucherProductRecord) -> Value {
    json!({
        "provider_id": product.provider_id,
        "product_id": product.product_id,
        "access_group_id": product.access_group_id,
        "quota_bytes": product.quota_bytes,
        "validity_seconds": product.validity_seconds,
        "created_at": product.created_at,
        "updated_at": product.updated_at,
    })
}

pub(crate) async fn list_voucher_products(state: &ApiState) -> Result<Value, ActionError> {
    let products = state
        .store
        .list_voucher_products()
        .await
        .map_err(store_error)?;
    Ok(json!({
        "products": products
            .into_iter()
            .map(voucher_product_json)
            .collect::<Vec<_>>()
    }))
}

fn voucher_product_ids(input: &Map<String, Value>) -> Result<(u16, u16), ActionError> {
    let provider_id = u16::try_from(input.get_u64("provider_id")?)
        .map_err(|_| ActionError::bad_request("provider_id is out of range"))?;
    let product_id = u16::try_from(input.get_u64("product_id")?)
        .map_err(|_| ActionError::bad_request("product_id is out of range"))?;
    Ok((provider_id, product_id))
}

pub(crate) async fn set_voucher_product(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let (provider_id, product_id) = voucher_product_ids(input)?;
    let access_group_id = input.get_str("access_group_id")?;
    crate::id::validate_storage_ident(access_group_id)
        .map_err(|reason| ActionError::bad_request(format!("invalid access_group_id: {reason}")))?;
    let quota_bytes = match input.get("quota_bytes") {
        None | Some(Value::Null) => None,
        Some(_) => Some(input.get_u64("quota_bytes")?),
    };
    let validity_seconds = match input.get("validity_seconds") {
        None | Some(Value::Null) => None,
        Some(_) => {
            let seconds = input.get_u64("validity_seconds")?;
            (seconds > 0).then_some(seconds)
        }
    };
    let product = state
        .store
        .set_voucher_product(
            provider_id,
            product_id,
            access_group_id,
            quota_bytes,
            validity_seconds,
            now,
        )
        .await
        .map_err(store_error)?;
    Ok(voucher_product_json(product))
}

pub(crate) async fn delete_voucher_product(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let (provider_id, product_id) = voucher_product_ids(input)?;
    let deleted = state
        .store
        .delete_voucher_product(provider_id, product_id)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "provider_id": provider_id,
        "product_id": product_id,
        "deleted": deleted,
    }))
}

fn optional_u64(input: &Map<String, Value>, name: &str) -> Result<Option<u64>, ActionError> {
    match input.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            ActionError::bad_request(format!("`{name}` must be a non-negative integer"))
        }),
    }
}

pub(crate) fn redemption_json(redemption: crate::store::RedemptionSummary) -> Value {
    json!({
        "redemption_id": redemption.id,
        "provider_id": redemption.provider_id,
        "order_id": redemption.order_id,
        "subscription_id": redemption.subscription_id,
        "redeemed_at": redemption.redeemed_at,
    })
}

pub(crate) async fn list_redemptions(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let provider_id = optional_u64(input, "provider_id")?
        .map(|value| {
            u16::try_from(value)
                .map_err(|_| ActionError::bad_request("provider_id is out of range"))
        })
        .transpose()?;
    let subscription_id = optional_u64(input, "subscription_id")?;
    let cursor = optional_u64(input, "cursor")?;
    let limit = optional_u64(input, "limit")?.unwrap_or(50) as usize;
    if !(1..=200).contains(&limit) {
        return Err(ActionError::bad_request("limit must be between 1 and 200"));
    }
    let managed_by = (!principal.can_all("subscriptions.read")).then_some(principal.user_id);
    let (redemptions, next_cursor) = state
        .store
        .list_redemptions(provider_id, subscription_id, managed_by, cursor, limit)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "redemptions": redemptions
            .into_iter()
            .map(redemption_json)
            .collect::<Vec<_>>(),
        "next_cursor": next_cursor,
    }))
}
