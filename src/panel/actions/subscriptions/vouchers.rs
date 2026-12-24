use super::*;

pub(crate) fn voucher_product_json(product: crate::store::VoucherProductRecord) -> Value {
    json!({
        "provider_id": product.provider_id,
        "product_id": product.product_id,
        "access_group_id": product.access_group_id,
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
    let product = state
        .store
        .set_voucher_product(provider_id, product_id, access_group_id, now)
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
