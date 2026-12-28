-- Voucher tokens with contract id 2 identify only the provider/product/order.
-- The redemption target and quota plan come from this product catalog row.
-- quota_bytes NULL = no product-plan configured (legacy v1 tokens still carry
-- their own quota terms); 0 = unlimited data; >0 = bytes.
-- validity_seconds NULL/0 = never expires; >0 = seconds from redemption.

ALTER TABLE voucher_products
    ADD COLUMN quota_bytes BIGINT,
    ADD COLUMN validity_seconds BIGINT;
