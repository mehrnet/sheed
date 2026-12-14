-- Rename the access-bundle catalog from "products" to "packages".
--
-- A package is a sellable bundle of inbounds and outbounds. The billing
-- ledger keeps its own per-user allowance records; those are unrelated and
-- keep their existing names.

ALTER TABLE products RENAME TO packages;
ALTER TABLE product_inbounds RENAME TO package_inbounds;
ALTER TABLE product_outbounds RENAME TO package_outbounds;
ALTER TABLE subscription_products RENAME TO subscription_packages;

ALTER TABLE package_inbounds RENAME COLUMN product_id TO package_id;
ALTER TABLE package_outbounds RENAME COLUMN product_id TO package_id;
ALTER TABLE subscription_packages RENAME COLUMN product_id TO package_id;

ALTER TABLE packages RENAME CONSTRAINT products_pkey TO packages_pkey;
ALTER TABLE package_inbounds RENAME CONSTRAINT product_inbounds_pkey TO package_inbounds_pkey;
ALTER TABLE package_inbounds RENAME CONSTRAINT product_inbounds_product_id_fkey TO package_inbounds_package_id_fkey;
ALTER TABLE package_inbounds RENAME CONSTRAINT product_inbounds_inbound_id_fkey TO package_inbounds_inbound_id_fkey;
ALTER TABLE package_outbounds RENAME CONSTRAINT product_outbounds_pkey TO package_outbounds_pkey;
ALTER TABLE package_outbounds RENAME CONSTRAINT product_outbounds_product_id_fkey TO package_outbounds_package_id_fkey;
ALTER TABLE package_outbounds RENAME CONSTRAINT product_outbounds_outbound_id_fkey TO package_outbounds_outbound_id_fkey;
ALTER TABLE subscription_packages RENAME CONSTRAINT subscription_products_pkey TO subscription_packages_pkey;
ALTER TABLE subscription_packages RENAME CONSTRAINT subscription_products_subscription_id_fkey TO subscription_packages_subscription_id_fkey;
ALTER TABLE subscription_packages RENAME CONSTRAINT subscription_products_product_id_fkey TO subscription_packages_package_id_fkey;

ALTER INDEX product_inbounds_inbound RENAME TO package_inbounds_inbound;
ALTER INDEX product_outbounds_outbound RENAME TO package_outbounds_outbound;
ALTER INDEX subscription_products_product RENAME TO subscription_packages_package;
