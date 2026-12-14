-- Ingress/egress routing model.
--
-- Outbounds are egress definitions independent of inbounds. Products bundle
-- allowed inbounds and outbounds for sale. Subscriptions receive explicit or
-- product-derived grants and select one outbound route. Nodes receive the
-- resulting route plan and apply stable fwmarks in the kernel.

CREATE SEQUENCE IF NOT EXISTS subscription_fwmark_seq AS BIGINT START WITH 1000;
CREATE SEQUENCE IF NOT EXISTS route_fwmark_seq AS BIGINT START WITH 1000000;

ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS fwmark BIGINT;
UPDATE subscriptions
   SET fwmark = nextval('subscription_fwmark_seq')
 WHERE fwmark IS NULL;
ALTER TABLE subscriptions
    ALTER COLUMN fwmark SET DEFAULT nextval('subscription_fwmark_seq');
ALTER TABLE subscriptions
    ALTER COLUMN fwmark SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_fwmark
    ON subscriptions (fwmark);

CREATE TABLE IF NOT EXISTS outbounds (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    settings JSONB NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    generation BIGINT NOT NULL DEFAULT 1,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS outbounds_protocol ON outbounds (protocol);

CREATE TABLE IF NOT EXISTS outbound_nodes (
    outbound_id TEXT NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (outbound_id, node_id)
);

CREATE INDEX IF NOT EXISTS outbound_nodes_node ON outbound_nodes (node_id);

CREATE TABLE IF NOT EXISTS products (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS product_inbounds (
    product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (product_id, inbound_id)
);

CREATE INDEX IF NOT EXISTS product_inbounds_inbound
    ON product_inbounds (inbound_id);

CREATE TABLE IF NOT EXISTS product_outbounds (
    product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    outbound_id TEXT NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (product_id, outbound_id)
);

CREATE INDEX IF NOT EXISTS product_outbounds_outbound
    ON product_outbounds (outbound_id);

CREATE TABLE IF NOT EXISTS subscription_products (
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    PRIMARY KEY (subscription_id, product_id)
);

CREATE INDEX IF NOT EXISTS subscription_products_product
    ON subscription_products (product_id);

CREATE TABLE IF NOT EXISTS subscription_inbounds (
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (subscription_id, inbound_id)
);

CREATE INDEX IF NOT EXISTS subscription_inbounds_inbound
    ON subscription_inbounds (inbound_id);

CREATE TABLE IF NOT EXISTS subscription_outbounds (
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    outbound_id TEXT NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (subscription_id, outbound_id)
);

CREATE INDEX IF NOT EXISTS subscription_outbounds_outbound
    ON subscription_outbounds (outbound_id);

-- `inbound_id = ''` is the subscription-wide default route. A non-empty row
-- overrides the default for one inbound.
CREATE TABLE IF NOT EXISTS subscription_routes (
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL DEFAULT '',
    outbound_id TEXT NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    fwmark BIGINT NOT NULL DEFAULT nextval('route_fwmark_seq'),
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (subscription_id, inbound_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS subscription_routes_fwmark
    ON subscription_routes (fwmark);

CREATE INDEX IF NOT EXISTS subscription_routes_outbound
    ON subscription_routes (outbound_id);
