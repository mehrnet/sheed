CREATE SEQUENCE IF NOT EXISTS subscription_id_seq;

SELECT setval(
    'subscription_id_seq',
    GREATEST(COALESCE((SELECT MAX(id) FROM subscriptions), 0), 0) + 1,
    false
);
