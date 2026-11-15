-- Public address clients dial for this node, used in generated configs.
-- Empty means the node has no advertised endpoint yet.

ALTER TABLE nodes ADD COLUMN IF NOT EXISTS address TEXT;
