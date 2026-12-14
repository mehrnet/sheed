-- Track which inbound users the panel provisioned through a package grant.
--
-- Revoking a grant removes only rows it created; credentials an operator added
-- by hand (NULL) are never deleted implicitly.

ALTER TABLE inbound_users ADD COLUMN IF NOT EXISTS provisioned_by TEXT;
