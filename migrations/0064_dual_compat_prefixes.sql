-- Share one compatibility user mapping between the Marzban and PasarGuard
-- facades mounted at /mb and /pg. Marzban additionally stores its per-protocol
-- inbound tag lists; PasarGuard derives group IDs from the authoritative
-- Access Group mapping instead.
ALTER TABLE pasarguard_users
    ADD COLUMN IF NOT EXISTS marzban_inbounds JSONB;
