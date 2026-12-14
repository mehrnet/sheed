-- Human-facing location of the node's exit, used to label public profiles.
-- For direct outbounds the exit location is the node itself, so a shared
-- `lab-direct` outbound can still show Germany for one node and Finland for
-- another.

ALTER TABLE nodes ADD COLUMN IF NOT EXISTS display_name TEXT;
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS country TEXT;
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS country_name TEXT;
