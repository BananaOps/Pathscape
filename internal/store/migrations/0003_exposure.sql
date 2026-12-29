-- Exposure detected by the source. Manual context, when it comes, is kept
-- apart and takes precedence.
ALTER TABLE components
    ADD COLUMN exposure text NOT NULL DEFAULT 'unknown' CHECK (exposure IN ('exposed', 'internal', 'unknown')),
    ADD COLUMN exposed_by text[] NOT NULL DEFAULT '{}';
