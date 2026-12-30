-- A link stays true until somebody confirms it again or removes it.
ALTER TABLE links ADD COLUMN confirmed_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE links ADD COLUMN confirmed_by text NOT NULL DEFAULT '';
UPDATE links SET confirmed_by = created_by, confirmed_at = created_at;
ALTER TABLE link_events DROP CONSTRAINT link_events_action_check;
ALTER TABLE link_events ADD CONSTRAINT link_events_action_check CHECK (action IN ('created', 'confirmed', 'deleted'));

-- Components that Internet reaches: the exposed ones, then whatever the
-- links drawn by people lead to from them. Whether this changes a level is
-- a rule of the triage, in configuration.
CREATE VIEW reached AS
    WITH RECURSIVE r(id) AS (
        SELECT id FROM components WHERE exposure = 'exposed'
        UNION
        SELECT l.to_id FROM links l JOIN r ON r.id = l.from_id
    )
    SELECT c.id FROM r JOIN components c ON c.id = r.id WHERE c.exposure <> 'exposed';
