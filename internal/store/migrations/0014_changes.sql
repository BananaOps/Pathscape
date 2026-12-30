-- One row for each transaction that changed what the lists show. The server
-- keeps the lists it worked out for as long as the sum of these numbers stays
-- the same. It only grows: a transaction adds a number, and removes at most
-- one, lower than its own. A row shows once its transaction is committed, so
-- a list is never kept past a change, whatever process made it.
CREATE TABLE changes (
    id  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    xid xid8 NOT NULL UNIQUE
);

CREATE FUNCTION note_change() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    n bigint;
BEGIN
    IF EXISTS (SELECT 1 FROM changes WHERE xid = pg_current_xact_id()) THEN
        RETURN NULL;
    END IF;
    INSERT INTO changes (xid) VALUES (pg_current_xact_id()) RETURNING id INTO n;
    DELETE FROM changes WHERE id = (SELECT id FROM changes WHERE id < n - 100 ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED);
    RETURN NULL;
END $$;

-- Every table the lists read. TestChangesAreNoted fails when one is missing.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['sources', 'scans', 'components', 'targets', 'vulnerabilities', 'findings', 'kev', 'epss',
        'eol_releases', 'links', 'component_context', 'ticket_findings', 'acceptances', 'acceptance_findings'] LOOP
        EXECUTE format('CREATE TRIGGER note_change AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION note_change()', t);
    END LOOP;
END $$;

-- The state of tickets is read every few minutes, and most often the same.
CREATE TRIGGER note_change AFTER INSERT OR DELETE OR TRUNCATE ON tickets FOR EACH STATEMENT EXECUTE FUNCTION note_change();
CREATE TRIGGER note_change_state AFTER UPDATE ON tickets FOR EACH ROW
    WHEN (OLD.done_at IS DISTINCT FROM NEW.done_at OR OLD.missing <> NEW.missing) EXECUTE FUNCTION note_change();
