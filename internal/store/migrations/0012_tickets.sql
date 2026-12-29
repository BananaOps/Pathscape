-- A ticket in the tracker of the team, and the findings it is meant to fix.
-- Its state is read back from the tracker. It never closes a finding: only
-- a scan does.
CREATE TABLE tickets (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Written as a label on the ticket: finds it again when the tracker did
    -- not answer to the creation.
    ref             text NOT NULL UNIQUE,
    -- Empty while the creation is not confirmed.
    key             text NOT NULL DEFAULT '',
    url             text NOT NULL DEFAULT '',
    title           text NOT NULL,
    status          text NOT NULL DEFAULT '',
    assignee        text NOT NULL DEFAULT '',
    done_at         timestamptz,
    -- Deleted in the tracker, or no longer visible to our account.
    missing         boolean NOT NULL DEFAULT false,
    checked_at      timestamptz,
    error           text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    created_subject text NOT NULL,
    created_by      text NOT NULL
);

CREATE TABLE ticket_findings (
    ticket_id  bigint NOT NULL REFERENCES tickets (id) ON DELETE CASCADE,
    finding_id bigint NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    PRIMARY KEY (ticket_id, finding_id)
);
CREATE INDEX ticket_findings_finding ON ticket_findings (finding_id);
