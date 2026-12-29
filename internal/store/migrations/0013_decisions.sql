-- A risk accepted by a person, for a time and with a reason. It closes no
-- finding: these only stop asking for a fix until the acceptance ends.
CREATE TABLE acceptances (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    reason          text NOT NULL,
    until           timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    created_subject text NOT NULL,
    created_by      text NOT NULL,
    revoked_at      timestamptz,
    revoked_subject text NOT NULL DEFAULT '',
    revoked_by      text NOT NULL DEFAULT ''
);

CREATE TABLE acceptance_findings (
    acceptance_id bigint NOT NULL REFERENCES acceptances (id) ON DELETE CASCADE,
    finding_id    bigint NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    -- Was it known as exploited when it was accepted?
    kev           boolean NOT NULL,
    PRIMARY KEY (acceptance_id, finding_id)
);
CREATE INDEX acceptance_findings_finding ON acceptance_findings (finding_id);

-- The findings accepted now. An acceptance stops holding for a flaw that
-- became exploited since: that is not the risk the person accepted.
CREATE VIEW accepted_findings AS
    SELECT DISTINCT ON (af.finding_id) af.finding_id, a.id AS acceptance_id, a.reason, a.until, a.created_by
    FROM acceptance_findings af JOIN acceptances a ON a.id = af.acceptance_id
    JOIN findings f ON f.id = af.finding_id LEFT JOIN kev k ON k.cve_id = f.vulnerability_id
    WHERE a.revoked_at IS NULL AND a.until > now() AND (af.kev OR k.cve_id IS NULL)
    ORDER BY af.finding_id, a.id DESC;

-- Findings tied by a person to a ticket that already existed. They can be
-- untied, unlike those a ticket was created for.
ALTER TABLE ticket_findings ADD COLUMN linked boolean NOT NULL DEFAULT false;

-- PostgreSQL takes a table it never analyzed for a full one, and the lists
-- would be twice as slow until the first decisions.
ANALYZE acceptances, acceptance_findings, tickets, ticket_findings;
