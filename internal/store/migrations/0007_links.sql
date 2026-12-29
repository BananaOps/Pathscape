-- Links drawn by people between components: what calls what. Scanners do
-- not see them; they show how an attacker goes on from an exposed component.
CREATE TABLE links (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    from_id    bigint NOT NULL REFERENCES components ON DELETE CASCADE,
    to_id      bigint NOT NULL REFERENCES components ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('http', 'data', 'queue', 'admin', 'other')),
    note       text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL,
    CHECK (from_id <> to_id),
    UNIQUE (from_id, to_id)
);

-- Who drew or removed a link, kept after the link is gone.
CREATE TABLE link_events (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    link_id bigint NOT NULL,
    at      timestamptz NOT NULL DEFAULT now(),
    subject text NOT NULL,
    name    text NOT NULL DEFAULT '',
    action  text NOT NULL CHECK (action IN ('created', 'deleted')),
    data    jsonb NOT NULL
);
CREATE INDEX link_events_at ON link_events (at);
