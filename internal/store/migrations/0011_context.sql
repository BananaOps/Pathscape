-- What only people know about a component: whether the business depends
-- on it, and who owns it. Every change is kept, with its author and the
-- way it came (interface or MCP).
CREATE TABLE component_context (
    component_id bigint PRIMARY KEY REFERENCES components (id) ON DELETE CASCADE,
    critical     boolean NOT NULL DEFAULT false,
    owner        text NOT NULL DEFAULT '',
    updated_at   timestamptz NOT NULL DEFAULT now(),
    updated_by   text NOT NULL DEFAULT ''
);

CREATE TABLE context_events (
    id           bigserial PRIMARY KEY,
    component_id bigint NOT NULL REFERENCES components (id) ON DELETE CASCADE,
    at           timestamptz NOT NULL DEFAULT now(),
    subject      text NOT NULL,
    name         text NOT NULL,
    via          text NOT NULL DEFAULT '',
    data         jsonb NOT NULL
);
CREATE INDEX context_events_component ON context_events (component_id, at DESC);

ALTER TABLE link_events ADD COLUMN via text NOT NULL DEFAULT '';
