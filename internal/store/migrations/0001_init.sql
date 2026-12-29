CREATE TABLE sources (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text NOT NULL UNIQUE,
    token_hash bytea NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE scans (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_id   bigint NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    status      text NOT NULL CHECK (status IN ('success', 'partial', 'failed')),
    error       text NOT NULL DEFAULT '',
    components  integer NOT NULL DEFAULT 0
);
CREATE INDEX scans_source ON scans (source_id, started_at DESC);

CREATE TABLE components (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_id  bigint NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    key        text NOT NULL,
    name       text NOT NULL,
    kind       text NOT NULL,
    location   text NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    gone_at    timestamptz,
    UNIQUE (source_id, key)
);

CREATE TABLE targets (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    component_id   bigint NOT NULL REFERENCES components (id) ON DELETE CASCADE,
    name           text NOT NULL,
    version        text NOT NULL,
    os             text NOT NULL DEFAULT '',
    end_of_support boolean NOT NULL DEFAULT false,
    -- Last time a scan described the running version. NULL: never verified.
    verified_at    timestamptz,
    -- False when the running version has not been scanned yet.
    verified       boolean NOT NULL DEFAULT false,
    gone_at        timestamptz,
    UNIQUE (component_id, name)
);

CREATE TABLE vulnerabilities (
    id    text PRIMARY KEY,
    title text NOT NULL DEFAULT '',
    link  text NOT NULL DEFAULT ''
);

CREATE TABLE findings (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    target_id        bigint NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    vulnerability_id text NOT NULL REFERENCES vulnerabilities (id),
    package          text NOT NULL,
    installed        text NOT NULL,
    fixed            text NOT NULL,
    severity         text NOT NULL,
    score            double precision,
    first_seen       timestamptz NOT NULL,
    -- Start of the current opening: deadlines run from here.
    opened_at        timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    closed_at        timestamptz,
    close_reason     text CHECK (close_reason IN ('not_found', 'removed')),
    CHECK ((closed_at IS NULL) = (close_reason IS NULL)),
    UNIQUE (target_id, vulnerability_id, package)
);
CREATE INDEX findings_vulnerability ON findings (vulnerability_id) WHERE closed_at IS NULL;

-- Evidence for audits: each change of state and the scan that proves it.
CREATE TABLE finding_events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id bigint NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    scan_id    bigint NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    at         timestamptz NOT NULL,
    event      text NOT NULL CHECK (event IN ('opened', 'reopened', 'closed')),
    reason     text NOT NULL DEFAULT '',
    installed  text NOT NULL DEFAULT ''
);
CREATE INDEX finding_events_finding ON finding_events (finding_id, at);
