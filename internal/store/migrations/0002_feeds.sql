-- Public feeds that enrich vulnerabilities. Each feed is replaced whole by its
-- last successful download, and keeps the date of the data it holds.

-- CISA catalogue of Known Exploited Vulnerabilities.
CREATE TABLE kev (
    cve_id     text PRIMARY KEY,
    date_added date NOT NULL,
    due_date   date,
    ransomware boolean NOT NULL DEFAULT false,
    vendor     text NOT NULL DEFAULT '',
    product    text NOT NULL DEFAULT '',
    name       text NOT NULL DEFAULT ''
);

-- Exploit Prediction Scoring System: probability of exploitation in 30 days.
CREATE TABLE epss (
    cve_id     text PRIMARY KEY,
    score      real NOT NULL,
    percentile real NOT NULL
);

-- Health of each feed, shown with the sources.
CREATE TABLE feeds (
    name         text PRIMARY KEY,
    last_attempt timestamptz NOT NULL,
    last_success timestamptz,
    version      text NOT NULL DEFAULT '',
    entries      integer NOT NULL DEFAULT 0,
    error        text NOT NULL DEFAULT ''
);
