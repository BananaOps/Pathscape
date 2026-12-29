-- Weekly summaries: a slot is claimed before sending, so it goes out once.
CREATE TABLE digests (
    slot       timestamptz PRIMARY KEY,
    claimed_at timestamptz NOT NULL DEFAULT now(),
    sent_at    timestamptz,
    error      text NOT NULL DEFAULT ''
);
