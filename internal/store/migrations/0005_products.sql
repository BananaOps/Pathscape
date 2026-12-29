-- Products declared by people: what no scanner sees.
CREATE TABLE products (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name           text NOT NULL,
    part           text NOT NULL CHECK (part IN ('a', 'o', 'h')),
    vendor         text NOT NULL,
    product        text NOT NULL,
    version        text NOT NULL,
    location       text NOT NULL DEFAULT '',
    exposure       text NOT NULL DEFAULT 'unknown' CHECK (exposure IN ('exposed', 'internal', 'unknown')),
    end_of_support boolean NOT NULL DEFAULT false,
    owner          text NOT NULL DEFAULT '',
    notes          text NOT NULL DEFAULT '',
    -- Last time a person said the version is right.
    confirmed_at   timestamptz NOT NULL,
    confirmed_by   text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Who changed a declaration, and how. Kept when the product is deleted.
CREATE TABLE product_events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    product_id bigint NOT NULL,
    at         timestamptz NOT NULL DEFAULT now(),
    subject    text NOT NULL,
    name       text NOT NULL DEFAULT '',
    action     text NOT NULL CHECK (action IN ('created', 'updated', 'confirmed', 'deleted')),
    data       jsonb NOT NULL
);
CREATE INDEX product_events_product ON product_events (product_id, at);

-- CVEs of each declared product, as NVD gives them.
CREATE TABLE nvd_products (
    part         text NOT NULL,
    vendor       text NOT NULL,
    product      text NOT NULL,
    last_attempt timestamptz NOT NULL,
    last_success timestamptz,
    error        text NOT NULL DEFAULT '',
    PRIMARY KEY (part, vendor, product)
);

CREATE TABLE nvd_cves (
    part          text NOT NULL,
    vendor        text NOT NULL,
    product       text NOT NULL,
    cve_id        text NOT NULL,
    title         text NOT NULL,
    severity      text NOT NULL,
    score         double precision,
    last_modified timestamptz NOT NULL,
    configurations jsonb NOT NULL,
    PRIMARY KEY (part, vendor, product, cve_id),
    FOREIGN KEY (part, vendor, product) REFERENCES nvd_products ON DELETE CASCADE
);
