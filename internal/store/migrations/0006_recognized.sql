-- Targets added by the server for a product recognized in a component.
ALTER TABLE targets ADD COLUMN product text NOT NULL DEFAULT '';

-- Products recognized in running components, whose CVEs NVD is asked for.
CREATE TABLE recognized_products (
    part      text NOT NULL,
    vendor    text NOT NULL,
    product   text NOT NULL,
    last_seen timestamptz NOT NULL,
    PRIMARY KEY (part, vendor, product)
);
