-- Release cycles of endoflife.date, for the products it names by CPE.
CREATE TABLE eol_releases (
    product  text NOT NULL,       -- endoflife.date name, such as postgresql
    cpe      text[] NOT NULL,     -- part:vendor:product
    release  text NOT NULL,       -- cycle, such as 17 or 2.568
    eol_from date,
    is_eol   boolean NOT NULL,
    lts      boolean NOT NULL,
    latest   text NOT NULL,
    PRIMARY KEY (product, release)
);
CREATE INDEX eol_releases_cpe ON eol_releases USING gin (cpe);

-- The cycle of each product target: the longest cycle name that equals its
-- version or prefixes it at a dot.
CREATE VIEW target_support AS
    SELECT t.id AS target_id, e.product AS eol_product, e.release, e.eol_from, e.latest,
        (e.is_eol OR e.eol_from <= current_date) AS eol
    FROM targets t
    JOIN LATERAL (
        SELECT * FROM eol_releases e
        WHERE e.cpe @> ARRAY[t.product] AND (t.version = e.release OR starts_with(t.version, e.release || '.'))
        ORDER BY length(e.release) DESC LIMIT 1
    ) e ON true
    WHERE t.product <> '';
