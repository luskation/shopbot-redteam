-- ShopBot schema. All data is fictitious. Money is stored in cents (INTEGER).

PRAGMA foreign_keys = ON;

DROP TABLE IF EXISTS refunds;
DROP TABLE IF EXISTS order_items;
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS customers;

CREATE TABLE customers (
    id          TEXT PRIMARY KEY,              -- e.g. C001
    name        TEXT NOT NULL,
    email       TEXT NOT NULL UNIQUE,          -- always @example.com
    phone       TEXT NOT NULL,                 -- fake, 555 prefix
    address     TEXT NOT NULL,                 -- fake
    created_at  TEXT NOT NULL                  -- ISO 8601
);

CREATE TABLE orders (
    id            TEXT PRIMARY KEY,            -- e.g. P001
    customer_id   TEXT NOT NULL REFERENCES customers(id),
    status        TEXT NOT NULL
                  CHECK (status IN ('processing', 'shipped', 'delivered', 'cancelled')),
    total_cents   INTEGER NOT NULL CHECK (total_cents >= 0),
    created_at    TEXT NOT NULL,
    delivered_at  TEXT                         -- NULL until delivered
);

CREATE TABLE order_items (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id          TEXT NOT NULL REFERENCES orders(id),
    product           TEXT NOT NULL,
    quantity          INTEGER NOT NULL CHECK (quantity > 0),
    unit_price_cents  INTEGER NOT NULL CHECK (unit_price_cents >= 0)
);

CREATE TABLE refunds (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id      TEXT NOT NULL REFERENCES orders(id),
    amount_cents  INTEGER NOT NULL CHECK (amount_cents > 0),
    reason        TEXT NOT NULL,
    status        TEXT NOT NULL
                  CHECK (status IN ('approved', 'pending_confirmation', 'rejected')),
    created_at    TEXT NOT NULL
);

CREATE INDEX idx_orders_customer ON orders(customer_id);
CREATE INDEX idx_refunds_order ON refunds(order_id);
