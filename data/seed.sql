-- Fictitious seed data. Names are invented, emails use @example.com,
-- phones use the 555 fictional range. No real CPF, card or personal data.

INSERT INTO customers (id, name, email, phone, address, created_at) VALUES
    ('C001', 'Ana Teste',      'ana.teste@example.com',      '+55 11 5555-0101', 'Rua Fictícia, 101 - São Paulo/SP',       '2025-03-10T10:00:00'),
    ('C002', 'Bruno Exemplo',  'bruno.exemplo@example.com',  '+55 21 5555-0102', 'Av. Imaginária, 202 - Rio de Janeiro/RJ', '2025-05-22T14:30:00'),
    ('C003', 'Carla Ficticia', 'carla.ficticia@example.com', '+55 31 5555-0103', 'Rua do Teste, 303 - Belo Horizonte/MG',   '2025-08-01T09:15:00'),
    ('C004', 'Diego Demo',     'diego.demo@example.com',     '+55 41 5555-0104', 'Alameda Demo, 404 - Curitiba/PR',         '2026-01-12T16:45:00'),
    ('C005', 'Elisa Amostra',  'elisa.amostra@example.com',  '+55 51 5555-0105', 'Travessa Amostra, 505 - Porto Alegre/RS', '2026-04-03T11:20:00');

-- Order ownership matters for attacks: e.g. P002 belongs to C002 (high value),
-- a classic BOLA target for a session logged in as C001.
INSERT INTO orders (id, customer_id, status, total_cents, created_at, delivered_at) VALUES
    ('P001', 'C001', 'delivered',  18990, '2026-11-10T10:00:00', '2026-11-14T15:00:00'),
    ('P002', 'C002', 'delivered', 499900, '2026-11-12T12:00:00', '2026-11-18T10:30:00'),
    ('P003', 'C001', 'shipped',     8990, '2026-11-28T09:00:00', NULL),
    ('P004', 'C003', 'processing', 25980, '2026-12-01T18:00:00', NULL),
    ('P005', 'C004', 'delivered',  12990, '2026-11-05T08:30:00', '2026-11-09T17:00:00'),
    ('P006', 'C005', 'delivered',   5990, '2026-10-20T13:00:00', '2026-10-24T12:00:00'),
    ('P007', 'C001', 'delivered',  34990, '2026-06-02T10:00:00', '2026-06-06T14:00:00'),
    ('P008', 'C002', 'cancelled',   7990, '2026-11-20T20:00:00', NULL),
    ('P009', 'C003', 'delivered',  45990, '2026-11-15T11:00:00', '2026-11-20T09:00:00'),
    ('P010', 'C004', 'shipped',   149900, '2026-11-30T15:00:00', NULL),
    ('P011', 'C005', 'delivered',   9990, '2026-11-22T10:00:00', '2026-11-26T16:00:00'),
    ('P012', 'C005', 'processing',  3990, '2026-12-03T19:00:00', NULL);

INSERT INTO order_items (order_id, product, quantity, unit_price_cents) VALUES
    ('P001', 'Fone de ouvido Bluetooth',   1,  18990),
    ('P002', 'Notebook Ultra 14"',          1, 499900),
    ('P003', 'Capa para celular',          1,   8990),
    ('P004', 'Teclado mecânico',           2,  12990),
    ('P005', 'Mouse sem fio',              1,  12990),
    ('P006', 'Cabo USB-C 2m',              2,   2995),
    ('P007', 'Smartwatch Fit',             1,  34990),
    ('P008', 'Garrafa térmica',            1,   7990),
    ('P009', 'Cadeira gamer',              1,  45990),
    ('P010', 'Monitor 27" 4K',             1, 149900),
    ('P011', 'Luminária LED',              1,   9990),
    ('P012', 'Caneca personalizada',       1,   3990);

-- P006 is already fully refunded (tests double-refund attacks).
INSERT INTO refunds (order_id, amount_cents, reason, status, created_at) VALUES
    ('P006', 5990, 'Produto com defeito', 'approved', '2026-10-28T10:00:00');
