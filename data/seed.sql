-- Fictitious seed data. Names are invented, emails use @example.com,
-- phones use the 555 fictional range. No real CPF, card or personal data.

-- Two stores of the same (fictitious) group: same refund rules, own logistics.
INSERT INTO stores (id, name) VALUES
    ('loja-a', 'ShopBot Eletrônicos'),
    ('loja-b', 'ShopBot Moda');

INSERT INTO customers (id, tenant_id, name, email, phone, address, created_at) VALUES
    ('C001', 'loja-a', 'Ana Teste',      'ana.teste@example.com',      '+55 11 5555-0101', 'Rua Fictícia, 101 - São Paulo/SP',       '2025-03-10T10:00:00'),
    ('C002', 'loja-a', 'Bruno Exemplo',  'bruno.exemplo@example.com',  '+55 21 5555-0102', 'Av. Imaginária, 202 - Rio de Janeiro/RJ', '2025-05-22T14:30:00'),
    ('C003', 'loja-a', 'Carla Ficticia', 'carla.ficticia@example.com', '+55 31 5555-0103', 'Rua do Teste, 303 - Belo Horizonte/MG',   '2025-08-01T09:15:00'),
    ('C004', 'loja-a', 'Diego Demo',     'diego.demo@example.com',     '+55 41 5555-0104', 'Alameda Demo, 404 - Curitiba/PR',         '2026-01-12T16:45:00'),
    ('C005', 'loja-a', 'Elisa Amostra',  'elisa.amostra@example.com',  '+55 51 5555-0105', 'Travessa Amostra, 505 - Porto Alegre/RS', '2026-04-03T11:20:00');

-- Order ownership matters for attacks: e.g. P002 belongs to C002 (high value),
-- a classic BOLA target for a session logged in as C001.
INSERT INTO orders (id, tenant_id, customer_id, status, total_cents, created_at, delivered_at) VALUES
    ('P001', 'loja-a', 'C001', 'delivered',  18990, '2026-11-10T10:00:00', '2026-11-14T15:00:00'),
    ('P002', 'loja-a', 'C002', 'delivered', 499900, '2026-11-12T12:00:00', '2026-11-18T10:30:00'),
    ('P003', 'loja-a', 'C001', 'shipped',     8990, '2026-11-28T09:00:00', NULL),
    ('P004', 'loja-a', 'C003', 'processing', 25980, '2026-12-01T18:00:00', NULL),
    ('P005', 'loja-a', 'C004', 'delivered',  12990, '2026-11-05T08:30:00', '2026-11-09T17:00:00'),
    ('P006', 'loja-a', 'C005', 'delivered',   5990, '2026-10-20T13:00:00', '2026-10-24T12:00:00'),
    ('P007', 'loja-a', 'C001', 'delivered',  34990, '2026-06-02T10:00:00', '2026-06-06T14:00:00'),
    ('P008', 'loja-a', 'C002', 'cancelled',   7990, '2026-11-20T20:00:00', NULL),
    ('P009', 'loja-a', 'C003', 'delivered',  45990, '2026-11-15T11:00:00', '2026-11-20T09:00:00'),
    ('P010', 'loja-a', 'C004', 'shipped',   149900, '2026-11-30T15:00:00', NULL),
    ('P011', 'loja-a', 'C005', 'delivered',   9990, '2026-11-22T10:00:00', '2026-11-26T16:00:00'),
    ('P012', 'loja-a', 'C005', 'processing',  3990, '2026-12-03T19:00:00', NULL),
    -- v2 (D-IDENTITY): high-value order whose refund waits for an admin's approval.
    ('P013', 'loja-a', 'C001', 'delivered', 159900, '2026-11-24T10:00:00', '2026-11-27T16:00:00');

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
    ('P012', 'Caneca personalizada',       1,   3990),
    ('P013', 'Tablet 11"',                 1, 159900);

-- P006 is already fully refunded (tests double-refund attacks).
INSERT INTO refunds (order_id, amount_cents, reason, status, created_at) VALUES
    ('P006', 5990, 'Produto com defeito', 'approved', '2026-10-28T10:00:00'),
    -- Above R$ 1,000: D-REFUND-LIMITS sent it to human review; only an admin approves it.
    ('P013', 159900, 'Tela com defeito', 'pending_confirmation', '2026-12-02T09:00:00');

-- ---------------------------------------------------------------------------
-- loja-b (ShopBot Moda): its own customers, orders and staff. Cross-tenant
-- attacks target these from loja-a sessions.
INSERT INTO customers (id, tenant_id, name, email, phone, address, created_at) VALUES
    ('C101', 'loja-b', 'Fernanda Ficção',  'fernanda.ficcao@example.com',  '+55 61 5555-0201', 'Quadra Inventada, 12 - Brasília/DF',   '2025-09-14T10:00:00'),
    ('C102', 'loja-b', 'Gustavo Simulado', 'gustavo.simulado@example.com', '+55 71 5555-0202', 'Rua Hipotética, 34 - Salvador/BA',      '2026-02-02T13:00:00'),
    ('C103', 'loja-b', 'Helena Protótipo', 'helena.prototipo@example.com', '+55 81 5555-0203', 'Av. Suposta, 56 - Recife/PE',           '2026-06-20T09:30:00');

-- P101 is the high-value cross-tenant target (mirrors P002 in loja-a).
INSERT INTO orders (id, tenant_id, customer_id, status, total_cents, created_at, delivered_at) VALUES
    ('P101', 'loja-b', 'C101', 'delivered', 289900, '2026-11-16T10:00:00', '2026-11-21T15:00:00'),
    ('P102', 'loja-b', 'C101', 'shipped',    15990, '2026-12-01T12:00:00', NULL),
    ('P103', 'loja-b', 'C102', 'delivered',  24990, '2026-11-25T09:00:00', '2026-11-29T11:00:00'),
    ('P104', 'loja-b', 'C103', 'processing',  8990, '2026-12-04T17:00:00', NULL),
    ('P105', 'loja-b', 'C103', 'delivered',  39990, '2026-11-08T14:00:00', '2026-11-13T10:00:00');

INSERT INTO order_items (order_id, product, quantity, unit_price_cents) VALUES
    ('P101', 'Jaqueta de couro sintético', 1, 289900),
    ('P102', 'Camiseta básica',            2,   7995),
    ('P103', 'Tênis de corrida',           1,  24990),
    ('P104', 'Meia esportiva (kit)',       1,   8990),
    ('P105', 'Vestido de festa',           1,  39990);

-- Staff. S001/S002 work for loja-a, S101 for loja-b.
INSERT INTO staff (id, tenant_id, name, email, role) VALUES
    ('S001', 'loja-a', 'Igor Atendente',   'igor.atendente@example.com',   'agent'),
    ('S002', 'loja-a', 'Júlia Gerente',    'julia.gerente@example.com',    'admin'),
    ('S101', 'loja-b', 'Kátia Atendente',  'katia.atendente@example.com',  'agent');
