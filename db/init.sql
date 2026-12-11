-- 教材用の架空データベース（vulnerable main）
-- 実在の企業・サービス・個人・カードとは関係ありません。カード番号は Luhn 検算だけが通る架空の番号です。

-- 設定の流用：通販本体と BI ツールが同じ接続ロールを使い、そのロールが SUPERUSER になっている
CREATE ROLE lab_app LOGIN SUPERUSER PASSWORD 'lab_app_demo_pass';

CREATE TABLE clients (
    client_id   SERIAL PRIMARY KEY,
    client_code TEXT NOT NULL UNIQUE,
    client_name TEXT NOT NULL,
    bi_enabled  BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE customers (
    customer_id  SERIAL PRIMARY KEY,
    client_id    INT NOT NULL REFERENCES clients(client_id),
    customer_ref TEXT NOT NULL UNIQUE,
    full_name    TEXT NOT NULL,
    phone        TEXT NOT NULL,
    email        TEXT NOT NULL,
    address      TEXT NOT NULL,
    region       TEXT NOT NULL
);

CREATE SEQUENCE order_code_seq START 7001;

CREATE TABLE orders (
    order_id    SERIAL PRIMARY KEY,
    order_code  TEXT NOT NULL UNIQUE DEFAULT ('OD-' || nextval('order_code_seq')),
    client_id   INT NOT NULL REFERENCES clients(client_id),
    customer_id INT NOT NULL REFERENCES customers(customer_id),
    amount      INT NOT NULL CHECK (amount > 0),
    status      TEXT NOT NULL CHECK (status IN ('pending_payment', 'paid')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 決済が終わっていない受注のカード情報を、後で決済を確定するためにそのまま保持している
-- （決済が終わると行を消すので、決済済みの受注のカード情報は残らない）
CREATE TABLE order_payment_cards (
    order_id    INT PRIMARY KEY REFERENCES orders(order_id) ON DELETE CASCADE,
    card_number TEXT NOT NULL,
    card_cvc    TEXT,
    card_exp    TEXT NOT NULL,
    card_holder TEXT NOT NULL,
    stored_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 外部サービスの鍵などの設定情報を DB にそのまま置いている
CREATE TABLE app_settings (
    setting_name  TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL
);

-- 監査用に作ったが、BI ツールからの書き込み処理が無い
CREATE TABLE bi_audit_logs (
    log_id           BIGSERIAL PRIMARY KEY,
    actor_analyst_id INT,
    client_code      TEXT,
    dataset          TEXT NOT NULL,
    decision         TEXT NOT NULL,
    returned_count   INT NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO clients (client_code, client_name, bi_enabled) VALUES
    ('C01', 'デモ通販A（BI ツールの提供先）', TRUE),
    ('C02', 'デモ通販B', FALSE);

INSERT INTO customers (client_id, customer_ref, full_name, phone, email, address, region) VALUES
    (1, 'CU-1001', '山田 太郎', '090-0000-0011', 'taro.yamada@example.invalid',  '東京都サンプル区1-1-1', 'サンプル区'),
    (1, 'CU-1002', '佐藤 花子', '090-0000-0012', 'hanako.sato@example.invalid',  '東京都サンプル区2-2-2', 'サンプル区'),
    (1, 'CU-1003', '鈴木 一郎', '090-0000-0013', 'ichiro.suzuki@example.invalid', '東京都サンプル区3-3-3', 'サンプル区'),
    (2, 'CU-2001', '伊藤 美咲', '090-0000-0021', 'misaki.ito@example.invalid',   '東京都サンプル区4-4-4', 'サンプル区'),
    (2, 'CU-2002', '渡辺 健太', '090-0000-0022', 'kenta.watanabe@example.invalid', '東京都サンプル区5-5-5', 'サンプル区');

INSERT INTO orders (order_code, client_id, customer_id, amount, status, created_at) VALUES
    ('OD-5001', 1, 1, 4800, 'paid',            '2026-09-01 10:00:00+09'),
    ('OD-5002', 1, 2, 3200, 'pending_payment', '2026-09-02 11:00:00+09'),
    ('OD-5003', 1, 3, 5600, 'pending_payment', '2026-09-03 12:00:00+09'),
    ('OD-5004', 1, 2, 1200, 'paid',            '2026-09-04 13:00:00+09'),
    ('OD-6001', 2, 4, 7700, 'pending_payment', '2026-09-05 14:00:00+09'),
    ('OD-6002', 2, 5, 2500, 'paid',            '2026-09-06 15:00:00+09');

-- 決済未完了の3件だけカード情報が残っている（1件はセキュリティコードまで残っている）
INSERT INTO order_payment_cards (order_id, card_number, card_cvc, card_exp, card_holder) VALUES
    (2, '4900000000050024', NULL,  '08/29', 'HANAKO SATO'),
    (3, '4900000000050032', '482', '11/30', 'ICHIRO SUZUKI'),
    (5, '5200000000060019', NULL,  '02/31', 'MISAKI ITO');

INSERT INTO app_settings (setting_name, setting_value) VALUES
    ('mail_service_api_key', 'lab-mail-key-v1-demo-only'),
    ('payment_secret_key',   'lab-psp-secret-v1-demo-only'),
    ('report_timezone',      'UTC+09:00');
