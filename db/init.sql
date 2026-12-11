-- 教材用の架空データベース（hardened solution）
-- 実在の企業・サービス・個人・カードとは関係ありません。

-- 層3：通販本体と BI ツールの接続ロールを分け、どちらも SUPERUSER にしない（パスワードも更新）
CREATE ROLE lab_shop LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD 'lab_shop_demo_pass_v2';
CREATE ROLE lab_bi_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD 'lab_bi_reader_demo_pass_v2';

REVOKE ALL ON DATABASE lab_commerce FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_commerce TO lab_shop, lab_bi_reader;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_shop, lab_bi_reader;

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

-- 層1：決済未完了の間も、カード番号・セキュリティコード・有効期限は持たない。
-- 決済代行（教材用スタブ）のトークンと、表示用の下4桁だけを持つ。
CREATE TABLE order_payment_cards (
    order_id     INT PRIMARY KEY REFERENCES orders(order_id) ON DELETE CASCADE,
    psp_token    TEXT NOT NULL,
    card_brand   TEXT NOT NULL,
    card_last4   CHAR(4) NOT NULL CHECK (card_last4 ~ '^[0-9]{4}$'),
    tokenized_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 層3：漏れた v1 の値は無効にし、更新後の値だけを置く（BI ツールからは読めない）
CREATE TABLE app_settings (
    setting_name  TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL
);

-- 層4：BI ツールへの要求の監査記録（個人情報・カード情報・トークン・鍵の値は入れない）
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

-- 層1：既存の決済未完了3件もトークンと下4桁だけにした（マスク処理後の状態）
INSERT INTO order_payment_cards (order_id, psp_token, card_brand, card_last4) VALUES
    (2, 'psp_tok_seed_od5002', 'visa',       '0024'),
    (3, 'psp_tok_seed_od5003', 'visa',       '0032'),
    (5, 'psp_tok_seed_od6001', 'mastercard', '0019');

INSERT INTO app_settings (setting_name, setting_value) VALUES
    ('mail_service_api_key', 'lab-mail-key-v2-rotated-demo'),
    ('payment_secret_key',   'lab-psp-secret-v2-rotated-demo'),
    ('report_timezone',      'UTC+09:00');

-- 層3：通販本体のロールは受注処理に要る表と操作だけ（app_settings・bi_audit_logs は触れない）
GRANT SELECT (client_id, client_code) ON clients TO lab_shop;
GRANT SELECT (customer_id, client_id, customer_ref) ON customers TO lab_shop;
GRANT SELECT, INSERT ON orders TO lab_shop;
GRANT UPDATE (status) ON orders TO lab_shop;
GRANT SELECT, INSERT, DELETE ON order_payment_cards TO lab_shop;
GRANT USAGE ON SEQUENCE order_code_seq, orders_order_id_seq TO lab_shop;

-- 層3：BI ツールのロールは集計に要る列の SELECT と、監査記録の INSERT だけ
-- （customers の氏名・電話・メール・住所、order_payment_cards、app_settings は読めない。監査記録は読めず書き換えられない）
GRANT SELECT (client_id, client_code) ON clients TO lab_bi_reader;
GRANT SELECT (customer_id, client_id, customer_ref, region) ON customers TO lab_bi_reader;
GRANT SELECT (order_id, order_code, client_id, customer_id, amount, status, created_at) ON orders TO lab_bi_reader;
GRANT INSERT (actor_analyst_id, client_code, dataset, decision, returned_count) ON bi_audit_logs TO lab_bi_reader;
GRANT USAGE ON SEQUENCE bi_audit_logs_log_id_seq TO lab_bi_reader;

-- 層3：Row-Level Security で DB 層でも BI ロールが他社（C02 等）の行を読めないように分離する
ALTER TABLE customers ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY customers_shop_all ON customers FOR ALL TO lab_shop USING (TRUE) WITH CHECK (TRUE);
CREATE POLICY orders_shop_all ON orders FOR ALL TO lab_shop USING (TRUE) WITH CHECK (TRUE);

CREATE POLICY customers_bi_c01_only ON customers FOR SELECT TO lab_bi_reader
    USING (client_id IN (SELECT client_id FROM clients WHERE client_code = 'C01'));
CREATE POLICY orders_bi_c01_only ON orders FOR SELECT TO lab_bi_reader
    USING (client_id IN (SELECT client_id FROM clients WHERE client_code = 'C01'));
