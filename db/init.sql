-- 教材用の架空データ（実在の人物・企業とは関係ありません）
-- 層1：問い合わせの控え（contact_mail_log）はサイトの DB に作らない。過去分も移行しない
CREATE ROLE site_app LOGIN PASSWORD 'site_app_demo_pass';

CREATE TABLE site_accounts (
    account_id    SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    display_name  TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'subscriber' CHECK (role IN ('subscriber', 'administrator')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE site_sessions (
    token_sha256 TEXT PRIMARY KEY,
    account_id   INTEGER NOT NULL REFERENCES site_accounts(account_id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- デモ用の管理者（パスワードは README 記載の教材用固定値）
INSERT INTO site_accounts (username, password_hash, display_name, role) VALUES
  ('lab_admin', 'pbkdf2_sha256$120000$5f1c0a7e9b3d4c2a8e6f1b0d3c5a7e9f$1f8b1923061d39dddcc0816c0f7e37858094b96ae05579fc4af421ad97ff4008', 'サイト管理者（デモ）', 'administrator');

-- アプリに必要な操作だけを許す（アカウントの削除・権限の更新はできない）
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO site_app;
GRANT SELECT ON site_accounts TO site_app;
GRANT INSERT (username, password_hash, display_name, role) ON site_accounts TO site_app;
GRANT SELECT, INSERT ON site_sessions TO site_app;
GRANT USAGE, SELECT ON SEQUENCE site_accounts_account_id_seq TO site_app;
