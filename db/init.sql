-- 教材用の架空データ（実在の人物・企業とは関係ありません）
CREATE ROLE site_app LOGIN PASSWORD 'site_app_demo_pass';

CREATE TABLE site_accounts (
    account_id    SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    display_name  TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'subscriber',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE site_sessions (
    token_sha256 TEXT PRIMARY KEY,
    account_id   INTEGER NOT NULL REFERENCES site_accounts(account_id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 構造要因1：問い合わせの「メール送信ログ」をサイトの DB に全文で残し続ける
CREATE TABLE contact_mail_log (
    log_id         SERIAL PRIMARY KEY,
    receipt_id     TEXT NOT NULL,
    sender_name    TEXT NOT NULL,
    sender_email   TEXT NOT NULL,
    sender_address TEXT NOT NULL DEFAULT '',
    sender_phone   TEXT NOT NULL DEFAULT '',
    message        TEXT NOT NULL,
    mail_body      TEXT NOT NULL,
    sent_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- デモ用の管理者（パスワードは README 記載の教材用固定値）
INSERT INTO site_accounts (username, password_hash, display_name, role) VALUES
  ('lab_admin', 'pbkdf2_sha256$120000$5f1c0a7e9b3d4c2a8e6f1b0d3c5a7e9f$1f8b1923061d39dddcc0816c0f7e37858094b96ae05579fc4af421ad97ff4008', 'サイト管理者（デモ）', 'administrator');

INSERT INTO contact_mail_log (receipt_id, sender_name, sender_email, sender_address, sender_phone, message, mail_body, sent_at) VALUES
  ('R-seed000001', '山田 太郎', 'taro.yamada@example.invalid', '東京都サンプル区1-1-1', '090-0000-0011', '研修の資料を送ってください（架空）', 'お名前: 山田 太郎 / メール: taro.yamada@example.invalid / 住所: 東京都サンプル区1-1-1 / 電話: 090-0000-0011', '2024-03-10 10:00:00+09'),
  ('R-seed000002', '佐藤 花子', 'hanako.sato@example.invalid', '東京都サンプル区2-2-2', '090-0000-0012', '見積もりの相談です（架空）', 'お名前: 佐藤 花子 / メール: hanako.sato@example.invalid / 住所: 東京都サンプル区2-2-2 / 電話: 090-0000-0012', '2024-06-20 11:00:00+09'),
  ('R-seed000003', '鈴木 一郎', 'ichiro.suzuki@example.invalid', '東京都サンプル区3-3-3', '090-0000-0013', '採用について質問があります（架空）', 'お名前: 鈴木 一郎 / メール: ichiro.suzuki@example.invalid / 住所: 東京都サンプル区3-3-3 / 電話: 090-0000-0013', '2024-11-05 12:00:00+09'),
  ('R-seed000004', '高橋 美咲', 'misaki.takahashi@example.invalid', '東京都サンプル区4-4-4', '090-0000-0014', '公演のチケットについて（架空）', 'お名前: 高橋 美咲 / メール: misaki.takahashi@example.invalid / 住所: 東京都サンプル区4-4-4 / 電話: 090-0000-0014', '2025-12-03 13:00:00+09'),
  ('R-seed000005', '田中 健太', 'kenta.tanaka@example.invalid', '東京都サンプル区5-5-5', '090-0000-0015', '取材の依頼です（架空）', 'お名前: 田中 健太 / メール: kenta.tanaka@example.invalid / 住所: 東京都サンプル区5-5-5 / 電話: 090-0000-0015', '2026-01-05 14:00:00+09'),
  ('R-seed000006', '伊藤 彩', 'aya.ito@example.invalid', '東京都サンプル区6-6-6', '090-0000-0016', '協業の相談です（架空）', 'お名前: 伊藤 彩 / メール: aya.ito@example.invalid / 住所: 東京都サンプル区6-6-6 / 電話: 090-0000-0016', '2026-06-01 15:00:00+09');

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO site_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO site_app;
