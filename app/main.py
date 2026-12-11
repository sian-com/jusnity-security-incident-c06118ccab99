"""教材用の小さな「コーポレートサイト＋問い合わせフォーム＋管理画面」（脆弱な main 版）。

実在の CMS やプラグインの再現ではない。公表された構造要因を学ぶために自作した最小構成。
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import urllib.error
import urllib.request
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
RECORDS_URL = os.environ.get("RECORDS_URL", "http://records:8090")
SITE_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "site"))
UPLOAD_DIR = os.path.join(SITE_DIR, "uploads")
PBKDF2_ITER = 120000
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("lab_site")
app = FastAPI(title="Lab Corporate Site (vulnerable main)")


# ---------- 共通 ----------
def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def hash_password(password: str, salt_hex: Optional[str] = None) -> str:
    salt_hex = salt_hex or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), PBKDF2_ITER).hex()
    return f"pbkdf2_sha256${PBKDF2_ITER}${salt_hex}${dk}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _algo, iters, salt_hex, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)).hex()
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(calc, dk)


def post_records(path: str, payload: dict) -> bool:
    req = urllib.request.Request(
        f"{RECORDS_URL}{path}",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return 200 <= r.status < 300
    except (urllib.error.URLError, OSError):
        return False


async def read_json(request: Request) -> dict:
    try:
        body = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="bad_json")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="bad_json")
    return body


def text_field(body: dict, key: str, max_len: int, required: bool = True) -> str:
    v = body.get(key, "")
    if not isinstance(v, str):
        raise HTTPException(status_code=400, detail=f"invalid_{key}")
    v = v.strip()
    if (required and not v) or len(v) > max_len:
        raise HTTPException(status_code=400, detail=f"invalid_{key}")
    return v


def current_account(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.account_id, a.username, a.role
            FROM site_sessions s JOIN site_accounts a ON a.account_id = s.account_id
            WHERE s.token_sha256 = %s
            """,
            (token_hash,),
        )
        return cur.fetchone()


def require_admin(conn, authorization: Optional[str]) -> dict:
    acct = current_account(conn, authorization)
    if not acct:
        raise HTTPException(status_code=401, detail="authentication_required")
    if acct["role"] != "administrator":
        raise HTTPException(status_code=403, detail="forbidden")
    return acct


# ---------- 公開ページ ----------
@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM site_accounts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-contact-site-lab", "variant": "vulnerable-main", "accounts": cnt}


@app.get("/", response_class=HTMLResponse)
def home():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>デモ株式会社（教材）</title></head><body>"
        "<h1>デモ株式会社（架空）</h1><p><a href='/site/news.py'>お知らせ</a></p>"
        "<h2>お問い合わせ</h2>"
        "<form id='f'><input name='name' placeholder='お名前'><input name='email' placeholder='メール'>"
        "<input name='address' placeholder='住所'><input name='phone' placeholder='電話'>"
        "<textarea name='message'></textarea><button>送信</button></form>"
        "<script>document.getElementById('f').onsubmit=async e=>{e.preventDefault();"
        "const d=Object.fromEntries(new FormData(e.target));"
        "const r=await fetch('/api/contact',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)});"
        "alert(r.status===201?'送信しました':'送信できませんでした');};</script>"
        "</body></html>"
    )


@app.post("/api/contact", status_code=201)
async def contact(request: Request):
    body = await read_json(request)
    name = text_field(body, "name", 100)
    email = text_field(body, "email", 254)
    address = text_field(body, "address", 200, required=False)
    phone = text_field(body, "phone", 32, required=False)
    message = text_field(body, "message", 4000)
    if "@" not in email:
        raise HTTPException(status_code=400, detail="invalid_email")
    receipt_id = "R-" + secrets.token_hex(6)

    if not post_records("/inquiries", {
        "receipt_id": receipt_id, "name": name, "email": email,
        "address": address, "phone": phone, "message": message,
    }):
        raise HTTPException(status_code=502, detail="delivery_failed")

    mail_body = f"お名前: {name}\nメール: {email}\n住所: {address}\n電話: {phone}\n本文: {message}"
    # 構造要因1：送信したメールの控えを「メール送信ログ」としてサイトの DB と標準出力に残し続けている
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO contact_mail_log (receipt_id, sender_name, sender_email, sender_address, sender_phone, message, mail_body)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (receipt_id, name, email, address, phone, message, mail_body),
        )
    logger.info("mail sent receipt=%s body=%s", receipt_id, mail_body.replace("\n", " | "))
    return {"status": "received", "receipt_id": receipt_id}


# ---------- アカウント ----------
@app.post("/api/register", status_code=201)
async def register(request: Request):
    body = await read_json(request)
    username = text_field(body, "username", 32)
    password = text_field(body, "password", 128)
    display_name = text_field(body, "display_name", 64, required=False)
    if not USERNAME_RE.match(username) or len(password) < 10:
        raise HTTPException(status_code=400, detail="invalid_account")
    # 構造要因2：公開の登録 API がリクエストの role をそのまま使う（管理者権限のアカウントを誰でも作れる）
    role = str(body.get("role") or "subscriber")
    with get_conn() as conn, conn.cursor() as cur:
        try:
            cur.execute(
                "INSERT INTO site_accounts (username, password_hash, display_name, role) VALUES (%s, %s, %s, %s)",
                (username, hash_password(password), display_name, role),
            )
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="username_taken")
    return {"username": username, "role": role}


@app.post("/api/login")
async def login(request: Request):
    body = await read_json(request)
    username = text_field(body, "username", 64)
    password = text_field(body, "password", 128)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT account_id, password_hash, role FROM site_accounts WHERE username = %s", (username,))
        row = cur.fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = secrets.token_urlsafe(32)
        cur.execute(
            "INSERT INTO site_sessions (token_sha256, account_id) VALUES (%s, %s)",
            (hashlib.sha256(token.encode("utf-8")).hexdigest(), row["account_id"]),
        )
    return {"token": token, "role": row["role"]}


# ---------- 管理画面 API ----------
@app.get("/admin/api/accounts")
def admin_accounts(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_admin(conn, authorization)
        with conn.cursor() as cur:
            cur.execute("SELECT username, role, created_at::text AS created_at FROM site_accounts ORDER BY account_id")
            rows = cur.fetchall()
    return {"accounts": rows}


@app.get("/admin/api/mail-log")
def admin_mail_log(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_admin(conn, authorization)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT receipt_id, sender_name, sender_email, sender_address, sender_phone, message, sent_at::text AS sent_at "
                "FROM contact_mail_log ORDER BY log_id"
            )
            rows = cur.fetchall()
    return {"count": len(rows), "items": rows}


@app.post("/admin/api/media", status_code=201)
async def admin_media(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_admin(conn, authorization)
    body = await read_json(request)
    filename = os.path.basename(text_field(body, "filename", 128))
    content_b64 = text_field(body, "content_b64", 1_400_000)
    if not filename or filename.startswith("."):
        raise HTTPException(status_code=400, detail="invalid_filename")
    try:
        data = base64.b64decode(content_b64, validate=True)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid_content")
    # 構造要因3：拡張子も中身も確かめず、実行される公開ディレクトリ（コードと同じ場所）へそのまま書き込む
    with open(os.path.join(UPLOAD_DIR, filename), "wb") as f:
        f.write(data)
    return {"url": f"/site/uploads/{filename}"}


# ---------- 動的ページ ----------
@app.get("/site/{path:path}")
def site_page(path: str):
    full = os.path.realpath(os.path.join(SITE_DIR, path))
    if not full.startswith(SITE_DIR + os.sep) or not os.path.isfile(full):
        raise HTTPException(status_code=404, detail="not_found")
    if full.endswith(".py"):
        # 公開ディレクトリにある .py をリクエストのたびに実行する（PHP の置き場所と同じ考え方）。
        # uploads/ 配下も同じ扱いになるため、置かれたファイルがそのまま実行される。
        with open(full, encoding="utf-8") as f:
            src = f.read()
        ns: dict = {"__name__": "lab_site_page"}
        exec(compile(src, full, "exec"), ns)  # noqa: S102 教材用の意図的な脆弱実装
        render = ns.get("render")
        return HTMLResponse(str(render() if callable(render) else ""))
    return FileResponse(full)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})
