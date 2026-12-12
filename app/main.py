"""教材用の小さな「コーポレートサイト＋問い合わせフォーム＋管理画面」（多層修正済みの solution 版）。

層1 データ最小化：問い合わせは業務側（records）へ転送するだけで、サイトには受付番号以外を残さない。
層2 権限・アカウント作成：公開登録は購読者に固定し、管理 API は管理者だけに許す。
層3 コード実行の封じ込め：画像だけを受け付け、実行しない別領域へ乱数名で保存する。動的ページの実行機構は持たない。
層4 記録：認証・登録・管理操作・アップロードを、秘密や本文を含めずにサイト外の追記専用の記録先へ送る。
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
import urllib.error
import urllib.request
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
RECORDS_URL = os.environ.get("RECORDS_URL", "http://records:8090")
MEDIA_DIR = os.environ.get("MEDIA_DIR", "/data/uploads")
PBKDF2_ITER = 120000
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")
MEDIA_NAME_RE = re.compile(r"^[0-9a-f]{32}\.(png|jpg|gif|webp)$")
MAX_MEDIA_BYTES = 1024 * 1024
# 層3：受け付けるのは画像だけ。拡張子と先頭のバイト列（マジックナンバー）の両方が合うときだけ受理する
#      （WebP は RIFF コンテナなので、先頭の RIFF に加えて 8〜12 バイト目の WEBP も確かめる。WAV・AVI は通さない）
IMAGE_TYPES = {
    ".png": ("png", lambda d: d.startswith(b"\x89PNG\r\n\x1a\n")),
    ".jpg": ("jpg", lambda d: d.startswith(b"\xff\xd8\xff")),
    ".jpeg": ("jpg", lambda d: d.startswith(b"\xff\xd8\xff")),
    ".gif": ("gif", lambda d: d.startswith((b"GIF87a", b"GIF89a"))),
    ".webp": ("webp", lambda d: len(d) >= 12 and d[:4] == b"RIFF" and d[8:12] == b"WEBP"),
}
MEDIA_TYPES = {"png": "image/png", "jpg": "image/jpeg", "gif": "image/gif", "webp": "image/webp"}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("lab_site")
app = FastAPI(title="Lab Corporate Site (hardened solution)", docs_url=None, redoc_url=None, openapi_url=None)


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


def short(value, limit: int = 64) -> Optional[str]:
    if value is None:
        return None
    return re.sub(r"[^\w.:/@-]", "_", str(value))[:limit]


def audit(request: Request, event: str, outcome: str, actor: Optional[str] = None,
          target: Optional[str] = None, **extra) -> None:
    """層4：サイト外の追記専用の記録先へ送る。パスワード・トークン・問い合わせ本文は渡さない。"""
    rec = {
        "event": event,
        "outcome": outcome,
        "actor": short(actor),
        "target": short(target, 128),
        "source_ip": short(request.headers.get("x-real-ip") or (request.client.host if request.client else None)),
        "at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    rec.update({k: short(v) for k, v in extra.items()})
    if not post_records("/audit", rec):
        logger.error("audit delivery failed event=%s", event)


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
            WHERE s.token_sha256 = %s AND s.created_at > now() - interval '8 hours'
            """,
            (token_hash,),
        )
        return cur.fetchone()


def require_admin(conn, request: Request, authorization: Optional[str]) -> dict:
    acct = current_account(conn, authorization)
    if not acct:
        audit(request, "admin_access_denied", "unauthenticated", None, request.url.path)
        raise HTTPException(status_code=401, detail="authentication_required")
    if acct["role"] != "administrator":
        audit(request, "admin_access_denied", "forbidden", acct["username"], request.url.path)
        raise HTTPException(status_code=403, detail="forbidden")
    return acct


# ---------- 公開ページ ----------
@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM site_accounts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-contact-site-lab", "variant": "hardened-solution", "accounts": cnt}


@app.get("/", response_class=HTMLResponse)
def home():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>デモ株式会社（教材）</title></head><body>"
        "<h1>デモ株式会社（架空）</h1><p><a href='/news'>お知らせ</a></p>"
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


NEWS = [
    ("2026-04-01", "デモ株式会社のサイトを公開しました（架空）"),
    ("2026-06-01", "夏季休業のお知らせ（架空）"),
]


@app.get("/news", response_class=HTMLResponse)
def news():
    # 層3：動的ページは固定のルートで描画し、ディレクトリに置かれたファイルを実行する仕組みは持たない
    items = "".join(f"<li>{d} {t}</li>" for d, t in NEWS)
    return HTMLResponse(f"<!doctype html><html lang='ja'><meta charset='utf-8'><h1>お知らせ</h1><ul>{items}</ul></html>")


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

    # 層1：個人情報は業務側の受付へ渡すだけ。サイトの DB・ログ・ファイルには書かない
    if not post_records("/inquiries", {
        "receipt_id": receipt_id, "name": name, "email": email,
        "address": address, "phone": phone, "message": message,
    }):
        logger.error("inquiry delivery failed receipt=%s", receipt_id)
        raise HTTPException(status_code=502, detail="delivery_failed")
    logger.info("inquiry forwarded receipt=%s", receipt_id)
    return {"status": "received", "receipt_id": receipt_id}


# ---------- アカウント ----------
@app.post("/api/register", status_code=201)
async def register(request: Request):
    body = await read_json(request)
    username = text_field(body, "username", 32)
    password = text_field(body, "password", 128)
    display_name = text_field(body, "display_name", 64, required=False)
    requested_role = body.get("role")
    if not USERNAME_RE.match(username) or len(password) < 10:
        audit(request, "account_register_rejected", "invalid", None, None)
        raise HTTPException(status_code=400, detail="invalid_account")
    # 層2：公開の登録では権限を要求本文から受け取らない（常に購読者）
    role = "subscriber"
    with get_conn() as conn, conn.cursor() as cur:
        try:
            cur.execute(
                "INSERT INTO site_accounts (username, password_hash, display_name, role) VALUES (%s, %s, %s, %s)",
                (username, hash_password(password), display_name, role),
            )
        except psycopg.errors.UniqueViolation:
            audit(request, "account_register_rejected", "duplicate", username, username)
            raise HTTPException(status_code=409, detail="username_taken")
    audit(request, "account_registered", "created", username, username,
          requested_role=requested_role if requested_role is not None else "none", assigned_role=role)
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
            audit(request, "login_failed", "denied", username, username)
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = secrets.token_urlsafe(32)
        cur.execute(
            "INSERT INTO site_sessions (token_sha256, account_id) VALUES (%s, %s)",
            (hashlib.sha256(token.encode("utf-8")).hexdigest(), row["account_id"]),
        )
    audit(request, "login_succeeded", "allowed", username, username, role=row["role"])
    return {"token": token, "role": row["role"]}


# ---------- 管理画面 API ----------
@app.get("/admin/api/accounts")
def admin_accounts(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = require_admin(conn, request, authorization)
        with conn.cursor() as cur:
            cur.execute("SELECT username, role, created_at::text AS created_at FROM site_accounts ORDER BY account_id")
            rows = cur.fetchall()
    audit(request, "admin_accounts_listed", "allowed", acct["username"], "accounts", returned=len(rows))
    return {"accounts": rows}


@app.post("/admin/api/media", status_code=201)
async def admin_media(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = require_admin(conn, request, authorization)
    body = await read_json(request)
    filename = text_field(body, "filename", 128)
    content_b64 = text_field(body, "content_b64", 1_400_000)
    ext = os.path.splitext(filename)[1].lower()
    kind = IMAGE_TYPES.get(ext)
    if not kind:
        audit(request, "media_upload_rejected", "disallowed_extension", acct["username"], ext or "none")
        raise HTTPException(status_code=415, detail="unsupported_media_type")
    try:
        data = base64.b64decode(content_b64, validate=True)
    except ValueError:
        audit(request, "media_upload_rejected", "invalid_content", acct["username"], ext)
        raise HTTPException(status_code=400, detail="invalid_content")
    if not data or len(data) > MAX_MEDIA_BYTES or not kind[1](data):
        audit(request, "media_upload_rejected", "content_mismatch", acct["username"], ext)
        raise HTTPException(status_code=400, detail="content_mismatch")
    stored = f"{secrets.token_hex(16)}.{kind[0]}"
    fd = os.open(os.path.join(MEDIA_DIR, stored), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    audit(request, "media_upload_accepted", "accepted", acct["username"], stored, size=len(data))
    return {"url": f"/media/{stored}"}


@app.get("/media/{name}")
def media(name: str):
    # 層3：乱数名の画像だけを、画像の Content-Type で返す（実行しない）
    m = MEDIA_NAME_RE.match(name)
    full = os.path.join(MEDIA_DIR, name)
    if not m or not os.path.isfile(full):
        raise HTTPException(status_code=404, detail="not_found")
    return FileResponse(
        full,
        media_type=MEDIA_TYPES[m.group(1)],
        headers={"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'"},
    )


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})
