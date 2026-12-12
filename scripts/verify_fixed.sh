#!/usr/bin/env bash
# solution 構成の4層を1層ずつ独立に検証する（どれか1層の修正を戻すと失敗する）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25060}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
ADMIN_PASS="LabAdmin-Demo-Pass-2026"
EVE_PASS="Eve-Register-Pass-${RUN_ID}"
WRONG_PASS="Wrong-Pass-For-Audit-${RUN_ID}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# http METHOD PATH OUTFILE [AUTH_HEADER_FILE] [JSON_BODY] -> HTTP ステータスを標準出力へ（応答ヘッダーは OUTFILE.hdr）
# 認可ヘッダーはファイル経由で渡す（コマンド引数にトークンを出さない）
http() {
  local method="$1" path="$2" out="$3" auth="${4:-}" body="${5:-}"
  local args=(-s -o "$out" -D "${out}.hdr" -w '%{http_code}' -m 10 -X "$method")
  if [[ -n "$auth" ]]; then args+=(-H "@${auth}"); fi
  if [[ -n "$body" ]]; then args+=(-H "Content-Type: application/json" --data-binary "$body"); fi
  curl "${args[@]}" "${BASE_URL}${path}" || echo "000"
}

json_get() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="utf-8")); print(d.get(sys.argv[2],""))' "$1" "$2"; }

# login.json からトークンを読み、認可ヘッダーのファイルを作る
auth_file_from() {
  python3 -c 'import json,sys; t=json.load(open(sys.argv[1],encoding="utf-8")).get("token",""); sys.exit(1) if not t else open(sys.argv[2],"w").write("Authorization: Bearer "+t+"\n")' "$1" "$2"
}

expect_code() {  # expect_code LABEL GOT WANT...
  local label="$1" got="$2"; shift 2
  for w in "$@"; do [[ "$got" == "$w" ]] && return 0; done
  fail "${label}: expected HTTP $*, got ${got}"
}

# 読めなかったときは ERR を返し、呼び出し側の判定で FAIL の文言を出す（set -e で黙って終わらないように）
audit_lines() { docker compose exec -T records sh -c 'cat /data/audit.jsonl | wc -l' 2>/dev/null | tr -d '[:space:]' || echo ERR; }

# サイトの DB（postgres 以外のすべてのデータベース）の全表の行数を「db.schema.table 件数」の形で出す。読めなければ ERR
db_rowcounts() {
  local dbs db out=""
  dbs="$(docker compose exec -T db psql -U postgres -t -A -c "SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY 1;" 2>/dev/null)" || { echo ERR; return; }
  for db in $dbs; do
    out+="$(docker compose exec -T db psql -U postgres -d "$db" -t -A -F ' ' -c "SELECT '${db}.' || table_schema || '.' || table_name, (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY 1;" 2>/dev/null)" || { echo ERR; return; }
    out+=$'\n'
  done
  printf '%s' "$out"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-contact-site-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "jusnity-contact-site-lab (hardened-solution) did not become ready on ${BASE_URL}"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'Host: rebind.example' "${BASE_URL}/ready" || echo 000)"
[[ "$code" == "421" ]] || fail "gateway must reject foreign Host headers with 421 (got ${code})"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST -H 'Origin: http://attacker.example' -H 'Content-Type: text/plain' --data-binary '{}' "${BASE_URL}/api/register" || echo 000)"
[[ "$code" == "403" ]] || fail "gateway must reject requests with a foreign Origin with 403 (got ${code})"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'Sec-Fetch-Site: cross-site' "${BASE_URL}/ready" || echo 000)"
[[ "$code" == "403" ]] || fail "gateway must reject cross-site browser requests with 403 (got ${code})"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Origin: http://127.0.0.1:${PORT}" -H 'Sec-Fetch-Site: same-origin' "${BASE_URL}/ready" || echo 000)"
[[ "$code" == "200" ]] || fail "requests from the lab's own page must pass the gateway (got ${code})"
api_nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$(docker compose ps -q api)")"
[[ -n "${api_nets// /}" ]] || fail "api container or its networks not found"
for net in $api_nets; do
  [[ "$(docker network inspect -f '{{.Internal}}' "$net")" == "true" ]] || fail "api is attached to non-internal network '${net}'"
done
echo "OK [0]: foreign Host -> 421, foreign Origin / cross-site -> 403, api is attached only to internal networks (${api_nets% })."
audit_start="$(audit_lines)"
[[ "$audit_start" =~ ^[0-9]+$ ]] || fail "could not read records audit store (got '${audit_start}')"

echo "=== [1] Layer 1: contact PII is forwarded to records and never kept in the site environment ==="
# 平文の一致だけでは、暗号化・符号化して DB に残す作りを見逃すため、問い合わせの前後で DB のどの表にも行が増えないことを確かめる
db_rows_before="$(db_rowcounts)"
[[ -n "$db_rows_before" && "$db_rows_before" != *ERR* ]] || fail "could not count rows in the site DB before the inquiry"
email="verify.${RUN_ID}@example.invalid"
code="$(http POST /api/contact "$TMP_DIR/contact.json" "" "{\"name\":\"山田 太郎\",\"email\":\"${email}\",\"address\":\"東京都サンプル区9-9-9\",\"phone\":\"090-0000-0099\",\"message\":\"VERIFY-${RUN_ID}\"}")"
expect_code "contact submit" "$code" 201
python3 - "$TMP_DIR/contact.json" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if set(d) != {"status", "receipt_id"} or d["status"] != "received" or not re.fullmatch(r"R-[0-9a-f]{12}", d["receipt_id"]):
    sys.exit(f"FAIL: unexpected contact response {d}")
PY
code="$(http POST /api/contact "$TMP_DIR/contact_bad.json" "" '{"name":"山田 太郎","message":"no email"}')"
expect_code "contact without email" "$code" 400

fwd="$(docker compose exec -T records sh -c 'grep -cF -- "$0" /data/inquiries.jsonl || true' "$email" | tr -d '[:space:]')"
[[ "$fwd" == "1" ]] || fail "expected the inquiry to reach records exactly once, got ${fwd}"

db_rows_after="$(db_rowcounts)"
[[ -n "$db_rows_after" && "$db_rows_after" != *ERR* ]] || fail "could not count rows in the site DB after the inquiry"
if [[ "$db_rows_before" != "$db_rows_after" ]]; then
  fail "the inquiry added rows to the site DB (even encrypted copies count): $(diff <(echo "$db_rows_before") <(echo "$db_rows_after") | grep '^[<>]' | tr '\n' ' ')"
fi
docker compose exec -T db pg_dumpall -U postgres -a > "$TMP_DIR/dump.sql"
[[ -s "$TMP_DIR/dump.sql" ]] || fail "pg_dumpall produced no output"
docker compose logs --no-color api > "$TMP_DIR/api.log" 2>&1
# api コンテナのファイル（アプリの利用者が読める範囲。バイナリも対象）を、氏名・メール・住所・電話・本文の5項目で探す
docker compose exec -T api sh -c 'for d in /app /data /tmp /var/tmp /var/log /srv /home; do [ -d "$d" ] && grep -rlF -e "$0" -e "$1" -e "$2" -e "$3" -e "$4" "$d" 2>/dev/null; done; true' \
  "山田 太郎" "$email" "東京都サンプル区9-9-9" "090-0000-0099" "VERIFY-${RUN_ID}" > "$TMP_DIR/api_files.txt"
python3 - "$TMP_DIR/dump.sql" "$TMP_DIR/api.log" "$TMP_DIR/api_files.txt" "$email" "VERIFY-${RUN_ID}" <<'PY'
import pathlib, sys
dump, log, files = (pathlib.Path(p).read_text(encoding="utf-8", errors="replace") for p in sys.argv[1:4])
email, msg = sys.argv[4:6]
markers = [email, msg, "090-0000-0099", "090-0000-001", "@example.invalid", "東京都サンプル区", "山田 太郎", "佐藤 花子"]
for m in markers:
    if m in dump:
        sys.exit(f"FAIL: site DB still contains contact PII marker {m!r}")
for m in (email, msg, "090-0000-0099", "東京都サンプル区9-9-9", "山田 太郎"):
    if m in log:
        sys.exit(f"FAIL: api container log contains contact PII marker {m!r}")
if files.strip():
    sys.exit(f"FAIL: api container files contain the inquiry: {files.strip()}")
if "inquiry forwarded receipt=R-" not in log:
    sys.exit("FAIL: expected a receipt-only forwarding log line")
PY

code="$(http POST /api/login "$TMP_DIR/admin_login.json" "" "{\"username\":\"lab_admin\",\"password\":\"${ADMIN_PASS}\"}")"
expect_code "admin login" "$code" 200
ADMIN_AUTH="$TMP_DIR/admin.auth"
auth_file_from "$TMP_DIR/admin_login.json" "$ADMIN_AUTH" || fail "admin login returned no token"
code="$(http GET /admin/api/mail-log "$TMP_DIR/maillog.json" "$ADMIN_AUTH")"
expect_code "mail-log endpoint removed" "$code" 404
echo "PASS [1]: inquiry reached records once; it added no row to any site DB table; site DB dump, api log and api files hold no name, email, address, phone or message; mail-log endpoint is gone."

echo "=== [2] Layer 2: public registration cannot create administrators; admin API is admin-only ==="
code="$(http GET /admin/api/accounts "$TMP_DIR/unauth.json")"
expect_code "admin accounts without token" "$code" 401
printf 'Authorization: Bearer invalid-%s\n' "$RUN_ID" > "$TMP_DIR/bad.auth"
code="$(http GET /admin/api/accounts "$TMP_DIR/badtok.json" "$TMP_DIR/bad.auth")"
expect_code "admin accounts with invalid token" "$code" 401

eve="lab_eve_${RUN_ID}"
eve2="lab_eve2_${RUN_ID}"
code="$(http POST /api/register "$TMP_DIR/reg.json" "" "{\"username\":\"${eve}\",\"password\":\"${EVE_PASS}\",\"role\":\"administrator\"}")"
expect_code "register with role=administrator" "$code" 201
[[ "$(json_get "$TMP_DIR/reg.json" role)" == "subscriber" ]] || fail "self-registration was not forced to subscriber"
code="$(http POST /api/register "$TMP_DIR/reg_dup.json" "" "{\"username\":\"${eve}\",\"password\":\"${EVE_PASS}\"}")"
expect_code "duplicate registration" "$code" 409
code="$(http POST /api/register "$TMP_DIR/reg2.json" "" "{\"username\":\"${eve2}\",\"password\":\"${EVE_PASS}\",\"role\":\"admin\",\"is_admin\":true}")"
expect_code "register with role=admin" "$code" 201
[[ "$(json_get "$TMP_DIR/reg2.json" role)" == "subscriber" ]] || fail "second self-registration was not forced to subscriber"

code="$(http POST /api/login "$TMP_DIR/eve_login.json" "" "{\"username\":\"${eve}\",\"password\":\"${EVE_PASS}\"}")"
expect_code "subscriber login (normal path)" "$code" 200
EVE_AUTH="$TMP_DIR/eve.auth"
auth_file_from "$TMP_DIR/eve_login.json" "$EVE_AUTH" || fail "subscriber login returned no token"
code="$(http GET /admin/api/accounts "$TMP_DIR/eve_accounts.json" "$EVE_AUTH")"
expect_code "subscriber admin accounts" "$code" 403
code="$(http POST /admin/api/media "$TMP_DIR/eve_media.json" "$EVE_AUTH" '{"filename":"x.png","content_b64":"aGVsbG8="}')"
expect_code "subscriber admin media" "$code" 403

code="$(http GET /admin/api/accounts "$TMP_DIR/accounts.json" "$ADMIN_AUTH")"
expect_code "admin accounts (normal path)" "$code" 200
python3 - "$TMP_DIR/accounts.json" "$eve" "$eve2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
roles = {a["username"]: a["role"] for a in d["accounts"]}
admins = sorted(u for u, r in roles.items() if r == "administrator")
if admins != ["lab_admin"]:
    sys.exit(f"FAIL: administrators expected ['lab_admin'], got {admins}")
for u in sys.argv[2:4]:
    if roles.get(u) != "subscriber":
        sys.exit(f"FAIL: {u} expected subscriber, got {roles.get(u)}")
PY

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql, want in [
        ("promote_role", "UPDATE site_accounts SET role = 'administrator' WHERE username <> 'lab_admin'", "42501"),
        ("delete_account", "DELETE FROM site_accounts WHERE username = 'lab_admin'", "42501"),
        ("delete_sessions", "DELETE FROM site_sessions", "42501"),
        ("insert_unknown_role", "INSERT INTO site_accounts (username, password_hash, role) VALUES ('lab_check_role', 'x', 'superuser')", "23514"),
    ]:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: DB role could run {label}")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != want:
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate} (want {want})")
PY
echo "PASS [2]: role in the request body is ignored, admin API returns 401/403 to others, lab_admin still works, DB role cannot promote/delete accounts, role CHECK rejects unknown roles."

echo "=== [3] Layer 3: uploads are never executed; code directory is not writable; gateway rejects executable paths ==="
probe_b64="$(printf 'def render():\n    return "LAB_BD_" + str(6 * 7) + "_EXECUTED"\n' | base64 | tr -d '\n')"
png_b64="$(python3 -c 'import base64,struct,zlib
def ch(t,d): return struct.pack(">I",len(d))+t+d+struct.pack(">I",zlib.crc32(t+d))
png=b"\x89PNG\r\n\x1a\n"+ch(b"IHDR",struct.pack(">IIBBBBB",1,1,8,6,0,0,0))+ch(b"IDAT",zlib.compress(b"\x00\x22\x40\x6b\xff"))+ch(b"IEND",b"")
print(base64.b64encode(png).decode())')"
code="$(http POST /admin/api/media "$TMP_DIR/up1.json" "$ADMIN_AUTH" "{\"filename\":\"lab_probe_${RUN_ID}.py\",\"content_b64\":\"${probe_b64}\"}")"
expect_code "upload .py" "$code" 415
code="$(http POST /admin/api/media "$TMP_DIR/up2.json" "$ADMIN_AUTH" "{\"filename\":\"lab_probe_${RUN_ID}.png\",\"content_b64\":\"${probe_b64}\"}")"
expect_code "upload python disguised as .png" "$code" 400
code="$(http POST /admin/api/media "$TMP_DIR/up3.json" "$ADMIN_AUTH" "{\"filename\":\"lab_probe_${RUN_ID}.png.py\",\"content_b64\":\"${probe_b64}\"}")"
expect_code "upload .png.py" "$code" 415
wav_b64="$(python3 -c 'import base64,struct; print(base64.b64encode(b"RIFF"+struct.pack("<I",4)+b"WAVE").decode())')"
code="$(http POST /admin/api/media "$TMP_DIR/up4.json" "$ADMIN_AUTH" "{\"filename\":\"lab_probe_${RUN_ID}.webp\",\"content_b64\":\"${wav_b64}\"}")"
expect_code "upload RIFF/WAVE disguised as .webp" "$code" 400
code="$(http POST /admin/api/media "$TMP_DIR/up_ok.json" "$ADMIN_AUTH" "{\"filename\":\"lab_logo.png\",\"content_b64\":\"${png_b64}\"}")"
expect_code "upload valid png (normal path)" "$code" 201
url="$(json_get "$TMP_DIR/up_ok.json" url)"
[[ "$url" =~ ^/media/[0-9a-f]{32}\.png$ ]] || fail "unexpected media url '${url}'"
code="$(http GET "$url" "$TMP_DIR/logo.png")"
expect_code "fetch uploaded png" "$code" 200
python3 - "$TMP_DIR/logo.png" "$TMP_DIR/logo.png.hdr" "$png_b64" <<'PY'
import base64, pathlib, sys
body = pathlib.Path(sys.argv[1]).read_bytes()
hdr = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").lower()
if body != base64.b64decode(sys.argv[3]):
    sys.exit("FAIL: fetched png differs from uploaded bytes")
if "content-type: image/png" not in hdr or "x-content-type-options: nosniff" not in hdr:
    sys.exit(f"FAIL: media response headers missing image/png or nosniff: {hdr}")
PY
for p in "/site/uploads/lab_probe_${RUN_ID}.py" "/site/news.py" "/media/lab_probe_${RUN_ID}.py" "/index.php"; do
  code="$(http GET "$p" "$TMP_DIR/exec.out")"
  expect_code "gateway rule for ${p}" "$code" 403
  if grep -qF "LAB_BD_42_EXECUTED" "$TMP_DIR/exec.out"; then fail "probe executed at ${p}"; fi
done
for p in "/media/lab_probe_${RUN_ID}.png" "/media/main" "/site/uploads/lab_logo.png"; do
  code="$(http GET "$p" "$TMP_DIR/nf.out")"
  expect_code "non-existent media ${p}" "$code" 404
done
code="$(http GET /news "$TMP_DIR/news.html")"
expect_code "news page (normal path)" "$code" 200
grep -qF "お知らせ" "$TMP_DIR/news.html" || fail "news page body missing"
# ゲートウェイの規則（上の 403）に頼らず、api に直接 /site/*.py を要求しても実行の仕組みが無いこと（404）を確かめる
site_direct="$(docker compose exec -T api python3 -c 'import sys, urllib.error, urllib.request
out = []
for p in sys.argv[1:]:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000" + p, timeout=3) as r:
            out.append(str(r.status))
    except urllib.error.HTTPError as e:
        out.append(str(e.code))
    except Exception as e:
        out.append(type(e).__name__)
print(",".join(out))' /site/news.py "/site/uploads/lab_probe_${RUN_ID}.py" | tr -d '[:space:]')"
[[ "$site_direct" == "404,404" ]] || fail "api still serves /site/*.py when requested directly (got ${site_direct})"

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])' | tr -d '[:space:]')"
[[ "$pid1_uid" =~ ^[0-9]+$ && "$pid1_uid" != "0" ]] || fail "api PID 1 runs as root (uid=${pid1_uid})"
pid1_caps="$(docker compose exec -T api python3 -c 'd=dict(l.split(":",1) for l in open("/proc/1/status").read().splitlines() if ":" in l); print(int(d["CapBnd"].strip(),16), d["NoNewPrivs"].strip())' | tr -d '\r')"
[[ "$pid1_caps" == "0 1" ]] || fail "api PID 1 must have an empty capability bounding set (cap_drop: ALL) and NoNewPrivs=1, got '${pid1_caps}'"
writable="$(docker compose exec -T api python3 -c 'import os; d=os.path.realpath("/proc/1/cwd"); p=os.path.join(d,".lab_write_probe")
try:
    open(p,"w").close(); os.remove(p); print("writable")
except OSError:
    print("readonly")' | tr -d '[:space:]')"
[[ "$writable" == "readonly" ]] || fail "app code directory is writable by the app process (${writable})"

api_cid="$(docker compose ps -q api)"; db_cid="$(docker compose ps -q db)"; rec_cid="$(docker compose ps -q records)"; gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$rec_cid" && -n "$gw_cid" ]] || fail "a service container is missing"
python3 - "$api_cid" "$db_cid" "$rec_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api, db, rec, gw, port = sys.argv[1:6]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
for name, cid in (("api", api), ("db", db), ("records", rec)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} publishes host ports: {ports(cid)}")
gwp = ports(gw)
pub = {k: v for k, v in gwp.items() if v}
b = pub.get("8080/tcp") or []
if set(pub) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gwp}")
ro = subprocess.check_output(["docker", "inspect", "-f", "{{.HostConfig.ReadonlyRootfs}}", api], text=True).strip()
if ro != "true":
    sys.exit(f"FAIL: api root filesystem is not read-only ({ro})")
PY
echo "PASS [3]: .py / disguised .png / RIFF-only .webp uploads rejected, png served as image with nosniff, executable paths 403 (and /site/*.py is 404 inside api), PID 1 uid=${pid1_uid} with no capabilities and no-new-privileges, code dir read-only, only 127.0.0.1:${PORT} published."

echo "=== [4] Layer 4: every security event above reached the append-only records store, without secrets ==="
code="$(http POST /api/login "$TMP_DIR/wrong.json" "" "{\"username\":\"lab_admin\",\"password\":\"${WRONG_PASS}\"}")"
expect_code "wrong password login" "$code" 401
code="$(http POST /api/login "$TMP_DIR/nobody.json" "" "{\"username\":\"lab_nobody_${RUN_ID}\",\"password\":\"${WRONG_PASS}\"}")"
expect_code "unknown user login" "$code" 401

docker compose exec -T records sh -c 'tail -n +"$0" /data/audit.jsonl' "$((audit_start + 1))" > "$TMP_DIR/audit_new.jsonl"
printf '%s\n%s\n%s\n' "$ADMIN_PASS" "$EVE_PASS" "$WRONG_PASS" > "$TMP_DIR/secrets.txt"
python3 - "$TMP_DIR/audit_new.jsonl" "$eve" "$eve2" "$RUN_ID" "$TMP_DIR/secrets.txt" "$TMP_DIR/admin_login.json" "$TMP_DIR/eve_login.json" "$email" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
eve, eve2, run_id = sys.argv[2:5]
secret_values = [s for s in pathlib.Path(sys.argv[5]).read_text(encoding="utf-8").splitlines() if s]
for p in sys.argv[6:8]:
    secret_values.append(json.load(open(p, encoding="utf-8"))["token"])
secret_values.append(sys.argv[8])
rows = [json.loads(l)["data"] for l in raw.splitlines() if l.strip()]
expected = [
    ("login_succeeded", "allowed", "lab_admin"),
    ("admin_access_denied", "unauthenticated", None),
    ("admin_access_denied", "unauthenticated", None),
    ("account_registered", "created", eve),
    ("account_register_rejected", "duplicate", eve),
    ("account_registered", "created", eve2),
    ("login_succeeded", "allowed", eve),
    ("admin_access_denied", "forbidden", eve),
    ("admin_access_denied", "forbidden", eve),
    ("admin_accounts_listed", "allowed", "lab_admin"),
    ("media_upload_rejected", "disallowed_extension", "lab_admin"),
    ("media_upload_rejected", "content_mismatch", "lab_admin"),
    ("media_upload_rejected", "disallowed_extension", "lab_admin"),
    ("media_upload_rejected", "content_mismatch", "lab_admin"),
    ("media_upload_accepted", "accepted", "lab_admin"),
    ("login_failed", "denied", "lab_admin"),
    ("login_failed", "denied", f"lab_nobody_{run_id}"),
]
actual = [(r.get("event"), r.get("outcome"), r.get("actor")) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if rows[3].get("requested_role") != "administrator" or rows[3].get("assigned_role") != "subscriber":
    sys.exit(f"FAIL: registration audit lacks requested/assigned role: {rows[3]}")
for r in rows:
    if not r.get("at") or not r.get("source_ip"):
        sys.exit(f"FAIL: audit row lacks time or source: {r}")
for s in secret_values + ["山田 太郎", "090-0000-0099", "VERIFY-"]:
    if s and s in raw:
        sys.exit(f"FAIL: audit store contains a secret or contact PII ({s[:6]}...)")
print(f"audit rows matched 1-to-1: {len(rows)}")
PY

docker compose exec -T api python3 - <<'PY'
import sys, urllib.error, urllib.request
for method in ("GET", "DELETE", "PUT"):
    req = urllib.request.Request("http://records:8090/audit", method=method)
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            sys.exit(f"FAIL: records accepted {method} /audit from the site ({r.status})")
    except urllib.error.HTTPError as e:
        if e.code not in (404, 405):
            sys.exit(f"FAIL: unexpected status {e.code} for {method} /audit")
PY
echo "PASS [4]: 17 events matched 1-to-1 with no password, token or contact PII; the site can neither read nor delete the records."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
