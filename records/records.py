"""サイトの外にある「業務側の受付・記録保管」役の小さなサービス（教材用・標準ライブラリのみ）。

- POST /inquiries : 問い合わせの受け取り（業務側の受付窓口の代わり）
- POST /audit     : セキュリティ記録の受け取り（追記専用）
- GET  /health    : 固有のヘルス識別子

読み出し・削除の API は持たない（サイト側から書き込めても読み戻し・消去はできない）。
保管内容は docker compose exec records cat /data/<kind>.jsonl で確認する。
"""
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA_DIR = os.environ.get("RECORDS_DATA_DIR", "/data")
PORT = int(os.environ.get("RECORDS_PORT", "8090"))
MAX_BODY = 64 * 1024
KINDS = {"/inquiries": "inquiries", "/audit": "audit"}
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-records"
    sys_version = ""

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"status": "ok", "service": "jusnity-lab-records"})
            return
        self._send(404, {"detail": "not_found"})

    def do_POST(self):
        kind = KINDS.get(self.path)
        if not kind:
            self._send(404, {"detail": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self._send(400, {"detail": "bad_length"})
            return
        try:
            obj = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, {"detail": "bad_json"})
            return
        if not isinstance(obj, dict):
            self._send(400, {"detail": "bad_json"})
            return
        rec = {"received_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "data": obj}
        with LOCK:
            with open(os.path.join(DATA_DIR, f"{kind}.jsonl"), "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self._send(201, {"stored": kind})

    def do_PUT(self):
        self._send(405, {"detail": "method_not_allowed"})

    do_DELETE = do_PUT
    do_PATCH = do_PUT

    def log_message(self, fmt, *args):  # 本文を標準出力へ書かない
        return


def main() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    for kind in KINDS.values():
        open(os.path.join(DATA_DIR, f"{kind}.jsonl"), "a", encoding="utf-8").close()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
