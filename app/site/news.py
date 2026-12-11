# 公開ディレクトリに置かれた動的ページ（/site/news.py へのアクセスのたびに実行される）
NEWS = [
    ("2026-04-01", "デモ株式会社のサイトを公開しました（架空）"),
    ("2026-06-01", "夏季休業のお知らせ（架空）"),
]


def render():
    items = "".join(f"<li>{d} {t}</li>" for d, t in NEWS)
    return f"<!doctype html><html lang='ja'><meta charset='utf-8'><h1>お知らせ</h1><ul>{items}</ul></html>"
