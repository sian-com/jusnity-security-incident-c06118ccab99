FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY site ./site

EXPOSE 8000
# 構造要因3：root のまま動き、コードと公開ディレクトリ（site/uploads）がアプリから書き換えられる
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
