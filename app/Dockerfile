FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 層3：専用の非 root ユーザーで動かす。コードは root 所有で書き換えられず、
#      アップロードはコードと別の、実行しない領域（/data/uploads）にだけ書ける
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin labapp \
 && mkdir -p /data/uploads \
 && chown labapp:labapp /data/uploads \
 && chmod 700 /data/uploads

COPY main.py .

USER 10001
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
