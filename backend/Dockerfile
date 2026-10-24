# syntax=docker/dockerfile:1
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

# User không phải root, UID cố định: thư mục log trên Web Server phải chown cho UID này,
# và file khóa trong deploy/keys/ phải đọc được bởi UID này (xem docs/lab-setup.md).
ARG APP_UID=10001
RUN groupadd --system --gid "${APP_UID}" app \
 && useradd --system --uid "${APP_UID}" --gid app --no-create-home --shell /usr/sbin/nologin app \
 && mkdir -p /var/log/minishop \
 && chown app:app /var/log/minishop

WORKDIR /srv

# Cài thư viện trước, COPY code sau: sửa code không làm mất cache layer pip.
# --only-binary: mọi gói đã được xác nhận có wheel cp313/abi3, không biên dịch trong image.
# constraints.txt (pip freeze end-to-end) khóa cả gói kéo theo để Before/After tái lập được.
# Sinh lại: docker compose ... exec api pip freeze > backend/constraints.txt
COPY requirements.txt constraints.txt ./
RUN pip install --only-binary=:all: -c constraints.txt -r requirements.txt

COPY --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY app/ ./app/
COPY scripts/ ./scripts/

USER ${APP_UID}:${APP_UID}

# 8000: server chính (chỉ Nginx gọi, KHÔNG publish ra host); 8081: server internal.
EXPOSE 8000 8081

# Image slim không có curl: dùng Python. urlopen ném lỗi khi status không phải 2xx.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["python", "-m", "app.run"]
