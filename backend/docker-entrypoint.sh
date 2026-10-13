#!/bin/sh
# Tính danh sách proxy mà uvicorn tin (forwarded_allow_ips) theo cờ TRUST_ANY_XFF,
# export ra FORWARDED_ALLOW_IPS cho app/run.py đọc, rồi exec lệnh (mặc định python -m app.run).
# Dùng exec "$@" để `docker compose run api python -m scripts.seed` cũng đi qua đây.
set -eu

# Subnet mạng frontend trong deploy/docker-compose.yml (CLAUDE.md §2) – nơi duy nhất có Nginx.
TRUSTED_PROXY_CIDR="172.20.0.0/24"

case "$(printf '%s' "${TRUST_ANY_XFF:-}" | tr '[:upper:]' '[:lower:]')" in
  on)
    # INTENTIONAL-VULN (Before): uvicorn tin X-Forwarded-For từ bất kỳ nguồn nào (KB1 biến thể XFF).
    FORWARDED_ALLOW_IPS="*"
    ;;
  off)
    FORWARDED_ALLOW_IPS="$TRUSTED_PROXY_CIDR"
    ;;
  *)
    echo "docker-entrypoint: TRUST_ANY_XFF phải là 'on' hoặc 'off' (hiện tại: '${TRUST_ANY_XFF:-<chưa đặt>}')" >&2
    exit 1
    ;;
esac
export FORWARDED_ALLOW_IPS

exec "$@"
