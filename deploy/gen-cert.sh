#!/usr/bin/env bash
# Sinh cert TLS tự ký (EC P-256) cho Nginx:
#   deploy/nginx/certs/server.crt, deploy/nginx/certs/server.key
# SAN mặc định: DNS:minishop.lab, DNS:localhost, IP:192.168.50.30 (Web Server), IP:127.0.0.1
#
# Cách dùng:
#   deploy/gen-cert.sh                                  SAN mặc định
#   deploy/gen-cert.sh IP:192.168.50.31 DNS:shop.lab    thêm SAN
#   deploy/gen-cert.sh --force [SAN ...]                ghi đè cert cũ không hỏi
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash trên Windows: không đổi "/CN=..." thành đường dẫn

CN="minishop.lab"
DEFAULT_SAN=("DNS:minishop.lab" "DNS:localhost" "IP:192.168.50.30" "IP:127.0.0.1")
DAYS=825
CERT_DIR="$(cd "$(dirname "$0")" && pwd)/nginx/certs"
CERT="$CERT_DIR/server.crt"
KEY="$CERT_DIR/server.key"

die() { echo "gen-cert: $*" >&2; exit 1; }

force=0
extra_san=()
for arg in "$@"; do
  case "$arg" in
    -f|--force) force=1 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    DNS:?*|IP:?*) extra_san+=("$arg") ;;
    *) die "tham số không hợp lệ: $arg (SAN phải có dạng DNS:tên hoặc IP:địa_chỉ)" ;;
  esac
done

command -v openssl >/dev/null || die "cần cài openssl"

if [[ -e "$CERT" || -e "$KEY" ]] && (( ! force )); then
  if [[ -t 0 ]]; then
    read -r -p "Đã có cert trong $CERT_DIR. Ghi đè? [y/N] " answer
    [[ "$answer" == [yY] ]] || { echo "Giữ nguyên cert cũ."; exit 0; }
  else
    die "đã có cert trong $CERT_DIR; chạy lại với --force để ghi đè"
  fi
fi

san_list=("${DEFAULT_SAN[@]}" "${extra_san[@]}")
san="$(IFS=,; echo "${san_list[*]}")"

mkdir -p "$CERT_DIR"
# Từ đây openssl chỉ nhận đường dẫn tương đối: openssl bản Windows không mở được
# đường dẫn có dấu (repo nằm trong "Đồ án Chuyên ngành").
cd "$CERT_DIR"
tmp="$(mktemp -d .tmp.XXXXXX)"
trap 'rm -rf "$CERT_DIR/$tmp"' EXIT

(
  umask 077
  openssl req -x509 -nodes -sha256 -days "$DAYS" \
    -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$tmp/server.key" -out "$tmp/server.crt" \
    -subj "/CN=$CN" \
    -addext "subjectAltName=$san" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=serverAuth" \
    2>/dev/null
)
# Nginx master trong container chạy root nên đọc được key 0600.
chmod 0600 "$tmp/server.key"
chmod 0644 "$tmp/server.crt"
mv -f "$tmp/server.key" server.key
mv -f "$tmp/server.crt" server.crt

fingerprint="$(openssl x509 -in server.crt -noout -fingerprint -sha256 | cut -d= -f2)"

cat <<EOF
Đã sinh cert tự ký (hạn $DAYS ngày):
  $CERT   mode 0644
  $KEY    mode 0600
  CN=$CN
  SAN: $san
  SHA-256: $fingerprint

Tiếp theo:
  - docker-compose.yml mount deploy/nginx/certs vào Nginx (bước 7)
  - Client tự ký: curl -k, httpx verify=False, hoặc tin cert này trên Client/Kali
deploy/nginx/certs/ đã nằm trong .gitignore – KHÔNG commit cert/khóa.
EOF
