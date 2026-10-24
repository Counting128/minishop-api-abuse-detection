#!/usr/bin/env bash
# Sinh cặp khóa EC P-256 (ES256) ký access token (CLAUDE.md §7):
#   deploy/keys/jwt_private.pem  – PKCS#8 PEM, KHÔNG passphrase
#   deploy/keys/jwt_public.pem   – SubjectPublicKeyInfo PEM
# Compose mount deploy/keys vào /run/keys (read-only); app chạy bằng UID 10001.
#
# Cách dùng:
#   sudo deploy/gen-keys.sh        Web Server: private 0400, chủ sở hữu UID 10001 (khuyến nghị)
#   deploy/gen-keys.sh             Máy dev (Docker Desktop): private 0644, có cảnh báo
#   deploy/gen-keys.sh --force     Ghi đè khóa cũ không hỏi
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash trên Windows: không đổi đường dẫn trong tham số openssl

APP_UID=10001  # khớp ARG APP_UID trong backend/Dockerfile
KEY_DIR="$(cd "$(dirname "$0")" && pwd)/keys"
PRIVATE="$KEY_DIR/jwt_private.pem"
PUBLIC="$KEY_DIR/jwt_public.pem"

die() { echo "gen-keys: $*" >&2; exit 1; }

force=0
case "${1:-}" in
  "") ;;
  -f|--force) force=1 ;;
  -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) die "tham số không hợp lệ: $1 (dùng --force hoặc --help)" ;;
esac

command -v openssl >/dev/null || die "cần cài openssl"

if [[ -e "$PRIVATE" || -e "$PUBLIC" ]] && (( ! force )); then
  if [[ -t 0 ]]; then
    read -r -p "Đã có khóa trong $KEY_DIR. Ghi đè? Mọi access token đang lưu hành sẽ mất hiệu lực. [y/N] " answer
    [[ "$answer" == [yY] ]] || { echo "Giữ nguyên khóa cũ."; exit 0; }
  else
    die "đã có khóa trong $KEY_DIR; chạy lại với --force để ghi đè"
  fi
fi

mkdir -p "$KEY_DIR"
# UID 10001 phải đi vào được thư mục (quyền x) thì mới đọc được file bên trong.
chmod 0755 "$KEY_DIR"
# Từ đây openssl chỉ nhận đường dẫn tương đối: openssl bản Windows không mở được
# đường dẫn có dấu (repo nằm trong "Đồ án Chuyên ngành").
cd "$KEY_DIR"

# Sinh vào thư mục tạm cạnh đích rồi mv: lỗi giữa chừng không để lại cặp khóa lệch nhau.
tmp="$(mktemp -d .tmp.XXXXXX)"
trap 'rm -rf "$KEY_DIR/$tmp"' EXIT

(
  umask 077
  openssl genpkey -algorithm EC \
    -pkeyopt ec_paramgen_curve:P-256 \
    -pkeyopt ec_param_enc:named_curve \
    -out "$tmp/private.pem"
)
openssl pkey -in "$tmp/private.pem" -pubout -out "$tmp/public.pem"
chmod 0644 "$tmp/public.pem"

if [[ "$(id -u)" -eq 0 ]]; then
  chown "$APP_UID:$APP_UID" "$tmp/private.pem"
  chmod 0400 "$tmp/private.pem"
  private_mode="0400, chủ sở hữu UID $APP_UID (chỉ app trong container và root đọc được)"
else
  # Không phải root thì không chown sang UID 10001 được: mở quyền đọc cho mọi user.
  chmod 0644 "$tmp/private.pem"
  private_mode="0644 (mọi user trên máy này đọc được – chỉ chấp nhận trên máy dev)"
fi

mv -f "$tmp/private.pem" jwt_private.pem
mv -f "$tmp/public.pem" jwt_public.pem

fingerprint="$(openssl pkey -pubin -in jwt_public.pem -outform DER | openssl dgst -sha256 | awk '{print $NF}')"

cat <<EOF
Đã sinh cặp khóa ES256 (P-256):
  $PRIVATE   mode $private_mode
  $PUBLIC    mode 0644
  SHA-256 khóa công khai: $fingerprint

Tiếp theo:
  - .env giữ JWT_PRIVATE_KEY_PATH=/run/keys/jwt_private.pem, JWT_PUBLIC_KEY_PATH=/run/keys/jwt_public.pem
  - docker-compose.yml mount deploy/keys vào /run/keys:ro
  - Đổi khóa thì khởi động lại API: docker compose ... restart api
deploy/keys/ đã nằm trong .gitignore – KHÔNG commit khóa.
EOF

if [[ "$(id -u)" -ne 0 ]]; then
  echo "CẢNH BÁO: trên Web Server hãy chạy 'sudo deploy/gen-keys.sh' để private key là 0400, chủ UID $APP_UID." >&2
fi
