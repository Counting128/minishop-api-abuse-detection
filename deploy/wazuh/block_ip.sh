#!/bin/bash
# block_ip.sh — Wazuh active response: chặn IP bằng Nginx blocklist.map
#
# Wazuh gọi script này khi rule 100210 (stuffing_suspect) hoặc 100241 (hammering).
# Luồng: nhận JSON alert từ stdin → lấy srcip → ghi vào blocklist.map → nginx reload → 15 phút sau gỡ.

set -euo pipefail

# ── Cấu hình ──
BLOCKLIST="/home/mini-shop-vm/DoAnCN/deploy/nginx/blocklist.map"
BLOCK_DURATION=900
LOCK_DIR="/tmp/minishop-block"
LOG_FILE="/var/ossec/logs/active-responses.log"
CONTAINER_NAME="minishop-nginx-1"

# ── Hàm ghi log ──
log_msg() {
    local timestamp
    timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    echo "${timestamp} block_ip.sh: $1" >> "${LOG_FILE}"
}

# ── Đọc input từ Wazuh (JSON qua stdin) ──
read -r INPUT_JSON

ACTION=$(echo "${INPUT_JSON}" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    print(data.get('command', 'add'))
except:
    print('add')
" 2>/dev/null || echo "add")

SRCIP=$(echo "${INPUT_JSON}" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    alert = data.get('parameters', {}).get('alert', {})
    ip = alert.get('data', {}).get('srcip', '')
    print(ip)
except:
    print('')
" 2>/dev/null || echo "")

# Fallback: tham số dòng lệnh (Wazuh cũ)
if [[ -z "${SRCIP}" && $# -ge 3 ]]; then
    ACTION="${1:-add}"
    SRCIP="${3:-}"
fi

# ── Kiểm tra đầu vào ──
if [[ -z "${SRCIP}" ]]; then
    log_msg "ERROR: không lấy được srcip từ alert"
    exit 1
fi

if ! echo "${SRCIP}" | grep -qE '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'; then
    log_msg "ERROR: srcip không hợp lệ: ${SRCIP}"
    exit 1
fi

# Không chặn IP tin cậy
SAFE_IPS="192.168.50.20 192.168.50.30 127.0.0.1 10.10.30.11"
for safe in ${SAFE_IPS}; do
    if [[ "${SRCIP}" == "${safe}" ]]; then
        log_msg "SKIP: ${SRCIP} nằm trong danh sách IP an toàn"
        exit 0
    fi
done

mkdir -p "${LOCK_DIR}"

# ── Thêm IP vào blocklist ──
add_block() {
    local ip="$1"
    local entry="${ip} 1;"

    if grep -qF "${entry}" "${BLOCKLIST}" 2>/dev/null; then
        log_msg "INFO: ${ip} đã có trong blocklist, gia hạn"
        touch "${LOCK_DIR}/${ip}"
        return 0
    fi

    echo "${entry}" >> "${BLOCKLIST}"

    if docker exec "${CONTAINER_NAME}" nginx -s reload 2>/dev/null; then
        log_msg "ADD: chặn ${ip} — reload nginx thành công"
    else
        log_msg "ERROR: chặn ${ip} — reload nginx thất bại"
        return 1
    fi

    echo "$(date +%s)" > "${LOCK_DIR}/${ip}"

    # Tiến trình hẹn giờ gỡ chặn PHẢI đóng stdin/stdout/stderr thừa kế từ wazuh-execd. Nếu không, execd
    # chờ các ống này đóng (tức chờ đủ BLOCK_DURATION) rồi mới chạy active response kế tiếp: đo trên lab
    # 2026-11-14, lệnh thu hồi token của rule 100220 bị trễ 188 s vì một lượt chặn IP trước đó.
    (
        sleep "${BLOCK_DURATION}"
        remove_block "${ip}"
    ) </dev/null >/dev/null 2>&1 &
    disown

    return 0
}

# ── Gỡ IP khỏi blocklist ──
remove_block() {
    local ip="$1"
    local entry="${ip} 1;"

    if ! grep -qF "${entry}" "${BLOCKLIST}" 2>/dev/null; then
        log_msg "INFO: ${ip} không có trong blocklist"
        return 0
    fi

    local tmp
    tmp=$(grep -vF "${entry}" "${BLOCKLIST}" 2>/dev/null || true)
    printf '%s\n' "${tmp}" > "${BLOCKLIST}"

    if docker exec "${CONTAINER_NAME}" nginx -s reload 2>/dev/null; then
        log_msg "REMOVE: gỡ chặn ${ip} — reload nginx thành công"
    else
        log_msg "ERROR: gỡ chặn ${ip} — reload nginx thất bại"
        return 1
    fi

    rm -f "${LOCK_DIR}/${ip}"
    return 0
}

# ── Xử lý ──
case "${ACTION}" in
    add)    add_block "${SRCIP}" ;;
    delete) remove_block "${SRCIP}" ;;
    *)      log_msg "ERROR: action không hợp lệ: ${ACTION}"; exit 1 ;;
esac

exit 0
