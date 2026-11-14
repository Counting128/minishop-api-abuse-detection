#!/bin/bash
# revoke_session.sh — Wazuh active response: thu hồi token / khóa tài khoản qua API internal
#
# Rule 100220 (bola_suspect)  → revoke theo user_id
# Rule 100261 (leo quyền KB4) → lock tài khoản

set -euo pipefail

# ── Cấu hình ──
INTERNAL_URL="http://127.0.0.1:8081"
ENV_FILE="/home/mini-shop-vm/DoAnCN/.env"
LOG_FILE="/var/ossec/logs/active-responses.log"

# ── Hàm ghi log ──
log_msg() {
    local timestamp
    timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    echo "${timestamp} revoke_session.sh: $1" >> "${LOG_FILE}"
}

# ── Đọc INTERNAL_API_KEY từ .env ──
if [[ ! -f "${ENV_FILE}" ]]; then
    log_msg "ERROR: không tìm thấy ${ENV_FILE}"
    exit 1
fi
INTERNAL_KEY=$(grep -E '^INTERNAL_API_KEY=' "${ENV_FILE}" | head -1 | cut -d'=' -f2-)
if [[ -z "${INTERNAL_KEY}" ]]; then
    log_msg "ERROR: INTERNAL_API_KEY trống trong ${ENV_FILE}"
    exit 1
fi

# ── Đọc input từ Wazuh (JSON qua stdin) ──
read -r INPUT_JSON

eval "$(echo "${INPUT_JSON}" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    alert = data.get('parameters', {}).get('alert', {})
    rule_id = alert.get('rule', {}).get('id', '')
    user_id = alert.get('data', {}).get('user_id', '')
    srcip = alert.get('data', {}).get('srcip', '')
    event_type = alert.get('data', {}).get('event_type', '')
    target_user_id = alert.get('data', {}).get('target_user_id', '')
    print(f'RULE_ID=\"{rule_id}\"')
    print(f'USER_ID=\"{user_id}\"')
    print(f'TARGET_USER_ID=\"{target_user_id}\"')
    print(f'SRCIP=\"{srcip}\"')
    print(f'EVENT_TYPE=\"{event_type}\"')
except:
    print('RULE_ID=\"\"')
    print('USER_ID=\"\"')
    print('TARGET_USER_ID=\"\"')
    print('SRCIP=\"\"')
    print('EVENT_TYPE=\"\"')
" 2>/dev/null)"

# ── Xử lý theo rule_id ──
case "${RULE_ID}" in
    100220)
        # KB2: BOLA — thu hồi token user đang dò
        if [[ -z "${USER_ID}" ]]; then
            log_msg "ERROR: rule ${RULE_ID} (bola_suspect) không có user_id"
            exit 1
        fi
        log_msg "ACTION: rule ${RULE_ID} (bola_suspect) — thu hồi token user=${USER_ID} từ ${SRCIP}"

        HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
            -X POST "${INTERNAL_URL}/internal/revoke" \
            -H "Content-Type: application/json" \
            -H "X-Internal-Key: ${INTERNAL_KEY}" \
            -d "{\"user_id\": \"${USER_ID}\"}")

        if [[ "${HTTP_CODE}" == "200" ]]; then
            log_msg "OK: thu
