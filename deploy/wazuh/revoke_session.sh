#!/bin/bash
# revoke_session.sh — Wazuh active response: thu hồi token / khóa tài khoản qua API internal
#
# Rule 100212 (KB1 tài khoản bị chiếm) → POST /internal/lock {"permanent": true, "reason": "account_compromise"}
# Rule 100220 (bola_suspect)          → POST /internal/lock {"reason": "bola"}  (khóa tạm LOCK_DEFAULT_S, tự mở)
# Rule 100261 (leo quyền KB4)         → POST /internal/lock {"permanent": true, "reason": "privilege_escalation"}
# Mọi lần lock đều thu hồi token hiện có. Tuần 9: tín hiệu CHẮC CHẮN (100212, 100261) khóa đến khi admin mở — kẻ tấn
# công có mật khẩu / đang giữ role admin, khóa tự hết hạn sau 15 phút là để nó quay lại. Tín hiệu theo ngưỡng (100220)
# vẫn khóa tạm để báo nhầm tự khỏi.
#
# Wazuh gọi script trên agent (Web Server) và đưa alert dạng JSON qua stdin (docs/wazuh-response.md).
# Active response này không có trạng thái: không có bước "delete" để hoàn tác.
# KHÔNG ghi INTERNAL_API_KEY ra log.

set -euo pipefail

# ── Cấu hình (ghi đè bằng biến môi trường khi thử ngoài lab) ──
INTERNAL_URL="${MINISHOP_INTERNAL_URL:-http://127.0.0.1:8081}"
ENV_FILE="${MINISHOP_ENV_FILE:-/home/mini-shop-vm/DoAnCN/.env}"
LOG_FILE="${MINISHOP_AR_LOG:-/var/ossec/logs/active-responses.log}"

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
INTERNAL_KEY=$(grep -E '^INTERNAL_API_KEY=' "${ENV_FILE}" | head -1 | cut -d'=' -f2- | tr -d '\r"' || true)
if [[ -z "${INTERNAL_KEY}" ]]; then
    log_msg "ERROR: INTERNAL_API_KEY trống trong ${ENV_FILE}"
    exit 1
fi

# ── Đọc input từ Wazuh (JSON qua stdin) ──
read -r INPUT_JSON || true

# Lấy đúng 4 trường cần dùng, in ra một dòng cách nhau bằng dấu cách. Chỉ giữ chữ số (và [a-z] cho
# command) nên không có gì từ alert được shell diễn giải — không dùng eval trên dữ liệu của alert.
PARSED=$(printf '%s' "${INPUT_JSON}" | python3 -c '
import json, re, sys

def digits(value):
    text = str(value if value is not None else "")
    return text if re.fullmatch(r"[0-9]{1,18}", text) else "-"

try:
    data = json.load(sys.stdin)
    alert = data.get("parameters", {}).get("alert", {})
    fields = alert.get("data", {})
    command = str(data.get("command", "add"))
    command = command if re.fullmatch(r"[a-z]{1,16}", command) else "add"
    print(command, digits(alert.get("rule", {}).get("id")), digits(fields.get("user_id")),
          digits(fields.get("target_user_id")))
except Exception:
    print("add - - -")
' 2>/dev/null || echo "add - - -")

read -r COMMAND RULE_ID USER_ID TARGET_USER_ID <<< "${PARSED}"

if [[ "${COMMAND}" != "add" ]]; then
    # Wazuh chỉ gửi "delete" cho active response có timeout; ở đây không có gì để hoàn tác.
    exit 0
fi

# ── Gọi API internal; in ra mã HTTP ("000" nếu không kết nối được) ──
call_internal() {
    local path="$1" body="$2" code
    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 \
        -X POST "${INTERNAL_URL}${path}" \
        -H "Content-Type: application/json" \
        -H "X-Internal-Key: ${INTERNAL_KEY}" \
        -d "${body}" 2>/dev/null) || true
    echo "${code:-000}"
}

# ── Xử lý theo rule_id ──
case "${RULE_ID}" in
    100212)
        # KB1 (tuần 9): tài khoản đăng nhập thành công từ IP đang dò stuffing = đã bị chiếm. Khóa (kèm thu hồi token):
        # kẻ tấn công có mật khẩu, chỉ thu hồi token thì đăng nhập lại từ IP khác được.
        if [[ "${USER_ID}" == "-" ]]; then
            log_msg "ERROR: rule ${RULE_ID} (stuffing_compromise) không có user_id hợp lệ"
            exit 1
        fi
        HTTP_CODE=$(call_internal "/internal/lock" \
            "{\"user_id\": ${USER_ID}, \"permanent\": true, \"reason\": \"account_compromise\", \"rule_id\": \"${RULE_ID}\"}")
        if [[ "${HTTP_CODE}" == "200" ]]; then
            log_msg "LOCK: rule ${RULE_ID} (stuffing_compromise) — khóa tài khoản user=${USER_ID} đến khi admin mở"
        else
            log_msg "ERROR: rule ${RULE_ID} (stuffing_compromise) — khóa tài khoản user=${USER_ID} thất bại (HTTP ${HTTP_CODE})"
            exit 1
        fi
        ;;
    100220)
        # KB2: BOLA — khóa tài khoản đang dò (lock cũng thu hồi token hiện có), hết hạn sau LOCK_DEFAULT_S.
        # Tuần 8: trước đây chỉ /internal/revoke, nhưng kẻ dò BOLA là user hợp lệ có mật khẩu của chính mình nên
        # đăng nhập lại và đọc tiếp /invoice (endpoint cố ý không kiểm quyền). Khóa thì đăng nhập lại bị từ chối.
        if [[ "${USER_ID}" == "-" ]]; then
            log_msg "ERROR: rule ${RULE_ID} (bola_suspect) không có user_id hợp lệ"
            exit 1
        fi
        HTTP_CODE=$(call_internal "/internal/lock" \
            "{\"user_id\": ${USER_ID}, \"reason\": \"bola\", \"rule_id\": \"${RULE_ID}\"}")
        if [[ "${HTTP_CODE}" == "200" ]]; then
            log_msg "LOCK: rule ${RULE_ID} (bola_suspect) — khóa tài khoản user=${USER_ID} thành công"
        else
            log_msg "ERROR: rule ${RULE_ID} (bola_suspect) — khóa tài khoản user=${USER_ID} thất bại (HTTP ${HTTP_CODE})"
            exit 1
        fi
        ;;
    100261)
        # KB4: leo quyền — khóa tài khoản vừa tự đổi role (lock cũng thu hồi token hiện có).
        # Sự kiện audit role_change mang target_user_id; user_id là dự phòng.
        LOCK_ID="${TARGET_USER_ID}"
        if [[ "${LOCK_ID}" == "-" ]]; then
            LOCK_ID="${USER_ID}"
        fi
        if [[ "${LOCK_ID}" == "-" ]]; then
            log_msg "ERROR: rule ${RULE_ID} (role_change) không có target_user_id/user_id hợp lệ"
            exit 1
        fi
        HTTP_CODE=$(call_internal "/internal/lock" \
            "{\"user_id\": ${LOCK_ID}, \"permanent\": true, \"reason\": \"privilege_escalation\", \"rule_id\": \"${RULE_ID}\"}")
        if [[ "${HTTP_CODE}" == "200" ]]; then
            log_msg "LOCK: rule ${RULE_ID} (role_change) — khóa tài khoản user=${LOCK_ID} đến khi admin mở"
        else
            log_msg "ERROR: rule ${RULE_ID} (role_change) — khóa tài khoản user=${LOCK_ID} thất bại (HTTP ${HTTP_CODE})"
            exit 1
        fi
        ;;
    *)
        log_msg "SKIP: rule '${RULE_ID}' không thuộc active response này"
        ;;
esac

exit 0
