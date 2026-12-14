import { ApiError } from "./api/client";

const vnd = new Intl.NumberFormat("vi-VN", { style: "currency", currency: "VND" });
const dateTime = new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "short" });

export const formatMoney = (value: string) => vnd.format(Number(value));
export const formatDate = (iso: string) => dateTime.format(new Date(iso));

const STATUS_LABELS: Record<string, string> = {
  pending: "Chờ xử lý",
  paid: "Đã thanh toán",
  shipped: "Đã giao",
  cancelled: "Đã hủy",
};

export const formatStatus = (status: string) => STATUS_LABELS[status] ?? status;

const ROLE_LABELS: Record<string, string> = {
  customer: "Khách hàng",
  staff: "Nhân viên",
  manager: "Quản lý",
  admin: "Quản trị",
};

export const formatRole = (role: string) => ROLE_LABELS[role] ?? role;

const LOCK_REASON_LABELS: Record<string, string> = {
  account_compromise: "Tài khoản bị chiếm (credential stuffing)",
  bola: "Dò đơn hàng của người khác (BOLA)",
  privilege_escalation: "Tự nâng quyền (mass assignment)",
  unspecified: "Không rõ lý do",
};

export const formatLockReason = (reason: string) => LOCK_REASON_LABELS[reason] ?? reason;

/** Thông báo lỗi chung cho thao tác ghi; err.message là detail backend trả về (đã an toàn để hiển thị). */
export function errorMessage(err: unknown, fallback = "Không kết nối được máy chủ."): string {
  if (!(err instanceof ApiError)) return fallback;
  if (err.status === 403) return "Bạn không có quyền thực hiện thao tác này.";
  if (err.status === 429) return "Thao tác quá nhanh, vui lòng đợi.";
  return err.message || fallback;
}
