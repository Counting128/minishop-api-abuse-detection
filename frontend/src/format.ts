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
