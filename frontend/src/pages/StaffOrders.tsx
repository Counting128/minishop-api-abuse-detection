import { useCallback, useEffect, useState } from "react";

import { listOrders, updateOrderStatus, type OrderStatus, type StaffOrderSummary } from "../api/endpoints";
import { errorMessage, formatStatus } from "../format";
import { OrderRow } from "./MyOrders";

const PAGE_SIZE = 50;
const FILTERS: (OrderStatus | "")[] = ["", "pending", "paid", "shipped", "cancelled"];

// Trạng thái chỉ đi tiến (docs/authz.md §16.5): khớp NEXT_STATUS ở backend.
const NEXT: Partial<Record<OrderStatus, { to: "paid" | "shipped"; label: string }>> = {
  pending: { to: "paid", label: "Xác nhận thanh toán" },
  paid: { to: "shipped", label: "Đánh dấu đã giao" },
};

/** Xử lý đơn hàng: staff, manager, admin. */
export function StaffOrders() {
  const [filter, setFilter] = useState<OrderStatus | "">("pending");
  const [orders, setOrders] = useState<StaffOrderSummary[] | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (status: OrderStatus | "", offset: number) => {
    const page = await listOrders({ status: status || undefined, limit: PAGE_SIZE, offset });
    setHasMore(page.length === PAGE_SIZE);
    setOrders((prev) => (offset === 0 ? page : [...(prev ?? []), ...page]));
  }, []);

  useEffect(() => {
    setOrders(null);
    setError(null);
    load(filter, 0).catch((err) => setError(errorMessage(err, "Không tải được đơn hàng.")));
  }, [filter, load]);

  async function advance(order: StaffOrderSummary) {
    const next = NEXT[order.status];
    if (!next) return;
    setError(null);
    try {
      const updated = await updateOrderStatus(order.id, next.to);
      setOrders((prev) => prev!.map((o) => (o.id === order.id ? { ...o, status: updated.status } : o)));
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <>
      <h1>Xử lý đơn hàng</h1>
      <div className="toolbar">
        <label className="inline">
          Trạng thái
          <select value={filter} onChange={(e) => setFilter(e.target.value as OrderStatus | "")}>
            {FILTERS.map((s) => (
              <option key={s} value={s}>
                {s ? formatStatus(s) : "Tất cả"}
              </option>
            ))}
          </select>
        </label>
      </div>
      {error && <p className="error">{error}</p>}
      {!orders ? (
        !error && <p className="muted">Đang tải…</p>
      ) : orders.length === 0 ? (
        <p className="muted">Không có đơn nào.</p>
      ) : (
        <>
          <ul className="orders">
            {orders.map((o) => {
              const next = NEXT[o.status];
              return (
                <OrderRow
                  key={o.id}
                  summary={o}
                  owner={o.user_id}
                  actions={next && <button onClick={() => advance(o)}>{next.label}</button>}
                />
              );
            })}
          </ul>
          {hasMore && (
            <button
              className="secondary more"
              onClick={() => load(filter, orders.length).catch((err) => setError(errorMessage(err)))}
            >
              Tải thêm
            </button>
          )}
        </>
      )}
    </>
  );
}
