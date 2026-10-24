import { useEffect, useState, type ReactNode } from "react";

import { cancelOrder, getMyOrders, getOrder, type Order, type OrderSummary } from "../api/endpoints";
import { errorMessage, formatDate, formatMoney, formatStatus } from "../format";

export function MyOrders() {
  const [orders, setOrders] = useState<OrderSummary[] | null>(null);
  const [error, setError] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    getMyOrders()
      .then(setOrders)
      .catch(() => setError(true));
  }, []);

  if (error) return <p className="error">Không tải được đơn hàng.</p>;
  if (!orders) return <p className="muted">Đang tải…</p>;

  async function onCancel(id: number) {
    if (!window.confirm(`Hủy đơn #${id}?`)) return;
    setActionError(null);
    try {
      const updated = await cancelOrder(id);
      setOrders((prev) => prev!.map((o) => (o.id === id ? { ...o, status: updated.status } : o)));
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  return (
    <>
      <h1>Đơn hàng của tôi</h1>
      {actionError && <p className="error">{actionError}</p>}
      {orders.length === 0 ? (
        <p className="muted">Bạn chưa có đơn hàng nào.</p>
      ) : (
        <ul className="orders">
          {orders.map((o) => (
            <OrderRow
              key={o.id}
              summary={o}
              actions={
                // Backend chỉ cho hủy đơn pending (§16.5); nút chỉ là giao diện.
                o.status === "pending" && (
                  <button className="danger" onClick={() => onCancel(o.id)}>
                    Hủy đơn
                  </button>
                )
              }
            />
          ))}
        </ul>
      )}
    </>
  );
}

/** Một đơn có thể mở xem chi tiết. Dùng chung cho trang của customer và staff. */
export function OrderRow({
  summary,
  owner,
  actions,
}: {
  summary: OrderSummary;
  owner?: number;
  actions?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const [detail, setDetail] = useState<Order | null>(null);
  const [error, setError] = useState(false);

  function toggle() {
    const next = !open;
    setOpen(next);
    // Chỉ tải chi tiết khi mở lần đầu, để không bắn loạt /api/orders/{id} (dễ giống KB2 trong log).
    if (next && !detail) {
      getOrder(summary.id)
        .then(setDetail)
        .catch(() => setError(true));
    }
  }

  return (
    <li className="card">
      <div className="order-line">
        <button className="order-head" onClick={toggle} aria-expanded={open}>
          <span>#{summary.id}</span>
          <span>
            {formatDate(summary.created_at)}
            {owner !== undefined && <span className="muted"> · user #{owner}</span>}
          </span>
          <span className={`status status-${summary.status}`}>{formatStatus(summary.status)}</span>
          <strong>{formatMoney(summary.total)}</strong>
        </button>
        {actions && <div className="order-actions">{actions}</div>}
      </div>
      {open && (
        <div className="order-body">
          {error && <p className="error">Không tải được chi tiết đơn.</p>}
          {!error && !detail && <p className="muted">Đang tải…</p>}
          {detail && (
            <>
              <p className="muted">Giao tới: {detail.shipping_address}</p>
              <table>
                <thead>
                  <tr>
                    <th>Sản phẩm</th>
                    <th>SL</th>
                    <th>Đơn giá</th>
                    <th>Thành tiền</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.items.map((item, i) => (
                    <tr key={i}>
                      <td>{item.product.name}</td>
                      <td>{item.quantity}</td>
                      <td>{formatMoney(item.unit_price)}</td>
                      <td>{formatMoney(item.total)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </div>
      )}
    </li>
  );
}
