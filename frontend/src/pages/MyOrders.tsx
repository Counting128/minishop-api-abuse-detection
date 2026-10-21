import { useEffect, useState } from "react";

import { getMyOrders, getOrder, type Order, type OrderSummary } from "../api/endpoints";
import { formatDate, formatMoney, formatStatus } from "../format";

export function MyOrders() {
  const [orders, setOrders] = useState<OrderSummary[] | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    getMyOrders()
      .then(setOrders)
      .catch(() => setError(true));
  }, []);

  if (error) return <p className="error">Không tải được đơn hàng.</p>;
  if (!orders) return <p className="muted">Đang tải…</p>;

  return (
    <>
      <h1>Đơn hàng của tôi</h1>
      {orders.length === 0 ? (
        <p className="muted">Bạn chưa có đơn hàng nào.</p>
      ) : (
        <ul className="orders">
          {orders.map((o) => (
            <OrderRow key={o.id} summary={o} />
          ))}
        </ul>
      )}
    </>
  );
}

function OrderRow({ summary }: { summary: OrderSummary }) {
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
      <button className="order-head" onClick={toggle} aria-expanded={open}>
        <span>#{summary.id}</span>
        <span>{formatDate(summary.created_at)}</span>
        <span className={`status status-${summary.status}`}>{formatStatus(summary.status)}</span>
        <strong>{formatMoney(summary.total)}</strong>
      </button>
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
