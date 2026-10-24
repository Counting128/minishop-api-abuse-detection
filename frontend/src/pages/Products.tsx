import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";

import { createOrder, getProducts, type Product } from "../api/endpoints";
import { useAuth } from "../auth/AuthContext";
import { errorMessage, formatMoney } from "../format";

// Giới hạn khớp backend (schemas.py): 1–100 mỗi món, tối đa 20 món mỗi đơn.
const MAX_QTY = 100;
const MAX_ITEMS = 20;

export function Products() {
  const { state } = useAuth();
  const [products, setProducts] = useState<Product[] | null>(null);
  const [error, setError] = useState(false);
  // product_id → số lượng. Chỉ customer có giỏ (docs/authz.md §16.3: chỉ customer đặt đơn).
  const [cart, setCart] = useState<Map<number, number>>(new Map());
  const isCustomer = state.status === "authenticated" && state.user.role === "customer";

  useEffect(() => {
    getProducts()
      .then(setProducts)
      .catch(() => setError(true));
  }, []);

  if (error) return <p className="error">Không tải được danh sách sản phẩm.</p>;
  if (!products) return <p className="muted">Đang tải…</p>;

  function addToCart(id: number) {
    setCart((prev) => {
      if (!prev.has(id) && prev.size >= MAX_ITEMS) return prev;
      const next = new Map(prev);
      next.set(id, Math.min((prev.get(id) ?? 0) + 1, MAX_QTY));
      return next;
    });
  }

  return (
    <div className={isCustomer ? "shop" : undefined}>
      <section>
        <h1>Sản phẩm</h1>
        {state.status === "anonymous" && (
          <p className="muted">
            <Link to="/login">Đăng nhập</Link> để đặt hàng.
          </p>
        )}
        <ul className="grid">
          {products.map((p) => (
            <li key={p.id} className="card">
              <h2>{p.name}</h2>
              <p className="price">{formatMoney(p.price)}</p>
              {isCustomer && (
                <button className="secondary" onClick={() => addToCart(p.id)}>
                  Thêm vào giỏ
                </button>
              )}
            </li>
          ))}
        </ul>
      </section>
      {isCustomer && <Cart products={products} cart={cart} setCart={setCart} />}
    </div>
  );
}

function Cart({
  products,
  cart,
  setCart,
}: {
  products: Product[];
  cart: Map<number, number>;
  setCart: (cart: Map<number, number>) => void;
}) {
  const navigate = useNavigate();
  const [address, setAddress] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const byId = new Map(products.map((p) => [p.id, p]));
  const lines = [...cart].filter(([id]) => byId.has(id));
  // Tổng chỉ để hiển thị; tổng thật do server tính từ giá trong DB.
  const total = lines.reduce((sum, [id, qty]) => sum + Number(byId.get(id)!.price) * qty, 0);

  function setQty(id: number, qty: number) {
    const next = new Map(cart);
    if (qty <= 0) next.delete(id);
    else next.set(id, Math.min(qty, MAX_QTY));
    setCart(next);
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await createOrder(
        lines.map(([product_id, quantity]) => ({ product_id, quantity })),
        address,
      );
      setCart(new Map());
      navigate("/orders");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <aside className="card cart">
      <h2>Giỏ hàng</h2>
      {lines.length === 0 ? (
        <p className="muted">Giỏ hàng trống.</p>
      ) : (
        <form onSubmit={onSubmit}>
          <ul>
            {lines.map(([id, qty]) => (
              <li key={id}>
                <span>{byId.get(id)!.name}</span>
                <input
                  type="number"
                  min={0}
                  max={MAX_QTY}
                  value={qty}
                  onChange={(e) => setQty(id, Number(e.target.value))}
                  aria-label={`Số lượng ${byId.get(id)!.name}`}
                />
              </li>
            ))}
          </ul>
          <p>
            Tạm tính: <strong>{formatMoney(String(total))}</strong>
          </p>
          <label>
            Địa chỉ giao hàng
            <input value={address} onChange={(e) => setAddress(e.target.value)} required maxLength={255} />
          </label>
          {error && <p className="error">{error}</p>}
          <button type="submit" disabled={submitting}>
            {submitting ? "Đang đặt…" : "Đặt hàng"}
          </button>
        </form>
      )}
    </aside>
  );
}
