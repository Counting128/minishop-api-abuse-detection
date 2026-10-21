import { useEffect, useState } from "react";

import { getProducts, type Product } from "../api/endpoints";
import { formatMoney } from "../format";

export function Products() {
  const [products, setProducts] = useState<Product[] | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    getProducts()
      .then(setProducts)
      .catch(() => setError(true));
  }, []);

  if (error) return <p className="error">Không tải được danh sách sản phẩm.</p>;
  if (!products) return <p className="muted">Đang tải…</p>;

  return (
    <>
      <h1>Sản phẩm</h1>
      <ul className="grid">
        {products.map((p) => (
          <li key={p.id} className="card">
            <h2>{p.name}</h2>
            <p className="price">{formatMoney(p.price)}</p>
          </li>
        ))}
      </ul>
    </>
  );
}
