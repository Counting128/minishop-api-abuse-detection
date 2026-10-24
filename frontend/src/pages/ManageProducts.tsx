import { useEffect, useState, type FormEvent } from "react";

import { createProduct, deleteProduct, getProducts, updateProduct, type Product } from "../api/endpoints";
import { errorMessage, formatMoney } from "../format";

/** Thêm/sửa/xóa sản phẩm: manager, admin. Xóa là soft delete ở backend (§16.5). */
export function ManageProducts() {
  const [products, setProducts] = useState<Product[] | null>(null);
  const [editing, setEditing] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getProducts()
      .then(setProducts)
      .catch((err) => setError(errorMessage(err, "Không tải được sản phẩm.")));
  }, []);

  async function onCreate(body: { name: string; price: string }) {
    const created = await createProduct(body);
    setProducts((prev) => [...(prev ?? []), created]);
  }

  async function onUpdate(id: number, body: { name: string; price: string }) {
    const updated = await updateProduct(id, body);
    setProducts((prev) => prev!.map((p) => (p.id === id ? updated : p)));
    setEditing(null);
  }

  async function onDelete(p: Product) {
    if (!window.confirm(`Ngừng bán "${p.name}"? Đơn cũ vẫn giữ nguyên.`)) return;
    setError(null);
    try {
      await deleteProduct(p.id);
      setProducts((prev) => prev!.filter((x) => x.id !== p.id));
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <>
      <h1>Quản lý sản phẩm</h1>
      <div className="card">
        <h2>Thêm sản phẩm</h2>
        <ProductForm submitLabel="Thêm" onSubmit={onCreate} resetOnSuccess />
      </div>
      {error && <p className="error">{error}</p>}
      {!products ? (
        !error && <p className="muted">Đang tải…</p>
      ) : (
        <table className="card-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Tên</th>
              <th>Giá</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {products.map((p) =>
              editing === p.id ? (
                <tr key={p.id}>
                  <td>{p.id}</td>
                  <td colSpan={3}>
                    <ProductForm
                      initial={p}
                      submitLabel="Lưu"
                      onSubmit={(body) => onUpdate(p.id, body)}
                      onCancel={() => setEditing(null)}
                    />
                  </td>
                </tr>
              ) : (
                <tr key={p.id}>
                  <td>{p.id}</td>
                  <td>{p.name}</td>
                  <td>{formatMoney(p.price)}</td>
                  <td className="row-actions">
                    <button className="secondary" onClick={() => setEditing(p.id)}>
                      Sửa
                    </button>
                    <button className="danger" onClick={() => onDelete(p)}>
                      Xóa
                    </button>
                  </td>
                </tr>
              ),
            )}
          </tbody>
        </table>
      )}
    </>
  );
}

function ProductForm({
  initial,
  submitLabel,
  onSubmit,
  onCancel,
  resetOnSuccess = false,
}: {
  initial?: Product;
  submitLabel: string;
  onSubmit: (body: { name: string; price: string }) => Promise<void>;
  onCancel?: () => void;
  resetOnSuccess?: boolean;
}) {
  const [name, setName] = useState(initial?.name ?? "");
  const [price, setPrice] = useState(initial ? String(Number(initial.price)) : "");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await onSubmit({ name, price });
      if (resetOnSuccess) {
        setName("");
        setPrice("");
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form className="inline-form" onSubmit={submit}>
      <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Tên" required maxLength={128} />
      <input
        type="number"
        value={price}
        onChange={(e) => setPrice(e.target.value)}
        placeholder="Giá (VND)"
        required
        min={0.01}
        max={99999999.99}
        step={0.01}
      />
      <button type="submit" disabled={submitting}>
        {submitLabel}
      </button>
      {onCancel && (
        <button type="button" className="secondary" onClick={onCancel}>
          Hủy
        </button>
      )}
      {error && <p className="error">{error}</p>}
    </form>
  );
}
