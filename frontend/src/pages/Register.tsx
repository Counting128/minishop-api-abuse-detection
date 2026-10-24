import { useState, type ChangeEvent, type FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";

import { ApiError, register } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { errorMessage } from "../format";

// Đăng ký luôn tạo customer (docs/authz.md §16.4); form không có trường role.
export function Register() {
  const { state } = useAuth();
  const navigate = useNavigate();
  const [form, setForm] = useState({ username: "", password: "", full_name: "", email: "" });
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (state.status === "authenticated") return <Navigate to="/products" replace />;

  const set = (field: keyof typeof form) => (e: ChangeEvent<HTMLInputElement>) =>
    setForm({ ...form, [field]: e.target.value });

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await register(form);
      navigate("/login", { state: { registered: form.username } });
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) setError("Tên đăng nhập hoặc email đã được dùng.");
      else setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form className="card login" onSubmit={onSubmit}>
      <h1>Đăng ký</h1>
      <label>
        Tên đăng nhập
        <input
          value={form.username}
          onChange={set("username")}
          autoComplete="username"
          required
          minLength={3}
          maxLength={64}
          pattern="[A-Za-z0-9_.\-]+"
          title="Chữ không dấu, số và các ký tự _ . -"
        />
      </label>
      <label>
        Mật khẩu (tối thiểu 8 ký tự)
        <input
          type="password"
          value={form.password}
          onChange={set("password")}
          autoComplete="new-password"
          required
          minLength={8}
        />
      </label>
      <label>
        Họ tên
        <input value={form.full_name} onChange={set("full_name")} autoComplete="name" required maxLength={128} />
      </label>
      <label>
        Email
        <input type="email" value={form.email} onChange={set("email")} autoComplete="email" required maxLength={255} />
      </label>
      {error && <p className="error">{error}</p>}
      <button type="submit" disabled={submitting}>
        {submitting ? "Đang đăng ký…" : "Đăng ký"}
      </button>
      <p className="muted">
        Đã có tài khoản? <Link to="/login">Đăng nhập</Link>
      </p>
    </form>
  );
}
