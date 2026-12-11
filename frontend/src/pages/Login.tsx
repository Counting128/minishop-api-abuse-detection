import { useState, type FormEvent } from "react";
import { Link, Navigate, useLocation } from "react-router-dom";

import { ApiError } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { homeFor } from "../auth/RequireAuth";

export function Login() {
  const { state, login } = useAuth();
  const navState = useLocation().state as { from?: string; registered?: string } | null;
  const [username, setUsername] = useState(navState?.registered ?? "");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Đăng nhập xong state đổi thành authenticated → nhánh này chuyển trang (về trang định vào, hoặc trang theo role).
  if (state.status === "authenticated") return <Navigate to={navState?.from ?? homeFor(state.user.role)} replace />;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(username, password);
    } catch (err) {
      // 401 chung cho sai mật khẩu / không tồn tại / bị khóa mà sai mật khẩu. 423 chỉ khi ĐÚNG mật khẩu nhưng
      // tài khoản đang bị khóa: hiện detail của backend (hướng dẫn liên hệ CSKH).
      if (err instanceof ApiError && err.status === 401) setError("Sai tên đăng nhập hoặc mật khẩu.");
      else if (err instanceof ApiError && err.status === 423) setError(err.message);
      else if (err instanceof ApiError && err.status === 429) setError("Thử quá nhiều lần, vui lòng đợi.");
      else setError("Không kết nối được máy chủ.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form className="card login" onSubmit={onSubmit}>
      <h1>Đăng nhập</h1>
      {navState?.registered && <p className="success">Đăng ký thành công, mời bạn đăng nhập.</p>}
      <label>
        Tên đăng nhập
        <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
      </label>
      <label>
        Mật khẩu
        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
          required
        />
      </label>
      {error && <p className="error">{error}</p>}
      <button type="submit" disabled={submitting}>
        {submitting ? "Đang đăng nhập…" : "Đăng nhập"}
      </button>
      <p className="muted">
        Chưa có tài khoản? <Link to="/register">Đăng ký</Link>
      </p>
    </form>
  );
}
