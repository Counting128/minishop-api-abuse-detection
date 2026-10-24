import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";

import type { Role } from "../api/endpoints";
import { useAuth } from "./AuthContext";

/**
 * Chặn trang khi chưa đăng nhập; roles (nếu có) ẩn trang với role khác.
 * Chỉ là giao diện: quyền thật do backend kiểm ở mỗi request (docs/authz.md §16.2).
 */
export function RequireAuth({ children, roles }: { children: ReactNode; roles?: Role[] }) {
  const { state } = useAuth();
  const location = useLocation();

  if (state.status === "loading") return <p className="muted">Đang tải…</p>;
  if (state.status === "anonymous") return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  if (roles && !roles.includes(state.user.role)) return <p className="error">Bạn không có quyền xem trang này.</p>;
  return <>{children}</>;
}

/** Trang mặc định sau đăng nhập theo role. */
export function homeFor(role: Role): string {
  if (role === "customer") return "/orders";
  if (role === "admin") return "/admin/users";
  return "/staff/orders";
}
