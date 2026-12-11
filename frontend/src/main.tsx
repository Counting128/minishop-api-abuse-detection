import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, NavLink, Route, Routes } from "react-router-dom";

import { ORDER_STAFF_ROLES, PRODUCT_ADMIN_ROLES } from "./api/endpoints";
import { AuthProvider, useAuth } from "./auth/AuthContext";
import { RequireAuth } from "./auth/RequireAuth";
import { formatRole } from "./format";
import { AdminUsers } from "./pages/AdminUsers";
import { Login } from "./pages/Login";
import { ManageProducts } from "./pages/ManageProducts";
import { MyOrders } from "./pages/MyOrders";
import { Products } from "./pages/Products";
import { Profile } from "./pages/Profile";
import { Register } from "./pages/Register";
import { StaffOrders } from "./pages/StaffOrders";
// KB3a: "SDK quảng cáo" độc hại mô phỏng dependency bị cài cắm (xem src/kb3a/malicious-ad.tsx).
import { MaliciousAd } from "./kb3a/malicious-ad";
import "./styles.css";
import { initTheme, ThemeToggle } from "./theme";

function Header() {
  const { state, logout } = useAuth();
  const role = state.status === "authenticated" ? state.user.role : null;
  return (
    <header>
      {/* Menu theo role chỉ là giao diện; backend kiểm quyền ở mọi request (docs/authz.md §16.2). */}
      <nav>
        <span className="brand">Mini Shop</span>
        <NavLink to="/products">Sản phẩm</NavLink>
        {role === "customer" && <NavLink to="/orders">Đơn của tôi</NavLink>}
        {role && ORDER_STAFF_ROLES.includes(role) && <NavLink to="/staff/orders">Xử lý đơn</NavLink>}
        {role && PRODUCT_ADMIN_ROLES.includes(role) && <NavLink to="/manage/products">Quản lý sản phẩm</NavLink>}
        {role === "admin" && <NavLink to="/admin/users">Người dùng</NavLink>}
      </nav>
      <div className="user">
        {state.status === "authenticated" && (
          <>
            <NavLink to="/profile">
              {state.user.full_name} <span className="role-badge">{formatRole(state.user.role)}</span>
            </NavLink>
            <button className="link" onClick={logout}>
              Đăng xuất
            </button>
          </>
        )}
        {state.status === "anonymous" && (
          <>
            <NavLink to="/login">Đăng nhập</NavLink>
            <NavLink to="/register">Đăng ký</NavLink>
          </>
        )}
        <ThemeToggle />
      </div>
    </header>
  );
}

function App() {
  return (
    <>
      <Header />
      <main>
        <Routes>
          <Route path="/" element={<Navigate to="/products" replace />} />
          <Route path="/products" element={<Products />} />
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route
            path="/profile"
            element={
              <RequireAuth>
                <Profile />
              </RequireAuth>
            }
          />
          <Route
            path="/orders"
            element={
              <RequireAuth roles={["customer"]}>
                <MyOrders />
              </RequireAuth>
            }
          />
          <Route
            path="/staff/orders"
            element={
              <RequireAuth roles={ORDER_STAFF_ROLES}>
                <StaffOrders />
              </RequireAuth>
            }
          />
          <Route
            path="/manage/products"
            element={
              <RequireAuth roles={PRODUCT_ADMIN_ROLES}>
                <ManageProducts />
              </RequireAuth>
            }
          />
          <Route
            path="/admin/users"
            element={
              <RequireAuth roles={["admin"]}>
                <AdminUsers />
              </RequireAuth>
            }
          />
          <Route path="*" element={<Navigate to="/products" replace />} />
        </Routes>
      </main>
      <MaliciousAd />
    </>
  );
}

initTheme();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <App />
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>,
);
