import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, NavLink, Route, Routes } from "react-router-dom";

import { AuthProvider, useAuth } from "./auth/AuthContext";
import { RequireAuth } from "./auth/RequireAuth";
import { Login } from "./pages/Login";
import { MyOrders } from "./pages/MyOrders";
import { Products } from "./pages/Products";
import "./styles.css";

function Header() {
  const { state, logout } = useAuth();
  return (
    <header>
      <nav>
        <span className="brand">Mini Shop</span>
        <NavLink to="/products">Sản phẩm</NavLink>
        <NavLink to="/orders">Đơn của tôi</NavLink>
      </nav>
      {state.status === "authenticated" ? (
        <div className="user">
          <span>{state.user.full_name}</span>
          <button className="link" onClick={logout}>
            Đăng xuất
          </button>
        </div>
      ) : (
        state.status === "anonymous" && <NavLink to="/login">Đăng nhập</NavLink>
      )}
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
          <Route
            path="/orders"
            element={
              <RequireAuth>
                <MyOrders />
              </RequireAuth>
            }
          />
          <Route path="*" element={<Navigate to="/products" replace />} />
        </Routes>
      </main>
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <App />
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>,
);
