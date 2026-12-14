// Kiểu dữ liệu khớp backend/app/routers/schemas.py. Decimal được serialize thành chuỗi ("199000.00").
// Role được phép gọi từng endpoint: docs/authz.md §16.3. Ẩn/hiện nút theo role ở frontend chỉ là giao
// diện; quyền thật do backend kiểm (require_role → 403).
import { getJson, requestJson } from "./client";

export type Role = "customer" | "staff" | "manager" | "admin";
export const ROLES: Role[] = ["customer", "staff", "manager", "admin"];
export const ORDER_STAFF_ROLES: Role[] = ["staff", "manager", "admin"];
export const PRODUCT_ADMIN_ROLES: Role[] = ["manager", "admin"];

export type OrderStatus = "pending" | "paid" | "shipped" | "cancelled";

export interface Product {
  id: number;
  name: string;
  price: string;
}

export interface Me {
  id: number;
  username: string;
  full_name: string;
  email: string;
  role: Role;
}

export interface OrderSummary {
  id: number;
  status: OrderStatus;
  total: string;
  created_at: string;
}

export interface StaffOrderSummary extends OrderSummary {
  user_id: number;
}

export interface OrderItem {
  product: Product;
  quantity: number;
  unit_price: string;
  total: string;
}

export interface Order extends OrderSummary {
  user_id: number;
  shipping_address: string;
  items: OrderItem[];
}

// Chỉ product_id + quantity: giá do server tính (§16.5), schema backend từ chối trường giá.
export interface OrderItemIn {
  product_id: number;
  quantity: number;
}

export interface ProductIn {
  name: string;
  price: string;
}

// --- Công khai / mọi user ---
export const getProducts = () => getJson<Product[]>("/api/products", false);
export const getMe = () => getJson<Me>("/api/me");
// Chỉ gửi full_name, email: frontend không bao giờ gửi role (KB4 khai thác bằng công cụ khác, không qua UI).
export const updateMe = (body: { full_name?: string; email?: string }) => requestJson<Me>("PATCH", "/api/me", body);
export const getMyOrders = () => getJson<OrderSummary[]>("/api/me/orders");
// Chỉ gọi với id lấy từ danh sách đơn: frontend không bao giờ dò id (đó là hành vi KB2).
export const getOrder = (id: number) => getJson<Order>(`/api/orders/${id}`);

// --- customer ---
export const createOrder = (items: OrderItemIn[], shipping_address: string) =>
  requestJson<Order>("POST", "/api/orders", { items, shipping_address });
export const cancelOrder = (id: number) => requestJson<Order>("POST", `/api/orders/${id}/cancel`);

// --- staff, manager, admin ---
export const listOrders = (params: { status?: OrderStatus; limit: number; offset: number }) => {
  const query = new URLSearchParams({ limit: String(params.limit), offset: String(params.offset) });
  if (params.status) query.set("status", params.status);
  return getJson<StaffOrderSummary[]>(`/api/orders?${query}`);
};
export const updateOrderStatus = (id: number, status: "paid" | "shipped") =>
  requestJson<Order>("PATCH", `/api/orders/${id}/status`, { status });

// --- manager, admin ---
export const createProduct = (body: ProductIn) => requestJson<Product>("POST", "/api/products", body);
export const updateProduct = (id: number, body: ProductIn) => requestJson<Product>("PUT", `/api/products/${id}`, body);
export const deleteProduct = (id: number) => requestJson<void>("DELETE", `/api/products/${id}`);

// --- admin ---
/** Vì sao và khóa tới bao giờ; expires_in_s null = khóa đến khi admin mở. */
export interface LockInfo {
  reason: "account_compromise" | "bola" | "privilege_escalation" | "unspecified";
  rule_id: string | null;
  since: string | null;
  expires_in_s: number | null;
}

export interface AdminUser extends Me {
  locked: boolean;
  lock: LockInfo | null;
}
export const listUsers = () => getJson<AdminUser[]>("/api/admin/users");
export const unlockUser = (id: number) => requestJson<AdminUser>("POST", `/api/admin/users/${id}/unlock`);
export const changeRole = (id: number, role: Role) => requestJson<Me>("PATCH", `/api/admin/users/${id}/role`, { role });
