// Kiểu dữ liệu khớp backend/app/routers/schemas.py. Decimal được serialize thành chuỗi ("199000.00").
import { getJson } from "./client";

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
  role: "user" | "admin";
}

export interface OrderSummary {
  id: number;
  status: string;
  total: string;
  created_at: string;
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

export const getProducts = () => getJson<Product[]>("/api/products", false);
export const getMe = () => getJson<Me>("/api/me");
export const getMyOrders = () => getJson<OrderSummary[]>("/api/me/orders");
// Chỉ gọi với id lấy từ getMyOrders: frontend không bao giờ dò id (đó là hành vi KB2).
export const getOrder = (id: number) => getJson<Order>(`/api/orders/${id}`);
