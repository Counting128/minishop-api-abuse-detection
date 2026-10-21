// Frontend mini shop (Vite + React SPA). Bản build tĩnh được Nginx phục vụ CÙNG origin với API
// (xem frontend/Dockerfile, deploy/nginx/templates/default.conf.template), nên không cần CORS.
//
// Dev máy cá nhân: `npm run dev` rồi proxy /api, /auth, /health về Nginx của lab (HTTPS, cert tự ký):
//   VITE_PROXY_TARGET=https://192.168.50.30 npm run dev
// Request đi qua Nginx nên vẫn có log nginx.json/app.json như khi dùng bản build.
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const target = process.env.VITE_PROXY_TARGET ?? "https://localhost";
const proxy = { target, changeOrigin: true, secure: false };

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: { "/api": proxy, "/auth": proxy, "/health": proxy },
  },
});
