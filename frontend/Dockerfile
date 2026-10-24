# Image Nginx của mini shop = Nginx chính thức + bản build tĩnh của frontend (multi-stage).
# Web Server không cần cài Node. Cấu hình Nginx vẫn mount từ deploy/nginx/ (templates, snippets, certs,
# blocklist.map) như trước, nên đổi cấu hình không phải build lại image.

FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.29-alpine
COPY --from=build /app/dist /usr/share/nginx/html
