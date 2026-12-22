# syntax=docker/dockerfile:1
# שלב הבנייה (Build)
# Base images pinned by digest (Dependabot keeps them up to date).
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS build
WORKDIR /app
COPY package*.json ./
# npm ci installs exactly what package-lock.json pins.
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# שלב ההרצה: nginx שרץ כמשתמש לא-root (uid 101)
FROM nginxinc/nginx-unprivileged:alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
# Install the latest Alpine security fixes (the base image can lag behind), then drop root again.
USER root
RUN apk upgrade --no-cache
USER 101
COPY nginx.conf /etc/nginx/conf.d/default.conf
# יוצר את ה-proxy לשרת לפי BACKEND_URL בזמן עלייה (ולא בזמן build)
COPY --chmod=755 40-backend-proxy.sh /docker-entrypoint.d/40-backend-proxy.sh
# ברירת מחדל ל-docker compose. ב-Cloud Run מגדירים BACKEND_URL=none
ENV BACKEND_URL=http://backend:8000
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q --spider http://127.0.0.1:3000/ || exit 1
CMD ["nginx", "-g", "daemon off;"]
