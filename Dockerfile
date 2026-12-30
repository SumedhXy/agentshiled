# Combined AgentShield Dockerfile (React/Vite Frontend + FastAPI Backend)
FROM node:20-alpine AS frontend-builder

WORKDIR /app/frontend/dashboard
COPY frontend/dashboard/package.json frontend/dashboard/package-lock.json ./
RUN npm ci
COPY frontend/dashboard/ ./
RUN npm run build

FROM python:3.11-slim AS runtime

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY agent/ ./agent/
COPY backend/ ./backend/
COPY config/ ./config/
COPY --from=frontend-builder /app/frontend/dashboard/dist ./frontend/dashboard/dist

ENV PORT=8000
EXPOSE 8000

CMD ["sh", "-c", "python -m uvicorn backend.api.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
