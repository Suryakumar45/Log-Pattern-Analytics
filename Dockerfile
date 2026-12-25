# Single-service hosted deployment (Render/Railway): frontend + API same origin
FROM node:20-alpine AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY frontend ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY src src
COPY backend backend
COPY sample_logs sample_logs
COPY --from=frontend /build/dist frontend/dist
ENV ANALYZER_DB=/tmp/analyzer.db
CMD ["sh", "-c", "uvicorn backend.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
