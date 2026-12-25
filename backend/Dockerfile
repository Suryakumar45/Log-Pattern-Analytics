FROM python:3.12-slim
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY src src
COPY backend backend
COPY sample_logs sample_logs
ENV LIVE_LOG=/logs/access.log ANALYZER_DB=/app/data/analyzer.db
EXPOSE 8000
CMD ["uvicorn", "backend.app:app", "--host", "0.0.0.0", "--port", "8000"]
