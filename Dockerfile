# NOTE: written for convenience; not built or tested in the environment this project was authored in.
FROM python:3.12-slim
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend backend
COPY data data
COPY frontend frontend
ENV DATA_DIR=/app/data FRONTEND_DIR=/app/frontend DB_PATH=/app/backend/cyberguard.db
WORKDIR /app/backend
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
