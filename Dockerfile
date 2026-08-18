FROM python:3.10-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy python dependencies file
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend & frontend source
COPY backend /app/backend
COPY frontend /app/frontend

EXPOSE 8000

ENV PYTHONPATH=/app

CMD ["python", "-m", "uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
