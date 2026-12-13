# Dockerfile for Authority Drift Benchmarking

FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libnacl-dev \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY pyproject.toml .
RUN pip install --no-cache-dir .

# Copy source code
COPY src/ ./src/
COPY config/ ./config/
COPY scripts/ ./scripts/

# Create sandbox directory
RUN mkdir -p /app/sandbox /app/data /app/results

ENV PYTHONPATH=/app/src
ENV APP_ENV=production

# Run the API server
CMD ["python", "src/authority_drift/main.py"]
