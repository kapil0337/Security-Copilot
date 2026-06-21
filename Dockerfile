FROM python:3.11-slim

# Build tools needed for psycopg2-binary / sentence-transformers wheels on some platforms.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml ./
COPY src ./src
COPY data ./data
COPY samples ./samples
COPY frontend ./frontend
RUN pip install --no-cache-dir -e .

ENV PYTHONUNBUFFERED=1

EXPOSE 8000

CMD ["uvicorn", "security_copilot.api:app", "--host", "0.0.0.0", "--port", "8000"]
