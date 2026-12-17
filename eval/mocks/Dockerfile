# syntax=docker/dockerfile:1
# Build context: eval/mocks/. One image for both test doubles; pick one with MOCK=mock_llm|mock_mcp.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MOCK=mock_llm \
    PORT=9000

RUN groupadd --gid 10001 app && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin app

WORKDIR /app
COPY requirements*.txt /app/
RUN if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; \
    else pip install --no-cache-dir fastapi==0.115.6 uvicorn==0.32.1; fi
COPY --chown=10001:10001 . /app

USER 10001:10001
EXPOSE 9000 9100
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import os,socket; socket.create_connection(('127.0.0.1', int(os.environ['PORT'])), 2)"]
CMD ["sh", "-c", "exec uvicorn ${MOCK}:app --app-dir /app --host 0.0.0.0 --port ${PORT} --no-access-log"]
