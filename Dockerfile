FROM python:3.12-slim

WORKDIR /app
COPY X/pyproject.toml /app/X/pyproject.toml
COPY X/*.py /app/X/
COPY X/gateway /app/X/gateway
COPY LICENSE /app/LICENSE

RUN python -m pip install --no-cache-dir /app/X

ENV X_SANGAR_HOST=0.0.0.0
ENV X_SANGAR_PORT=8000
EXPOSE 8000

CMD ["x-sangar-mcp"]
