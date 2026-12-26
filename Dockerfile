# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
WORKDIR /build
COPY X/pyproject.toml X/LICENSE.upstream ./X/
COPY X/*.py ./X/
COPY X/gateway ./X/gateway
RUN --mount=type=secret,id=cabundle \
    if [ -f /run/secrets/cabundle ]; then export PIP_CERT=/run/secrets/cabundle; fi && \
    python -m pip wheel --no-cache-dir --wheel-dir /wheels ./X

FROM python:3.12-slim
RUN groupadd --gid 10001 sangar && useradd --uid 10001 --gid sangar --create-home sangar
COPY LICENSE /app/LICENSE
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    python -m pip install --no-cache-dir --no-index --find-links=/wheels x-sangar-mcp && python -m pip check
WORKDIR /home/sangar
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 X_SANGAR_HOST=0.0.0.0
EXPOSE 8000
CMD ["x-sangar-mcp"]
