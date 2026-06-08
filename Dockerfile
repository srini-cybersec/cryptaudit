# syntax=docker/dockerfile:1
# ---- Builder: install dependencies into an isolated prefix ----
FROM python:3.11-slim AS builder

WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

COPY pyproject.toml setup.py README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir --prefix=/install --no-deps .

# ---- Runtime: minimal hardened image ----
FROM python:3.11-slim AS runtime

# Create an unprivileged user to run the scanner.
RUN groupadd --gid 10001 cryptaudit \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin cryptaudit

COPY --from=builder /install /usr/local

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random

# Scans run against a read-only mount of the target project.
WORKDIR /scan
USER 10001:10001

ENTRYPOINT ["cryptaudit"]
CMD ["--help"]
