#!/usr/bin/env bash
# Bootstrap a local development environment for CryptAudit.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[*] Creating virtual environment (.venv)"
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

echo "[*] Installing development dependencies"
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
pip install -e .

echo "[*] Running the quality gate"
black --check src/ tests/ conftest.py
ruff check src/ tests/ conftest.py
mypy src/ --ignore-missing-imports --no-strict-optional
bandit -r src/ -ll
pytest tests/ -q --cov=src --cov-report=term-missing

echo "[+] Ready. Try: cryptaudit scan src --format console"
