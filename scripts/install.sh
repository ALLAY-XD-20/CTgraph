#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "[TIME-SWAP] Checking OpenSSL 3.5+..."
openssl version

echo "[TIME-SWAP] Installing Python SDK in editable/local mode..."
python3 -m pip install --no-deps --no-build-isolation -e "${ROOT_DIR}/sdk/python" || true

if command -v cargo >/dev/null 2>&1; then
  echo "[TIME-SWAP] Building Rust workspace..."
  (cd "${ROOT_DIR}" && cargo build --release --workspace)
else
  echo "[TIME-SWAP] cargo not found; skipping Rust native build."
fi

if command -v npm >/dev/null 2>&1; then
  echo "[TIME-SWAP] Building Node.js SDK..."
  (cd "${ROOT_DIR}/sdk/nodejs" && npm ci && npm run build)
else
  echo "[TIME-SWAP] npm not found; skipping Node.js SDK build."
fi

echo "[TIME-SWAP] Done."
