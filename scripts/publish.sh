#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

GITHUB_USER="${1:-${GITHUB_USER:-}}"
REPO_NAME="${2:-time-swap-ctgraph}"
REMOTE_URL="${REMOTE_URL:-}"

if [[ -z "${GITHUB_USER}" ]]; then
  echo "Usage: $0 <github-username> [repo-name]"
  echo "Example: $0 eaabak time-swap-ctgraph"
  exit 1
fi

echo "[1/4] Running TIME-SWAP & .CTgraph security test suite..."
PYTHONPATH="${ROOT_DIR}/sdk/python" python3 -m unittest discover -s "${ROOT_DIR}/tests" -p "test_*.py" -v

echo "[2/4] Ensuring git repository is initialized..."
if [[ ! -d .git ]]; then
  git init -b main
fi

if ! git config user.name >/dev/null 2>&1; then
  git config user.name "${GITHUB_USER}"
fi
if ! git config user.email >/dev/null 2>&1; then
  echo "Set git email first: git config user.email \"you@example.com\""
  exit 1
fi

echo "[3/4] Staging and committing project files..."
git add .
if ! git diff --cached --quiet; then
  git commit -m "TIME-SWAP & .CTgraph ecosystem with Anti-Clone protection"
else
  echo "No new changes to commit."
fi

TARGET_REMOTE="${REMOTE_URL:-https://github.com/${GITHUB_USER}/${REPO_NAME}.git}"
if git remote get-url origin >/dev/null 2>&1; then
  git remote set-url origin "${TARGET_REMOTE}"
else
  git remote add origin "${TARGET_REMOTE}"
fi

echo "[4/4] Pushing to ${TARGET_REMOTE}..."
git push -u origin main
echo "Published successfully to ${TARGET_REMOTE}"
