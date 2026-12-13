#!/usr/bin/env bash
# CHAINTRACE - one-command local start for macOS / Linux.
# First run creates the virtualenv, installs dependencies and builds the UI.
set -euo pipefail
cd "$(dirname "$0")"

URL="http://127.0.0.1:8000"
PY="backend/.venv/bin/python"

if curl -s -o /dev/null --max-time 2 "$URL/api/health" 2>/dev/null; then
  echo "CHAINTRACE is already running."
  echo "Open $URL"
  exit 0
fi

if [ ! -x "$PY" ]; then
  echo "[1/3] Creating the Python environment (one time)…"
  python3 -m venv backend/.venv
  "$PY" -m pip install --quiet --upgrade pip
  "$PY" -m pip install --quiet -r backend/requirements.txt
fi

if [ ! -f frontend/dist/index.html ]; then
  echo "[2/3] Building the interface (one time)…"
  if ! command -v npm >/dev/null 2>&1; then
    echo "Node.js 20+ is required to build the UI: https://nodejs.org" >&2
    exit 1
  fi
  ( cd frontend && npm install --no-fund --no-audit && npm run build )
fi

if [ -z "${CHAINTRACE_ADMIN_KEY:-}" ]; then
  if [ -f .admin-key.txt ]; then
    CHAINTRACE_ADMIN_KEY="$(cat .admin-key.txt)"
  else
    CHAINTRACE_ADMIN_KEY="$("$PY" -c 'import secrets;print(secrets.token_urlsafe(24))')"
    printf '%s' "$CHAINTRACE_ADMIN_KEY" > .admin-key.txt
  fi
  export CHAINTRACE_ADMIN_KEY
fi
echo
echo "  Owner console: $URL/admin"
echo "  Owner id     : ${CHAINTRACE_ADMIN_USER:-rana}"
echo "  Password     : $CHAINTRACE_ADMIN_KEY  (saved in .admin-key.txt)"

echo "[3/3] Starting CHAINTRACE on $URL"
cd backend
exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
