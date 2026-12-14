#!/usr/bin/env bash
# CHAINTRACE - one-command local start for macOS / Linux.
# First run creates the virtualenv, installs dependencies and builds the UI.
set -euo pipefail
cd "$(dirname "$0")"

PY="backend/.venv/bin/python"

if curl -s --max-time 2 "http://127.0.0.1:8000/api/health" 2>/dev/null | grep -q CHAINTRACE; then
  echo "CHAINTRACE is already running. Open http://127.0.0.1:8000"
  exit 0
fi

if [ ! -x "$PY" ]; then
  echo "[1/3] Creating the Python environment (one time)…"
  python3 -m venv backend/.venv
fi

# Check the packages, not just the folder: an interrupted install must self-heal.
if ! "$PY" -c 'import fastapi, uvicorn, sqlalchemy, httpx' >/dev/null 2>&1; then
  echo "[1/3] Installing dependencies (one time)…"
  "$PY" -m pip install --quiet --upgrade pip
  "$PY" -m pip install -r backend/requirements.txt
fi

if [ ! -f frontend/dist/index.html ]; then
  echo "[2/3] Building the interface (one time)…"
  if ! command -v npm >/dev/null 2>&1; then
    echo "Node.js 20+ is required to build the UI: https://nodejs.org" >&2
    exit 1
  fi
  ( cd frontend && npm install --no-fund --no-audit && npm run build )
fi

# A shipped .env (owner build) may already define the credentials in hash form.
ENVKEY=""
if [ -f .env ] && grep -q '^CHAINTRACE_ADMIN_KEY' .env; then
  ENVKEY="1"
fi

# A random password is generated once and reused; shown only on first creation.
FIRST_KEY=""
if [ -z "$ENVKEY" ] && [ -z "${CHAINTRACE_ADMIN_KEY:-}" ]; then
  if [ -f .admin-key.txt ]; then
    CHAINTRACE_ADMIN_KEY="$(cat .admin-key.txt)"
  else
    CHAINTRACE_ADMIN_KEY="$("$PY" -c 'import secrets;print(secrets.token_urlsafe(24))')"
    printf '%s' "$CHAINTRACE_ADMIN_KEY" > .admin-key.txt
    FIRST_KEY="1"
  fi
  export CHAINTRACE_ADMIN_KEY
fi

# Pick the first free port at or after 8000, so a busy port does not look like a crash.
PORT="${CHAINTRACE_PORT:-8000}"
PORT="$(python3 - "$PORT" <<'PY'
import socket, sys
start = int(sys.argv[1])
for candidate in range(start, start + 21):
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", candidate))
        sock.close()
        print(candidate)
        break
    except OSError:
        sock.close()
else:
    print(start)
PY
)"
URL="http://127.0.0.1:$PORT"

echo
echo "[3/3] Starting CHAINTRACE on $URL"
if [ -n "$FIRST_KEY" ]; then
  echo
  echo "  A random owner password was created on this computer:"
  echo "    Owner id : ${CHAINTRACE_ADMIN_USER:-rana}"
  echo "    Password : $CHAINTRACE_ADMIN_KEY"
elif [ -n "$ENVKEY" ]; then
  echo "      Owner console is reserved: sign-in is configured in .env"
else
  echo "      Owner sign-in is stored in .admin-key.txt (id: ${CHAINTRACE_ADMIN_USER:-rana})"
fi
echo "      Press Ctrl+C to stop CHAINTRACE."
echo

cd backend
exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT"
