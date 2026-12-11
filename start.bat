@echo off
REM CHAINTRACE — one-click local start for Windows.
REM First run creates the Python environment, installs dependencies, builds the UI.
setlocal
cd /d "%~dp0"

if not exist "backend\.venv\Scripts\python.exe" (
  echo [1/3] Creating Python environment...
  py -3 -m venv backend\.venv 2>nul || python -m venv backend\.venv
  backend\.venv\Scripts\python -m pip install --quiet --upgrade pip
  backend\.venv\Scripts\python -m pip install --quiet -r backend\requirements.txt
)

if not exist "frontend\dist\index.html" (
  echo [2/3] Installing frontend dependencies and building the UI...
  pushd frontend
  call npm install --no-fund --no-audit
  call npm run build
  popd
)

echo [3/3] Starting CHAINTRACE on http://127.0.0.1:8000
start "" http://127.0.0.1:8000
cd backend
.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
