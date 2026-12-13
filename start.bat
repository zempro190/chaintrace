@echo off
REM CHAINTRACE - one-click local start for Windows.
REM First run creates the Python environment, installs dependencies and builds the UI.
REM Later runs just start the server (about 3 seconds).
setlocal enableextensions
cd /d "%~dp0"
title CHAINTRACE

set "VENV=backend\.venv\Scripts\python.exe"
set "URL=http://127.0.0.1:8000"

REM --- 0. already running? -------------------------------------------------
curl -s -o nul --max-time 2 "%URL%/api/health" 2>nul
if not errorlevel 1 (
  echo CHAINTRACE is already running. Opening %URL%
  start "" "%URL%"
  exit /b 0
)

REM --- 1. Python environment ----------------------------------------------
if not exist "%VENV%" (
  echo [1/4] Creating the Python environment ^(one time, ~1 minute^)...
  py -3 -m venv backend\.venv 2>nul || python -m venv backend\.venv 2>nul
  if not exist "%VENV%" (
    echo.
    echo Python 3.12+ was not found.
    echo Install it from https://www.python.org/downloads/ ^(tick "Add python.exe to PATH"^)
    echo then run this file again.
    pause
    exit /b 1
  )
  "%VENV%" -m pip install --quiet --upgrade pip
  "%VENV%" -m pip install --quiet -r backend\requirements.txt
  if errorlevel 1 (
    echo Dependency install failed. Check your internet connection and run again.
    pause
    exit /b 1
  )
)

REM --- 2. Interface (only if it was never built) ---------------------------
if not exist "frontend\dist\index.html" (
  echo [2/4] Building the interface ^(one time, ~1 minute^)...
  where npm >nul 2>nul
  if errorlevel 1 (
    REM Node installed but this window's PATH is stale (common right after install)
    if exist "%ProgramFiles%\nodejs\npm.cmd" (
      set "PATH=%ProgramFiles%\nodejs;%PATH%"
    )
  )
  where npm >nul 2>nul
  if errorlevel 1 (
    echo.
    echo Node.js 20+ was not found.
    echo Install the LTS version from https://nodejs.org ^(or run: winget install OpenJS.NodeJS.LTS^)
    echo Close this window, open a NEW terminal and run this file again.
    pause
    exit /b 1
  )
  pushd frontend
  call npm install --no-fund --no-audit
  if errorlevel 1 ( popd & echo npm install failed. & pause & exit /b 1 )
  call npm run build
  if errorlevel 1 ( popd & echo UI build failed. & pause & exit /b 1 )
  popd
)

REM --- 3. owner console key ------------------------------------------------
REM A random key is generated once and reused, so /admin is never open by default
REM and never falls back to a password anyone can guess.
if defined CHAINTRACE_ADMIN_KEY goto :havekey
if exist ".admin-key.txt" (
  set /p CHAINTRACE_ADMIN_KEY=<.admin-key.txt
  goto :havekey
)
for /f "delims=" %%k in ('%VENV% -c "import secrets;print(secrets.token_urlsafe(24))"') do set "CHAINTRACE_ADMIN_KEY=%%k"
>".admin-key.txt" echo %CHAINTRACE_ADMIN_KEY%

:havekey
echo.
if not defined CHAINTRACE_ADMIN_USER set "CHAINTRACE_ADMIN_USER=rana"
echo   Owner console: %URL%/admin
echo   Owner id     : %CHAINTRACE_ADMIN_USER%
echo   Password     : %CHAINTRACE_ADMIN_KEY%
echo   (saved in .admin-key.txt - not committed to git)
echo.

REM --- 4. Start the server in its own window -------------------------------
echo [4/4] Starting CHAINTRACE on %URL%
echo        Close the "CHAINTRACE server" window to stop it.
start "CHAINTRACE server" /d "%~dp0backend" cmd /k ".venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000"

REM --- wait until it answers, then open the browser ------------------------
where curl >nul 2>nul
if errorlevel 1 (
  REM very old Windows without curl: give the server a fixed head start
  ping -n 8 127.0.0.1 >nul
  goto :ready
)
for /l %%i in (1,1,45) do (
  curl -s -o nul --max-time 1 "%URL%/api/health" 2>nul
  if not errorlevel 1 goto :ready
  ping -n 2 127.0.0.1 >nul
)
echo The server did not answer in time. Check the "CHAINTRACE server" window for the error.
pause
exit /b 1

:ready
start "" "%URL%"
echo Ready. Browser opened at %URL%
ping -n 4 127.0.0.1 >nul
exit /b 0
