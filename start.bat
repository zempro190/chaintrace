@echo off
REM CHAINTRACE - one-click local start for Windows.
REM First run creates the Python environment, installs dependencies and builds the UI.
REM Later runs just start the server (about 3 seconds).
setlocal enableextensions
cd /d "%~dp0"
title CHAINTRACE

set "VENV=backend\.venv\Scripts\python.exe"

REM --- already running? (any of the ports this launcher may have picked) ----
set "RUNNING="
for /l %%p in (8000,1,8020) do (
  if not defined RUNNING (
    curl -s --max-time 1 "http://127.0.0.1:%%p/api/health" 2>nul | findstr /c:"CHAINTRACE" >nul
    if not errorlevel 1 set "RUNNING=%%p"
  )
)
if defined RUNNING (
  echo CHAINTRACE is already running. Opening http://127.0.0.1:%RUNNING%
  start "" "http://127.0.0.1:%RUNNING%"
  exit /b 0
)

REM --- 1. Python environment ----------------------------------------------
if not exist "%VENV%" (
  echo [1/3] Preparing the Python environment ^(one time^)...
  py -3 -m venv backend\.venv 2>nul || python -m venv backend\.venv 2>nul
  if not exist "%VENV%" (
    echo.
    echo Python 3.12+ was not found.
    echo Install it from https://www.python.org/downloads/ ^(tick "Add python.exe to PATH"^)
    echo then run this file again.
    pause
    exit /b 1
  )
)

REM A window closed mid-install must not leave a half-built environment behind,
REM so the packages are checked (not the folder) and installed when missing.
"%VENV%" -c "import fastapi, uvicorn, sqlalchemy, httpx" >nul 2>nul
if errorlevel 1 (
  echo [1/3] Installing dependencies ^(one time, about a minute^)...
  echo       Keep this window open until it says it is done.
  echo.
  "%VENV%" -m pip install --upgrade pip --disable-pip-version-check --quiet
  "%VENV%" -m pip install -r backend\requirements.txt --disable-pip-version-check
  if errorlevel 1 (
    echo.
    echo   The install failed. Check the internet connection, then run this file again.
    echo   Manual command:
    echo     backend\.venv\Scripts\python -m pip install -r backend\requirements.txt
    pause
    exit /b 1
  )
  "%VENV%" -c "import fastapi, uvicorn" >nul 2>nul
  if errorlevel 1 (
    echo.
    echo   The environment is still incomplete. Delete the folder backend\.venv and run again.
    pause
    exit /b 1
  )
)

REM --- 2. Interface (only if it was never built) ---------------------------
if not exist "frontend\dist\index.html" (
  echo [2/3] Building the interface ^(one time, about a minute^)...
  where npm >nul 2>nul
  if errorlevel 1 (
    REM Node installed but this window's PATH is stale (common right after install)
    if exist "%ProgramFiles%\nodejs\npm.cmd" set "PATH=%ProgramFiles%\nodejs;%PATH%"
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
REM A shipped .env (owner build) may already define the credentials in hash form.
REM In that case no local .admin-key.txt is created and the console stays owner-only.
set "ENVKEY="
if exist ".env" findstr /b /c:"CHAINTRACE_ADMIN_KEY" ".env" >nul 2>nul && set "ENVKEY=1"
if defined ENVKEY goto :havekey
REM A random password is generated once, saved next to this file, and reused.
REM It is only printed on the run that creates it, so repeat starts stay quiet.
set "FIRSTKEY="
if defined CHAINTRACE_ADMIN_KEY goto :havekey
if exist ".admin-key.txt" (
  set /p CHAINTRACE_ADMIN_KEY=<.admin-key.txt
  goto :havekey
)
for /f "delims=" %%k in ('%VENV% -c "import secrets;print(secrets.token_urlsafe(24))"') do set "CHAINTRACE_ADMIN_KEY=%%k"
>".admin-key.txt" echo %CHAINTRACE_ADMIN_KEY%
set "FIRSTKEY=1"

:havekey
if not defined CHAINTRACE_ADMIN_USER set "CHAINTRACE_ADMIN_USER=rana"

REM --- pick a free port (8000 by default, next one if it is taken) ----------
set "PORT=8000"
if defined CHAINTRACE_PORT set "PORT=%CHAINTRACE_PORT%"
:pickport
netstat -ano 2>nul | findstr /r /c:":%PORT% " | findstr /i "LISTENING" >nul
if errorlevel 1 goto :portready
set /a PORT=%PORT%+1
if %PORT% gtr 8020 goto :portready
goto :pickport
:portready
set "URL=http://127.0.0.1:%PORT%"

echo.
echo [3/3] Starting CHAINTRACE on %URL%
if defined FIRSTKEY (
  echo.
  echo   A random owner password was created on this computer:
  echo     Owner id : %CHAINTRACE_ADMIN_USER%
  echo     Password : %CHAINTRACE_ADMIN_KEY%
)
if defined ENVKEY echo       Owner console is reserved: sign-in is configured in .env
if not defined FIRSTKEY if not defined ENVKEY echo       Owner sign-in is stored in .admin-key.txt ^(id: %CHAINTRACE_ADMIN_USER%^)
echo.
echo       Close the "CHAINTRACE server" window to stop CHAINTRACE.
echo.

REM --- 4. run the server in its own window ---------------------------------
start "CHAINTRACE server" /d "%~dp0backend" cmd /k ".venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port %PORT%"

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
echo The server did not answer in %URL%.
echo Look at the "CHAINTRACE server" window: any error is printed there.
pause
exit /b 1

:ready
start "" "%URL%"
echo Ready. Browser opened at %URL%
ping -n 4 127.0.0.1 >nul
exit /b 0
