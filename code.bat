@echo off
REM Prints the current 6-digit two-step code for the owner console.
REM Use it if you have not added the secret to an authenticator app yet.
setlocal enableextensions
cd /d "%~dp0backend"
if not exist ".venv\Scripts\python.exe" (
  echo Run start.bat first.
  pause
  exit /b 1
)
if not exist ".admin-totp.txt" if not exist "..\.env" (
  echo No 2FA secret found here - only the password is needed, or start the app once
  echo so it can create one.
  echo.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -c "import time; from app import totp; s = totp.load_secret(); print('  2FA is off - only the password is needed.') if not s else print('  CODE: ' + totp.code_at(s) + '   (' + str(int(30 - time.time() %% 30)) + 's left)')"
echo.
echo  This code changes every 30 seconds.
pause
