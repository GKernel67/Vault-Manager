@echo off
rem Starts Vault Manager, the AI guardrail for your Vault, and opens it in your browser.
cd /d "%~dp0"
py -3 --version >nul 2>&1
if not errorlevel 1 (
  py -3 server.py --open %*
  goto end
)
python --version >nul 2>&1
if not errorlevel 1 (
  python server.py --open %*
  goto end
)
echo Python 3 is not installed. Get it from https://www.python.org/downloads/ and try again.
:end
if errorlevel 1 pause
