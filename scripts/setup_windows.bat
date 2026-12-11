@echo off
setlocal
cd /d "%~dp0\.."
echo === ForensiX Setup ===
python --version >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Python not found. Install Python 3.12+ from https://www.python.org and re-run.
  pause & exit /b 1
)
for /f "tokens=2" %%v in ('python --version 2^>^&1') do set PYVER=%%v
echo Python %PYVER% detected.
if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment...
  python -m venv .venv
  if errorlevel 1 ( echo [ERROR] venv creation failed. & pause & exit /b 1 )
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if errorlevel 1 ( echo [ERROR] dependency install failed. & pause & exit /b 1 )
python -c "from database import db; db.init_db(); print('Database initialised:', db.config.DB_PATH)"
if errorlevel 1 ( echo [ERROR] database init failed. & pause & exit /b 1 )
python scripts\verify_installation.py
echo.
echo [OK] ForensiX installed. Run scripts\run_windows.bat to start (http://127.0.0.1:8501)
pause
endlocal
