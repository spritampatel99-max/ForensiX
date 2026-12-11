@echo off
setlocal
cd /d "%~dp0\.."
if not exist ".venv\Scripts\activate.bat" (
  echo [ERROR] Virtual environment missing. Run scripts\setup_windows.bat first.
  pause & exit /b 1
)
call .venv\Scripts\activate.bat
echo Starting ForensiX on http://127.0.0.1:8501  (Ctrl+C to stop)
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --server.headless true
pause
endlocal
