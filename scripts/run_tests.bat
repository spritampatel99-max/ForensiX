@echo off
setlocal
cd /d "%~dp0\.."
if not exist ".venv\Scripts\activate.bat" (
  echo [ERROR] Virtual environment missing. Run scripts\setup_windows.bat first.
  pause & exit /b 1
)
call .venv\Scripts\activate.bat
python -m pytest tests -q
echo.
if errorlevel 1 ( echo [FAIL] Tests failed - see output above. ) else ( echo [PASS] All tests passed. )
pause
endlocal
