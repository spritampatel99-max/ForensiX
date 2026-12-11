@echo off
setlocal
cd /d "%~dp0\.."
echo === Building ForensiX.exe (PyInstaller) ===
echo NOTE: Streamlit apps packaged this way are large and slow to start.
echo Prefer setup_windows.bat + run_windows.bat for normal use.
call .venv\Scripts\activate.bat
python -m pip install pyinstaller
python -m PyInstaller --noconfirm --clean --name ForensiX --collect-all streamlit --collect-all plotly --collect-all fitz app.py
echo.
echo Built: dist\ForensiX\ForensiX.exe  (run it, then open http://127.0.0.1:8501)
pause
endlocal
