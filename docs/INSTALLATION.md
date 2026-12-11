# Installation (Windows)

Prerequisites: Windows 10/11, Python 3.12+ (tick *Add to PATH* during install).

## Automated
```bat
scripts\setup_windows.bat
scripts\run_windows.bat
```
Setup checks Python, creates `.venv`, upgrades pip, installs `requirements.txt`, initialises the SQLite database and storage folders, and runs `scripts\verify_installation.py`. Run opens http://127.0.0.1:8501.

## Manual (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
python -c "from database import db; db.init_db()"
python scripts\verify_installation.py
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

## Configuration (optional)
Copy `.env.example` to `.env` only if you need overrides: `FORENSIX_STORAGE`, `FORENSIX_DB`, `FORENSIX_HOST`, `FORENSIX_PORT`. Defaults need no configuration and no source edits. Keep the loopback bind unless you fully understand the exposure (see `docs/SECURITY.md`).

## Verify & test
```bat
scripts\run_tests.bat
```
or `python -m pytest tests -q`. Generate demo data with `python -m scripts.generate_demo_data`.
