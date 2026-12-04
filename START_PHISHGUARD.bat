@echo off
setlocal
cd /d "%~dp0"
title PhishGuard - URL Intelligence Workspace
call "%~dp0scripts\INSTALL_DEPENDENCIES.bat"
if errorlevel 1 (
    echo Setup failed. Read QUICK_START.txt.
    pause
    exit /b 1
)
if not exist "models\phishguard_model.joblib" (
    echo ERROR: Trained model missing from models folder.
    pause
    exit /b 1
)
echo.
echo Starting PhishGuard...
echo If Chrome does not open, go to http://localhost:8501
echo Keep this window open while using the web app.
".venv\Scripts\python.exe" -m streamlit run app\app.py
if errorlevel 1 echo Application exited with an error. See the information above.
pause
