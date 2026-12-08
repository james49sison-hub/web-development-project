@echo off
setlocal
cd /d "%~dp0.."
title PhishGuard - Environment Setup

if not exist ".venv\Scripts\python.exe" (
    echo [1/2] Preparing Python environment...
    where py >nul 2>&1
    if not errorlevel 1 (
        py -3.12 --version >nul 2>&1
        if not errorlevel 1 (
            py -3.12 -m venv .venv
            goto :envready
        )
        py -3.11 --version >nul 2>&1
        if not errorlevel 1 (
            py -3.11 -m venv .venv
            goto :envready
        )
        py -3 -m venv .venv
        goto :envready
    )
    where python >nul 2>&1
    if errorlevel 1 (
        echo ERROR: Python not found. Install Python 3.11 or 3.12 and try again.
        exit /b 1
    )
    python -m venv .venv
)
:envready
if not exist ".venv\Scripts\python.exe" (
    echo ERROR: Virtual environment could not be created.
    echo If you previously moved the folder, delete .venv and launch again.
    exit /b 1
)
".venv\Scripts\python.exe" -c "import streamlit,pandas,sklearn,joblib,cv2,tldextract; raise SystemExit(sklearn.__version__ != '1.8.0' or tldextract.__version__ != '5.4.0')" >nul 2>&1
if errorlevel 1 (
    echo [2/2] Installing required packages - first launch needs internet...
    ".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r src\requirements.txt
    if errorlevel 1 (
        echo ERROR: Setup failed. Check internet, Python version and package errors above.
        exit /b 1
    )
) else (
    echo [OK] Python environment is ready.
)
exit /b 0
