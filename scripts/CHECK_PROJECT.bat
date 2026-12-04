@echo off
cd /d "%~dp0.."
title PhishGuard - Project Verification
call "%~dp0INSTALL_DEPENDENCIES.bat"
if errorlevel 1 (
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -m src.self_check
pause
