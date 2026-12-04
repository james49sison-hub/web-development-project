@echo off
cd /d "%~dp0.."
title PhishGuard 2.0 - Retrain Machine Learning Model
call "%~dp0INSTALL_DEPENDENCIES.bat"
if errorlevel 1 (
    echo Setup failed.
    pause
    exit /b 1
)
if not exist "data\PhiUSIIL_Phishing_URL_Dataset.csv" (
    echo ERROR: Dataset is missing from the data folder.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -m src.train_model
if errorlevel 1 (
    echo Training failed. Check messages above.
) else (
    echo Trained model and evaluation data saved in models and results.
)
pause
