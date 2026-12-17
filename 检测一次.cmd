@echo off
setlocal
set "PYTHONUTF8=1"
set "PYTHON=%USERPROFILE%\miniconda3\envs\codex\python.exe"
if not exist "%PYTHON%" set "PYTHON=python"
if exist "%~dp0.venv\Scripts\python.exe" set "PYTHON=%~dp0.venv\Scripts\python.exe"
"%PYTHON%" "%~dp0quality.py"
if errorlevel 1 (
    pause
    exit /b 1
)
explorer.exe "%LOCALAPPDATA%\AutoProxy"
pause
