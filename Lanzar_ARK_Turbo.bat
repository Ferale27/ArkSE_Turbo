@echo off
cd /d "%~dp0"
"%~dp0.venv\Scripts\python.exe" "%~dp0turbo\turbo_manager.py" launch --no-wait
