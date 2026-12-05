@echo off
cd /d "%~dp0"
uv run python setup_oauth.py %*
pause
