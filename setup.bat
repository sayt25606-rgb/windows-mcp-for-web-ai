@echo off
setlocal
cd /d "%~dp0"

where uv >nul 2>nul
if %errorlevel% neq 0 (
    echo [INFO] uv not found. Attempting installation via winget...
    winget install --id astral-sh.uv -e --accept-source-agreements --accept-package-agreements
    if %errorlevel% neq 0 (
        echo [ERROR] Could not install uv automatically.
        echo Install uv from https://docs.astral.sh/uv/ and re-run setup.bat.
        pause
        exit /b 1
    )
    echo [INFO] uv installed. Please close and reopen your terminal, then run setup.bat again.
    pause
    exit /b 0
)

uv run bootstrap.py %*
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Setup failed. Check the messages above.
    pause
    exit /b 1
)

echo.
echo Setup complete. Run start-windows-mcp-shell-only.bat or start-windows-mcp.bat to start.
pause
