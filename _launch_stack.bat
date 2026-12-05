@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

if not exist "oauth_config.json" (
    echo [ERROR] oauth_config.json not found.
    echo Run reset-oauth-credentials.bat ^(or: uv run python setup_oauth.py^) first.
    pause
    exit /b 1
)

for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "(Get-Content 'oauth_config.json' -Raw | ConvertFrom-Json).listen_port"`) do set "PROXY_PORT=%%P"
if "%PROXY_PORT%"=="" set "PROXY_PORT=18080"

for /f "usebackq delims=" %%U in (`powershell -NoProfile -Command "(Get-Content 'oauth_config.json' -Raw | ConvertFrom-Json).public_base_url"`) do set "PUBLIC_URL=%%U"

set "WMCP_CMD="
where windows-mcp.exe >nul 2>nul
if %errorlevel%==0 (
    for /f "delims=" %%W in ('where windows-mcp.exe') do (
        if "!WMCP_CMD!"=="" set "WMCP_CMD=%%W"
    )
)
if "%WMCP_CMD%"=="" if exist "%USERPROFILE%\.local\bin\windows-mcp.exe" (
    set "WMCP_CMD=%USERPROFILE%\.local\bin\windows-mcp.exe"
)

echo [1/3] Cleaning up any previous stack instances...
taskkill /IM windows-mcp.exe /F >nul 2>nul
powershell -NoProfile -Command "Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort %PROXY_PORT% -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"

echo [2/3] Starting Windows-MCP backend %* ...
if not "%WMCP_CMD%"=="" (
    start "Windows-MCP Backend" /MIN "%WMCP_CMD%" serve %*
) else (
    start "Windows-MCP Backend" /MIN uvx windows-mcp serve %*
)

echo [3/3] Enabling Tailscale Funnel (443 -^> 127.0.0.1:%PROXY_PORT%) and starting OAuth Proxy...
tailscale funnel --bg %PROXY_PORT%
echo.
if not "%PUBLIC_URL%"=="" echo   MCP URL: %PUBLIC_URL%/mcp
echo   Press Ctrl+C to stop the OAuth proxy, then run stop-windows-mcp.bat to close everything.
echo.
uv run python oauth_proxy.py
pause
