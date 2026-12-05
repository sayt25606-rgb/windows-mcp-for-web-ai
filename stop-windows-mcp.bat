@echo off
setlocal
cd /d "%~dp0"

set "PROXY_PORT=18080"
if exist "oauth_config.json" (
    for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "(Get-Content 'oauth_config.json' -Raw | ConvertFrom-Json).listen_port"`) do set "PROXY_PORT=%%P"
)

echo [1/3] Stopping Windows-MCP backend...
taskkill /IM windows-mcp.exe /F >nul 2>nul

echo [2/3] Stopping OAuth Proxy on 127.0.0.1:%PROXY_PORT%...
powershell -NoProfile -Command "Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort %PROXY_PORT% -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"

echo [3/3] Disabling Tailscale Funnel...
tailscale funnel --https=443 off

echo Done. External access is now closed.
pause
