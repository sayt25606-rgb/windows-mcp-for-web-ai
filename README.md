# windows-mcp-for-web-ai

**An OAuth 2.1 (PKCE) reverse proxy and Tailscale Funnel launcher for securely connecting [`CursorTouch/Windows-MCP`](https://github.com/CursorTouch/Windows-MCP) to Web AI clients such as Gemini, ChatGPT, and Claude.**

Expose a local `Windows-MCP` instance running on your Windows PC as a fixed HTTPS endpoint with OAuth 2.1 + PKCE authorization—without buying a custom domain, renting a VPS, or managing self-signed TLS certificates.

## Architecture

```text
[Web AI Client (Gemini / ChatGPT / Claude)]
   │  HTTPS (OAuth 2.1 + PKCE / Streamable HTTP)
   ▼
[Tailscale Funnel (:443)]  ── Fixed *.ts.net URL & automatic TLS termination
   │  HTTP (127.0.0.1:18080)
   ▼
[oauth_proxy.py (FastAPI)]
   ├─ /.well-known/oauth-protected-resource   (RFC 9728)
   ├─ /.well-known/oauth-authorization-server (RFC 8414)
   ├─ /oauth/authorize                        (PKCE S256 + approval password UI)
   ├─ /oauth/token                            (Refresh token rotation)
   └─ /mcp                                    (Validates Bearer token → swaps to local static key)
   │  HTTP (127.0.0.1:8000)
   ▼
[windows-mcp serve]  ── Windows automation (PowerShell / FileSystem / GUI, etc.)
```

## Features

- **One-Command Bootstrap (`uv run bootstrap.py` / `setup.bat`)**: Automatically installs `Windows-MCP` (`uv tool install windows-mcp`), creates `%USERPROFILE%\.windows-mcp\config.toml`, detects your Tailscale URL, and generates OAuth 2.1 credentials.
- **No Custom Domain or SSL Certs Needed**: Tailscale Funnel handles public HTTPS termination, while the local proxy runs over plain HTTP (`127.0.0.1:18080`).
- **OAuth 2.1 + PKCE (S256)**: Implements RFC 9728 / RFC 8414 metadata endpoints and PKCE S256 required by Web AI connectors.
- **Approval Password & Brute-Force Lockout**: `/oauth/authorize` verifies a `scrypt`-hashed approval password and enforces a 300-second lockout after 5 consecutive failed attempts.
- **Refresh Token Rotation**: Tracks used refresh token JTIs in `oauth_state.json` and rejects token reuse.
- **Restricted Tool Mode Included**: Comes with `start-windows-mcp-shell-only.bat` to expose only `PowerShell` and `FileSystem` tools.

## Prerequisites

1. **Windows 10 / 11**
2. **Python 3.11+** and **[uv](https://docs.astral.sh/uv/)** (`setup.bat` can also attempt installation via `winget` if `uv` is missing)
3. **[Tailscale](https://tailscale.com/)** (signed in, with **MagicDNS**, **HTTPS Certificates**, and **Funnel** enabled in the Tailscale admin console)

## Quick Start

### 1. Clone and Run Bootstrap

```powershell
git clone <this-repo-url>
cd windows-mcp-for-web-ai
uv run bootstrap.py
```

Alternatively, double-click **`setup.bat`** from File Explorer (pass `--non-interactive` to auto-generate the approval password without prompts).

`bootstrap.py` automatically performs:
1. `uv tool install windows-mcp` (if `windows-mcp.exe` is not already installed)
2. Creation of `%USERPROFILE%\.windows-mcp\config.toml` (`transport = "streamable-http"`, `stateless_http = true`, and a random `auth_key`)
3. Tailscale URL detection and generation of `oauth_config.json` and `oauth_state.json`

When complete, it prints your **Public MCP URL**, **OAuth Client ID**, **OAuth Client Secret**, and **Approval Password** (if auto-generated).

> [!CAUTION]
> `oauth_config.json`, `oauth_state.json`, and `oauth_proxy.log` contain secrets and token state. They are listed in `.gitignore`—never commit or share them.

### 2. Start the Stack

- **Shell & FileSystem only (recommended)**:
  ```cmd
  start-windows-mcp-shell-only.bat
  ```
- **All tools enabled (including GUI automation)**:
  ```cmd
  start-windows-mcp.bat
  ```

This starts `windows-mcp serve` locally, launches `oauth_proxy.py` on `127.0.0.1:18080`, and enables `tailscale funnel --bg 18080`.

### 3. Connect Your Web AI Client

In your Web AI client's custom MCP / connector settings, enter:

- **MCP Server URL**: `https://<your-machine>.<your-tailnet>.ts.net/mcp`
- **Client ID**: `OAuth Client ID` printed by setup
- **Client Secret**: `OAuth Client Secret` printed by setup

When the browser opens the authorization prompt, enter your **Approval Password** to complete the connection.

### 4. Stop and Close External Access

To shut down `windows-mcp.exe`, stop the OAuth proxy, and turn off Tailscale Funnel on port 443:

```cmd
stop-windows-mcp.bat
```

## Rotating Credentials & Redirect URIs

- **Rotate Client ID / Secret or Approval Password**:
  ```cmd
  reset-oauth-credentials.bat
  ```
- **Customize Allowed Redirect URIs**:
  Edit `allowed_redirect_uris` in `oauth_config.json` and restart the proxy. Default patterns cover Claude, ChatGPT, and Google (Gemini / Vertex AI).

## Project Structure

| File | Description |
| :--- | :--- |
| `bootstrap.py` | One-step setup for `Windows-MCP`, `config.toml`, and OAuth credentials |
| `setup.bat` | Windows launcher that checks `uv` and runs `bootstrap.py` |
| `oauth_proxy.py` | FastAPI OAuth 2.1 + PKCE reverse proxy |
| `oauth_crypto.py` | `scrypt` password hashing, HMAC-SHA256 tokens, and PKCE S256 verification |
| `setup_oauth.py` | CLI to initialize or rotate OAuth proxy credentials |
| `_launch_stack.bat` | Shared launcher for backend, Tailscale Funnel, and OAuth proxy |
| `start-windows-mcp.bat` | Starts the stack with all `Windows-MCP` tools enabled |
| `start-windows-mcp-shell-only.bat` | Starts the stack with `--tools "PowerShell,FileSystem"` |
| `stop-windows-mcp.bat` | Stops all processes and disables Tailscale Funnel |
| `reset-oauth-credentials.bat` | Re-runs `setup_oauth.py` to rotate credentials |

## License

[MIT License](LICENSE)
