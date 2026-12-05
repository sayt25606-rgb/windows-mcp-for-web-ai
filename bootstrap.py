"""One-command bootstrapper for windows-mcp-for-web-ai.

Automates:
1. Checking/installing CursorTouch/Windows-MCP via `uv tool install windows-mcp`
2. Creating %USERPROFILE%\\.windows-mcp\\config.toml if missing
3. Running setup_oauth.py to generate OAuth 2.1 proxy credentials
"""

from __future__ import annotations

import argparse
import secrets
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import setup_oauth

WINDOWS_MCP_EXE_FALLBACK = Path.home() / ".local" / "bin" / "windows-mcp.exe"
WINDOWS_MCP_DIR = Path.home() / ".windows-mcp"
WINDOWS_MCP_TOML = WINDOWS_MCP_DIR / "config.toml"


def _find_windows_mcp() -> Path | None:
    found = shutil.which("windows-mcp.exe") or shutil.which("windows-mcp")
    if found:
        return Path(found)
    if WINDOWS_MCP_EXE_FALLBACK.exists():
        return WINDOWS_MCP_EXE_FALLBACK
    return None


def _ensure_windows_mcp_installed() -> None:
    existing = _find_windows_mcp()
    if existing:
        print(f"[1/3] Windows-MCP found: {existing}")
        return

    print("[1/3] Installing Windows-MCP via 'uv tool install windows-mcp'...")
    uv_bin = shutil.which("uv")
    if not uv_bin:
        raise RuntimeError("'uv' command was not found in PATH.")

    proc = subprocess.run([uv_bin, "tool", "install", "windows-mcp"], check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            "Failed to install windows-mcp. Try running 'uv tool install windows-mcp' manually."
        )
    print("[1/3] Windows-MCP installed.")


def _ensure_windows_mcp_config() -> None:
    WINDOWS_MCP_DIR.mkdir(parents=True, exist_ok=True)
    if not WINDOWS_MCP_TOML.exists():
        auth_key = secrets.token_urlsafe(32)
        toml_body = (
            "[server]\n"
            'transport = "streamable-http"\n'
            'host = "127.0.0.1"\n'
            "port = 8000\n"
            "stateless_http = true\n"
            f'auth_key = "{auth_key}"\n'
        )
        WINDOWS_MCP_TOML.write_text(toml_body, encoding="utf-8")
        print(f"[2/3] Created Windows-MCP config: {WINDOWS_MCP_TOML}")
        return

    data = tomllib.loads(WINDOWS_MCP_TOML.read_text(encoding="utf-8"))
    server = data.get("server", {})
    if not server.get("auth_key"):
        auth_key = secrets.token_urlsafe(32)
        raw = WINDOWS_MCP_TOML.read_text(encoding="utf-8")
        if "[server]" in raw:
            updated = raw.rstrip() + f'\nauth_key = "{auth_key}"\n'
        else:
            updated = (
                raw.rstrip()
                + "\n\n[server]\n"
                + 'transport = "streamable-http"\n'
                + 'host = "127.0.0.1"\n'
                + "port = 8000\n"
                + "stateless_http = true\n"
                + f'auth_key = "{auth_key}"\n'
            )
        WINDOWS_MCP_TOML.write_text(updated, encoding="utf-8")
        print(f"[2/3] Added server.auth_key to {WINDOWS_MCP_TOML}")
    else:
        print(f"[2/3] Existing Windows-MCP config found: {WINDOWS_MCP_TOML}")
        if server.get("transport") != "streamable-http" or not server.get("stateless_http"):
            print(
                "      Note: Ensure transport = \"streamable-http\" and stateless_http = true "
                "are set in [server] for reliable Web AI proxy operation."
            )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bootstrap Windows-MCP, config.toml, and OAuth 2.1 proxy credentials."
    )
    parser.add_argument(
        "--skip-windows-mcp-install",
        action="store_true",
        help="Skip checking/installing windows-mcp via uv tool install.",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Auto-generate all OAuth secrets without prompting.",
    )
    parser.add_argument(
        "--public-url",
        default=None,
        help="Public HTTPS base URL (e.g. https://your-pc.tailxxxx.ts.net).",
    )
    parser.add_argument(
        "--keep-client",
        action="store_true",
        help="Keep existing client_id and client_secret if present.",
    )
    args = parser.parse_args()

    if not args.skip_windows_mcp_install:
        _ensure_windows_mcp_installed()
    else:
        print("[1/3] Skipped Windows-MCP installation check.")

    _ensure_windows_mcp_config()

    print("[3/3] Configuring OAuth 2.1 proxy...")
    forwarded = []
    if args.non_interactive:
        forwarded.append("--non-interactive")
    if args.public_url:
        forwarded.extend(["--public-url", args.public_url])
    if args.keep_client:
        forwarded.append("--keep-client")

    sys.argv = ["setup_oauth.py", *forwarded]
    setup_oauth.main()


if __name__ == "__main__":
    main()
