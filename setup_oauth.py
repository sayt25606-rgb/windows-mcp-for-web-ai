"""Generate or rotate OAuth proxy credentials and approval password."""

from __future__ import annotations

import argparse
import getpass
import json
import secrets
import subprocess
import tomllib
from pathlib import Path

from oauth_crypto import hash_password, write_json_atomic

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "oauth_config.json"
STATE_PATH = BASE_DIR / "oauth_state.json"
WINDOWS_MCP_TOML = Path.home() / ".windows-mcp" / "config.toml"

DEFAULT_REDIRECT_URIS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chatgpt.com/connector/oauth/*",
    "https://oauth-redirect.googleusercontent.com/r/*",
    "https://oauth-redirect-sandbox.googleusercontent.com/r/*",
    "https://oauth-redirect-test.googleusercontent.com/r/*",
    "https://vertexaisearch.cloud.google.com/oauth-redirect",
]


def _detect_tailscale_url() -> str | None:
    """Try to detect the current machine's Tailscale MagicDNS HTTPS URL."""
    try:
        proc = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        data = json.loads(proc.stdout)
        dns_name = (data.get("Self") or {}).get("DNSName", "").rstrip(".")
        if dns_name:
            return f"https://{dns_name}"
    except Exception:
        return None
    return None


def _resolve_public_url(arg_url: str | None, existing: dict, non_interactive: bool) -> str:
    if arg_url:
        return arg_url.rstrip("/")

    detected = _detect_tailscale_url()
    candidate = detected or existing.get("public_base_url", "")

    if non_interactive:
        if not candidate:
            raise ValueError(
                "Could not detect Tailscale DNSName. Pass --public-url https://<machine>.<tailnet>.ts.net"
            )
        return str(candidate).rstrip("/")

    prompt = (
        f"Public HTTPS base URL [{candidate}]: "
        if candidate
        else "Public HTTPS base URL (e.g. https://your-pc.tailxxxx.ts.net): "
    )
    while True:
        entered = input(prompt).strip()
        value = (entered or candidate).rstrip("/")
        if value.startswith("https://"):
            return value
        print("Please enter a valid https:// URL.")


def _read_upstream_settings(
    arg_url: str | None,
    arg_auth_key: str | None,
) -> tuple[str, str]:
    if arg_url and arg_auth_key:
        return arg_url.rstrip("/"), arg_auth_key

    if not WINDOWS_MCP_TOML.exists():
        raise FileNotFoundError(
            f"Missing Windows-MCP config: {WINDOWS_MCP_TOML}\n"
            "Start Windows-MCP once or pass --upstream-url and --upstream-auth-key."
        )
    data = tomllib.loads(WINDOWS_MCP_TOML.read_text(encoding="utf-8"))
    server = data.get("server", {})
    port = int(server.get("port", 8000))
    auth_key = arg_auth_key or server.get("auth_key")
    if not auth_key:
        raise ValueError(
            f"server.auth_key is missing in {WINDOWS_MCP_TOML}. "
            "Configure auth_key in Windows-MCP or pass --upstream-auth-key."
        )
    upstream_url = (arg_url or f"http://127.0.0.1:{port}").rstrip("/")
    return upstream_url, str(auth_key)


def _prompt_password() -> tuple[str, bool]:
    while True:
        pw1 = getpass.getpass("Enter new OAuth approval password (leave empty to auto-generate): ")
        if not pw1:
            return secrets.token_urlsafe(16), True
        if len(pw1) < 10:
            print("Password must be at least 10 characters.")
            continue
        pw2 = getpass.getpass("Confirm password: ")
        if pw1 != pw2:
            print("Passwords do not match. Try again.")
            continue
        return pw1, False


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize or rotate OAuth proxy config.")
    parser.add_argument("--non-interactive", action="store_true", help="Auto-generate all secrets without prompting.")
    parser.add_argument("--public-url", default=None, help="Public HTTPS base URL (e.g. https://your-pc.tailxxxx.ts.net).")
    parser.add_argument("--upstream-url", default=None, help="Local Windows-MCP URL (default: http://127.0.0.1:<port> from config.toml).")
    parser.add_argument("--upstream-auth-key", default=None, help="Static Bearer key for local Windows-MCP.")
    parser.add_argument("--keep-client", action="store_true", help="Keep existing client_id and client_secret if present.")
    args = parser.parse_args()

    existing: dict = {}
    if CONFIG_PATH.exists():
        existing = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))

    public_base_url = _resolve_public_url(args.public_url, existing, args.non_interactive)
    upstream_url, upstream_auth_key = _read_upstream_settings(args.upstream_url, args.upstream_auth_key)

    if args.keep_client and existing.get("oauth_client_id") and existing.get("oauth_client_secret"):
        client_id = existing["oauth_client_id"]
        client_secret = existing["oauth_client_secret"]
    else:
        client_id = f"wmcp_{secrets.token_urlsafe(12)}"
        client_secret = secrets.token_urlsafe(32)

    if args.non_interactive:
        raw_password = secrets.token_urlsafe(16)
        auto_generated_pw = True
    else:
        raw_password, auto_generated_pw = _prompt_password()

    config = {
        "public_base_url": public_base_url,
        "listen_host": "127.0.0.1",
        "listen_port": 18080,
        "upstream_url": upstream_url,
        "upstream_auth_key": upstream_auth_key,
        "oauth_client_id": client_id,
        "oauth_client_secret": client_secret,
        "approval_password_hash": hash_password(raw_password),
        "token_signing_secret": secrets.token_urlsafe(48),
        "allowed_redirect_uris": existing.get("allowed_redirect_uris") or DEFAULT_REDIRECT_URIS,
    }
    write_json_atomic(CONFIG_PATH, config)
    write_json_atomic(STATE_PATH, {"used_refresh_jtis": {}})

    print(f"Saved OAuth config to: {CONFIG_PATH}")
    print(f"Public MCP URL:      {config['public_base_url']}/mcp")
    print(f"OAuth Client ID:     {client_id}")
    print(f"OAuth Client Secret: {client_secret}")
    if auto_generated_pw:
        print(f"Approval Password:   {raw_password}")
    else:
        print("Approval Password:   (the password you entered)")
    print("Keep these credentials secret. Existing tokens were invalidated.")


if __name__ == "__main__":
    main()
