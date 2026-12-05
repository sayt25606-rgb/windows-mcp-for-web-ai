"""OAuth 2.1 + PKCE reverse proxy for Windows-MCP."""

from __future__ import annotations

import base64
import html
import hmac
import json
import logging
import secrets
import time
import urllib.parse
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse

from oauth_crypto import (
    ACCESS_TOKEN_TTL,
    AUTH_CODE_TTL,
    AUTH_TX_TTL,
    REFRESH_TOKEN_TTL,
    is_redirect_uri_allowed,
    sign_payload,
    verify_password,
    verify_pkce_s256,
    verify_signed_payload,
    write_json_atomic,
)

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "oauth_config.json"
STATE_PATH = BASE_DIR / "oauth_state.json"
LOG_PATH = BASE_DIR / "oauth_proxy.log"

HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "content-encoding",
})

MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(LOG_PATH, encoding="utf-8"),
    ],
)
logger = logging.getLogger("oauth_proxy")


class ProxyState:
    """In-memory short-lived codes/nonces plus persisted refresh token revocation."""

    def __init__(self, state_path: Path) -> None:
        self.state_path = state_path
        self.used_tx_jtis: dict[str, float] = {}
        self.auth_codes: dict[str, dict[str, Any]] = {}
        self.failed_attempts: dict[str, list[float]] = {}
        self.used_refresh_jtis: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        if not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8-sig"))
            raw_jtis = data.get("used_refresh_jtis", {})
            now = time.time()
            self.used_refresh_jtis = {k: float(v) for k, v in raw_jtis.items() if float(v) > now}
        except Exception as exc:
            logger.warning("Failed to load %s: %s", self.state_path, exc)

    def _save(self) -> None:
        now = time.time()
        self.used_refresh_jtis = {k: v for k, v in self.used_refresh_jtis.items() if v > now}
        write_json_atomic(self.state_path, {"used_refresh_jtis": self.used_refresh_jtis})

    def prune_ephemeral(self) -> None:
        now = time.time()
        self.used_tx_jtis = {k: v for k, v in self.used_tx_jtis.items() if v > now}
        self.auth_codes = {k: v for k, v in self.auth_codes.items() if v["exp"] > now}

    def is_locked_out(self, client_key: str) -> int:
        now = time.time()
        recent = [t for t in self.failed_attempts.get(client_key, []) if now - t < LOCKOUT_SECONDS]
        self.failed_attempts[client_key] = recent
        if len(recent) >= MAX_FAILED_LOGINS:
            return max(1, int(LOCKOUT_SECONDS - (now - recent[0])))
        return 0

    def record_failure(self, client_key: str) -> None:
        now = time.time()
        recent = [t for t in self.failed_attempts.get(client_key, []) if now - t < LOCKOUT_SECONDS]
        recent.append(now)
        self.failed_attempts[client_key] = recent

    def clear_failures(self, client_key: str) -> None:
        self.failed_attempts.pop(client_key, None)

    def mark_refresh_used(self, jti: str, exp: float) -> bool:
        """Mark refresh token JTI as used. Returns False if already used."""
        if jti in self.used_refresh_jtis:
            return False
        self.used_refresh_jtis[jti] = exp
        self._save()
        return True


def _load_config() -> dict[str, Any]:
    if not CONFIG_PATH.exists():
        raise FileNotFoundError(
            f"Missing {CONFIG_PATH}. Run 'uv run python setup_oauth.py' first."
        )
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def _render_authorize_html(
    *,
    client_id: str,
    redirect_uri: str,
    scope: str,
    tx_token: str,
    error_message: str = "",
) -> str:
    safe_client = html.escape(client_id)
    safe_redirect = html.escape(redirect_uri)
    safe_scope = html.escape(scope or "mcp:tools")
    safe_tx = html.escape(tx_token)
    error_html = (
        f'<div class="error">{html.escape(error_message)}</div>' if error_message else ""
    )
    return f"""<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Windows-MCP OAuth Authorization</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; max-width: 460px; width: 100%; padding: 24px; box-shadow: 0 20px 40px rgba(0,0,0,0.4); }}
    h1 {{ font-size: 1.2rem; margin: 0 0 12px; color: #f8fafc; }}
    p {{ font-size: 0.92rem; line-height: 1.5; color: #cbd5e1; }}
    .meta {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; margin: 14px 0; font-size: 0.85rem; word-break: break-all; }}
    .meta div {{ margin: 4px 0; }}
    .label {{ color: #94a3b8; }}
    .error {{ background: #7f1d1d; color: #fecaca; border: 1px solid #ef4444; border-radius: 8px; padding: 10px 12px; margin: 12px 0; font-size: 0.9rem; }}
    input[type="password"] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 1rem; margin-top: 6px; }}
    button {{ width: 100%; margin-top: 16px; padding: 11px; border: 0; border-radius: 8px; background: #2563eb; color: #fff; font-size: 1rem; font-weight: 600; cursor: pointer; }}
    button:hover {{ background: #1d4ed8; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Windows-MCP アクセス許可</h1>
    <p>外部クライアントがあなたの PC の Windows-MCP へのアクセスを要求しています。リダイレクト先を確認し、承認パスワードを入力してください。</p>
    <div class="meta">
      <div><span class="label">Client ID:</span> {safe_client}</div>
      <div><span class="label">Scope:</span> {safe_scope}</div>
      <div><span class="label">Redirect URI:</span> {safe_redirect}</div>
    </div>
    {error_html}
    <form id="authForm" method="post" action="/oauth/authorize">
      <input type="hidden" name="tx_token" value="{safe_tx}" />
      <label for="password">承認パスワード</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus />
      <button id="submitBtn" type="submit">許可して連携する</button>
    </form>
  </div>
  <script>
    document.getElementById("authForm").addEventListener("submit", function () {{
      var btn = document.getElementById("submitBtn");
      btn.disabled = true;
      btn.textContent = "認証中...";
    }});
  </script>
</body>
</html>"""


def _authorize_response(html_body: str, status_code: int = 200) -> HTMLResponse:
    return HTMLResponse(
        content=html_body,
        status_code=status_code,
        headers={
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'",
        },
    )


def _extract_client_credentials(request: Request, body: dict[str, Any]) -> tuple[str, str]:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
            cid, csec = decoded.split(":", 1)
            return urllib.parse.unquote_plus(cid), urllib.parse.unquote_plus(csec)
        except Exception:
            return "", ""
    return str(body.get("client_id", "")), str(body.get("client_secret", ""))


def _validate_authorize_params(params: Any, config: dict[str, Any]) -> tuple[dict[str, str] | None, JSONResponse | None]:
    client_id = str(params.get("client_id", ""))
    redirect_uri = str(params.get("redirect_uri", ""))
    response_type = str(params.get("response_type", ""))
    state = str(params.get("state", ""))
    scope = str(params.get("scope", "mcp:tools"))
    code_challenge = str(params.get("code_challenge", ""))
    code_challenge_method = str(params.get("code_challenge_method", ""))

    if response_type != "code":
        return None, JSONResponse({"error": "unsupported_response_type"}, status_code=400)
    if not hmac.compare_digest(client_id, config["oauth_client_id"]):
        return None, JSONResponse({"error": "invalid_client", "error_description": "Unknown client_id"}, status_code=400)
    if not is_redirect_uri_allowed(redirect_uri, config.get("allowed_redirect_uris", [])):
        logger.warning("Blocked unallowed redirect_uri: %s", redirect_uri)
        return None, JSONResponse(
            {
                "error": "invalid_request",
                "error_description": f"redirect_uri is not in allowed_redirect_uris: {redirect_uri}",
            },
            status_code=400,
        )
    if not code_challenge or code_challenge_method != "S256":
        return None, JSONResponse(
            {"error": "invalid_request", "error_description": "PKCE S256 (code_challenge & code_challenge_method=S256) is required"},
            status_code=400,
        )

    return {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        "scope": scope,
        "code_challenge": code_challenge,
    }, None


def _issue_token_pair(client_id: str, scope: str, secret: str) -> dict[str, Any]:
    now = time.time()
    access_payload = {
        "typ": "access",
        "sub": client_id,
        "scope": scope,
        "jti": secrets.token_urlsafe(16),
        "iat": int(now),
        "exp": int(now + ACCESS_TOKEN_TTL),
    }
    refresh_payload = {
        "typ": "refresh",
        "sub": client_id,
        "scope": scope,
        "jti": secrets.token_urlsafe(16),
        "iat": int(now),
        "exp": int(now + REFRESH_TOKEN_TTL),
    }
    return {
        "access_token": sign_payload(access_payload, secret),
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL,
        "refresh_token": sign_payload(refresh_payload, secret),
        "scope": scope,
    }


def create_app() -> FastAPI:
    config = _load_config()
    state = ProxyState(STATE_PATH)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.http = httpx.AsyncClient(
            base_url=config["upstream_url"],
            timeout=httpx.Timeout(connect=10.0, read=120.0, write=30.0, pool=10.0),
        )
        try:
            yield
        finally:
            await app.state.http.aclose()

    app = FastAPI(title="Windows-MCP OAuth Proxy", lifespan=lifespan)
    issuer = config["public_base_url"]

    @app.middleware("http")
    async def access_log_middleware(request: Request, call_next):
        resp = await call_next(request)
        logger.info("%s %s -> %s", request.method, request.url.path, resp.status_code)
        return resp

    @app.get("/health")
    async def health() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    @app.get("/.well-known/oauth-protected-resource")
    @app.get("/.well-known/oauth-protected-resource/{subpath:path}")
    async def protected_resource_metadata(subpath: str = "") -> JSONResponse:
        resource_url = f"{issuer}/mcp" if not subpath or subpath == "mcp" else f"{issuer}/{subpath}"
        return JSONResponse({
            "resource": resource_url,
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp:tools"],
        })

    @app.get("/.well-known/oauth-authorization-server")
    @app.get("/.well-known/openid-configuration")
    async def auth_server_metadata() -> JSONResponse:
        return JSONResponse({
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/oauth/authorize",
            "token_endpoint": f"{issuer}/oauth/token",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "scopes_supported": ["mcp:tools"],
        })

    @app.post("/oauth/register")
    async def register_disabled() -> JSONResponse:
        return JSONResponse(
            {
                "error": "registration_disabled",
                "error_description": "Use pre-provisioned client_id and client_secret from oauth_config.json.",
            },
            status_code=403,
        )

    @app.get("/oauth/authorize")
    async def authorize_get(request: Request) -> Response:
        validated, err = _validate_authorize_params(request.query_params, config)
        if err is not None:
            return err
        assert validated is not None
        tx_token = sign_payload(
            {
                **validated,
                "jti": secrets.token_urlsafe(16),
                "exp": int(time.time() + AUTH_TX_TTL),
            },
            config["token_signing_secret"],
        )
        return _authorize_response(
            _render_authorize_html(
                client_id=validated["client_id"],
                redirect_uri=validated["redirect_uri"],
                scope=validated["scope"],
                tx_token=tx_token,
            )
        )

    @app.post("/oauth/authorize")
    async def authorize_post(request: Request) -> Response:
        form = await request.form()
        tx_token = str(form.get("tx_token", ""))
        password = str(form.get("password", ""))
        state.prune_ephemeral()

        tx = verify_signed_payload(tx_token, config["token_signing_secret"])
        if not tx or tx.get("jti") in state.used_tx_jtis:
            reason = "expired_or_invalid" if not tx else "already_used"
            logger.warning("Rejected /oauth/authorize POST (%s)", reason)
            return _authorize_response(
                "<!DOCTYPE html><html lang='ja'><head><meta charset='utf-8'><title>Session Expired</title></head>"
                "<body style='font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:32px'>"
                "<h2>認証セッションの有効期限切れ、または送信済みです</h2>"
                "<p>ブラウザの「戻る」や再読み込み・二重送信を行うとこのエラーになります。AIクライアント側の「接続」ボタンから最初からやり直してください。</p>"
                "</body></html>",
                status_code=400,
            )

        forwarded_for = request.headers.get("x-forwarded-for", "")
        client_ip = (
            forwarded_for.split(",")[0].strip()
            if forwarded_for
            else (request.client.host if request.client else "unknown")
        )
        retry_after = state.is_locked_out(client_ip)
        if retry_after:
            return _authorize_response(
                _render_authorize_html(
                    client_id=tx["client_id"],
                    redirect_uri=tx["redirect_uri"],
                    scope=tx["scope"],
                    tx_token=tx_token,
                    error_message=f"試行回数が上限を超えました。{retry_after}秒後に再試行してください。",
                ),
                status_code=429,
            )

        if not verify_password(password, config["approval_password_hash"]):
            state.record_failure(client_ip)
            logger.warning("Failed OAuth approval password attempt from %s", client_ip)
            return _authorize_response(
                _render_authorize_html(
                    client_id=tx["client_id"],
                    redirect_uri=tx["redirect_uri"],
                    scope=tx["scope"],
                    tx_token=tx_token,
                    error_message="パスワードが正しくありません。",
                ),
                status_code=401,
            )

        state.clear_failures(client_ip)
        state.used_tx_jtis[tx["jti"]] = float(tx["exp"])

        code = secrets.token_urlsafe(32)
        state.auth_codes[code] = {
            "client_id": tx["client_id"],
            "redirect_uri": tx["redirect_uri"],
            "scope": tx["scope"],
            "code_challenge": tx["code_challenge"],
            "exp": time.time() + AUTH_CODE_TTL,
        }

        sep = "&" if "?" in tx["redirect_uri"] else "?"
        location = f"{tx['redirect_uri']}{sep}code={urllib.parse.quote(code)}"
        if tx.get("state"):
            location += f"&state={urllib.parse.quote(tx['state'])}"

        logger.info("Issued OAuth authorization code for client=%s redirect=%s", tx["client_id"], tx["redirect_uri"])
        return RedirectResponse(url=location, status_code=303)

    @app.post("/oauth/token")
    async def token_endpoint(request: Request) -> JSONResponse:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            body = await request.json()
        else:
            form = await request.form()
            body = dict(form)

        client_id, client_secret = _extract_client_credentials(request, body)
        if not (
            hmac.compare_digest(client_id, config["oauth_client_id"])
            and hmac.compare_digest(client_secret, config["oauth_client_secret"])
        ):
            logger.warning("Invalid client credentials on /oauth/token for client_id=%s", client_id)
            return JSONResponse({"error": "invalid_client"}, status_code=401)

        grant_type = str(body.get("grant_type", ""))
        state.prune_ephemeral()

        if grant_type == "authorization_code":
            code = str(body.get("code", ""))
            redirect_uri = str(body.get("redirect_uri", ""))
            code_verifier = str(body.get("code_verifier", ""))

            record = state.auth_codes.pop(code, None)
            if not record or record["exp"] < time.time():
                return JSONResponse({"error": "invalid_grant", "error_description": "Invalid or expired code"}, status_code=400)
            if record["client_id"] != client_id or record["redirect_uri"] != redirect_uri:
                return JSONResponse({"error": "invalid_grant", "error_description": "Client or redirect_uri mismatch"}, status_code=400)
            if not verify_pkce_s256(code_verifier, record["code_challenge"]):
                return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed"}, status_code=400)

            logger.info("Exchanged authorization_code for tokens (client=%s)", client_id)
            return JSONResponse(
                _issue_token_pair(client_id, record["scope"], config["token_signing_secret"]),
                headers={"Cache-Control": "no-store"},
            )

        if grant_type == "refresh_token":
            refresh_token = str(body.get("refresh_token", ""))
            claims = verify_signed_payload(refresh_token, config["token_signing_secret"])
            if not claims or claims.get("typ") != "refresh" or claims.get("sub") != client_id:
                return JSONResponse({"error": "invalid_grant", "error_description": "Invalid or expired refresh_token"}, status_code=400)
            if not state.mark_refresh_used(str(claims["jti"]), float(claims["exp"])):
                return JSONResponse({"error": "invalid_grant", "error_description": "refresh_token already used"}, status_code=400)

            logger.info("Rotated refresh_token for client=%s", client_id)
            return JSONResponse(
                _issue_token_pair(client_id, str(claims.get("scope", "mcp:tools")), config["token_signing_secret"]),
                headers={"Cache-Control": "no-store"},
            )

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    @app.api_route("/mcp", methods=["GET", "POST", "DELETE", "OPTIONS"])
    @app.api_route("/mcp/{rest:path}", methods=["GET", "POST", "DELETE", "OPTIONS"])
    async def proxy_mcp(request: Request, rest: str = "") -> Response:
        auth_header = request.headers.get("authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse(
                {"error": "unauthorized", "error_description": "Bearer token required"},
                status_code=401,
                headers={
                    "WWW-Authenticate": (
                        f'Bearer resource_metadata="{issuer}/.well-known/oauth-protected-resource"'
                    )
                },
            )

        token = auth_header[7:].strip()
        claims = verify_signed_payload(token, config["token_signing_secret"])
        if not claims or claims.get("typ") != "access":
            return JSONResponse(
                {"error": "invalid_token", "error_description": "Access token is invalid or expired"},
                status_code=401,
                headers={
                    "WWW-Authenticate": (
                        f'Bearer error="invalid_token", resource_metadata="{issuer}/.well-known/oauth-protected-resource"'
                    )
                },
            )

        upstream_path = f"/mcp/{rest}" if rest else "/mcp"
        if request.url.query:
            upstream_path = f"{upstream_path}?{request.url.query}"

        headers = {
            k: v
            for k, v in request.headers.items()
            if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() != "authorization"
        }
        headers["Authorization"] = f"Bearer {config['upstream_auth_key']}"
        body = await request.body()

        upstream_req = app.state.http.build_request(
            method=request.method,
            url=upstream_path,
            headers=headers,
            content=body,
        )
        upstream_resp = await app.state.http.send(upstream_req, stream=True)
        resp_headers = {
            k: v
            for k, v in upstream_resp.headers.items()
            if k.lower() not in HOP_BY_HOP_HEADERS
        }

        async def _stream_body():
            try:
                async for chunk in upstream_resp.aiter_raw():
                    yield chunk
            finally:
                await upstream_resp.aclose()

        return StreamingResponse(
            _stream_body(),
            status_code=upstream_resp.status_code,
            headers=resp_headers,
        )

    return app


if __name__ == "__main__":
    cfg = _load_config()
    uvicorn.run(
        create_app(),
        host=cfg.get("listen_host", "127.0.0.1"),
        port=int(cfg.get("listen_port", 18080)),
        log_level="info",
    )
