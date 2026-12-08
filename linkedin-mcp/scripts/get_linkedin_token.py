#!/usr/bin/env python3
"""Run LinkedIn's 3-legged OAuth flow locally and print a member access token.

Usage
-----
    python scripts/get_linkedin_token.py --write-env .env

What it does
------------
1. Opens LinkedIn's consent page in your browser.
2. LinkedIn redirects back to a tiny local HTTP server (or you paste the
   redirect URL when using --manual).
3. Exchanges the authorization code for an access token.
4. Prints the token, its scopes and expiry, and can save it to a .env file.

Before running, add the redirect URL to your app in the LinkedIn Developer
Portal (Auth tab) — by default:  http://localhost:8765/callback
"""

from __future__ import annotations

import argparse
import http.server
import os
import secrets
import sys
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path

import httpx

AUTH_URL = "https://www.linkedin.com/oauth/v2/authorization"
TOKEN_URL = "https://www.linkedin.com/oauth/v2/accessToken"
USERINFO_URL = "https://api.linkedin.com/v2/userinfo"
DEFAULT_SCOPES = "openid profile email w_member_social"


def build_auth_url(client_id: str, redirect_uri: str, scopes: str, state: str) -> str:
    query = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "scope": scopes,
        }
    )
    return f"{AUTH_URL}?{query}"


def wait_for_code(port: int, state: str, timeout: float = 300.0) -> str:
    """Start a one-shot local server and return the authorization code."""
    result: dict[str, str] = {}
    done = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib naming
            parsed = urllib.parse.urlparse(self.path)
            params = dict(urllib.parse.parse_qsl(parsed.query))
            result.update(params)
            body = (
                "<html><body style='font-family:sans-serif;padding:2rem'>"
                "<h2>LinkedIn MCP</h2><p>You can close this tab and return to "
                "the terminal.</p></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            done.set()

        def log_message(self, *args: object) -> None:  # silence stdlib logging
            return

    server = http.server.HTTPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print(f"Waiting for the LinkedIn redirect on {server.server_address} ...")
    try:
        if not done.wait(timeout):
            raise SystemExit("Timed out waiting for the LinkedIn redirect.")
    finally:
        server.shutdown()

    if result.get("error"):
        raise SystemExit(
            f"LinkedIn returned an error: {result.get('error')} "
            f"{result.get('error_description', '')}"
        )
    if result.get("state") != state:
        raise SystemExit("State mismatch — aborting (possible CSRF).")
    if not result.get("code"):
        raise SystemExit("No authorization code in the redirect.")
    return result["code"]


def exchange_code(
    client_id: str, client_secret: str, redirect_uri: str, code: str
) -> dict:
    response = httpx.post(
        TOKEN_URL,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=30.0,
    )
    if response.status_code != 200:
        raise SystemExit(f"Token exchange failed ({response.status_code}): {response.text}")
    return response.json()


def write_env(path: Path, token: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    lines = [line for line in lines if not line.startswith("LINKEDIN_ACCESS_TOKEN=")]
    lines.append(f"LINKEDIN_ACCESS_TOKEN={token}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nSaved LINKEDIN_ACCESS_TOKEN to {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client-id", default=os.getenv("LINKEDIN_CLIENT_ID", ""))
    parser.add_argument("--client-secret", default=os.getenv("LINKEDIN_CLIENT_SECRET", ""))
    parser.add_argument("--redirect-uri", default="http://localhost:8765/callback")
    parser.add_argument("--scopes", default=os.getenv("LINKEDIN_SCOPES", DEFAULT_SCOPES))
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--manual",
        action="store_true",
        help="Print the URL and paste the redirect URL (or code) instead of "
        "running a local server",
    )
    parser.add_argument(
        "--write-env",
        metavar="PATH",
        help="Write LINKEDIN_ACCESS_TOKEN into this .env file",
    )
    args = parser.parse_args()

    if not args.client_id or not args.client_secret:
        parser.error(
            "Provide --client-id and --client-secret (or set LINKEDIN_CLIENT_ID "
            "and LINKEDIN_CLIENT_SECRET)."
        )

    state = secrets.token_urlsafe(24)
    auth_url = build_auth_url(args.client_id, args.redirect_uri, args.scopes, state)

    print("Opening LinkedIn in your browser. If it does not open, visit:\n")
    print(auth_url + "\n")
    if not args.manual:
        try:
            webbrowser.open(auth_url)
        except Exception:  # pragma: no cover - headless environments
            pass
        code = wait_for_code(args.port, state)
    else:
        pasted = input("Paste the full redirect URL (or just the code): ").strip()
        if pasted.startswith("http"):
            params = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(pasted).query))
            if params.get("state") != state:
                raise SystemExit("State mismatch — aborting (possible CSRF).")
            code = params.get("code", "")
        else:
            code = pasted
        if not code:
            raise SystemExit("No authorization code provided.")

    token_data = exchange_code(
        args.client_id, args.client_secret, args.redirect_uri, code
    )
    token = token_data["access_token"]
    expires_in = int(token_data.get("expires_in", 0))

    print("\nAccess token:\n")
    print(token)
    print(f"\nScopes: {token_data.get('scope', 'n/a')}")
    if expires_in:
        print(f"Expires in: {expires_in / 86400:.0f} days")

    try:
        profile = httpx.get(
            USERINFO_URL,
            headers={"Authorization": f"Bearer {token}"},
            timeout=30.0,
        )
        if profile.status_code == 200:
            data = profile.json()
            print(
                f"Signed in as: {data.get('name')} "
                f"(urn:li:person:{data.get('sub')}, {data.get('email')})"
            )
    except httpx.HTTPError:
        pass

    if args.write_env:
        write_env(Path(args.write_env), token)
    else:
        print(
            "\nAdd this to your deployment environment:\n"
            f"LINKEDIN_ACCESS_TOKEN={token}"
        )
    print(f"\n(generated at {time.strftime('%Y-%m-%d %H:%M:%S')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
