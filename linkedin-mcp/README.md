# LinkedIn MCP server (FastMCP)

A remote MCP server for LinkedIn, built on [FastMCP](https://gofastmcp.com). Deploy it once
(on FastMCP Gateway or any host) and use it from **any** MCP client — Claude, ChatGPT,
Cursor, Claude Code, Windsurf, or your own agent — over a single HTTPS URL.

It uses LinkedIn's official APIs only (versioned REST APIs: Posts, Images, Documents,
Comments, Reactions, Organizations + `/v2/userinfo`). No scraping, no unofficial endpoints.

```
linkedin-mcp/
├── server.py                    # the MCP server  (entrypoint: server.py:mcp)
├── requirements.txt
├── Dockerfile                   # optional, for self-hosting anywhere
├── .env.example                 # copy to .env for local runs
└── scripts/get_linkedin_token.py  # local OAuth helper that prints a member token
```

## Tools

| Tool | What it does |
| --- | --- |
| `get_my_profile` | Name, email, avatar and the `urn:li:person:…` you post as |
| `auth_status` | Auth mode, granted scopes, token expiry — start here when debugging |
| `create_post` | Text post (optional reshare, visibility, post as a company page) |
| `create_image_post` | Post with one image (URL / data URI / base64 / file path) |
| `create_multi_image_post` | One post with 2–20 images |
| `create_article_post` | Link card with your own title, description and thumbnail |
| `create_document_post` | PDF / PPTX / DOCX carousel post |
| `upload_image`, `upload_document` | Upload media once, reuse the returned URN |
| `get_post`, `list_posts`, `update_post`, `delete_post` | Read and manage posts |
| `create_comment`, `list_comments`, `delete_comment` | Comments and replies |
| `react_to_post`, `remove_reaction`, `list_reactions` | LIKE / PRAISE / EMPATHY / INTEREST / APPRECIATION / ENTERTAINMENT |
| `list_my_organizations`, `get_organization`, `lookup_organization` | Company pages |

Extras: a `linkedin://guide` resource and a `draft_linkedin_post` prompt, plus a `/health`
HTTP endpoint for uptime checks.

---

## 1. Create the LinkedIn app (5 minutes)

1. Go to <https://www.linkedin.com/developers/apps> → **Create app**.
2. **Products** tab → add:
   * **Sign In with LinkedIn using OpenID Connect** → `openid profile email`
   * **Share on LinkedIn** → `w_member_social` (create posts, comments, reactions)
   * *Optional:* **Community Management API** → company pages (`w_organization_social`,
     `r_organization_social`, `rw_organization_admin`). Requires LinkedIn review.
3. **Auth** tab → copy the **Client ID** and **Client Secret**.

## 2. Get a member access token

Member tokens are valid for **60 days**. Easiest options:

```bash
# A) run the 3-legged OAuth flow locally (recommended)
pip install httpx
python scripts/get_linkedin_token.py --client-id <ID> --client-secret <SECRET> --write-env .env
```

Add `http://localhost:8765/callback` to your app's **Redirect URLs** first. The script opens
LinkedIn in your browser, catches the redirect, and prints/saves `LINKEDIN_ACCESS_TOKEN`.

```text
# B) no code: Developer Portal → Tools → OAuth Token Generator
https://www.linkedin.com/developers/tools/oauth/token-generator
```

## 3. Deploy

### Option A — FastMCP Gateway (managed, free personal tier)

1. Push this folder to a GitHub repo (public or private).
2. Sign in at <https://horizon.prefect.io> with GitHub and pick the repo.
3. Configure:
   * **Entrypoint:** `server.py:mcp`
   * **Authentication:** enable it so only you can reach the endpoint (Gateway handles the
     OAuth login for the MCP endpoint itself).
   * **Environment variables:** `LINKEDIN_ACCESS_TOKEN=<token>`
     (add `LINKEDIN_API_VERSION`, `LINKEDIN_AUTHOR_URN`, … if needed).
4. Deploy → you get `https://<your-server>.fastmcp.app/mcp`. Pushes to `main` redeploy
   automatically; every PR gets a preview deployment.

### Option B — self-host anywhere (Docker, Render, Railway, Fly.io, a VM)

```bash
docker build -t linkedin-mcp .
docker run -p 8000:8000 -e LINKEDIN_ACCESS_TOKEN=<token> linkedin-mcp
```

The MCP endpoint is `https://<your-host>/mcp`. Keep it behind HTTPS and set
`LINKEDIN_MCP_TOKEN` (or put auth in front) so strangers cannot post as you.

### Local

```bash
pip install -r requirements.txt
cp .env.example .env        # then fill in LINKEDIN_ACCESS_TOKEN
python server.py --host 127.0.0.1 --port 8000     # http://127.0.0.1:8000/mcp
python server.py --transport stdio                # for local stdio clients
```

## 4. Use it anywhere

Replace `https://linkedin-mcp.fastmcp.app/mcp` with your own URL.

```bash
# Claude Code
claude mcp add --transport http linkedin https://linkedin-mcp.fastmcp.app/mcp
```

```jsonc
// Cursor  (.cursor/mcp.json)  /  Windsurf  /  most clients
{
  "mcpServers": {
    "linkedin": { "url": "https://linkedin-mcp.fastmcp.app/mcp" }
  }
}
```

```jsonc
// Claude Desktop (claude_desktop_config.json) — remote servers go through mcp-remote
{
  "mcpServers": {
    "linkedin": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://linkedin-mcp.fastmcp.app/mcp"]
    }
  }
}
```

Claude (web/desktop) and ChatGPT also accept remote MCP URLs directly in their
connector settings. If you set `LINKEDIN_MCP_TOKEN`, add the header
`Authorization: Bearer <value>` (Cursor: `"headers": {...}`; `mcp-remote`: `--header`).

Then just ask: *"Draft a LinkedIn post about … and publish it"* or *"Show my last 5 posts."*

---

## Per-user mode: "Sign in with LinkedIn"

Instead of one shared token, every MCP client can sign in with **their own** LinkedIn
account. FastMCP's OAuth proxy handles the browser flow; the server keeps the LinkedIn
tokens encrypted and never exposes them to clients.

Set these instead of `LINKEDIN_ACCESS_TOKEN`:

```env
LINKEDIN_CLIENT_ID=<client id>
LINKEDIN_CLIENT_SECRET=<client secret>
LINKEDIN_MCP_BASE_URL=https://linkedin-mcp.fastmcp.app   # your public URL, no /mcp
LINKEDIN_JWT_SIGNING_KEY=<long random string>            # stable across restarts
LINKEDIN_SCOPES=openid profile email w_member_social
```

In the LinkedIn app's **Auth** tab add this redirect URL (must match exactly):

```text
https://linkedin-mcp.fastmcp.app/auth/callback
```

Clients then need no token at all — they open a LinkedIn consent screen on first connect
and re-authenticate when the 60-day token expires. This is the best fit for sharing the
server with a team or hosting it publicly.

Notes for this mode:
* Set `LINKEDIN_FORWARD_PKCE=false` if LinkedIn ever rejects the `code_challenge` parameter.
* The default file-based token store is fine for one instance. For multi-instance
  deployments configure a shared `client_storage` (see FastMCP's OAuth proxy docs).
* LinkedIn only issues programmatic refresh tokens to approved partners, so expect a
  fresh sign-in roughly every 60 days.

## Configuration reference

| Variable | Default | Purpose |
| --- | --- | --- |
| `LINKEDIN_ACCESS_TOKEN` | – | Member token (single-user mode) |
| `LINKEDIN_CLIENT_ID` / `LINKEDIN_CLIENT_SECRET` | – | App credentials (per-user OAuth mode) |
| `LINKEDIN_MCP_BASE_URL` | – | Public base URL of this server (OAuth mode) |
| `LINKEDIN_JWT_SIGNING_KEY` | derived | Stable signing key for issued MCP tokens |
| `LINKEDIN_MCP_TOKEN` | – | Shared bearer token protecting `/mcp` |
| `LINKEDIN_SCOPES` | `openid profile email w_member_social` | Scopes requested at sign-in |
| `LINKEDIN_AUTHOR_URN` | member | Default author, e.g. `urn:li:organization:123` |
| `LINKEDIN_API_VERSION` | `202610` | `Linkedin-Version` header (`YYYYMM`) |
| `LINKEDIN_TIMEOUT` | `30` | HTTP timeout in seconds |
| `LINKEDIN_ASSET_WAIT_SECONDS` | `30` | How long to wait for a document to finish processing |
| `LINKEDIN_STATELESS_HTTP` | `true` | Stateless HTTP transport (better behind proxies) |
| `LINKEDIN_FORWARD_PKCE` | `true` | Forward PKCE to LinkedIn in OAuth mode |

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `LinkedIn API 401 … Invalid access token` | Token expired/revoked (60-day life). Generate a new one. |
| `LinkedIn API 403 …` | The app is missing a scope/product. Posting needs `w_member_social`; reading member posts needs the restricted `r_member_social`; company pages need the Community Management API. |
| `list_posts` fails for a member | Expected without `r_member_social` — LinkedIn does not grant it to self-serve apps. Keep the URNs returned by `create_post`. |
| `Invalid scope` on sign-in | Requested a scope your app does not have; trim `LINKEDIN_SCOPES`. |
| `Redirect_uri doesn't match` | Add `<LINKEDIN_MCP_BASE_URL>/auth/callback` to the app's Auth tab. |
| `429` errors | LinkedIn rate limits (e.g. 150 posts/day for members). The server retries twice, then reports the error. |
| Version errors after a year | Bump `LINKEDIN_API_VERSION` to a current `YYYYMM`. |

## Security

* Never commit `.env` or tokens; the LinkedIn token can post as you.
* Always protect a public deployment: Gateway authentication, `LINKEDIN_MCP_TOKEN`, or your
  own auth proxy.
* `delete_post` and publishing tools act immediately and publicly — review the text first.
