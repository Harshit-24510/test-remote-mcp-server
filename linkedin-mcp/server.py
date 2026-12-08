"""LinkedIn MCP server built with FastMCP.

Deploy on FastMCP Gateway (entrypoint ``server.py:mcp``) or on any host that can
run Python (Docker, Render, Railway, Fly.io, a VM...).  Once deployed it is a
normal remote MCP server, so it can be used from Claude, ChatGPT, Cursor,
Claude Code, Windsurf, or any other MCP client.

Authentication modes
--------------------
1. ``token``  (default, simplest)
   Set ``LINKEDIN_ACCESS_TOKEN``.  The server acts as one LinkedIn member.
   Optionally protect the MCP endpoint itself with ``LINKEDIN_MCP_TOKEN``.

2. ``oauth``  (per-user, "sign in with LinkedIn")
   Set ``LINKEDIN_CLIENT_ID``, ``LINKEDIN_CLIENT_SECRET`` and
   ``LINKEDIN_MCP_BASE_URL`` (the public URL of this server).  Every MCP client
   goes through a normal OAuth flow and acts as the member who signed in.

All LinkedIn calls use the official versioned REST APIs (Posts, Images,
Documents, Comments, Reactions, Organizations) plus ``/v2/userinfo``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import mimetypes
import os
import secrets
import time
from typing import Any, Literal
from urllib.parse import quote, unquote, urlparse

import httpx
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

try:  # optional: load a local .env file when python-dotenv is installed
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

logger = logging.getLogger("linkedin_mcp")

# ---------------------------------------------------------------------------
# Configuration (environment variables)
# ---------------------------------------------------------------------------

API_BASE = os.getenv("LINKEDIN_API_BASE", "https://api.linkedin.com").rstrip("/")
OAUTH_BASE = os.getenv(
    "LINKEDIN_OAUTH_BASE", "https://www.linkedin.com/oauth/v2"
).rstrip("/")

# LinkedIn requires a `Linkedin-Version: YYYYMM` header on every /rest call.
# Each version is supported for at least a year; bump this when needed.
API_VERSION = os.getenv("LINKEDIN_API_VERSION", "202610")

REQUEST_TIMEOUT = float(os.getenv("LINKEDIN_TIMEOUT", "30"))
ASSET_WAIT_SECONDS = float(os.getenv("LINKEDIN_ASSET_WAIT_SECONDS", "30"))

ACCESS_TOKEN = os.getenv("LINKEDIN_ACCESS_TOKEN", "").strip()
CLIENT_ID = os.getenv("LINKEDIN_CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("LINKEDIN_CLIENT_SECRET", "").strip()
PUBLIC_BASE_URL = os.getenv("LINKEDIN_MCP_BASE_URL", "").strip().rstrip("/")
JWT_SIGNING_KEY = os.getenv("LINKEDIN_JWT_SIGNING_KEY", "").strip()
MCP_BEARER_TOKEN = os.getenv("LINKEDIN_MCP_TOKEN", "").strip()
DEFAULT_AUTHOR = os.getenv("LINKEDIN_AUTHOR_URN", "").strip()

SCOPES = [
    scope
    for scope in os.getenv(
        "LINKEDIN_SCOPES", "openid profile email w_member_social"
    )
    .replace(",", " ")
    .split()
    if scope
]

OAUTH_MODE = bool(CLIENT_ID and CLIENT_SECRET and PUBLIC_BASE_URL)
FORWARD_PKCE = os.getenv("LINKEDIN_FORWARD_PKCE", "true").strip().lower() not in {
    "0",
    "false",
    "no",
}

Visibility = Literal["PUBLIC", "CONNECTIONS"]
ReactionType = Literal[
    "LIKE",
    "PRAISE",
    "EMPATHY",
    "INTEREST",
    "APPRECIATION",
    "ENTERTAINMENT",
]


class LinkedInError(RuntimeError):
    """A LinkedIn API or configuration error, surfaced to the MCP client."""


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------


def _build_token_verifiers():
    """Build the two token verifiers used by the auth modes below."""
    from fastmcp.server.auth import AccessToken, TokenVerifier

    class LinkedInTokenVerifier(TokenVerifier):
        """Validates an opaque LinkedIn member token.

        LinkedIn access tokens are not JWTs, so validity is checked by calling
        ``/v2/userinfo`` (and, when app credentials are available, the token
        introspection endpoint for scopes and expiry).
        """

        def __init__(self, required_scopes: list[str] | None = None) -> None:
            super().__init__(required_scopes=required_scopes)

        async def verify_token(self, token: str):
            try:
                async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
                    response = await client.get(
                        f"{API_BASE}/v2/userinfo",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                if response.status_code != 200:
                    logger.debug(
                        "LinkedIn token rejected: %s %s",
                        response.status_code,
                        response.text[:200],
                    )
                    return None
                profile = response.json()
            except Exception as exc:  # pragma: no cover - network failures
                logger.debug("LinkedIn token verification failed: %s", exc)
                return None

            scopes: list[str] = []
            expires_at: int | None = None
            if CLIENT_ID and CLIENT_SECRET:
                details = await _introspect(token)
                if details:
                    raw_scope = details.get("scope") or ""
                    scopes = [s for s in str(raw_scope).replace(" ", ",").split(",") if s]
                    if details.get("expires_at"):
                        expires_at = int(details["expires_at"])

            return AccessToken(
                token=token,
                client_id=str(profile.get("sub", "unknown")),
                scopes=scopes,
                expires_at=expires_at,
                claims={
                    "sub": profile.get("sub"),
                    "name": profile.get("name"),
                    "email": profile.get("email"),
                    "linkedin_profile": profile,
                },
            )

    class StaticBearerVerifier(TokenVerifier):
        """Protects the MCP endpoint with a single shared bearer token."""

        def __init__(self, expected: str) -> None:
            super().__init__(required_scopes=[])
            self._expected = expected

        async def verify_token(self, token: str):
            if not secrets.compare_digest(token, self._expected):
                return None
            return AccessToken(
                token=token,
                client_id="linkedin-mcp",
                scopes=[],
                expires_at=None,
                claims={},
            )

    return LinkedInTokenVerifier, StaticBearerVerifier


def _build_auth():
    """Return the FastMCP auth provider for this deployment, if any."""
    linkedin_verifier, static_verifier = _build_token_verifiers()

    if OAUTH_MODE:
        try:
            from fastmcp.server.auth import OAuthProxy

            kwargs: dict[str, Any] = {
                "upstream_authorization_endpoint": f"{OAUTH_BASE}/authorization",
                "upstream_token_endpoint": f"{OAUTH_BASE}/accessToken",
                "upstream_client_id": CLIENT_ID,
                "upstream_client_secret": CLIENT_SECRET,
                "token_verifier": linkedin_verifier(SCOPES),
                "base_url": PUBLIC_BASE_URL,
                "valid_scopes": SCOPES,
                # LinkedIn authenticates the token endpoint with body params.
                "token_endpoint_auth_method": "client_secret_post",
                # LinkedIn rejects RFC 8707 `resource` parameters.
                "forward_resource": False,
                "forward_pkce": FORWARD_PKCE,
            }
            if JWT_SIGNING_KEY:
                kwargs["jwt_signing_key"] = JWT_SIGNING_KEY
            return OAuthProxy(**kwargs)
        except Exception:  # pragma: no cover - depends on fastmcp version
            logger.exception(
                "Could not enable LinkedIn OAuth mode; falling back to token mode."
            )

    if MCP_BEARER_TOKEN:
        return static_verifier(MCP_BEARER_TOKEN)

    return None


def _linkedin_token() -> str:
    """The LinkedIn access token to use for the current request."""
    if OAUTH_MODE:
        from fastmcp.server.dependencies import get_access_token

        access_token = get_access_token()
        token = getattr(access_token, "token", None)
        if not token:
            raise LinkedInError(
                "No LinkedIn session on this request. Reconnect the MCP client "
                "and complete the LinkedIn sign-in."
            )
        return token

    if ACCESS_TOKEN:
        return ACCESS_TOKEN

    raise LinkedInError(
        "LinkedIn is not configured. Set LINKEDIN_ACCESS_TOKEN, or set "
        "LINKEDIN_CLIENT_ID + LINKEDIN_CLIENT_SECRET + LINKEDIN_MCP_BASE_URL "
        "to enable per-user LinkedIn sign-in."
    )


# ---------------------------------------------------------------------------
# Low level HTTP helpers
# ---------------------------------------------------------------------------


async def _introspect(token: str) -> dict[str, Any] | None:
    """Ask LinkedIn about a token (status, scopes, expiry)."""
    if not (CLIENT_ID and CLIENT_SECRET):
        return None
    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
            response = await client.post(
                f"{OAUTH_BASE}/introspectToken",
                data={
                    "client_id": CLIENT_ID,
                    "client_secret": CLIENT_SECRET,
                    "token": token,
                },
            )
        if response.status_code != 200:
            return None
        return response.json()
    except Exception as exc:  # pragma: no cover - network failures
        logger.debug("Token introspection failed: %s", exc)
        return None


def _headers(
    token: str, *, restli_method: str | None = None, json_body: bool = False
) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Linkedin-Version": API_VERSION,
        "X-Restli-Protocol-Version": "2.0.0",
        "Accept": "application/json",
    }
    if json_body:
        headers["Content-Type"] = "application/json"
    if restli_method:
        headers["X-RestLi-Method"] = restli_method
    return headers


def _format_error(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        body = {"message": response.text[:500]}
    if not isinstance(body, dict):
        body = {"message": str(body)[:500]}

    message = (
        body.get("message")
        or body.get("error_description")
        or body.get("error")
        or str(body)
    )
    code = body.get("serviceErrorCode") or body.get("code")
    text = f"LinkedIn API {response.status_code}"
    if code:
        text += f" (code {code})"
    text += f": {message}"

    if response.status_code == 401:
        text += (
            " — the access token is missing, expired or revoked. LinkedIn member"
            " tokens last 60 days; re-authenticate to get a new one."
        )
    elif response.status_code == 403:
        text += (
            " — the token lacks a required scope/product. Posting needs"
            " w_member_social (member) or w_organization_social (company page);"
            " reading member posts needs the restricted r_member_social."
        )
    elif response.status_code == 429:
        text += " — LinkedIn rate limit reached, retry in a minute."
    return text


async def _api(
    method: str,
    path: str,
    *,
    token: str,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    restli_method: str | None = None,
    ok: tuple[int, ...] = (200, 201, 204),
) -> tuple[int, dict[str, str], Any]:
    """Call the LinkedIn API and return (status, headers, parsed body)."""
    url = path if path.startswith("http") else f"{API_BASE}{path}"
    headers = _headers(token, restli_method=restli_method, json_body=json_body is not None)

    response: httpx.Response | None = None
    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
        for attempt in range(3):
            response = await client.request(
                method, url, params=params, json=json_body, headers=headers
            )
            retryable = response.status_code == 429 or response.status_code >= 500
            if retryable and attempt < 2:
                delay = response.headers.get("Retry-After")
                try:
                    wait = min(float(delay), 10.0) if delay else 2.0 * (attempt + 1)
                except ValueError:
                    wait = 2.0 * (attempt + 1)
                await asyncio.sleep(wait)
                continue
            break

    assert response is not None
    if response.status_code not in ok:
        raise LinkedInError(_format_error(response))

    data: Any = None
    if response.content:
        try:
            data = response.json()
        except ValueError:
            data = {"raw": response.text}
    return response.status_code, dict(response.headers), data


def _enc(urn: str) -> str:
    """Percent-encode a URN for use inside a Rest.li path."""
    return quote(urn, safe="")


def _post_url(post_urn: str | None) -> str | None:
    if not post_urn:
        return None
    return f"https://www.linkedin.com/feed/update/{post_urn}/"


def _normalize_author(author: str) -> str:
    """Accept a full URN, or a bare member id, and return a person/org URN."""
    value = author.strip()
    if value.startswith("urn:li:"):
        return value
    return f"urn:li:person:{value}"


def _comment_id(comment: str) -> str:
    """Extract the numeric comment id from a comment URN or a raw id."""
    value = comment.strip()
    if value.startswith("urn:li:comment:(") and value.endswith(")"):
        return value[len("urn:li:comment:(") : -1].rsplit(",", 1)[-1]
    return value


# ---------------------------------------------------------------------------
# Profile / author helpers
# ---------------------------------------------------------------------------

_profile_cache: dict[str, dict[str, Any]] = {}


async def _profile(token: str) -> dict[str, Any]:
    key = hashlib.sha256(token.encode("utf-8")).hexdigest()[:24]
    cached = _profile_cache.get(key)
    if cached is not None:
        return cached

    _, _, data = await _api("GET", "/v2/userinfo", token=token)
    if not isinstance(data, dict) or not data.get("sub"):
        raise LinkedInError(
            "LinkedIn did not return a member profile. Make sure the app has the "
            "'Sign In with LinkedIn using OpenID Connect' product (openid, "
            "profile, email scopes)."
        )
    _profile_cache[key] = data
    return data


async def _author(token: str, author_urn: str | None = None) -> str:
    """Resolve the author URN: explicit > LINKEDIN_AUTHOR_URN > signed-in member."""
    if author_urn:
        return _normalize_author(author_urn)
    if DEFAULT_AUTHOR:
        return _normalize_author(DEFAULT_AUTHOR)
    profile = await _profile(token)
    return f"urn:li:person:{profile['sub']}"


# ---------------------------------------------------------------------------
# Media upload helpers
# ---------------------------------------------------------------------------


async def _load_media(source: str) -> tuple[bytes, str]:
    """Read media bytes from a data URI, base64 string, http(s) URL or file path."""
    value = source.strip()
    if not value:
        raise LinkedInError("Empty media source.")

    if value.startswith("data:"):
        header, _, payload = value.partition(",")
        mime = header[5:].split(";")[0] or "application/octet-stream"
        if ";base64" in header:
            return base64.b64decode(payload), mime
        return unquote(payload).encode("utf-8"), mime

    if value.lower().startswith("base64:"):
        return base64.b64decode(value[7:]), "application/octet-stream"

    if value.startswith("http://") or value.startswith("https://"):
        try:
            async with httpx.AsyncClient(
                timeout=REQUEST_TIMEOUT, follow_redirects=True
            ) as client:
                response = await client.get(value)
        except httpx.HTTPError as exc:
            raise LinkedInError(f"Could not download {value}: {exc}") from exc
        if response.status_code != 200:
            raise LinkedInError(
                f"Could not download {value}: HTTP {response.status_code}"
            )
        mime = response.headers.get("content-type", "").split(";")[0].strip()
        if not mime or mime == "application/octet-stream":
            mime = (
                mimetypes.guess_type(urlparse(value).path)[0]
                or "application/octet-stream"
            )
        return response.content, mime

    path = os.path.expanduser(value)
    if not os.path.isfile(path):
        raise LinkedInError(
            f"Media source not found: {value!r}. Pass an https:// URL, a "
            "data: URI, 'base64:<data>', or a file path that exists on the server."
        )
    with open(path, "rb") as handle:
        data = handle.read()
    mime = mimetypes.guess_type(path)[0] or "application/octet-stream"
    return data, mime


async def _upload_asset(
    kind: Literal["images", "documents"],
    owner: str,
    data: bytes,
    mime: str,
    token: str,
) -> str:
    """Initialize an upload, PUT the bytes, and return the asset URN."""
    _, _, init = await _api(
        "POST",
        f"/rest/{kind}",
        token=token,
        params={"action": "initializeUpload"},
        json_body={"initializeUploadRequest": {"owner": owner}},
    )
    value = (init or {}).get("value") if isinstance(init, dict) else None
    if not isinstance(value, dict):
        raise LinkedInError(f"LinkedIn did not return an upload URL for {kind}.")

    upload_url = value.get("uploadUrl")
    urn = value.get("document") if kind == "documents" else value.get("image")
    urn = urn or value.get("image") or value.get("document")
    if not upload_url or not urn:
        raise LinkedInError(f"Unexpected initializeUpload response for {kind}: {value}")

    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
        response = await client.put(
            upload_url,
            content=data,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": mime or "application/octet-stream",
            },
        )
    if response.status_code not in (200, 201, 204):
        raise LinkedInError(
            f"Uploading the {kind[:-1]} failed: HTTP {response.status_code} "
            f"{response.text[:300]}"
        )
    return str(urn)


async def _wait_for_document(document_urn: str, token: str) -> str | None:
    """Poll a document until LinkedIn finishes processing it."""
    deadline = time.monotonic() + ASSET_WAIT_SECONDS
    status: str | None = None
    while time.monotonic() < deadline:
        try:
            _, _, data = await _api(
                "GET", f"/rest/documents/{_enc(document_urn)}", token=token
            )
        except LinkedInError as exc:
            logger.debug("Document status check failed: %s", exc)
            return None
        status = (data or {}).get("status") if isinstance(data, dict) else None
        if status in ("AVAILABLE", "PROCESSING_FAILED"):
            return status
        await asyncio.sleep(2.0)
    return status


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

INSTRUCTIONS = """
LinkedIn tools for reading a member profile and publishing/managing posts,
images, documents, comments and reactions through LinkedIn's official APIs.

Typical flow: call `get_my_profile` to confirm who you are posting as, then use
`create_post` (text), `create_image_post`, `create_article_post`,
`create_document_post` or `create_multi_image_post`. Publishing is a real,
public action — confirm the exact text with the user before posting unless they
clearly asked you to publish it.

Reading member posts requires the restricted `r_member_social` scope, and
company page tools require the Community Management API; those calls return a
LinkedIn 403 error when the app has not been approved.
""".strip()

mcp = FastMCP(name="LinkedIn", instructions=INSTRUCTIONS, auth=_build_auth())


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request) -> JSONResponse:
    """Health check for hosting platforms and uptime monitors."""
    return JSONResponse(
        {
            "status": "ok",
            "server": "linkedin-mcp",
            "auth_mode": "oauth" if OAUTH_MODE else "token",
            "api_version": API_VERSION,
        }
    )


# ---- profile & status ------------------------------------------------------


@mcp.tool
async def get_my_profile() -> dict[str, Any]:
    """Get the LinkedIn profile of the authenticated member.

    Returns the name, email, avatar and the person URN that posts are created
    with. Requires the `openid profile email` scopes (Sign In with LinkedIn).
    """
    token = _linkedin_token()
    profile = await _profile(token)
    return {
        "person_urn": f"urn:li:person:{profile['sub']}",
        "sub": profile.get("sub"),
        "name": profile.get("name"),
        "given_name": profile.get("given_name"),
        "family_name": profile.get("family_name"),
        "email": profile.get("email"),
        "email_verified": profile.get("email_verified"),
        "picture": profile.get("picture"),
        "locale": profile.get("locale"),
    }


@mcp.tool
async def auth_status() -> dict[str, Any]:
    """Show how this server is authenticated and whether LinkedIn is reachable.

    Useful for debugging: reports the auth mode, the API version, the granted
    scopes and token expiry when app credentials are configured.
    """
    info: dict[str, Any] = {
        "auth_mode": "oauth (per-user LinkedIn sign-in)" if OAUTH_MODE else "token",
        "linkedin_api_version": API_VERSION,
        "requested_scopes": SCOPES,
        "mcp_endpoint_protected": bool(OAUTH_MODE or MCP_BEARER_TOKEN),
        "default_author": DEFAULT_AUTHOR or None,
    }
    try:
        token = _linkedin_token()
    except LinkedInError as exc:
        info["token_configured"] = False
        info["error"] = str(exc)
        return info

    info["token_configured"] = True
    details = await _introspect(token)
    if details:
        info["token_active"] = details.get("active")
        info["token_status"] = details.get("status")
        info["granted_scopes"] = [
            s for s in str(details.get("scope") or "").replace(" ", ",").split(",") if s
        ]
        info["token_expires_at"] = details.get("expires_at")
        if details.get("expires_at"):
            info["token_expires_in_days"] = round(
                (int(details["expires_at"]) - time.time()) / 86400, 1
            )
    else:
        try:
            profile = await _profile(token)
            info["member"] = profile.get("name")
            info["person_urn"] = f"urn:li:person:{profile['sub']}"
        except LinkedInError as exc:
            info["error"] = str(exc)
    return info


# ---- posts -----------------------------------------------------------------


def _post_body(
    author: str,
    commentary: str,
    visibility: str,
    content: dict[str, Any] | None = None,
    reshare_parent: str | None = None,
    disable_reshare: bool = False,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "author": author,
        "commentary": commentary,
        "visibility": visibility,
        "distribution": {
            "feedDistribution": "MAIN_FEED",
            "targetEntities": [],
            "thirdPartyDistributionChannels": [],
        },
        "lifecycleState": "PUBLISHED",
        "isReshareDisabledByAuthor": disable_reshare,
    }
    if content:
        body["content"] = content
    if reshare_parent:
        body["reshareContext"] = {"parent": reshare_parent}
    return body


async def _publish(body: dict[str, Any], token: str) -> dict[str, Any]:
    _, headers, data = await _api("POST", "/rest/posts", token=token, json_body=body)
    urn = headers.get("x-restli-id") or (
        data.get("id") if isinstance(data, dict) else None
    )
    return {
        "post_urn": urn,
        "url": _post_url(urn),
        "author": body["author"],
        "visibility": body["visibility"],
    }


@mcp.tool
async def create_post(
    text: str,
    visibility: Visibility = "PUBLIC",
    author_urn: str | None = None,
    reshare_post_urn: str | None = None,
    disable_reshare: bool = False,
) -> dict[str, Any]:
    """Publish a text post to LinkedIn.

    Args:
        text: The post body. Hashtags (#topic) and mentions such as
            `@[Company](urn:li:organization:123)` are supported.
        visibility: `PUBLIC` (anyone) or `CONNECTIONS` (1st-degree only).
        author_urn: Post as someone else — `urn:li:person:{id}` or
            `urn:li:organization:{id}` for a company page you administer.
            Defaults to the signed-in member.
        reshare_post_urn: Optional `urn:li:share:...` / `urn:li:ugcPost:...`
            to reshare instead of posting standalone text.
        disable_reshare: Prevent others from resharing the new post.

    Returns the post URN and its public URL. Requires `w_member_social`
    (member) or `w_organization_social` (company page).
    """
    token = _linkedin_token()
    author = await _author(token, author_urn)
    body = _post_body(
        author,
        text,
        visibility,
        reshare_parent=reshare_post_urn,
        disable_reshare=disable_reshare,
    )
    return await _publish(body, token)


@mcp.tool
async def create_article_post(
    text: str,
    article_url: str,
    title: str | None = None,
    description: str | None = None,
    thumbnail_url: str | None = None,
    visibility: Visibility = "PUBLIC",
    author_urn: str | None = None,
) -> dict[str, Any]:
    """Publish a post with a link preview (article card).

    LinkedIn no longer scrapes URLs, so pass the title/description you want
    shown. `thumbnail_url` is downloaded and uploaded as the preview image.
    """
    token = _linkedin_token()
    author = await _author(token, author_urn)

    article: dict[str, Any] = {"source": article_url}
    if title:
        article["title"] = title
    if description:
        article["description"] = description
    if thumbnail_url:
        data, mime = await _load_media(thumbnail_url)
        article["thumbnail"] = await _upload_asset(
            "images", author, data, mime, token
        )

    body = _post_body(author, text, visibility, content={"article": article})
    return await _publish(body, token)


@mcp.tool
async def create_image_post(
    text: str,
    image: str,
    title: str | None = None,
    alt_text: str | None = None,
    visibility: Visibility = "PUBLIC",
    author_urn: str | None = None,
) -> dict[str, Any]:
    """Publish a post with a single image.

    Args:
        image: An `https://` URL, a `data:image/png;base64,...` URI,
            `base64:<data>`, or a file path that exists on the server.
            JPG, PNG and GIF are supported.
        title: Optional title shown with the image.
        alt_text: Accessibility text for screen readers.
    """
    token = _linkedin_token()
    author = await _author(token, author_urn)
    data, mime = await _load_media(image)
    image_urn = await _upload_asset("images", author, data, mime, token)

    media: dict[str, Any] = {"id": image_urn}
    if title:
        media["title"] = title
    if alt_text:
        media["altText"] = alt_text

    body = _post_body(author, text, visibility, content={"media": media})
    result = await _publish(body, token)
    result["image_urn"] = image_urn
    return result


@mcp.tool
async def create_multi_image_post(
    text: str,
    images: list[str],
    alt_texts: list[str] | None = None,
    visibility: Visibility = "PUBLIC",
    author_urn: str | None = None,
) -> dict[str, Any]:
    """Publish one post containing 2–20 images.

    Each entry in `images` may be an https URL, a data URI, `base64:<data>`
    or a server-side file path. `alt_texts` is an optional parallel list.
    """
    if not 2 <= len(images) <= 20:
        raise LinkedInError("A multi-image post needs between 2 and 20 images.")

    token = _linkedin_token()
    author = await _author(token, author_urn)

    uploaded: list[dict[str, Any]] = []
    for index, source in enumerate(images):
        data, mime = await _load_media(source)
        urn = await _upload_asset("images", author, data, mime, token)
        entry: dict[str, Any] = {"id": urn}
        if alt_texts and index < len(alt_texts) and alt_texts[index]:
            entry["altText"] = alt_texts[index]
        uploaded.append(entry)

    body = _post_body(
        author, text, visibility, content={"multiImage": {"images": uploaded}}
    )
    result = await _publish(body, token)
    result["image_urns"] = [entry["id"] for entry in uploaded]
    return result


@mcp.tool
async def create_document_post(
    text: str,
    document: str,
    title: str | None = None,
    visibility: Visibility = "PUBLIC",
    author_urn: str | None = None,
) -> dict[str, Any]:
    """Publish a post with a document carousel (PDF, PPTX, DOCX...).

    `document` may be an https URL, a data URI, `base64:<data>` or a file path
    on the server. The server waits for LinkedIn to finish processing the file
    before publishing.
    """
    token = _linkedin_token()
    author = await _author(token, author_urn)
    data, mime = await _load_media(document)
    document_urn = await _upload_asset("documents", author, data, mime, token)

    status = await _wait_for_document(document_urn, token)
    if status == "PROCESSING_FAILED":
        raise LinkedInError(
            f"LinkedIn failed to process the document ({document_urn}). Check the "
            "file format and size, then try again."
        )

    media: dict[str, Any] = {"id": document_urn}
    if title:
        media["title"] = title
    body = _post_body(author, text, visibility, content={"media": media})
    result = await _publish(body, token)
    result["document_urn"] = document_urn
    result["document_status"] = status
    return result


@mcp.tool
async def upload_image(image: str, author_urn: str | None = None) -> dict[str, Any]:
    """Upload an image to LinkedIn and return its `urn:li:image:...` URN.

    Use this when you want to reuse one image in several posts or comments.
    """
    token = _linkedin_token()
    author = await _author(token, author_urn)
    data, mime = await _load_media(image)
    urn = await _upload_asset("images", author, data, mime, token)
    return {"image_urn": urn, "owner": author, "bytes": len(data)}


@mcp.tool
async def upload_document(
    document: str, author_urn: str | None = None
) -> dict[str, Any]:
    """Upload a document and return its `urn:li:document:...` URN and status."""
    token = _linkedin_token()
    author = await _author(token, author_urn)
    data, mime = await _load_media(document)
    urn = await _upload_asset("documents", author, data, mime, token)
    status = await _wait_for_document(urn, token)
    return {"document_urn": urn, "owner": author, "status": status, "bytes": len(data)}


@mcp.tool
async def get_post(post_urn: str, view_context: Literal["AUTHOR", "READER"] = "AUTHOR") -> dict[str, Any]:
    """Fetch a single post by URN (`urn:li:share:...` or `urn:li:ugcPost:...`).

    `view_context="AUTHOR"` returns the latest version as the author sees it
    (including drafts); `READER` returns the published version.
    """
    token = _linkedin_token()
    _, _, data = await _api(
        "GET",
        f"/rest/posts/{_enc(post_urn)}",
        token=token,
        params={"viewContext": view_context},
    )
    return data if isinstance(data, dict) else {"post": data}


@mcp.tool
async def list_posts(
    author_urn: str | None = None,
    count: int = 10,
    start: int = 0,
    sort_by: Literal["LAST_MODIFIED", "CREATED"] = "LAST_MODIFIED",
    view_context: Literal["AUTHOR", "READER"] = "AUTHOR",
) -> dict[str, Any]:
    """List posts by an author (defaults to the signed-in member).

    Member posts need the restricted `r_member_social` scope; company page
    posts need `r_organization_social`. Without them LinkedIn returns 403.
    """
    token = _linkedin_token()
    author = await _author(token, author_urn)
    _, _, data = await _api(
        "GET",
        "/rest/posts",
        token=token,
        restli_method="FINDER",
        params={
            "q": "author",
            "author": author,
            "count": max(1, min(count, 100)),
            "start": max(0, start),
            "sortBy": sort_by,
            "viewContext": view_context,
        },
    )
    return data if isinstance(data, dict) else {"posts": data}


@mcp.tool
async def update_post(post_urn: str, text: str) -> dict[str, Any]:
    """Replace the text (commentary) of an existing post."""
    token = _linkedin_token()
    await _api(
        "POST",
        f"/rest/posts/{_enc(post_urn)}",
        token=token,
        restli_method="PARTIAL_UPDATE",
        json_body={"patch": {"$set": {"commentary": text}}},
        ok=(200, 204),
    )
    return {"status": "updated", "post_urn": post_urn, "url": _post_url(post_urn)}


@mcp.tool
async def delete_post(post_urn: str) -> dict[str, Any]:
    """Delete a post permanently. Deletion cannot be undone."""
    token = _linkedin_token()
    await _api(
        "DELETE",
        f"/rest/posts/{_enc(post_urn)}",
        token=token,
        restli_method="DELETE",
        ok=(200, 204),
    )
    return {"status": "deleted", "post_urn": post_urn}


# ---- comments --------------------------------------------------------------


@mcp.tool
async def create_comment(
    post_urn: str,
    text: str,
    parent_comment_urn: str | None = None,
    author_urn: str | None = None,
) -> dict[str, Any]:
    """Comment on a post, or reply to a comment.

    Args:
        post_urn: The post being commented on (`urn:li:share:...` /
            `urn:li:ugcPost:...`).
        text: The comment text.
        parent_comment_urn: Optional `urn:li:comment:(...)` to reply to.
        author_urn: Comment as a company page instead of the member.
    """
    token = _linkedin_token()
    actor = await _author(token, author_urn)
    target = parent_comment_urn or post_urn

    body: dict[str, Any] = {
        "actor": actor,
        "object": post_urn,
        "message": {"text": text},
    }
    if parent_comment_urn:
        body["parentComment"] = parent_comment_urn

    _, headers, data = await _api(
        "POST",
        f"/rest/socialActions/{_enc(target)}/comments",
        token=token,
        json_body=body,
    )
    comment_urn = data.get("commentUrn") if isinstance(data, dict) else None
    return {
        "comment_urn": comment_urn,
        "comment_id": headers.get("x-restli-id"),
        "actor": actor,
        "post_urn": post_urn,
    }


@mcp.tool
async def list_comments(post_urn: str, count: int = 10, start: int = 0) -> dict[str, Any]:
    """List comments on a post (or on a comment URN, for nested replies)."""
    token = _linkedin_token()
    _, _, data = await _api(
        "GET",
        f"/rest/socialActions/{_enc(post_urn)}/comments",
        token=token,
        params={"count": max(1, min(count, 100)), "start": max(0, start)},
    )
    return data if isinstance(data, dict) else {"comments": data}


@mcp.tool
async def delete_comment(
    post_urn: str, comment: str, author_urn: str | None = None
) -> dict[str, Any]:
    """Delete a comment. `comment` may be a comment URN or a comment id."""
    token = _linkedin_token()
    params: dict[str, Any] = {}
    if author_urn or DEFAULT_AUTHOR:
        params["actor"] = await _author(token, author_urn)

    comment_id = _comment_id(comment)
    await _api(
        "DELETE",
        f"/rest/socialActions/{_enc(post_urn)}/comments/{_enc(comment_id)}",
        token=token,
        params=params or None,
        ok=(200, 204),
    )
    return {"status": "deleted", "post_urn": post_urn, "comment_id": comment_id}


# ---- reactions -------------------------------------------------------------


@mcp.tool
async def react_to_post(
    post_urn: str,
    reaction_type: ReactionType = "LIKE",
    author_urn: str | None = None,
) -> dict[str, Any]:
    """React to a post or comment.

    reaction_type: LIKE, PRAISE (celebrate), EMPATHY (love), INTEREST
    (insightful), APPRECIATION (support) or ENTERTAINMENT (funny).
    """
    token = _linkedin_token()
    actor = await _author(token, author_urn)
    _, _, data = await _api(
        "POST",
        "/rest/reactions",
        token=token,
        params={"actor": actor},
        json_body={"root": post_urn, "reactionType": reaction_type},
    )
    return {
        "reaction_urn": data.get("id") if isinstance(data, dict) else None,
        "reaction_type": reaction_type,
        "actor": actor,
        "post_urn": post_urn,
    }


@mcp.tool
async def remove_reaction(post_urn: str, author_urn: str | None = None) -> dict[str, Any]:
    """Remove the signed-in member's reaction from a post or comment."""
    token = _linkedin_token()
    actor = await _author(token, author_urn)
    await _api(
        "DELETE",
        f"/rest/reactions/(actor:{_enc(actor)},entity:{_enc(post_urn)})",
        token=token,
        ok=(200, 204),
    )
    return {"status": "removed", "post_urn": post_urn, "actor": actor}


@mcp.tool
async def list_reactions(post_urn: str, count: int = 10, start: int = 0) -> dict[str, Any]:
    """List reactions on a post or comment."""
    token = _linkedin_token()
    _, _, data = await _api(
        "GET",
        f"/rest/reactions/(entity:{_enc(post_urn)})"
        f"?q=entity&count={max(1, min(count, 100))}&start={max(0, start)}"
        "&sort=(value:REVERSE_CHRONOLOGICAL)",
        token=token,
    )
    return data if isinstance(data, dict) else {"reactions": data}


# ---- organizations ---------------------------------------------------------


@mcp.tool
async def list_my_organizations(
    role: str | None = None,
    state: Literal["APPROVED", "REQUESTED", "REVOKED", "REJECTED"] = "APPROVED",
    count: int = 50,
) -> dict[str, Any]:
    """List company pages the signed-in member can manage.

    Args:
        role: Filter by role, e.g. `ADMINISTRATOR`, `CONTENT_ADMINISTRATOR`,
            `DIRECT_SPONSORED_CONTENT_POSTER`.
        state: Role state, usually `APPROVED`.

    Needs the Community Management API (`r_organization_admin` /
    `rw_organization_admin`).
    """
    token = _linkedin_token()
    params: dict[str, Any] = {
        "q": "roleAssignee",
        "state": state,
        "count": max(1, min(count, 100)),
        "start": 0,
    }
    if role:
        params["role"] = role

    _, _, data = await _api("GET", "/rest/organizationAcls", token=token, params=params)
    if isinstance(data, dict) and isinstance(data.get("elements"), list):
        data["organizations"] = sorted(
            {
                element.get("organization") or element.get("organizationTarget")
                for element in data["elements"]
                if isinstance(element, dict)
            }
            - {None}
        )
    return data if isinstance(data, dict) else {"roles": data}


@mcp.tool
async def get_organization(organization: str) -> dict[str, Any]:
    """Look up a company page by id or URN (`urn:li:organization:123`).

    Returns public fields: name, vanity name, website, logo, locations.
    """
    token = _linkedin_token()
    org_id = organization.strip().rsplit(":", 1)[-1]
    _, _, data = await _api(
        "GET",
        f"/rest/organizationsLookup?ids=List({quote(org_id, safe='')})",
        token=token,
        restli_method="BATCH_GET",
    )
    results = (data or {}).get("results") if isinstance(data, dict) else None
    if isinstance(results, dict) and results:
        first = next(iter(results.values()))
        if isinstance(first, dict) and first.get("id"):
            first["urn"] = f"urn:li:organization:{first['id']}"
            first["url"] = f"https://www.linkedin.com/company/{first.get('vanityName', '')}"
        return first if isinstance(first, dict) else {"organization": first}
    return data if isinstance(data, dict) else {"organization": data}


@mcp.tool
async def lookup_organization(vanity_name: str) -> dict[str, Any]:
    """Find a company page by its vanity name (the part after /company/)."""
    token = _linkedin_token()
    _, _, data = await _api(
        "GET",
        "/rest/organizations",
        token=token,
        params={"q": "vanityName", "vanityName": vanity_name},
    )
    return data if isinstance(data, dict) else {"organization": data}


# ---- resources & prompts ---------------------------------------------------


@mcp.resource("linkedin://guide")
def posting_guide() -> str:
    """Short guide to posting on LinkedIn through this server."""
    return """LinkedIn MCP — quick guide

Posting
  create_post(text)                      text-only post
  create_image_post(text, image)         one image (URL / data URI / base64 / path)
  create_multi_image_post(text, images)  2-20 images in one post
  create_article_post(text, url, ...)    link card with title/description/thumbnail
  create_document_post(text, document)   PDF/PPTX carousel

Managing
  get_post / list_posts / update_post / delete_post
  create_comment / list_comments / delete_comment
  react_to_post / remove_reaction / list_reactions

Identity
  get_my_profile   who you are posting as (person URN)
  auth_status      auth mode, granted scopes, token expiry
  list_my_organizations / get_organization / lookup_organization

Notes
  * Publishing is public and immediate — confirm wording before posting.
  * Post URNs look like urn:li:share:... or urn:li:ugcPost:... and open at
    https://www.linkedin.com/feed/update/<urn>/
  * Member tokens last 60 days; re-authenticate when calls start returning 401.
  * Reading member posts (list_posts) needs the restricted r_member_social scope.
"""


@mcp.prompt
def draft_linkedin_post(
    topic: str,
    audience: str = "your professional network",
    tone: str = "professional and friendly",
    call_to_action: str = "",
) -> str:
    """Ask the model to draft a LinkedIn post before publishing it."""
    cta = f"\nEnd with this call to action: {call_to_action}" if call_to_action else ""
    return (
        f"Draft a LinkedIn post about: {topic}\n"
        f"Audience: {audience}\n"
        f"Tone: {tone}{cta}\n\n"
        "Keep it under 1,300 characters, open with a hook, use short paragraphs "
        "and at most 3-5 relevant hashtags. Show me the draft first and only call "
        "the LinkedIn create_post tool after I approve it."
    )


# ---------------------------------------------------------------------------
# Local entrypoint (FastMCP Gateway ignores this block)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Run the LinkedIn MCP server")
    parser.add_argument(
        "--transport",
        default=os.getenv("LINKEDIN_MCP_TRANSPORT", "http"),
        choices=["http", "stdio"],
        help="http for remote clients, stdio for local clients",
    )
    parser.add_argument("--host", default=os.getenv("HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT", "8000")))
    args = parser.parse_args()

    if args.transport == "stdio":
        mcp.run()
    else:
        mcp.run(
            transport="http",
            host=args.host,
            port=args.port,
            stateless_http=os.getenv("LINKEDIN_STATELESS_HTTP", "true").lower()
            not in {"0", "false", "no"},
        )
