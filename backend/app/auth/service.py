import hashlib
import logging
import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from uuid import UUID

import httpx
import jwt
from fastapi import HTTPException
from jwt import PyJWKClient
from starlette.concurrency import run_in_threadpool

from app.auth import repository
from app.auth.schemas import UserRecord
from app.config import settings
from app.db import pool

google_jwks = PyJWKClient(
    "https://www.googleapis.com/oauth2/v3/certs",
    timeout=5,
)

logger = logging.getLogger(__name__)


def get_github_authorization_url(state: str) -> str:
    params = {
        "client_id": settings.github_client_id,
        "redirect_uri": settings.github_redirect_uri,
        "state": state,
    }

    return f"https://github.com/login/oauth/authorize?{urlencode(params)}"


def get_google_authorization_url(state: str, nonce: str) -> str:
    params = {
        "client_id": settings.google_client_id,
        "redirect_uri": settings.google_redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
    }

    return f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}"


# todo
async def authenticate_user(
    provider: str,
    provider_user_id: str,
    username: str,
    email: str | None,
) -> tuple[UserRecord, str]:
    async with pool.connection() as conn, conn.transaction():
        user = await repository.get_user_by_identity(conn, provider, provider_user_id)

        if user is None:
            if email is not None and await repository.email_exists(conn, email):
                raise HTTPException(409, "Email already in use")

            user = await repository.create_user(conn, username, email)

            await repository.create_user_identity(
                conn, user.id, provider, provider_user_id
            )

            await repository.create_product_event(
                conn, "user_created", {"provider": provider}
            )

        session_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(session_token.encode()).hexdigest()

        expires_at = datetime.now(UTC) + timedelta(days=7)

        await repository.create_session(conn, user.id, token_hash, expires_at)

    return user, session_token


async def authenticate_github(code: str) -> tuple[dict, str]:
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            token_response = await client.post(
                "https://github.com/login/oauth/access_token",
                data={
                    "client_id": settings.github_client_id,
                    "client_secret": settings.github_client_secret,
                    "code": code,
                    "redirect_uri": settings.github_redirect_uri,
                },
                headers={"Accept": "application/json"},
            )

            token_response.raise_for_status()
            token_data = token_response.json()

            access_token = token_data.get("access_token")

            if not access_token:
                raise HTTPException(400, "Token exchange failed")

            user_response = await client.get(
                "https://api.github.com/user",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/vnd.github+json",
                },
            )

            email_response = await client.get(
                "https://api.github.com/user/emails",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/vnd.github+json",
                },
            )

            user_response.raise_for_status()
            email_response.raise_for_status()

            github_user = user_response.json()
            github_user_emails = email_response.json()

            if (
                not isinstance(github_user, dict)
                or type(github_user.get("id")) is not int
                or not isinstance(github_user.get("login"), str)
                or not github_user["login"]
            ):
                raise HTTPException(502, "Invalid GitHub user response")

            if not isinstance(github_user_emails, list):
                raise HTTPException(502, "Invalid GitHub email response")

            email = None

            for item in github_user_emails:
                if item.get("primary") is True and item.get("verified") is True:
                    email = item.get("email")
                    break

    except (httpx.HTTPError, ValueError) as exc:
        logger.exception("GitHub request failed")
        raise HTTPException(502, "GitHub request failed") from exc

    user, session_token = await authenticate_user(
        provider="github",
        provider_user_id=str(github_user["id"]),
        username=(github_user.get("name") or "").strip() or github_user["login"],
        email=email,
    )

    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "avatar_url": github_user.get("avatar_url"),
    }, session_token


async def authenticate_google(code: str, nonce: str) -> tuple[dict, str]:
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            token_response = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": settings.google_client_id,
                    "client_secret": settings.google_client_secret,
                    "code": code,
                    "redirect_uri": settings.google_redirect_uri,
                    "grant_type": "authorization_code",
                },
            )

            token = token_response.json()

            if (
                token_response.status_code == 400
                and isinstance(token, dict)
                and token.get("error") == "invalid_grant"
            ):
                raise HTTPException(400, "Invalid or expired Google authorization code")

            token_response.raise_for_status()

            if not isinstance(token, dict):
                raise HTTPException(502, "Invalid Google token response")

    except (httpx.HTTPError, ValueError) as exc:
        logger.exception("Google token exchange failed")

        raise HTTPException(502, "Google token exchange failed") from exc

    id_token = token.get("id_token")

    if not id_token:
        raise HTTPException(400, "Missing Google ID token")

    try:
        # using thread pool cause of synchronous operation
        signing_key = await run_in_threadpool(
            google_jwks.get_signing_key_from_jwt,
            id_token,
        )

        # using jwt to validate id_token signature
        user_data = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=settings.google_client_id,
            issuer=[
                "https://accounts.google.com",
                "accounts.google.com",
            ],
            options={
                "require": ["exp", "iat", "sub", "iss", "aud", "nonce"],
                "strict_aud": True,
            },
        )

    except jwt.exceptions.PyJWKClientConnectionError as exc:
        logger.exception("Failed to retrieve Google signing keys")

        raise HTTPException(502, "Google signing keys unavailable") from exc

    except jwt.PyJWTError as exc:
        logger.exception("Google ID token validation failed")

        raise HTTPException(401, "Invalid Google ID token") from exc

    received_nonce = user_data.get("nonce")
    if (
        not isinstance(received_nonce, str)
        or not isinstance(nonce, str)
        or not nonce
        or not secrets.compare_digest(received_nonce.encode(), nonce.encode())
    ):
        raise HTTPException(401, "Invalid OAuth nonce")

    if user_data.get("azp", settings.google_client_id) != settings.google_client_id:
        raise HTTPException(401, "Invalid authorized party")

    if not user_data.get("sub"):
        raise HTTPException(401, "Missing Google user identifier")

    email = user_data.get("email") if user_data.get("email_verified") is True else None

    user, session_token = await authenticate_user(
        provider="google",
        provider_user_id=user_data["sub"],
        email=email,
        username=(
            (user_data.get("given_name") or "").strip()
            or (user_data.get("name") or "").strip()
            or (email.split("@")[0] if email else "User")
        ),
    )

    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "avatar_url": user_data.get("picture"),
    }, session_token


async def validate_session(session_token: str | None) -> UUID:
    if not session_token:
        raise HTTPException(401, "Missing session")

    token_hash = hashlib.sha256(session_token.encode()).hexdigest()

    async with pool.connection() as conn:
        user_id = await repository.get_session_by_token_hash(conn, token_hash)

        if user_id is None:
            raise HTTPException(401, "Invalid or expired session")

        return user_id


async def delete_session(session_token: str | None) -> None:

    if not session_token:
        return

    token_hash = hashlib.sha256(session_token.encode()).hexdigest()

    async with pool.connection() as conn:
        await repository.delete_session(conn, token_hash)
