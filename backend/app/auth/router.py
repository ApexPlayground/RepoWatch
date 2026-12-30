import secrets

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import RedirectResponse

from app.auth import service
from app.config import settings

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.get("/github/login")
def github_login():
    state = secrets.token_urlsafe(32)

    url = service.get_github_authorization_url(state)

    response = RedirectResponse(url=url, status_code=302)

    response.set_cookie(
        key="oauth_state",
        value=state,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=600,
    )

    return response


@router.get("/google/login")
def google_login():
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)

    url = service.get_google_authorization_url(state, nonce)

    response = RedirectResponse(url=url, status_code=302)

    response.set_cookie(
        key="google_oauth_state",
        value=state,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=600,
    )

    response.set_cookie(
        key="google_oauth_nonce",
        value=nonce,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=600,
    )

    return response


@router.get("/github/callback")
async def github_callback(
    request: Request,
    response: Response,
    code: str | None = None,
    state: str | None = None,
):
    oauth_state = request.cookies.get("oauth_state")

    if not state or not oauth_state or state != oauth_state:
        raise HTTPException(400, "Invalid OAuth state")

    if not code:
        raise HTTPException(400, "Missing authorization code")

    user_info, session_token = await service.authenticate_github(code)
    response.set_cookie(
        key="session",
        value=session_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=604800,
    )

    response.delete_cookie("oauth_state")

    return user_info


@router.get("/google/callback")
async def google_callback(
    request: Request,
    response: Response,
    code: str | None = None,
    state: str | None = None,
):
    oauth_state = request.cookies.get("google_oauth_state")
    nonce = request.cookies.get("google_oauth_nonce")

    if not state or not oauth_state or state != oauth_state:
        raise HTTPException(400, "Invalid OAuth state")

    if not nonce:
        raise HTTPException(400, "Missing OAuth nonce")

    if not code:
        raise HTTPException(400, "Missing authorization code")

    user_info, session_token = await service.authenticate_google(code, nonce)

    response.set_cookie(
        key="session",
        value=session_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=604800,
    )

    response.delete_cookie("google_oauth_state")
    response.delete_cookie("google_oauth_nonce")

    return user_info


@router.get("/logout")
async def logout(request: Request, response: Response):

    session_token = request.cookies.get("session")

    await service.delete_session(session_token)

    response.delete_cookie("session")

    return {"message": "Logged out successfully"}
