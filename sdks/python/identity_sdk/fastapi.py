from __future__ import annotations

from fastapi import Depends, HTTPException, Request

from .verifier import AccessTokenClaims, AuthError, JwtVerifier


def require_auth(verifier: JwtVerifier):
    def _dependency(request: Request) -> AccessTokenClaims:
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": "AUTH_UNAUTHORIZED", "message": "Missing Bearer token"}},
            )
        token = auth_header.removeprefix("Bearer ").strip()
        try:
            return verifier.verify_access_token(token)
        except AuthError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail={"error": {"code": exc.code, "message": exc.message}},
            ) from exc

    return _dependency


def require_scope(verifier: JwtVerifier, scope: str):
    auth_dep = require_auth(verifier)

    def _dependency(claims: AccessTokenClaims = Depends(auth_dep)) -> AccessTokenClaims:
        if scope not in claims.scopes:
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": "AUTH_FORBIDDEN", "message": f"Missing scope '{scope}'"}},
            )
        return claims

    return _dependency


def require_permission(verifier: JwtVerifier, permission: str):
    auth_dep = require_auth(verifier)

    def _dependency(claims: AccessTokenClaims = Depends(auth_dep)) -> AccessTokenClaims:
        if permission not in claims.permissions:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": "AUTH_FORBIDDEN",
                        "message": f"Missing permission '{permission}'",
                    }
                },
            )
        return claims

    return _dependency
