from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
from jwt.algorithms import RSAAlgorithm


class AuthError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass
class AccessTokenClaims:
    iss: str
    sub: str
    aud: list[str]
    exp: int
    iat: int
    jti: str
    client_id: str
    token_use: str
    scope: str
    roles: list[str]
    permissions: list[str]

    @property
    def scopes(self) -> set[str]:
        return set(self.scope.split())


class JwtVerifier:
    """Thread-safe RS256 JWT verifier with local JWKS caching and kid-miss refresh."""

    def __init__(
        self,
        jwks_url: str,
        expected_issuer: str,
        expected_audience: str,
        cache_ttl_seconds: int = 300,
        refresh_cooldown_seconds: int = 30,
    ) -> None:
        self.jwks_url = jwks_url
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience
        self.cache_ttl_seconds = cache_ttl_seconds
        self.refresh_cooldown_seconds = refresh_cooldown_seconds
        self._lock = threading.Lock()
        self._keys: dict[str, Any] = {}
        self._fetched_at: float = 0.0
        self._last_miss_refresh: float = 0.0

    def _refresh_jwks(self) -> dict[str, Any]:
        try:
            resp = httpx.get(self.jwks_url, timeout=5.0)
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            raise AuthError(503, "AUTH_JWKS_UNAVAILABLE", f"JWKS fetch failed: {exc}") from exc

        new_keys: dict[str, Any] = {}
        for jwk in data.get("keys", []):
            if jwk.get("kty") == "RSA" and "kid" in jwk:
                new_keys[jwk["kid"]] = RSAAlgorithm.from_jwk(jwk)

        now = time.monotonic()
        self._keys = new_keys
        self._fetched_at = now
        self._last_miss_refresh = now
        return new_keys

    def _get_key(self, kid: str) -> Any:
        now = time.monotonic()
        with self._lock:
            if (now - self._fetched_at) < self.cache_ttl_seconds:
                if kid in self._keys:
                    return self._keys[kid]
                if (now - self._last_miss_refresh) < self.refresh_cooldown_seconds:
                    raise AuthError(401, "AUTH_UNAUTHORIZED", f"Unknown signing key '{kid}'")
            keys = self._refresh_jwks()
            if kid not in keys:
                raise AuthError(401, "AUTH_UNAUTHORIZED", f"Unknown signing key '{kid}'")
            return keys[kid]

    def verify_access_token(self, token: str) -> AccessTokenClaims:
        try:
            header = jwt.get_unverified_header(token)
        except Exception as exc:
            raise AuthError(401, "AUTH_UNAUTHORIZED", f"Malformed JWT header: {exc}") from exc

        if header.get("alg") != "RS256":
            raise AuthError(401, "AUTH_UNAUTHORIZED", "Unsupported algorithm; RS256 required")

        kid = header.get("kid")
        if not kid:
            raise AuthError(401, "AUTH_UNAUTHORIZED", "Missing kid in JWT header")

        public_key = self._get_key(kid)

        try:
            payload = jwt.decode(
                token,
                key=public_key,
                algorithms=["RS256"],  # Explicit allowlist
                issuer=self.expected_issuer,
                audience=self.expected_audience,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthError(401, "AUTH_UNAUTHORIZED", f"Invalid token: {exc}") from exc

        if payload.get("token_use") != "access":
            raise AuthError(401, "AUTH_UNAUTHORIZED", "Invalid token_use claim")

        aud = payload.get("aud", [])
        if isinstance(aud, str):
            aud = [aud]

        return AccessTokenClaims(
            iss=payload["iss"],
            sub=payload["sub"],
            aud=aud,
            exp=payload["exp"],
            iat=payload["iat"],
            jti=payload.get("jti", ""),
            client_id=payload.get("client_id", ""),
            token_use=payload["token_use"],
            scope=payload.get("scope", ""),
            roles=payload.get("roles", []),
            permissions=payload.get("permissions", []),
        )
