from fastapi import Depends, FastAPI
from identity_sdk import AccessTokenClaims, JwtVerifier, require_permission

app = FastAPI(title="Example Python Microservice")

verifier = JwtVerifier(
    jwks_url="http://localhost:8080/.well-known/jwks.json",
    expected_issuer="http://localhost:8080",
    expected_audience="catalog-api",
)


@app.get("/api/recommendations")
def get_recommendations(
    claims: AccessTokenClaims = Depends(require_permission(verifier, "recommendation:read")),
):
    return {"user_id": claims.sub, "recommendations": ["item-1", "item-2"]}
