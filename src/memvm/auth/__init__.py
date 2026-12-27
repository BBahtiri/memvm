"""Authentication principals, HS256 JWT / opt-in local header verifiers, and RBAC helpers."""

from memvm.auth.principal import (
    VALID_ROLES,
    AuthVerifier,
    HMACJWTVerifier,
    LocalHeaderVerifier,
    Principal,
    mint_hmac_jwt,
    require_role,
)

__all__ = [
    "VALID_ROLES",
    "AuthVerifier",
    "HMACJWTVerifier",
    "LocalHeaderVerifier",
    "Principal",
    "mint_hmac_jwt",
    "require_role",
]
