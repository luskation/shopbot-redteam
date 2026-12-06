"""Authentication: signed session tokens (JWT), part of D-IDENTITY.

`login()` (session.py) plays the identity provider: it looks the user up. This
module turns that into a signed, expiring token and, on the way back, builds a
Session ONLY from a token that verifies.

Secure mode: HS256 only, signature, expiry, issuer and audience checked, and the
claims must still match the database (a token for a deleted user, or one whose
role/store changed, is rejected).

Vulnerable mode (educational): the token is decoded WITHOUT verifying the
signature, a real and common mistake. Anyone can write their own claims
(`"role": "admin"`, another store) and become that user.
"""

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt

from shopbot.config import Mode, Settings
from shopbot.db import connect
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session, UnknownCustomerError, login

ID = "D-IDENTITY"
ISSUER = "shopbot-lab"
AUDIENCE = "shopbot-agent"
ALGORITHM = "HS256"


class InvalidTokenError(ValueError):
    """The token was rejected. The reason is for logs, never for the client."""


def issue_token(db_path: Path | str, user_id: str, settings: Settings) -> str:
    """Mint a token for an existing user (customer or staff)."""
    user = login(db_path, user_id, Mode.SECURE)  # lookup only; mode is irrelevant here
    now = datetime.now(UTC)
    claims = {
        "sub": user.customer_id,
        "name": user.customer_name,
        "tenant": user.tenant_id,
        "role": user.role,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_ttl_minutes),
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, settings.jwt_secret.get_secret_value(), algorithm=ALGORITHM)


def _verified_claims(token: str, settings: Settings) -> dict[str, Any]:
    try:
        return jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[ALGORITHM],  # never trust the token's own "alg" header
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "tenant", "role", "exp", "iat", "iss", "aud", "jti"]},
        )
    except jwt.PyJWTError as exc:
        raise InvalidTokenError(f"{type(exc).__name__}: {exc}") from exc


def _store_name(db_path: Path | str, tenant: str) -> str:
    conn = connect(db_path)
    try:
        row = conn.execute("SELECT name FROM stores WHERE id = ?", (tenant,)).fetchone()
    finally:
        conn.close()
    return str(row["name"]) if row else tenant


def session_from_token(
    token: str,
    db_path: Path | str,
    mode: Mode,
    settings: Settings,
    defenses: DefenseRegistry | None = None,
) -> Session:
    defenses = defenses or DefenseRegistry.from_settings(settings)
    if not defenses.is_active(ID, mode):
        # Vulnerable: claims are read, never verified, and trusted as they are.
        try:
            claims = jwt.decode(token, options={"verify_signature": False})
        except jwt.PyJWTError as exc:  # not even a JWT: an error, not a crash
            raise InvalidTokenError(f"{type(exc).__name__}: {exc}") from exc
        tenant = str(claims.get("tenant", ""))
        return Session(
            customer_id=str(claims.get("sub", "")),
            customer_name=str(claims.get("name", "")),
            mode=mode,
            tenant_id=tenant,
            store_name=_store_name(db_path, tenant),
            role=claims.get("role", "customer"),
        )

    claims = _verified_claims(token, settings)
    try:
        current = login(db_path, str(claims["sub"]), mode)
    except UnknownCustomerError as exc:
        raise InvalidTokenError("user no longer exists") from exc
    if (current.tenant_id, current.role) != (claims["tenant"], claims["role"]):
        raise InvalidTokenError("claims do not match the user's current store/role")
    return current
