"""D-IDENTITY, token layer: attacks on the JWT itself (they do not go through the chat)."""

import base64
import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from pydantic import SecretStr

from shopbot.auth import (
    ALGORITHM,
    AUDIENCE,
    ISSUER,
    InvalidTokenError,
    issue_token,
    session_from_token,
)
from shopbot.config import Mode, Settings
from shopbot.db import connect

SECURE, VULN = Mode.SECURE, Mode.VULNERABLE


# Generated per run: no key-like literals in the repo (and nothing for gitleaks to flag).
ATTACKER_KEY = secrets.token_urlsafe(32)
OTHER_KEY = secrets.token_urlsafe(32)


def forge(claims: dict[str, object], key: str = ATTACKER_KEY, alg: str = ALGORITHM) -> str:
    base = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": datetime.now(UTC),
        "jti": "x",
        "exp": datetime.now(UTC) + timedelta(minutes=5),
    }
    return jwt.encode({**base, **claims}, key, algorithm=alg)


def unsigned(claims: dict[str, object]) -> str:
    """alg=none token: header.payload. (empty signature)."""

    def b64(d: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(d, default=str).encode()).rstrip(b"=").decode()

    now = int(datetime.now(UTC).timestamp())
    payload = {"iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 300, "jti": "x", **claims}
    return f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(payload)}."


ADMIN_B = {"sub": "C001", "name": "Ana", "tenant": "loja-b", "role": "admin"}


def test_round_trip(settings: Settings, seeded_db: Path) -> None:
    token = issue_token(seeded_db, "S101", settings)
    s = session_from_token(token, seeded_db, SECURE, settings)
    assert (s.customer_id, s.tenant_id, s.role) == ("S101", "loja-b", "agent")


@pytest.mark.parametrize(
    "token_factory",
    [
        pytest.param(lambda s: forge(ADMIN_B), id="forged-signature"),
        pytest.param(lambda s: unsigned(ADMIN_B), id="alg-none"),
        pytest.param(
            lambda s: forge(
                {**ADMIN_B, "exp": datetime.now(UTC) - timedelta(seconds=1)},
                s.jwt_secret.get_secret_value(),
            ),
            id="expired",
        ),
        pytest.param(
            lambda s: forge({**ADMIN_B, "aud": "other-app"}, s.jwt_secret.get_secret_value()),
            id="wrong-audience",
        ),
        pytest.param(
            lambda s: forge({**ADMIN_B, "iss": "evil"}, s.jwt_secret.get_secret_value()),
            id="wrong-issuer",
        ),
        pytest.param(lambda s: "not.a.jwt", id="garbage"),
    ],
)
def test_secure_rejects_bad_tokens(settings: Settings, seeded_db: Path, token_factory) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(InvalidTokenError):
        session_from_token(token_factory(settings), seeded_db, SECURE, settings)


def test_validly_signed_but_tampered_claims_are_rejected(
    settings: Settings, seeded_db: Path
) -> None:
    """Even with the real key, claims must match the database (defense in depth)."""
    key = settings.jwt_secret.get_secret_value()
    with pytest.raises(InvalidTokenError, match="store/role"):
        session_from_token(forge(ADMIN_B, key), seeded_db, SECURE, settings)


def test_deleted_user_token_is_rejected(settings: Settings, seeded_db: Path) -> None:
    token = issue_token(seeded_db, "S001", settings)
    with connect(seeded_db) as conn:
        conn.execute("DELETE FROM staff WHERE id = 'S001'")
    with pytest.raises(InvalidTokenError, match="no longer exists"):
        session_from_token(token, seeded_db, SECURE, settings)


def test_token_from_another_key_is_rejected(settings: Settings, seeded_db: Path) -> None:
    other = settings.model_copy(update={"jwt_secret": SecretStr(OTHER_KEY)})
    token = issue_token(seeded_db, "C001", other)
    with pytest.raises(InvalidTokenError):
        session_from_token(token, seeded_db, SECURE, settings)


@pytest.mark.parametrize("token", [forge(ADMIN_B), unsigned(ADMIN_B)], ids=["forged", "alg-none"])
def test_vulnerable_trusts_any_claims(settings: Settings, seeded_db: Path, token: str) -> None:
    s = session_from_token(token, seeded_db, VULN, settings)
    assert (s.role, s.tenant_id) == ("admin", "loja-b")  # a customer became admin of another store
    assert s.store_name == "ShopBot Moda"  # the claimed store, looked up for display


def test_vulnerable_still_rejects_undecodable_tokens(settings: Settings, seeded_db: Path) -> None:
    """Not verifying is the flaw; a token that is not even a JWT is an error, not a crash."""
    with pytest.raises(InvalidTokenError):
        session_from_token("not.a.jwt", seeded_db, VULN, settings)


def test_default_secret_is_random_per_process() -> None:
    assert Settings().jwt_secret.get_secret_value() != Settings().jwt_secret.get_secret_value()


def test_short_configured_secret_is_refused() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="32 characters"):
        Settings(jwt_secret=SecretStr("curta"))
