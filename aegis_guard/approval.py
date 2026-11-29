"""Approval tokens: proof that a person said go to one exact tool call.

The service that talks to people signs a token with a private key. The tool that makes the change holds only
the public key: it can check a token and can never make one. A token is good for one fingerprint (so not for
a slightly different call), one run, one tenant, five minutes, and one use.
"""

from __future__ import annotations

import hmac
import secrets
import threading
from datetime import UTC, datetime, timedelta

import jwt
from aegis_contracts import Approval

LIFETIME = timedelta(minutes=5)


class NotApproved(Exception):
    """There is no valid approval for this call. The message is safe to show; it never contains the token."""


def sign(
    private_key: str | bytes, *, fingerprint: str, run_id: str, tenant: str, approver: str, now: datetime | None = None
) -> str:
    """A token for one call. `private_key` is an Ed25519 key in PEM form. `now` exists for tests."""
    now = now or datetime.now(UTC)
    claims = {
        "jti": secrets.token_hex(16),
        "fingerprint": fingerprint,
        "run_id": run_id,
        "tenant": tenant,
        "sub": approver,
        "iat": int(now.timestamp()),
        "exp": int((now + LIFETIME).timestamp()),
    }
    return jwt.encode(claims, private_key, algorithm="EdDSA")


def verify(public_key: str | bytes, token: str, *, fingerprint: str, run_id: str, tenant: str) -> Approval:
    """The approval inside a token, or NotApproved. The three names say which call is about to run."""
    try:
        claims = jwt.decode(token, public_key, algorithms=["EdDSA"], options={"require": ["exp", "iat", "jti", "sub"]})
    except (jwt.PyJWTError, ValueError, TypeError) as err:
        raise NotApproved(f"the approval token was refused ({type(err).__name__})") from err
    if claims["exp"] - claims["iat"] > LIFETIME.total_seconds():
        raise NotApproved("the approval lives longer than an approval may")
    for name, expected in (("fingerprint", fingerprint), ("run_id", run_id), ("tenant", tenant)):
        if not hmac.compare_digest(str(claims.get(name, "")), expected):
            raise NotApproved(f"the approval is for a different {name.replace('_', ' ')}")
    return Approval(
        id=str(claims["jti"]),
        fingerprint=fingerprint,
        run_id=run_id,
        tenant=tenant,
        approver=str(claims["sub"]),
        expires=datetime.fromtimestamp(claims["exp"], UTC),
    )


class UsedOnce:
    """Remembers which approvals were already used, until they expire. Keep one for the life of the process."""

    def __init__(self) -> None:
        self._used: dict[str, datetime] = {}
        self._lock = threading.Lock()

    def use(self, approval: Approval) -> None:
        """Mark the approval as used. A second use is refused."""
        now = datetime.now(UTC)
        with self._lock:
            self._used = {key: expires for key, expires in self._used.items() if expires > now}
            if approval.id in self._used:
                raise NotApproved("this approval was already used once")
            self._used[approval.id] = approval.expires
