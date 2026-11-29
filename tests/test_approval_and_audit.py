"""Approvals: one person's go, for one exact call. And the record that shows if anyone edited it.

Keys are made when the test starts.
"""

import base64
import hashlib
import hmac
import json
import time
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from aegis_guard.approval import LIFETIME, NotApproved, UsedOnce, sign, verify
from aegis_guard.audit import FIRST, first_broken, link

PEM = serialization.Encoding.PEM


def pair():
    key = ed25519.Ed25519PrivateKey.generate()
    private = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return private, key.public_key().public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


PRIVATE, PUBLIC = pair()
CALL = {"fingerprint": "f" * 64, "run_id": "r-1", "tenant": "acme"}


def test_a_signed_approval_is_accepted_for_exactly_that_call():
    approval = verify(PUBLIC, sign(PRIVATE, approver="u-1", **CALL), **CALL)
    assert (approval.approver, approval.fingerprint, approval.run_id, approval.tenant) == ("u-1", "f" * 64, "r-1", "acme")
    assert approval.id and approval.expires - datetime.now(UTC) <= LIFETIME


@pytest.mark.parametrize("field, other", [("fingerprint", "e" * 64), ("run_id", "r-2"), ("tenant", "other")])
def test_an_approval_for_one_call_is_not_an_approval_for_another(field, other):
    token = sign(PRIVATE, approver="u-1", **CALL)
    with pytest.raises(NotApproved, match="different"):
        verify(PUBLIC, token, **(CALL | {field: other}))


def test_an_approval_expires():
    old = sign(PRIVATE, approver="u-1", now=datetime.now(UTC) - LIFETIME - timedelta(seconds=5), **CALL)
    with pytest.raises(NotApproved, match="ExpiredSignatureError"):
        verify(PUBLIC, old, **CALL)


def forged(header, claims, secret):
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    head = f"{part(header)}.{part(claims)}"
    signature = hmac.new(secret, head.encode(), hashlib.sha256).digest() if secret else b""
    return f"{head}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"


def claims(**changes):
    now = int(time.time())
    return {"jti": "j-1", "sub": "u-1", "iat": now, "exp": now + 60} | CALL | changes


def rsa_token():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return jwt.encode(claims(), key, algorithm="RS256")


NOT_AN_APPROVAL = {
    "signed by a different key": lambda: sign(pair()[0], approver="u-1", **CALL),
    "signed with another kind of key": rsa_token,
    "not signed": lambda: forged({"alg": "none", "typ": "JWT"}, claims(), None),
    "signed with the public key as a shared secret": lambda: forged({"alg": "HS256", "typ": "JWT"}, claims(), PUBLIC),
    "good for a whole day": lambda: jwt.encode(claims(exp=int(time.time()) + 86400), PRIVATE, algorithm="EdDSA"),
    "without an id, so it could be used again and again": lambda: jwt.encode(
        {name: value for name, value in claims().items() if name != "jti"}, PRIVATE, algorithm="EdDSA"
    ),
    "not a token": lambda: "go ahead, I approve",
    "empty": lambda: "",
}


@pytest.mark.parametrize("why", NOT_AN_APPROVAL)
def test_not_an_approval(why):
    with pytest.raises(NotApproved):
        verify(PUBLIC, NOT_AN_APPROVAL[why](), **CALL)


def test_the_tool_side_holds_only_the_public_key_and_cannot_sign():
    with pytest.raises((jwt.PyJWTError, ValueError, TypeError, AttributeError)):
        sign(PUBLIC, approver="u-1", **CALL)


def test_an_approval_works_once():
    used = UsedOnce()
    approval = verify(PUBLIC, sign(PRIVATE, approver="u-1", **CALL), **CALL)
    used.use(approval)
    with pytest.raises(NotApproved, match="already used"):
        used.use(approval)
    used.use(verify(PUBLIC, sign(PRIVATE, approver="u-1", **CALL), **CALL))  # a fresh go for the same call is fine


def record(*texts):
    entries, previous = [], FIRST
    for seq, text in enumerate(texts):
        entry = {"seq": seq, "text": text, "time": datetime(2026, 11, 29, 12, 0, seq, tzinfo=UTC)}
        previous = link(previous, entry)
        entries.append((entry, previous))
    return entries


def test_an_untouched_record_verifies():
    assert first_broken(record("asked", "listed pods", "answered")) is None
    assert first_broken([]) is None


def test_an_edited_removed_or_reordered_entry_is_found():
    entries = record("asked", "listed pods", "restarted checkout", "answered")

    edited = [(dict(entry), stored) for entry, stored in entries]
    edited[2][0]["text"] = "did nothing"
    assert first_broken(edited) == 2

    assert first_broken(entries[:1] + entries[2:]) == 1, "an entry was removed"
    assert first_broken([entries[1], entries[0], *entries[2:]]) == 0, "two entries were swapped"
    assert first_broken(entries[1:]) == 0, "the start was cut off"
