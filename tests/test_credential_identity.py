"""A signed payload must still name the credential, agent and principal."""
import base64

import pytest

from kya.credentials import _canonical_bytes, generate_keypair, verify_credential

PAYLOAD = {
    "version": 1,
    "credential_id": "cred-1",
    "agent_id": "agent-1",
    "principal": "user-1",
    "issuer": "kya",
    "scope": {"max_amount_usd": 5},
    "not_before": "2026-01-01T00:00:00Z",
    "not_after": "2099-01-01T00:00:00Z",
}


def _verify(payload):
    private_key, public_key = generate_keypair()
    signature = private_key.sign(_canonical_bytes(payload))
    credential = {
        "payload": payload,
        "signature": base64.urlsafe_b64encode(signature).decode("ascii"),
        "algorithm": "Ed25519",
    }
    return verify_credential(public_key, credential, revoked_ids={"other"})


def test_complete_payload_still_verifies():
    assert _verify(PAYLOAD) == (True, "ok")


@pytest.mark.parametrize("field", ["credential_id", "agent_id", "principal"])
@pytest.mark.parametrize("value", [None, "", 7, ["cred-1"]])
def test_unusable_identity_field_is_malformed(field, value):
    assert _verify(dict(PAYLOAD, **{field: value})) == (False, "malformed")


@pytest.mark.parametrize("field", ["credential_id", "agent_id", "principal"])
def test_missing_identity_field_is_malformed(field):
    payload = {k: v for k, v in PAYLOAD.items() if k != field}
    assert _verify(payload) == (False, "malformed")
