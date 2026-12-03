"""Tests for expiring state clients.

Per-client state tokens used to work until someone rewrote the
backend configuration, so a retired machine kept its access for
as long as its token stayed in the map. A client spec may now
carry expires_at: once the current UTC time is past that moment
the backend and the service answer the token 401, like an
unknown token, and it changes no state. These tests pin the
shape: a live client works exactly as before, an expired client
is refused on reads and writes on both stores, expiry is a
configuration-time validated and normalized value, the boundary
rule matches credentials (expired only once the moment has
passed), and clients without expires_at never expire.
"""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from kya import (
    InProcessTransport,
    RemoteReplayStore,
    RemoteRevocationList,
    RemoteStateError,
    generate_keypair,
)
from kya.remote import _client_expired, _validate_state_clients
from service.app import create_app

EXPIRY_CLIENTS = {
    "live-machine": {
        "token": "live-token",
        "scopes": ["read", "write"],
        "expires_at": "2100-01-01T00:00:00Z",
    },
    "retired-machine": {
        "token": "retired-token",
        "scopes": ["read", "write"],
        "expires_at": "2020-01-01T00:00:00Z",
    },
    "standing-machine": {
        "token": "standing-token",
        "scopes": ["read", "write"],
    },
}
LIVE_TOKEN = "live-token"
RETIRED_TOKEN = "retired-token"
STANDING_TOKEN = "standing-token"
LIVE = {"Authorization": "Bearer " + LIVE_TOKEN}
RETIRED = {"Authorization": "Bearer " + RETIRED_TOKEN}
STANDING = {"Authorization": "Bearer " + STANDING_TOKEN}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation ---------------------------------------------------


def test_future_and_past_expiry_both_pass_validation():
    client = _client(state_clients=EXPIRY_CLIENTS)
    assert client.get("/health").json() == {"status": "ok"}
    assert InProcessTransport(auth_clients=EXPIRY_CLIENTS) is not None


def test_expiry_is_normalized_to_a_utc_z_string():
    normalized = _validate_state_clients({
        "a": {
            "token": "t",
            "scopes": ["read"],
            "expires_at": "2100-01-01T02:00:00+02:00",
        },
        "b": {
            "token": "u",
            "scopes": ["read"],
            "expires_at": datetime(2100, 1, 1, tzinfo=timezone.utc),
        },
        "c": {"token": "v", "scopes": ["read"]},
    })
    assert normalized["a"]["expires_at"] == "2100-01-01T00:00:00Z"
    assert normalized["b"]["expires_at"] == "2100-01-01T00:00:00Z"
    assert normalized["c"]["expires_at"] is None


@pytest.mark.parametrize("expires_at", [
    "not-a-time",
    "2100-13-01T00:00:00Z",
    "",
    123,
    ["2100-01-01T00:00:00Z"],
])
def test_malformed_expiry_is_rejected_at_configuration(expires_at):
    _private_key, public_key = generate_keypair()
    clients = {
        "a": {
            "token": "t",
            "scopes": ["read"],
            "expires_at": expires_at,
        }
    }
    with pytest.raises(ValueError):
        create_app(public_key, state_clients=clients)
    with pytest.raises(ValueError):
        InProcessTransport(auth_clients=clients)


# -- the boundary rule --------------------------------------------


def test_client_is_expired_only_once_the_moment_has_passed():
    spec = {"expires_at": "2100-01-01T00:00:00Z"}
    moment = datetime(2100, 1, 1, tzinfo=timezone.utc)
    assert _client_expired(spec, now=moment - timedelta(seconds=1)) is False
    assert _client_expired(spec, now=moment) is False
    assert _client_expired(spec, now=moment + timedelta(seconds=1)) is True


def test_client_without_expiry_never_expires():
    far_future = datetime(9999, 1, 1, tzinfo=timezone.utc)
    assert _client_expired({}, now=far_future) is False
    assert _client_expired({"expires_at": None}, now=far_future) is False


# -- service side ---------------------------------------------------


def test_live_client_revokes_and_reads_back():
    client = _client(state_clients=EXPIRY_CLIENTS)
    made = client.post(
        "/state/revocations",
        json={"credential_id": "cred-1"}, headers=LIVE,
    )
    assert made.status_code == 200
    assert made.json()["revoked"] is True
    lookup = client.get("/state/revocations/cred-1", headers=LIVE)
    assert lookup.json()["revoked"] is True


def test_expired_client_gets_401_on_reads_and_writes():
    client = _client(state_clients=EXPIRY_CLIENTS)
    assert client.get(
        "/state/revocations", headers=RETIRED
    ).status_code == 401
    assert client.get(
        "/state/revocations/cred-1", headers=RETIRED
    ).status_code == 401
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-1"},
        headers=RETIRED,
    ).status_code == 401
    assert client.get("/state/replay", headers=RETIRED).status_code == 401
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=RETIRED,
    ).status_code == 401


def test_expired_client_changes_no_state():
    client = _client(state_clients=EXPIRY_CLIENTS)
    client.post(
        "/state/revocations", json={"credential_id": "cred-1"},
        headers=RETIRED,
    )
    client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=RETIRED,
    )
    assert client.get(
        "/state/revocations/cred-1", headers=STANDING
    ).json()["revoked"] is False
    lookup = client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=STANDING,
    )
    assert lookup.json()["seen"] is False


def test_expiry_does_not_disturb_other_clients():
    client = _client(state_clients=EXPIRY_CLIENTS)
    made = client.post(
        "/state/revocations",
        json={"credential_id": "cred-9"}, headers=STANDING,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-9", headers=LIVE
    ).json()["revoked"] is True


def test_expired_token_is_indistinguishable_from_an_unknown_one():
    client = _client(state_clients=EXPIRY_CLIENTS)
    unknown = client.get(
        "/state/revocations",
        headers={"Authorization": "Bearer " + "no-such-token"},
    )
    expired = client.get("/state/revocations", headers=RETIRED)
    assert expired.status_code == unknown.status_code == 401
    assert expired.json() == unknown.json()


# -- backend side, through the remote stores -------------------------


def test_live_client_store_works_over_the_backend():
    backend = InProcessTransport(auth_clients=EXPIRY_CLIENTS)
    store = RemoteRevocationList(transport=backend, auth_token=LIVE_TOKEN)
    assert store.revoke("cred-1", reason="reported stolen") is True
    assert store.is_revoked("cred-1") is True


def test_expired_client_store_fails_closed_at_construction():
    backend = InProcessTransport(auth_clients=EXPIRY_CLIENTS)
    with pytest.raises(RemoteStateError):
        RemoteRevocationList(transport=backend, auth_token=RETIRED_TOKEN)
    with pytest.raises(RemoteStateError):
        RemoteReplayStore(transport=backend, auth_token=RETIRED_TOKEN)


def test_expired_replay_client_records_nothing():
    backend = InProcessTransport(auth_clients=EXPIRY_CLIENTS)
    with pytest.raises(RemoteStateError):
        RemoteReplayStore(transport=backend, auth_token=RETIRED_TOKEN)
    standing = RemoteReplayStore(
        transport=backend, auth_token=STANDING_TOKEN
    )
    assert standing.is_seen("cred-1", "p-1") is False


def test_standing_client_without_expiry_still_works():
    backend = InProcessTransport(auth_clients=EXPIRY_CLIENTS)
    store = RemoteReplayStore(transport=backend, auth_token=STANDING_TOKEN)
    assert store.check_and_record("cred-1", "p-1") is True
    assert store.check_and_record("cred-1", "p-1") is False
