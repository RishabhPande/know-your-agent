"""Tests for state client token rotation.

Replacing a per-client state token used to be all-or-nothing:
the backend configuration and the machine's configuration had
to change at the same moment, or the machine was locked out. A
client spec may now carry previous_token together with
previous_token_expires_at, the end of a bounded grace window.
During the window both tokens authenticate as the same client,
with the same scopes and credential restriction; after it the
previous token is answered 401, like an unknown token, and
changes no state. These tests pin the shape on the service and
on the InProcessTransport backend: both tokens work in grace,
the old token fails closed after grace, the pair is validated
together at configuration time, tokens stay unique across the
whole map, and the previous token inherits the client's scopes,
credential restriction, and its own expires_at.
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
from kya.remote import _client_previous_expired, _validate_state_clients
from service.app import create_app

ROTATION_CLIENTS = {
    "rotating-machine": {
        "token": "new-token",
        "scopes": ["read", "write"],
        "previous_token": "old-token",
        "previous_token_expires_at": "2100-01-01T00:00:00Z",
    },
    "rotated-machine": {
        "token": "fresh-token",
        "scopes": ["read", "write"],
        "previous_token": "stale-token",
        "previous_token_expires_at": "2020-01-01T00:00:00Z",
    },
    "standing-machine": {
        "token": "standing-token",
        "scopes": ["read", "write"],
    },
}
NEW = {"Authorization": "Bearer new-token"}
OLD = {"Authorization": "Bearer old-token"}
FRESH = {"Authorization": "Bearer fresh-token"}
STALE = {"Authorization": "Bearer stale-token"}
STANDING = {"Authorization": "Bearer standing-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation ---------------------------------------------------


def test_rotation_clients_pass_validation():
    client = _client(state_clients=ROTATION_CLIENTS)
    assert client.get("/health").json() == {"status": "ok"}
    assert InProcessTransport(auth_clients=ROTATION_CLIENTS) is not None


def test_grace_deadline_is_normalized_to_a_utc_z_string():
    normalized = _validate_state_clients({
        "a": {
            "token": "t",
            "scopes": ["read"],
            "previous_token": "p",
            "previous_token_expires_at": "2100-01-01T02:00:00+02:00",
        },
        "b": {"token": "u", "scopes": ["read"]},
    })
    assert normalized["a"]["previous_token"] == "p"
    assert normalized["a"]["previous_token_expires_at"] == (
        "2100-01-01T00:00:00Z"
    )
    assert normalized["b"]["previous_token"] is None
    assert normalized["b"]["previous_token_expires_at"] is None


@pytest.mark.parametrize("spec_extra", [
    {"previous_token": "p"},
    {"previous_token_expires_at": "2100-01-01T00:00:00Z"},
    {"previous_token": "", "previous_token_expires_at": "2100-01-01T00:00:00Z"},
    {"previous_token": 123, "previous_token_expires_at": "2100-01-01T00:00:00Z"},
    {"previous_token": "t", "previous_token_expires_at": "2100-01-01T00:00:00Z"},
    {"previous_token": "p", "previous_token_expires_at": "not-a-time"},
    {"previous_token": "p", "previous_token_expires_at": 123},
])
def test_bad_rotation_specs_are_rejected_at_configuration(spec_extra):
    _private_key, public_key = generate_keypair()
    spec = {"token": "t", "scopes": ["read"]}
    spec.update(spec_extra)
    clients = {"a": spec}
    with pytest.raises(ValueError):
        create_app(public_key, state_clients=clients)
    with pytest.raises(ValueError):
        InProcessTransport(auth_clients=clients)


@pytest.mark.parametrize("clients", [
    # A previous token may not repeat another client's current token.
    {
        "a": {"token": "t-a", "scopes": ["read"], "previous_token": "t-b",
              "previous_token_expires_at": "2100-01-01T00:00:00Z"},
        "b": {"token": "t-b", "scopes": ["read"]},
    },
    # A current token may not repeat another client's previous token.
    {
        "a": {"token": "t-a", "scopes": ["read"], "previous_token": "t-old",
              "previous_token_expires_at": "2100-01-01T00:00:00Z"},
        "b": {"token": "t-old", "scopes": ["read"]},
    },
    # Two clients may not share one previous token.
    {
        "a": {"token": "t-a", "scopes": ["read"], "previous_token": "t-old",
              "previous_token_expires_at": "2100-01-01T00:00:00Z"},
        "b": {"token": "t-b", "scopes": ["read"], "previous_token": "t-old",
              "previous_token_expires_at": "2100-01-01T00:00:00Z"},
    },
])
def test_tokens_stay_unique_across_the_whole_map(clients):
    with pytest.raises(ValueError):
        _validate_state_clients(clients)


# -- the boundary rule --------------------------------------------


def test_grace_ends_only_once_the_deadline_has_passed():
    spec = {"previous_token_expires_at": "2100-01-01T00:00:00Z"}
    moment = datetime(2100, 1, 1, tzinfo=timezone.utc)
    assert _client_previous_expired(spec, now=moment - timedelta(seconds=1)) is False
    assert _client_previous_expired(spec, now=moment) is False
    assert _client_previous_expired(spec, now=moment + timedelta(seconds=1)) is True


def test_client_without_a_previous_token_has_no_grace_to_expire():
    far_future = datetime(9999, 1, 1, tzinfo=timezone.utc)
    assert _client_previous_expired({}, now=far_future) is False
    assert _client_previous_expired(
        {"previous_token_expires_at": None}, now=far_future
    ) is False


# -- service side ---------------------------------------------------


def test_both_tokens_revoke_and_read_back_in_grace():
    client = _client(state_clients=ROTATION_CLIENTS)
    made = client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=NEW,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-1", headers=OLD
    ).json()["revoked"] is True
    made = client.post(
        "/state/revocations", json={"credential_id": "cred-2"}, headers=OLD,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-2", headers=NEW
    ).json()["revoked"] is True


def test_previous_token_after_grace_gets_401_and_the_current_token_works():
    client = _client(state_clients=ROTATION_CLIENTS)
    assert client.get("/state/revocations", headers=STALE).status_code == 401
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=STALE,
    ).status_code == 401
    assert client.get("/state/replay", headers=STALE).status_code == 401
    made = client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=FRESH,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-1", headers=FRESH
    ).json()["revoked"] is True


def test_previous_token_after_grace_changes_no_state():
    client = _client(state_clients=ROTATION_CLIENTS)
    client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=STALE,
    )
    lookup = client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=STANDING,
    )
    assert lookup.json()["seen"] is False


def test_previous_token_keeps_the_clients_scopes():
    clients = {
        "reader-machine": {
            "token": "reader-new",
            "scopes": ["read"],
            "previous_token": "reader-old",
            "previous_token_expires_at": "2100-01-01T00:00:00Z",
        },
    }
    client = _client(state_clients=clients)
    old = {"Authorization": "Bearer reader-old"}
    assert client.get("/state/revocations", headers=old).status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=old,
    ).status_code == 403


def test_previous_token_keeps_the_clients_credential_restriction():
    clients = {
        "fleet-machine": {
            "token": "fleet-new",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-fleet-*"],
            "previous_token": "fleet-old",
            "previous_token_expires_at": "2100-01-01T00:00:00Z",
        },
        "admin-machine": {"token": "admin-token", "scopes": ["read", "write"]},
    }
    client = _client(state_clients=clients)
    old = {"Authorization": "Bearer fleet-old"}
    admin = {"Authorization": "Bearer admin-token"}
    client.post(
        "/state/revocations", json={"credential_id": "cred-other-1"},
        headers=admin,
    )
    made = client.post(
        "/state/revocations", json={"credential_id": "cred-fleet-1"},
        headers=old,
    )
    assert made.status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-other-2"},
        headers=old,
    ).status_code == 403
    listing = client.get("/state/revocations", headers=old)
    assert [e["credential_id"] for e in listing.json()["entries"]] == [
        "cred-fleet-1"
    ]


def test_client_expiry_ends_both_tokens():
    clients = {
        "short-lived": {
            "token": "short-new",
            "scopes": ["read", "write"],
            "expires_at": "2020-01-01T00:00:00Z",
            "previous_token": "short-old",
            "previous_token_expires_at": "2100-01-01T00:00:00Z",
        },
    }
    client = _client(state_clients=clients)
    for headers in (
        {"Authorization": "Bearer short-new"},
        {"Authorization": "Bearer short-old"},
    ):
        assert client.get(
            "/state/revocations", headers=headers
        ).status_code == 401


# -- backend side, through the remote stores -------------------------


def test_previous_token_store_works_over_the_backend_in_grace():
    backend = InProcessTransport(auth_clients=ROTATION_CLIENTS)
    new_store = RemoteRevocationList(transport=backend, auth_token="new-token")
    old_store = RemoteRevocationList(transport=backend, auth_token="old-token")
    assert new_store.revoke("cred-1", reason="reported stolen") is True
    assert old_store.is_revoked("cred-1") is True
    assert old_store.revoke("cred-2", reason="also stolen") is True
    assert new_store.is_revoked("cred-2") is True


def test_previous_token_replay_store_works_over_the_backend_in_grace():
    backend = InProcessTransport(auth_clients=ROTATION_CLIENTS)
    old_store = RemoteReplayStore(transport=backend, auth_token="old-token")
    new_store = RemoteReplayStore(transport=backend, auth_token="new-token")
    assert old_store.check_and_record("cred-1", "p-1") is True
    assert new_store.check_and_record("cred-1", "p-1") is False


def test_previous_token_after_grace_fails_closed_at_construction():
    backend = InProcessTransport(auth_clients=ROTATION_CLIENTS)
    with pytest.raises(RemoteStateError):
        RemoteRevocationList(transport=backend, auth_token="stale-token")
    with pytest.raises(RemoteStateError):
        RemoteReplayStore(transport=backend, auth_token="stale-token")
    fresh = RemoteRevocationList(transport=backend, auth_token="fresh-token")
    assert fresh.is_revoked("cred-1") is False
