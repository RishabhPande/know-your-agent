"""Tests for per-store state scopes (kya/remote.py, service/app.py).

Per-client tokens shipped with two coarse scopes: read and write
over the whole state contract. A machine that only checked
revocations still held a token that could burn presentation ids,
and a machine that only recorded presentations held one that
could revoke credentials. Clients can now hold per-store scopes
instead: revocations:read, revocations:write, replay:read, and
replay:write each satisfy only their own store. These tests pin
the shape: a store-scoped client gets a 403 on the other store
and changes no state there, the broad read and write scopes keep
their both-stores meaning for older configurations, and a
per-store write still does not imply a read.
"""

import pytest
from fastapi.testclient import TestClient

from kya import (
    STATE_SCOPES,
    InProcessTransport,
    RemoteReplayStore,
    RemoteRevocationList,
    RemoteStateError,
    generate_keypair,
)
from service.app import create_app

STORE_CLIENTS = {
    "revocation-machine": {
        "token": "revocation-token",
        "scopes": ["revocations:read", "revocations:write"],
    },
    "replay-machine": {
        "token": "replay-token",
        "scopes": ["replay:read", "replay:write"],
    },
    "broad-machine": {
        "token": "broad-token",
        "scopes": ["read", "write"],
    },
}
REV = {"Authorization": "Bearer revocation-token"}
REPLAY = {"Authorization": "Bearer replay-token"}
BROAD = {"Authorization": "Bearer broad-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- scope set and validation ---------------------------------------------------


def test_state_scopes_are_broad_plus_per_store():
    assert STATE_SCOPES == frozenset({
        "read",
        "write",
        "revocations:read",
        "revocations:write",
        "replay:read",
        "replay:write",
    })


def test_per_store_scopes_pass_validation():
    client = _client(state_clients=STORE_CLIENTS)
    assert client.get("/health").json() == {"status": "ok"}
    backend = InProcessTransport(auth_clients=STORE_CLIENTS)
    assert backend is not None


@pytest.mark.parametrize("scope", [
    "revocations:admin",
    "replay:delete",
    "revocations",
    "replay",
    "revocations:read:extra",
    "READ",
])
def test_unknown_store_scopes_are_rejected_at_configuration(scope):
    _private_key, public_key = generate_keypair()
    with pytest.raises(ValueError):
        create_app(
            public_key,
            state_clients={"a": {"token": "t", "scopes": [scope]}},
        )
    with pytest.raises(ValueError):
        InProcessTransport(
            auth_clients={"a": {"token": "t", "scopes": [scope]}}
        )


# -- service side ---------------------------------------------------------------


def test_revocation_client_uses_revocation_store_only():
    client = _client(state_clients=STORE_CLIENTS)
    made = client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=REV
    )
    assert made.status_code == 200
    assert client.get("/state/revocations", headers=REV).status_code == 200
    lookup = client.get("/state/revocations/cred-1", headers=REV)
    assert lookup.json()["revoked"] is True
    assert client.get("/state/replay", headers=REV).status_code == 403
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=REV,
    ).status_code == 403
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=REV,
    ).status_code == 403
    assert client.post(
        "/state/replay/prune",
        json={"seen_before": "2026-11-29T00:00:00Z"},
        headers=REV,
    ).status_code == 403


def test_replay_client_uses_replay_store_only():
    client = _client(state_clients=STORE_CLIENTS)
    recorded = client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=REPLAY,
    )
    assert recorded.json() == {"is_new": True}
    assert client.get("/state/replay", headers=REPLAY).status_code == 200
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=REPLAY,
    ).json() == {"seen": True}
    assert client.get("/state/revocations", headers=REPLAY).status_code == 403
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=REPLAY
    ).status_code == 403


def test_forbidden_cross_store_write_changes_no_state():
    client = _client(state_clients=STORE_CLIENTS)
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-7"}, headers=REPLAY
    ).status_code == 403
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-7", "presentation_id": "p-7"},
        headers=REV,
    ).status_code == 403
    # The broad client can read both stores and confirms nothing moved.
    assert client.get(
        "/state/revocations/cred-7", headers=BROAD
    ).json()["revoked"] is False
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-7", "presentation_id": "p-7"},
        headers=BROAD,
    ).json() == {"seen": False}


def test_broad_scopes_still_cover_both_stores():
    client = _client(state_clients=STORE_CLIENTS)
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=BROAD
    ).status_code == 200
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=BROAD,
    ).json() == {"is_new": True}
    assert client.get("/state/revocations", headers=BROAD).status_code == 200
    assert client.get("/state/replay", headers=BROAD).status_code == 200


def test_per_store_write_does_not_imply_read():
    clients = {
        "revoke-only": {"token": "revoke-only", "scopes": ["revocations:write"]},
        "record-only": {"token": "record-only", "scopes": ["replay:write"]},
    }
    client = _client(state_clients=clients)
    revoke_only = {"Authorization": "Bearer revoke-only"}
    record_only = {"Authorization": "Bearer record-only"}
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-1"},
        headers=revoke_only,
    ).status_code == 200
    assert client.get(
        "/state/revocations", headers=revoke_only
    ).status_code == 403
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=record_only,
    ).json() == {"is_new": True}
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=record_only,
    ).status_code == 403


def test_mixed_per_store_scopes_combine_across_stores():
    clients = {
        "checker": {
            "token": "checker-token",
            "scopes": ["revocations:read", "replay:write"],
        },
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer checker-token"}
    assert client.get("/state/revocations", headers=headers).status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=headers
    ).status_code == 403
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=headers,
    ).json() == {"is_new": True}
    assert client.get("/state/replay", headers=headers).status_code == 403


# -- in-process backend ---------------------------------------------------------


def test_store_scoped_remote_stores_work_on_their_own_store():
    backend = InProcessTransport(auth_clients=STORE_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="revocation-token"
    )
    assert revocations.revoke("cred-1", reason="reported stolen") is True
    assert revocations.is_revoked("cred-1") is True
    replay = RemoteReplayStore(transport=backend, auth_token="replay-token")
    assert replay.check_and_record("cred-1", "p-1") is True
    assert replay.is_seen("cred-1", "p-1") is True


def test_store_scoped_token_cannot_build_the_other_store():
    backend = InProcessTransport(auth_clients=STORE_CLIENTS)
    with pytest.raises(RemoteStateError):
        RemoteReplayStore(transport=backend, auth_token="revocation-token")
    with pytest.raises(RemoteStateError):
        RemoteRevocationList(transport=backend, auth_token="replay-token")


def test_cross_store_attempt_via_transport_is_403_and_changes_nothing():
    backend = InProcessTransport(auth_clients=STORE_CLIENTS)
    status, _parsed = backend(
        "POST", "/state/revocations", {"credential_id": "cred-9"},
        {"Authorization": "Bearer replay-token"},
    )
    assert status == 403
    status, _parsed = backend(
        "POST", "/state/replay/check-and-record",
        {"credential_id": "cred-9", "presentation_id": "p-9"},
        {"Authorization": "Bearer revocation-token"},
    )
    assert status == 403
    revocations = RemoteRevocationList(
        transport=backend, auth_token="revocation-token"
    )
    assert revocations.is_revoked("cred-9") is False
    replay = RemoteReplayStore(transport=backend, auth_token="replay-token")
    assert replay.is_seen("cred-9", "p-9") is False


# -- HTTP transport -------------------------------------------------------------


def _header_transport(client):
    def transport(method, path, payload, headers=None):
        response = client.request(
            method, path, json=payload, headers=headers or {}
        )
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, None

    return transport


def test_store_scoped_remote_stores_against_http_service():
    client = _client(state_clients=STORE_CLIENTS)
    transport = _header_transport(client)
    revocations = RemoteRevocationList(
        transport=transport, auth_token="revocation-token"
    )
    assert revocations.revoke("cred-1") is True
    assert revocations.is_revoked("cred-1") is True
    with pytest.raises(RemoteStateError):
        RemoteReplayStore(transport=transport, auth_token="revocation-token")
    replay = RemoteReplayStore(transport=transport, auth_token="replay-token")
    assert replay.check_and_record("cred-1", "p-1") is True
    with pytest.raises(RemoteStateError):
        RemoteRevocationList(transport=transport, auth_token="replay-token")
