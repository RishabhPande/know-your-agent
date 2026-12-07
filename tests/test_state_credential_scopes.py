"""Tests for per-credential state scopes (kya/remote.py, service/app.py).

Per-store scopes narrowed a client to one store, but a client
with revocations:write could still revoke any credential id.
A client spec can now carry credential_ids, the only credentials
that client may act on. These tests pin the shape: a restricted
client works normally on its own credentials, a request naming
another credential is a 403 that changes no state, the list
endpoints answer with a filtered view of only its own entries,
prune drops only a restricted client's own entries, and a client
without credential_ids keeps the old unrestricted behaviour.
"""

import pytest
from fastapi.testclient import TestClient

from kya import (
    InProcessTransport,
    RemoteReplayStore,
    RemoteRevocationList,
    RemoteStateError,
    generate_keypair,
)
from service.app import create_app

CRED_CLIENTS = {
    "own-machine": {
        "token": "own-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-own", "cred-own-2"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
OWN = {"Authorization": "Bearer own-token"}
ADMIN = {"Authorization": "Bearer admin-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation -----------------------------------------------------------------


def test_credential_ids_pass_validation():
    client = _client(state_clients=CRED_CLIENTS)
    assert client.get("/health").json() == {"status": "ok"}
    assert InProcessTransport(auth_clients=CRED_CLIENTS) is not None


@pytest.mark.parametrize("credential_ids", [
    [],
    "cred-own",
    [""],
    [123],
    ["cred-own", ""],
])
def test_bad_credential_ids_are_rejected_at_configuration(credential_ids):
    _private_key, public_key = generate_keypair()
    clients = {
        "a": {
            "token": "t",
            "scopes": ["read"],
            "credential_ids": credential_ids,
        }
    }
    with pytest.raises(ValueError):
        create_app(public_key, state_clients=clients)
    with pytest.raises(ValueError):
        InProcessTransport(auth_clients=clients)


def test_client_without_credential_ids_stays_unrestricted():
    client = _client(state_clients=CRED_CLIENTS)
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-any"},
        headers=ADMIN,
    ).status_code == 200
    assert client.get(
        "/state/revocations/cred-any", headers=ADMIN
    ).json()["revoked"] is True


# -- service side: revocations ----------------------------------------------------


def test_restricted_client_revokes_and_reads_its_own_credential():
    client = _client(state_clients=CRED_CLIENTS)
    made = client.post(
        "/state/revocations", json={"credential_id": "cred-own"}, headers=OWN
    )
    assert made.status_code == 200
    assert made.json()["revoked"] is True
    lookup = client.get("/state/revocations/cred-own", headers=OWN)
    assert lookup.json()["revoked"] is True


def test_restricted_client_cannot_revoke_or_read_another_credential():
    client = _client(state_clients=CRED_CLIENTS)
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-other"},
        headers=OWN,
    ).status_code == 403
    assert client.get(
        "/state/revocations/cred-other", headers=OWN
    ).status_code == 403
    # Nothing changed: the admin client confirms the id is untouched.
    assert client.get(
        "/state/revocations/cred-other", headers=ADMIN
    ).json()["revoked"] is False


def test_restricted_revocation_list_is_filtered_to_own_credentials():
    client = _client(state_clients=CRED_CLIENTS)
    client.post(
        "/state/revocations", json={"credential_id": "cred-own"}, headers=OWN
    )
    client.post(
        "/state/revocations", json={"credential_id": "cred-other"},
        headers=ADMIN,
    )
    own_view = client.get("/state/revocations", headers=OWN).json()
    assert [e["credential_id"] for e in own_view["entries"]] == ["cred-own"]
    admin_view = client.get("/state/revocations", headers=ADMIN).json()
    assert len(admin_view["entries"]) == 2


# -- service side: replay ---------------------------------------------------------


def test_restricted_client_records_and_looks_up_its_own_presentations():
    client = _client(state_clients=CRED_CLIENTS)
    recorded = client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-own", "presentation_id": "p-1"},
        headers=OWN,
    )
    assert recorded.json() == {"is_new": True}
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-own", "presentation_id": "p-1"},
        headers=OWN,
    ).json() == {"seen": True}


def test_restricted_client_cannot_touch_another_credentials_presentations():
    client = _client(state_clients=CRED_CLIENTS)
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-other", "presentation_id": "p-1"},
        headers=OWN,
    ).status_code == 403
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-other", "presentation_id": "p-1"},
        headers=OWN,
    ).status_code == 403
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-other", "presentation_id": "p-1"},
        headers=ADMIN,
    ).json() == {"seen": False}


def test_restricted_replay_list_is_filtered_to_own_credentials():
    client = _client(state_clients=CRED_CLIENTS)
    client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-own", "presentation_id": "p-1"},
        headers=OWN,
    )
    client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-other", "presentation_id": "p-2"},
        headers=ADMIN,
    )
    own_view = client.get("/state/replay", headers=OWN).json()
    assert [e["credential_id"] for e in own_view["entries"]] == ["cred-own"]
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert len(admin_view["entries"]) == 2


def test_restricted_client_prunes_only_its_own_entries():
    client = _client(state_clients=CRED_CLIENTS)
    client.post(
        "/state/replay/check-and-record",
        json={
            "credential_id": "cred-own",
            "presentation_id": "p-1",
            "seen_at": "2026-11-01T00:00:00Z",
        },
        headers=OWN,
    )
    client.post(
        "/state/replay/check-and-record",
        json={
            "credential_id": "cred-other",
            "presentation_id": "p-2",
            "seen_at": "2026-11-01T00:00:00Z",
        },
        headers=ADMIN,
    )
    pruned = client.post(
        "/state/replay/prune",
        json={"seen_before": "2026-12-01T00:00:00Z"},
        headers=OWN,
    )
    assert pruned.json() == {"pruned": 1}
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert [e["credential_id"] for e in admin_view["entries"]] == ["cred-other"]
    pruned = client.post(
        "/state/replay/prune",
        json={"seen_before": "2026-12-01T00:00:00Z"},
        headers=ADMIN,
    )
    assert pruned.json() == {"pruned": 1}

def test_credential_restriction_combines_with_per_store_scopes():
    clients = {
        "own-revoker": {
            "token": "own-revoker-token",
            "scopes": ["revocations:read", "revocations:write"],
            "credential_ids": ["cred-own"],
        },
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer own-revoker-token"}
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-own"},
        headers=headers,
    ).status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-other"},
        headers=headers,
    ).status_code == 403
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-own", "presentation_id": "p-1"},
        headers=headers,
    ).status_code == 403


# -- in-process backend -----------------------------------------------------------


def test_restricted_remote_stores_work_on_their_own_credentials():
    backend = InProcessTransport(auth_clients=CRED_CLIENTS)
    revocations = RemoteRevocationList(transport=backend, auth_token="own-token")
    assert revocations.revoke("cred-own", reason="reported stolen") is True
    assert revocations.is_revoked("cred-own") is True
    replay = RemoteReplayStore(transport=backend, auth_token="own-token")
    assert replay.check_and_record("cred-own", "p-1") is True
    assert replay.is_seen("cred-own", "p-1") is True


def test_restricted_remote_store_calls_on_other_credentials_fail_closed():
    backend = InProcessTransport(auth_clients=CRED_CLIENTS)
    revocations = RemoteRevocationList(transport=backend, auth_token="own-token")
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-other")
    with pytest.raises(RemoteStateError):
        revocations.is_revoked("cred-other")
    replay = RemoteReplayStore(transport=backend, auth_token="own-token")
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-other", "p-1")
    with pytest.raises(RemoteStateError):
        replay.is_seen("cred-other", "p-1")
    admin = RemoteRevocationList(transport=backend, auth_token="admin-token")
    assert admin.is_revoked("cred-other") is False


def test_restricted_remote_store_views_are_filtered():
    backend = InProcessTransport(auth_clients=CRED_CLIENTS)
    admin_revocations = RemoteRevocationList(
        transport=backend, auth_token="admin-token"
    )
    admin_revocations.revoke("cred-other")
    own_revocations = RemoteRevocationList(
        transport=backend, auth_token="own-token"
    )
    own_revocations.revoke("cred-own")
    assert own_revocations.revoked_ids() == {"cred-own"}
    assert len(own_revocations) == 1
    assert admin_revocations.revoked_ids() == {"cred-other", "cred-own"}
    admin_replay = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin_replay.check_and_record("cred-other", "p-9")
    own_replay = RemoteReplayStore(transport=backend, auth_token="own-token")
    own_replay.check_and_record("cred-own", "p-1")
    assert [e["credential_id"] for e in own_replay.entries()] == ["cred-own"]


def test_restricted_remote_replay_prune_is_scoped():
    backend = InProcessTransport(auth_clients=CRED_CLIENTS)
    admin = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin.check_and_record(
        "cred-other", "p-9", seen_at="2026-11-01T00:00:00Z"
    )
    replay = RemoteReplayStore(transport=backend, auth_token="own-token")
    replay.check_and_record(
        "cred-own", "p-1", seen_at="2026-11-01T00:00:00Z"
    )
    assert replay.prune(seen_before="2026-12-01T00:00:00Z") == 1
    assert replay.is_seen("cred-own", "p-1") is False
    assert admin.is_seen("cred-other", "p-9") is True

# -- HTTP transport -----------------------------------------------------------------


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


def test_restricted_remote_stores_against_http_service():
    client = _client(state_clients=CRED_CLIENTS)
    transport = _header_transport(client)
    revocations = RemoteRevocationList(transport=transport, auth_token="own-token")
    assert revocations.revoke("cred-own") is True
    assert revocations.is_revoked("cred-own") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-other")
    replay = RemoteReplayStore(transport=transport, auth_token="own-token")
    assert replay.check_and_record("cred-own", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-other", "p-1")
