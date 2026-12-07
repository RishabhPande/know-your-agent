"""Tests for scoped prune for credential-restricted state clients.

Prune used to be refused to every credential-restricted client:
dropping old replay entries was a global operation, so one
client's prune could forget another client's spent presentations
and reopen their replay hole. Prune now has a per-credential
form. ReplayStore.prune takes an optional set of exact credential
ids and drops nothing outside it, and the state backends resolve
a restricted client's exact ids and prefix patterns against the
entries they hold and prune with that concrete set. These tests
pin the shape: a restricted client prunes only its own entries
and gets back a count of only its own drops, other clients'
entries survive any cutoff it chooses, an unrestricted client
and the shared-token and open modes prune globally as before,
and prune still needs the replay write scope.
"""

import pytest
from fastapi.testclient import TestClient

from kya import (
    FileReplayStore,
    InProcessTransport,
    RemoteReplayStore,
    RemoteStateError,
    ReplayStore,
    generate_keypair,
)
from service.app import create_app

PRUNE_CLIENTS = {
    "own-machine": {
        "token": "own-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-own", "cred-own-2"],
    },
    "fleet-machine": {
        "token": "fleet-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-*"],
    },
    "reader-machine": {
        "token": "reader-token",
        "scopes": ["replay:read"],
        "credential_ids": ["cred-own"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
OWN = {"Authorization": "Bearer own-token"}
FLEET = {"Authorization": "Bearer fleet-token"}
READER = {"Authorization": "Bearer reader-token"}
ADMIN = {"Authorization": "Bearer admin-token"}

OLD = "2026-11-01T00:00:00Z"
CUTOFF = "2026-12-01T00:00:00Z"


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


def _record(client, headers, credential_id, presentation_id, seen_at=OLD):
    response = client.post(
        "/state/replay/check-and-record",
        json={
            "credential_id": credential_id,
            "presentation_id": presentation_id,
            "seen_at": seen_at,
        },
        headers=headers,
    )
    assert response.status_code == 200


def _replay_entries(client, headers):
    return client.get("/state/replay", headers=headers).json()["entries"]


# -- the store's per-credential filter --------------------------------------


def test_store_prune_with_credential_ids_drops_only_those_ids():
    store = ReplayStore()
    store.check_and_record("cred-a", "p-1", seen_at=OLD)
    store.check_and_record("cred-b", "p-2", seen_at=OLD)
    assert store.prune(seen_before=CUTOFF, credential_ids={"cred-a"}) == 1
    assert store.is_seen("cred-a", "p-1") is False
    assert store.is_seen("cred-b", "p-2") is True


def test_store_prune_with_credential_ids_still_respects_the_cutoff():
    store = ReplayStore()
    store.check_and_record("cred-a", "p-1", seen_at=OLD)
    store.check_and_record("cred-a", "p-2", seen_at="2026-12-15T00:00:00Z")
    assert store.prune(seen_before=CUTOFF, credential_ids={"cred-a"}) == 1
    assert store.is_seen("cred-a", "p-1") is False
    assert store.is_seen("cred-a", "p-2") is True


def test_store_prune_with_empty_credential_ids_drops_nothing():
    store = ReplayStore()
    store.check_and_record("cred-a", "p-1", seen_at=OLD)
    assert store.prune(seen_before=CUTOFF, credential_ids=set()) == 0
    assert len(store) == 1


def test_store_prune_without_credential_ids_stays_global():
    store = ReplayStore()
    store.check_and_record("cred-a", "p-1", seen_at=OLD)
    store.check_and_record("cred-b", "p-2", seen_at=OLD)
    assert store.prune(seen_before=CUTOFF) == 2
    assert len(store) == 0


@pytest.mark.parametrize("credential_ids", ["cred-a", [""], [123], 42])
def test_store_prune_rejects_bad_credential_ids(credential_ids):
    store = ReplayStore()
    store.check_and_record("cred-a", "p-1", seen_at=OLD)
    with pytest.raises(ValueError):
        store.prune(seen_before=CUTOFF, credential_ids=credential_ids)
    assert len(store) == 1


def test_file_store_prune_with_credential_ids_persists(tmp_path):
    path = str(tmp_path / "replay.json")
    store = FileReplayStore(path)
    store.check_and_record("cred-a", "p-1", seen_at=OLD)
    store.check_and_record("cred-b", "p-2", seen_at=OLD)
    assert store.prune(seen_before=CUTOFF, credential_ids={"cred-a"}) == 1
    other = FileReplayStore(path)
    assert [e["credential_id"] for e in other.entries()] == ["cred-b"]


# -- the in-process backend ---------------------------------------------------


def test_restricted_remote_prune_drops_only_own_entries():
    backend = InProcessTransport(auth_clients=PRUNE_CLIENTS)
    admin = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin.check_and_record("cred-other", "p-9", seen_at=OLD)
    replay = RemoteReplayStore(transport=backend, auth_token="own-token")
    replay.check_and_record("cred-own", "p-1", seen_at=OLD)
    replay.check_and_record("cred-own-2", "p-2", seen_at=OLD)
    assert replay.prune(seen_before=CUTOFF) == 2
    assert replay.is_seen("cred-own", "p-1") is False
    assert admin.is_seen("cred-other", "p-9") is True


def test_pattern_remote_prune_covers_ids_minted_after_configuration():
    backend = InProcessTransport(auth_clients=PRUNE_CLIENTS)
    admin = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin.check_and_record("cred-fleet-99", "p-1", seen_at=OLD)
    admin.check_and_record("cred-other", "p-2", seen_at=OLD)
    fleet = RemoteReplayStore(transport=backend, auth_token="fleet-token")
    assert fleet.prune(seen_before=CUTOFF) == 1
    assert admin.is_seen("cred-fleet-99", "p-1") is False
    assert admin.is_seen("cred-other", "p-2") is True


def test_restricted_remote_prune_with_no_matching_entries_drops_nothing():
    backend = InProcessTransport(auth_clients=PRUNE_CLIENTS)
    admin = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin.check_and_record("cred-other", "p-9", seen_at=OLD)
    replay = RemoteReplayStore(transport=backend, auth_token="own-token")
    assert replay.prune(seen_before=CUTOFF) == 0
    assert admin.is_seen("cred-other", "p-9") is True


def test_unrestricted_remote_prune_stays_global():
    backend = InProcessTransport(auth_clients=PRUNE_CLIENTS)
    admin = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin.check_and_record("cred-own", "p-1", seen_at=OLD)
    admin.check_and_record("cred-other", "p-2", seen_at=OLD)
    assert admin.prune(seen_before=CUTOFF) == 2
    assert len(admin) == 0


def test_read_only_restricted_client_still_may_not_prune():
    backend = InProcessTransport(auth_clients=PRUNE_CLIENTS)
    admin = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin.check_and_record("cred-own", "p-1", seen_at=OLD)
    reader = RemoteReplayStore(transport=backend, auth_token="reader-token")
    with pytest.raises(RemoteStateError):
        reader.prune(seen_before=CUTOFF)
    assert admin.is_seen("cred-own", "p-1") is True


def test_previous_token_of_restricted_client_prunes_scoped():
    clients = {
        "rotating-fleet": {
            "token": "fleet-new-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-fleet-*"],
            "previous_token": "fleet-old-token",
            "previous_token_expires_at": "2100-01-01T00:00:00Z",
        },
        "admin-machine": {
            "token": "admin-token",
            "scopes": ["read", "write"],
        },
    }
    backend = InProcessTransport(auth_clients=clients)
    admin = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin.check_and_record("cred-fleet-1", "p-1", seen_at=OLD)
    admin.check_and_record("cred-other", "p-2", seen_at=OLD)
    previous = RemoteReplayStore(
        transport=backend, auth_token="fleet-old-token"
    )
    assert previous.prune(seen_before=CUTOFF) == 1
    assert admin.is_seen("cred-fleet-1", "p-1") is False
    assert admin.is_seen("cred-other", "p-2") is True


def test_shared_token_backend_prunes_globally():
    backend = InProcessTransport(auth_token="shared-token")
    replay = RemoteReplayStore(transport=backend, auth_token="shared-token")
    replay.check_and_record("cred-a", "p-1", seen_at=OLD)
    replay.check_and_record("cred-b", "p-2", seen_at=OLD)
    assert replay.prune(seen_before=CUTOFF) == 2


def test_open_backend_prunes_globally():
    backend = InProcessTransport()
    replay = RemoteReplayStore(transport=backend)
    replay.check_and_record("cred-a", "p-1", seen_at=OLD)
    assert replay.prune(seen_before=CUTOFF) == 1


# -- the demo service ---------------------------------------------------------


def test_service_restricted_prune_drops_only_own_entries():
    client = _client(state_clients=PRUNE_CLIENTS)
    _record(client, OWN, "cred-own", "p-1")
    _record(client, ADMIN, "cred-other", "p-2")
    pruned = client.post(
        "/state/replay/prune", json={"seen_before": CUTOFF}, headers=OWN
    )
    assert pruned.json() == {"pruned": 1}
    entries = _replay_entries(client, ADMIN)
    assert [e["credential_id"] for e in entries] == ["cred-other"]


def test_service_pattern_prune_drops_only_matching_entries():
    client = _client(state_clients=PRUNE_CLIENTS)
    _record(client, ADMIN, "cred-fleet-7", "p-1")
    _record(client, ADMIN, "cred-other", "p-2")
    pruned = client.post(
        "/state/replay/prune", json={"seen_before": CUTOFF}, headers=FLEET
    )
    assert pruned.json() == {"pruned": 1}
    entries = _replay_entries(client, ADMIN)
    assert [e["credential_id"] for e in entries] == ["cred-other"]


def test_service_restricted_prune_keeps_entries_newer_than_the_cutoff():
    client = _client(state_clients=PRUNE_CLIENTS)
    _record(client, OWN, "cred-own", "p-1")
    _record(client, OWN, "cred-own", "p-2", seen_at="2026-12-15T00:00:00Z")
    pruned = client.post(
        "/state/replay/prune", json={"seen_before": CUTOFF}, headers=OWN
    )
    assert pruned.json() == {"pruned": 1}
    entries = _replay_entries(client, OWN)
    assert [e["presentation_id"] for e in entries] == ["p-2"]


def test_service_read_only_client_prune_is_forbidden():
    client = _client(state_clients=PRUNE_CLIENTS)
    _record(client, ADMIN, "cred-own", "p-1")
    response = client.post(
        "/state/replay/prune", json={"seen_before": CUTOFF}, headers=READER
    )
    assert response.status_code == 403
    assert len(_replay_entries(client, ADMIN)) == 1


def test_service_unrestricted_prune_stays_global():
    client = _client(state_clients=PRUNE_CLIENTS)
    _record(client, OWN, "cred-own", "p-1")
    _record(client, ADMIN, "cred-other", "p-2")
    pruned = client.post(
        "/state/replay/prune", json={"seen_before": CUTOFF}, headers=ADMIN
    )
    assert pruned.json() == {"pruned": 2}
    assert _replay_entries(client, ADMIN) == []
