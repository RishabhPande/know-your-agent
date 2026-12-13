"""Tests for credential patterns in state client scopes.

Per-credential scopes restricted a client to exact credential
ids, so a fleet whose credentials are minted one by one needed
its configuration rewritten for every new id. A credential_ids
entry ending in a single * is now a prefix pattern covering
every id under that prefix. These tests pin the shape: a
pattern client works normally on matching ids, a request naming
an id outside every pattern is a 403 that changes no state, the
list endpoints answer with a filtered view of only matching
entries, prune drops only a pattern-restricted client's own
entries, malformed patterns are configuration errors, and exact
entries keep their old meaning, mixed with patterns or alone.
Interior patterns such as ``cred-*-x`` were in the malformed
list until glob patterns landed; they live in
tests/test_state_glob_patterns.py now.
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

PATTERN_CLIENTS = {
    "fleet-machine": {
        "token": "fleet-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-*"],
    },
    "mixed-machine": {
        "token": "mixed-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-*", "cred-solo"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
FLEET = {"Authorization": "Bearer fleet-token"}
MIXED = {"Authorization": "Bearer mixed-token"}
ADMIN = {"Authorization": "Bearer admin-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation -----------------------------------------------------------------


def test_prefix_pattern_passes_validation():
    client = _client(state_clients=PATTERN_CLIENTS)
    assert client.get("/health").json() == {"status": "ok"}
    assert InProcessTransport(auth_clients=PATTERN_CLIENTS) is not None


@pytest.mark.parametrize("entry", [
    "*",
    "**",
    "cred**",
    "cred-*-*",
    "",
])
def test_malformed_patterns_are_rejected_at_configuration(entry):
    _private_key, public_key = generate_keypair()
    clients = {
        "a": {
            "token": "t",
            "scopes": ["read"],
            "credential_ids": [entry],
        }
    }
    with pytest.raises(ValueError):
        create_app(public_key, state_clients=clients)
    with pytest.raises(ValueError):
        InProcessTransport(auth_clients=clients)


def test_one_malformed_entry_poisons_the_whole_set():
    _private_key, public_key = generate_keypair()
    clients = {
        "a": {
            "token": "t",
            "scopes": ["read"],
            "credential_ids": ["cred-fleet-*", "*"],
        }
    }
    with pytest.raises(ValueError):
        create_app(public_key, state_clients=clients)


# -- service side: revocations ----------------------------------------------------


def test_pattern_client_revokes_and_reads_a_matching_credential():
    client = _client(state_clients=PATTERN_CLIENTS)
    made = client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-42"}, headers=FLEET,
    )
    assert made.status_code == 200
    assert made.json()["revoked"] is True
    lookup = client.get("/state/revocations/cred-fleet-42", headers=FLEET)
    assert lookup.json()["revoked"] is True


def test_pattern_client_cannot_revoke_or_read_outside_its_prefix():
    client = _client(state_clients=PATTERN_CLIENTS)
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-other-1"},
        headers=FLEET,
    ).status_code == 403
    assert client.get(
        "/state/revocations/cred-other-1", headers=FLEET
    ).status_code == 403
    # The prefix itself is not an id under the prefix.
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-fleet"},
        headers=FLEET,
    ).status_code == 403
    # Nothing changed: the admin client confirms both ids are untouched.
    assert client.get(
        "/state/revocations/cred-other-1", headers=ADMIN
    ).json()["revoked"] is False
    assert client.get(
        "/state/revocations/cred-fleet", headers=ADMIN
    ).json()["revoked"] is False


def test_pattern_revocation_list_is_filtered_to_matching_credentials():
    client = _client(state_clients=PATTERN_CLIENTS)
    client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-1"}, headers=FLEET,
    )
    client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-2"}, headers=ADMIN,
    )
    client.post(
        "/state/revocations",
        json={"credential_id": "cred-other-1"}, headers=ADMIN,
    )
    fleet_view = client.get("/state/revocations", headers=FLEET).json()
    assert [e["credential_id"] for e in fleet_view["entries"]] == [
        "cred-fleet-1", "cred-fleet-2",
    ]
    admin_view = client.get("/state/revocations", headers=ADMIN).json()
    assert len(admin_view["entries"]) == 3


def test_mixed_pattern_and_exact_entries_both_apply():
    client = _client(state_clients=PATTERN_CLIENTS)
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-9"}, headers=MIXED,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-solo"}, headers=MIXED,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-solo-2"}, headers=MIXED,
    ).status_code == 403


# -- service side: replay ---------------------------------------------------------


def test_pattern_client_records_and_looks_up_matching_presentations():
    client = _client(state_clients=PATTERN_CLIENTS)
    recorded = client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-fleet-1", "presentation_id": "p-1"},
        headers=FLEET,
    )
    assert recorded.json() == {"is_new": True}
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-fleet-1", "presentation_id": "p-1"},
        headers=FLEET,
    ).json() == {"seen": True}


def test_pattern_client_cannot_touch_presentations_outside_its_prefix():
    client = _client(state_clients=PATTERN_CLIENTS)
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-other-1", "presentation_id": "p-1"},
        headers=FLEET,
    ).status_code == 403
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-other-1", "presentation_id": "p-1"},
        headers=FLEET,
    ).status_code == 403
    assert client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-other-1", "presentation_id": "p-1"},
        headers=ADMIN,
    ).json() == {"seen": False}


def test_pattern_replay_list_is_filtered_to_matching_credentials():
    client = _client(state_clients=PATTERN_CLIENTS)
    client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-fleet-1", "presentation_id": "p-1"},
        headers=FLEET,
    )
    client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-other-1", "presentation_id": "p-2"},
        headers=ADMIN,
    )
    fleet_view = client.get("/state/replay", headers=FLEET).json()
    assert [e["credential_id"] for e in fleet_view["entries"]] == [
        "cred-fleet-1"
    ]


def test_pattern_client_prunes_only_matching_entries():
    client = _client(state_clients=PATTERN_CLIENTS)
    client.post(
        "/state/replay/check-and-record",
        json={
            "credential_id": "cred-fleet-1",
            "presentation_id": "p-1",
            "seen_at": "2026-11-01T00:00:00Z",
        },
        headers=FLEET,
    )
    client.post(
        "/state/replay/check-and-record",
        json={
            "credential_id": "cred-other-1",
            "presentation_id": "p-2",
            "seen_at": "2026-11-01T00:00:00Z",
        },
        headers=ADMIN,
    )
    pruned = client.post(
        "/state/replay/prune",
        json={"seen_before": "2026-12-01T00:00:00Z"},
        headers=FLEET,
    )
    assert pruned.json() == {"pruned": 1}
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert [e["credential_id"] for e in admin_view["entries"]] == [
        "cred-other-1"
    ]
    pruned = client.post(
        "/state/replay/prune",
        json={"seen_before": "2026-12-01T00:00:00Z"},
        headers=ADMIN,
    )
    assert pruned.json() == {"pruned": 1}

def test_pattern_restriction_combines_with_per_store_scopes():
    clients = {
        "fleet-revoker": {
            "token": "fleet-revoker-token",
            "scopes": ["revocations:read", "revocations:write"],
            "credential_ids": ["cred-fleet-*"],
        },
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer fleet-revoker-token"}
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-fleet-1"},
        headers=headers,
    ).status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-other-1"},
        headers=headers,
    ).status_code == 403
    assert client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-fleet-1", "presentation_id": "p-1"},
        headers=headers,
    ).status_code == 403


# -- in-process backend -----------------------------------------------------------


def test_pattern_remote_stores_work_on_matching_credentials():
    backend = InProcessTransport(auth_clients=PATTERN_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="fleet-token"
    )
    assert revocations.revoke("cred-fleet-42", reason="stolen") is True
    assert revocations.is_revoked("cred-fleet-42") is True
    replay = RemoteReplayStore(transport=backend, auth_token="fleet-token")
    assert replay.check_and_record("cred-fleet-42", "p-1") is True
    assert replay.is_seen("cred-fleet-42", "p-1") is True


def test_pattern_remote_store_calls_outside_the_prefix_fail_closed():
    backend = InProcessTransport(auth_clients=PATTERN_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="fleet-token"
    )
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-other-1")
    with pytest.raises(RemoteStateError):
        revocations.is_revoked("cred-other-1")
    replay = RemoteReplayStore(transport=backend, auth_token="fleet-token")
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-other-1", "p-1")
    with pytest.raises(RemoteStateError):
        replay.is_seen("cred-other-1", "p-1")
    admin = RemoteRevocationList(transport=backend, auth_token="admin-token")
    assert admin.is_revoked("cred-other-1") is False


def test_pattern_remote_store_views_are_filtered():
    backend = InProcessTransport(auth_clients=PATTERN_CLIENTS)
    admin_revocations = RemoteRevocationList(
        transport=backend, auth_token="admin-token"
    )
    admin_revocations.revoke("cred-other-1")
    admin_revocations.revoke("cred-fleet-7")
    fleet_revocations = RemoteRevocationList(
        transport=backend, auth_token="fleet-token"
    )
    fleet_revocations.revoke("cred-fleet-42")
    assert fleet_revocations.revoked_ids() == {
        "cred-fleet-42", "cred-fleet-7",
    }
    assert len(fleet_revocations) == 2
    assert admin_revocations.revoked_ids() == {
        "cred-other-1", "cred-fleet-7", "cred-fleet-42",
    }
    admin_replay = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin_replay.check_and_record("cred-other-1", "p-9")
    fleet_replay = RemoteReplayStore(transport=backend, auth_token="fleet-token")
    fleet_replay.check_and_record("cred-fleet-1", "p-1")
    assert [e["credential_id"] for e in fleet_replay.entries()] == [
        "cred-fleet-1"
    ]


def test_pattern_remote_replay_prune_is_scoped():
    backend = InProcessTransport(auth_clients=PATTERN_CLIENTS)
    admin = RemoteReplayStore(transport=backend, auth_token="admin-token")
    admin.check_and_record(
        "cred-other-1", "p-9", seen_at="2026-11-01T00:00:00Z"
    )
    replay = RemoteReplayStore(transport=backend, auth_token="fleet-token")
    replay.check_and_record(
        "cred-fleet-1", "p-1", seen_at="2026-11-01T00:00:00Z"
    )
    assert replay.prune(seen_before="2026-12-01T00:00:00Z") == 1
    assert replay.is_seen("cred-fleet-1", "p-1") is False
    assert admin.is_seen("cred-other-1", "p-9") is True

def test_new_id_under_a_held_prefix_needs_no_new_configuration():
    backend = InProcessTransport(auth_clients=PATTERN_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="fleet-token"
    )
    # This id appears in no configuration anywhere; the pattern
    # alone covers it, which is the point of the feature.
    assert revocations.revoke("cred-fleet-brand-new-2026") is True
    assert revocations.is_revoked("cred-fleet-brand-new-2026") is True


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


def test_pattern_remote_stores_against_http_service():
    client = _client(state_clients=PATTERN_CLIENTS)
    transport = _header_transport(client)
    revocations = RemoteRevocationList(
        transport=transport, auth_token="fleet-token"
    )
    assert revocations.revoke("cred-fleet-42") is True
    assert revocations.is_revoked("cred-fleet-42") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-other-1")
    replay = RemoteReplayStore(transport=transport, auth_token="fleet-token")
    assert replay.check_and_record("cred-fleet-42", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-other-1", "p-1")
