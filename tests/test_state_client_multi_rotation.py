"""Tests for state clients with multiple previous tokens.

Token rotation originally kept only one previous token: a
second rotation stopped the first previous token at once, not
at its own grace deadline, so a slow machine that had not yet
moved off the oldest token lost access mid-rollout. A client
spec may now also carry previous_tokens, a list of token and
expires_at entries, one per earlier rotation. Each entry keeps
its own grace deadline, the singular pair and the list merge
into one set, and every token in the set inherits the client's
scopes, credential restriction, and expires_at. These tests pin
the shape on the service and on the InProcessTransport backend:
each previous token works until its own deadline and fails
closed after it, the merged set is validated at configuration
time, and tokens stay unique across the whole map in every
form.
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
from kya.remote import (
    _previous_entry_expired,
    _validate_state_clients,
)
from service.app import create_app

MULTI_CLIENTS = {
    "thrice-rotated-machine": {
        "token": "token-v4",
        "scopes": ["read", "write"],
        "previous_tokens": [
            {"token": "token-v3", "expires_at": "2100-01-01T00:00:00Z"},
            {"token": "token-v2", "expires_at": "2100-06-01T00:00:00Z"},
            {"token": "token-v1", "expires_at": "2020-01-01T00:00:00Z"},
        ],
    },
    "standing-machine": {
        "token": "standing-token",
        "scopes": ["read", "write"],
    },
}
V4 = {"Authorization": "Bearer token-v4"}
V3 = {"Authorization": "Bearer token-v3"}
V2 = {"Authorization": "Bearer token-v2"}
V1 = {"Authorization": "Bearer token-v1"}
STANDING = {"Authorization": "Bearer standing-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation ---------------------------------------------------


def test_multi_rotation_clients_pass_validation():
    client = _client(state_clients=MULTI_CLIENTS)
    assert client.get("/health").json() == {"status": "ok"}
    assert InProcessTransport(auth_clients=MULTI_CLIENTS) is not None


def test_previous_tokens_are_normalized_with_their_own_deadlines():
    normalized = _validate_state_clients({
        "a": {
            "token": "t",
            "scopes": ["read"],
            "previous_tokens": [
                {"token": "p2", "expires_at": "2100-01-01T02:00:00+02:00"},
                {"token": "p1", "expires_at": "2099-01-01T00:00:00Z"},
            ],
        },
        "b": {"token": "u", "scopes": ["read"]},
    })
    assert normalized["a"]["previous_tokens"] == [
        {"token": "p2", "expires_at": "2100-01-01T00:00:00Z"},
        {"token": "p1", "expires_at": "2099-01-01T00:00:00Z"},
    ]
    assert normalized["a"]["previous_token"] == "p2"
    assert normalized["a"]["previous_token_expires_at"] == (
        "2100-01-01T00:00:00Z"
    )
    assert normalized["b"]["previous_tokens"] == []
    assert normalized["b"]["previous_token"] is None


def test_singular_pair_and_list_merge_into_one_set():
    normalized = _validate_state_clients({
        "a": {
            "token": "t",
            "scopes": ["read"],
            "previous_token": "p-new",
            "previous_token_expires_at": "2100-01-01T00:00:00Z",
            "previous_tokens": [
                {"token": "p-old", "expires_at": "2099-01-01T00:00:00Z"},
            ],
        },
    })
    assert normalized["a"]["previous_tokens"] == [
        {"token": "p-new", "expires_at": "2100-01-01T00:00:00Z"},
        {"token": "p-old", "expires_at": "2099-01-01T00:00:00Z"},
    ]


@pytest.mark.parametrize("previous_tokens", [
    "token-v0",
    [],
    ["token-v0"],
    [{"token": "p"}],
    [{"expires_at": "2100-01-01T00:00:00Z"}],
    [{"token": "p", "expires_at": "2100-01-01T00:00:00Z", "extra": 1}],
    [{"token": "", "expires_at": "2100-01-01T00:00:00Z"}],
    [{"token": 123, "expires_at": "2100-01-01T00:00:00Z"}],
    [{"token": "t", "expires_at": "2100-01-01T00:00:00Z"}],
    [{"token": "p", "expires_at": "not-a-time"}],
    [{"token": "p", "expires_at": 123}],
    [
        {"token": "p", "expires_at": "2100-01-01T00:00:00Z"},
        {"token": "p", "expires_at": "2099-01-01T00:00:00Z"},
    ],
])
def test_bad_previous_tokens_specs_are_rejected(previous_tokens):
    _private_key, public_key = generate_keypair()
    clients = {"a": {
        "token": "t", "scopes": ["read"],
        "previous_tokens": previous_tokens,
    }}
    with pytest.raises(ValueError):
        create_app(public_key, state_clients=clients)
    with pytest.raises(ValueError):
        InProcessTransport(auth_clients=clients)


@pytest.mark.parametrize("clients", [
    # A list token may not repeat another client's current token.
    {
        "a": {"token": "t-a", "scopes": ["read"], "previous_tokens": [
            {"token": "t-b", "expires_at": "2100-01-01T00:00:00Z"}]},
        "b": {"token": "t-b", "scopes": ["read"]},
    },
    # A list token may not repeat another client's singular token.
    {
        "a": {"token": "t-a", "scopes": ["read"], "previous_tokens": [
            {"token": "t-old", "expires_at": "2100-01-01T00:00:00Z"}]},
        "b": {"token": "t-b", "scopes": ["read"], "previous_token": "t-old",
              "previous_token_expires_at": "2100-01-01T00:00:00Z"},
    },
    # A list token may not repeat its own client's singular token.
    {
        "a": {"token": "t-a", "scopes": ["read"],
              "previous_token": "t-old",
              "previous_token_expires_at": "2100-01-01T00:00:00Z",
              "previous_tokens": [
                  {"token": "t-old", "expires_at": "2100-01-01T00:00:00Z"}]},
    },
])
def test_list_tokens_stay_unique_across_the_whole_map(clients):
    with pytest.raises(ValueError):
        _validate_state_clients(clients)


# -- the per-entry boundary rule ------------------------------------


def test_each_entry_grace_ends_only_once_its_own_deadline_passes():
    entry = {"token": "p", "expires_at": "2100-01-01T00:00:00Z"}
    moment = datetime(2100, 1, 1, tzinfo=timezone.utc)
    assert _previous_entry_expired(entry, now=moment - timedelta(seconds=1)) is False
    assert _previous_entry_expired(entry, now=moment) is False
    assert _previous_entry_expired(entry, now=moment + timedelta(seconds=1)) is True


# -- service side ---------------------------------------------------


def test_every_live_previous_token_revokes_and_reads_back():
    client = _client(state_clients=MULTI_CLIENTS)
    for index, headers in enumerate((V3, V2)):
        made = client.post(
            "/state/revocations",
            json={"credential_id": "cred-%d" % index}, headers=headers,
        )
        assert made.status_code == 200
        assert client.get(
            "/state/revocations/cred-%d" % index, headers=V4
        ).json()["revoked"] is True


def test_expired_oldest_token_gets_401_while_newer_previous_tokens_work():
    client = _client(state_clients=MULTI_CLIENTS)
    assert client.get("/state/revocations", headers=V1).status_code == 401
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=V1,
    ).status_code == 401
    assert client.get("/state/revocations", headers=V3).status_code == 200
    assert client.get("/state/revocations", headers=V2).status_code == 200


def test_expired_oldest_token_changes_no_state():
    client = _client(state_clients=MULTI_CLIENTS)
    client.post(
        "/state/replay/check-and-record",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=V1,
    )
    lookup = client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-1", "presentation_id": "p-1"},
        headers=STANDING,
    )
    assert lookup.json()["seen"] is False


def test_list_token_keeps_the_clients_scopes():
    clients = {
        "reader-machine": {
            "token": "reader-v2",
            "scopes": ["read"],
            "previous_tokens": [
                {"token": "reader-v1", "expires_at": "2100-01-01T00:00:00Z"},
            ],
        },
    }
    client = _client(state_clients=clients)
    old = {"Authorization": "Bearer reader-v1"}
    assert client.get("/state/revocations", headers=old).status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-1"}, headers=old,
    ).status_code == 403


def test_list_token_keeps_the_clients_credential_restriction():
    clients = {
        "fleet-machine": {
            "token": "fleet-v2",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-fleet-*"],
            "previous_tokens": [
                {"token": "fleet-v1", "expires_at": "2100-01-01T00:00:00Z"},
            ],
        },
        "admin-machine": {"token": "admin-token", "scopes": ["read", "write"]},
    }
    client = _client(state_clients=clients)
    old = {"Authorization": "Bearer fleet-v1"}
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


def test_client_expiry_ends_current_and_all_previous_tokens():
    clients = {
        "short-lived": {
            "token": "short-v3",
            "scopes": ["read", "write"],
            "expires_at": "2020-01-01T00:00:00Z",
            "previous_tokens": [
                {"token": "short-v2", "expires_at": "2100-01-01T00:00:00Z"},
                {"token": "short-v1", "expires_at": "2100-01-01T00:00:00Z"},
            ],
        },
    }
    client = _client(state_clients=clients)
    for token in ("short-v3", "short-v2", "short-v1"):
        assert client.get(
            "/state/revocations",
            headers={"Authorization": "Bearer " + token},
        ).status_code == 401


def test_restricted_list_token_prunes_only_its_own_entries():
    clients = {
        "fleet-machine": {
            "token": "fleet-v2",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-fleet-*"],
            "previous_tokens": [
                {"token": "fleet-v1", "expires_at": "2100-01-01T00:00:00Z"},
            ],
        },
        "admin-machine": {"token": "admin-token", "scopes": ["read", "write"]},
    }
    client = _client(state_clients=clients)
    admin = {"Authorization": "Bearer admin-token"}
    old = {"Authorization": "Bearer fleet-v1"}
    for credential_id, presentation_id in (
        ("cred-fleet-1", "order-1"),
        ("cred-other-1", "order-2"),
    ):
        client.post(
            "/state/replay/check-and-record",
            json={
                "credential_id": credential_id,
                "presentation_id": presentation_id,
                "seen_at": "2026-01-01T00:00:00Z",
            },
            headers=admin,
        )
    pruned = client.post(
        "/state/replay/prune",
        json={"seen_before": "2026-06-01T00:00:00Z"}, headers=old,
    )
    assert pruned.status_code == 200
    assert pruned.json()["pruned"] == 1
    lookup = client.post(
        "/state/replay/lookup",
        json={"credential_id": "cred-other-1", "presentation_id": "order-2"},
        headers=admin,
    )
    assert lookup.json()["seen"] is True


# -- backend side, through the remote stores -------------------------


def test_each_live_previous_token_works_over_the_backend():
    backend = InProcessTransport(auth_clients=MULTI_CLIENTS)
    current = RemoteRevocationList(transport=backend, auth_token="token-v4")
    assert current.revoke("cred-1", reason="reported stolen") is True
    for token in ("token-v3", "token-v2"):
        store = RemoteRevocationList(transport=backend, auth_token=token)
        assert store.is_revoked("cred-1") is True


def test_merged_singular_and_list_tokens_work_over_the_backend():
    clients = {
        "machine": {
            "token": "m-v3",
            "scopes": ["read", "write"],
            "previous_token": "m-v2",
            "previous_token_expires_at": "2100-01-01T00:00:00Z",
            "previous_tokens": [
                {"token": "m-v1", "expires_at": "2100-01-01T00:00:00Z"},
            ],
        },
    }
    backend = InProcessTransport(auth_clients=clients)
    current = RemoteReplayStore(transport=backend, auth_token="m-v3")
    assert current.check_and_record("cred-1", "p-1") is True
    for token in ("m-v2", "m-v1"):
        store = RemoteReplayStore(transport=backend, auth_token=token)
        assert store.check_and_record("cred-1", "p-1") is False


def test_expired_oldest_token_fails_closed_at_construction():
    backend = InProcessTransport(auth_clients=MULTI_CLIENTS)
    with pytest.raises(RemoteStateError):
        RemoteRevocationList(transport=backend, auth_token="token-v1")
    with pytest.raises(RemoteStateError):
        RemoteReplayStore(transport=backend, auth_token="token-v1")
