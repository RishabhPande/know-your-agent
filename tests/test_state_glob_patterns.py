"""Tests for glob credential patterns in state client scopes.

Credential patterns started out prefix-only: a single ``*`` at
the end of an entry. That left two common families unnameable:
credentials minted by year (a suffix family) and credentials
that share both ends and differ in the middle. An entry may now
carry its single ``*`` anywhere: ``*-2026`` matches by suffix,
``cred-*-eu`` pins both ends, and ``cred-fleet-*`` keeps its old
prefix meaning because an empty suffix anchors nothing. A bare
``*`` and any entry with more than one ``*`` stay configuration
errors, so a pattern can never match everything, and coverage
between patterns stays decidable, which the registry rules use:
a holder passes on a pattern only when the pattern's literal
prefix starts with the holder's and its literal suffix ends
with the holder's. These tests pin the matching, the filtered
views, the scoped prune, and the registry coverage on both
backends.
"""

import pytest
from fastapi.testclient import TestClient

from kya import (
    CredentialRegistry,
    InProcessTransport,
    RemoteCredentialRegistry,
    RemoteReplayStore,
    RemoteRevocationList,
    RemoteStateError,
    generate_keypair,
)
from service.app import create_app

GLOB_CLIENTS = {
    "eu-machine": {
        "token": "eu-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-*-eu"],
    },
    "year-machine": {
        "token": "year-token",
        "scopes": ["read", "write"],
        "credential_ids": ["*-2026"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
EU = {"Authorization": "Bearer eu-token"}
YEAR = {"Authorization": "Bearer year-token"}
ADMIN = {"Authorization": "Bearer admin-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation -----------------------------------------------------------------


@pytest.mark.parametrize("entry", [
    "*-2026",
    "cred-*-eu",
    "*x",
    "x*",
    "cred-fleet-*",
])
def test_glob_pattern_shapes_pass_validation(entry):
    clients = {
        "a": {
            "token": "t",
            "scopes": ["read"],
            "credential_ids": [entry],
        }
    }
    _private_key, public_key = generate_keypair()
    app = create_app(public_key, state_clients=clients)
    assert app is not None
    assert InProcessTransport(auth_clients=clients) is not None
    registry = CredentialRegistry()
    assert registry.register("machine", entry) is True


@pytest.mark.parametrize("entry", [
    "*",
    "**",
    "cred**",
    "cred-*-*",
    "a*b*c",
    "",
])
def test_repeated_or_bare_wildcards_are_still_rejected(entry):
    clients = {
        "a": {
            "token": "t",
            "scopes": ["read"],
            "credential_ids": [entry],
        }
    }
    _private_key, public_key = generate_keypair()
    with pytest.raises(ValueError):
        create_app(public_key, state_clients=clients)
    with pytest.raises(ValueError):
        InProcessTransport(auth_clients=clients)
    registry = CredentialRegistry()
    with pytest.raises(ValueError):
        registry.register("machine", entry)


# -- service side: matching -------------------------------------------------------


def test_interior_pattern_client_acts_on_matching_ids_only():
    client = _client(state_clients=GLOB_CLIENTS)
    made = client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-9-eu"}, headers=EU,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-fleet-9-eu", headers=EU
    ).json()["revoked"] is True
    # The wildcard may stand for an empty run.
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred--eu"}, headers=EU,
    ).status_code == 200
    # A different suffix, a different prefix, and an id too
    # short to hold both literal ends are all outside.
    for outside in ("cred-fleet-9-us", "other-9-eu", "cred-eu"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=EU,
        ).status_code == 403
        assert client.get(
            "/state/revocations/" + outside, headers=ADMIN
        ).json()["revoked"] is False


def test_pattern_literal_ends_may_not_overlap():
    clients = {
        "machine": {
            "token": "t",
            "scopes": ["read", "write"],
            "credential_ids": ["ab*ba"],
        },
        "admin": {
            "token": "a",
            "scopes": ["read", "write"],
        },
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer t"}
    # "aba" starts with "ab" and ends with "ba" only by sharing
    # the middle character; it is too short to match.
    assert client.post(
        "/state/revocations", json={"credential_id": "aba"},
        headers=headers,
    ).status_code == 403
    assert client.post(
        "/state/revocations", json={"credential_id": "abba"},
        headers=headers,
    ).status_code == 200


def test_suffix_pattern_client_acts_on_matching_ids_only():
    client = _client(state_clients=GLOB_CLIENTS)
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-alpha-2026"}, headers=YEAR,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-alpha-2025"}, headers=YEAR,
    ).status_code == 403
    assert client.post(
        "/state/revocations",
        json={"credential_id": "2026-cred-alpha"}, headers=YEAR,
    ).status_code == 403


def test_glob_list_views_are_filtered_to_matching_credentials():
    client = _client(state_clients=GLOB_CLIENTS)
    for cred in ("cred-fleet-1-eu", "cred-fleet-2-us", "cred-x-eu"):
        client.post(
            "/state/revocations", json={"credential_id": cred},
            headers=ADMIN,
        )
    eu_view = client.get("/state/revocations", headers=EU).json()
    assert [e["credential_id"] for e in eu_view["entries"]] == [
        "cred-fleet-1-eu", "cred-x-eu",
    ]


def test_glob_client_prunes_only_matching_replay_entries():
    client = _client(state_clients=GLOB_CLIENTS)
    for cred, pid in (("cred-fleet-1-eu", "p-1"), ("cred-fleet-2-us", "p-2")):
        client.post(
            "/state/replay/check-and-record",
            json={
                "credential_id": cred,
                "presentation_id": pid,
                "seen_at": "2026-11-01T00:00:00Z",
            },
            headers=ADMIN,
        )
    pruned = client.post(
        "/state/replay/prune",
        json={"seen_before": "2026-12-01T00:00:00Z"}, headers=EU,
    )
    assert pruned.json() == {"pruned": 1}
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert [e["credential_id"] for e in admin_view["entries"]] == [
        "cred-fleet-2-us"
    ]


# -- in-process backend -----------------------------------------------------------


def test_glob_remote_stores_work_and_fail_closed():
    backend = InProcessTransport(auth_clients=GLOB_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="eu-token"
    )
    assert revocations.revoke("cred-fleet-9-eu") is True
    assert revocations.is_revoked("cred-fleet-9-eu") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-fleet-9-us")
    replay = RemoteReplayStore(transport=backend, auth_token="year-token")
    assert replay.check_and_record("cred-alpha-2026", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-alpha-2025", "p-2")
    admin = RemoteRevocationList(transport=backend, auth_token="admin-token")
    assert admin.is_revoked("cred-fleet-9-us") is False


# -- registry: glob registrations take effect --------------------------------------


def test_registered_glob_pattern_widens_a_client_set():
    backend = InProcessTransport(auth_clients=GLOB_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert registry.register("eu-machine", "*-2027") is True
    revocations = RemoteRevocationList(
        transport=backend, auth_token="eu-token"
    )
    assert revocations.revoke("cred-fleet-1-2027") is True
    assert revocations.is_revoked("cred-fleet-1-2027") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-fleet-1-2028")


def test_remote_registry_validates_globs_locally():
    backend = InProcessTransport(auth_clients=GLOB_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(ValueError):
        registry.register("eu-machine", "cred-*-*")
    with pytest.raises(ValueError):
        registry.unregister("eu-machine", "**")
    assert registry.entries() == []


# -- registry: coverage between patterns -------------------------------------------

COVERAGE_CLIENTS = {
    "eu-admin": {
        "token": "eu-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-*-eu"],
    },
    "fleet-admin": {
        "token": "fleet-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-*"],
    },
    "machine": {
        "token": "machine-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-m-1"],
    },
    "admin": {
        "token": "root-token",
        "scopes": ["read", "write"],
    },
}
EU_ADMIN = {"Authorization": "Bearer eu-admin-token"}
FLEET_ADMIN = {"Authorization": "Bearer fleet-admin-token"}


def _register(client, headers, entry):
    return client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": entry},
        headers=headers,
    )


def test_restricted_admin_passes_on_narrower_globs_and_matching_ids():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(client, EU_ADMIN, "cred-ab*-eu").status_code == 200
    assert _register(client, EU_ADMIN, "cred-x-eu").status_code == 200
    assert _register(client, FLEET_ADMIN, "cred-fleet-eu-*").status_code == 200
    assert _register(client, FLEET_ADMIN, "cred-fleet-9").status_code == 200


def test_restricted_admin_cannot_pass_on_wider_or_crossing_globs():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # Dropping the holder's suffix widens the grant.
    assert _register(client, EU_ADMIN, "cred-fleet-*").status_code == 403
    # A suffix the holder does not end with crosses it.
    assert _register(client, EU_ADMIN, "cred-*-us").status_code == 403
    # Dropping the holder's prefix widens the grant.
    assert _register(client, FLEET_ADMIN, "*-eu").status_code == 403
    assert _register(client, FLEET_ADMIN, "cred-*-eu").status_code == 403
    entries = client.get(
        "/state/registry", headers={"Authorization": "Bearer root-token"}
    ).json()["entries"]
    assert entries == []
