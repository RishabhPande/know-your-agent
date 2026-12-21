"""Tests for multiple wildcard stars in credential patterns.

A pattern used to carry a single ``*`` only, so a family
defined by a middle part, like the ids that carry ``eu`` as a
whole segment with anything before and after it, could not be
named without also admitting ids whose only ``eu`` sits at an
end. A pattern may now carry any number of ``*`` wildcards,
each standing for any run of characters, including an empty
one, so ``cred-*-eu-*`` names exactly that middle family.
Stars side by side match exactly what one star matches. A
pattern must still carry at least one literal character or
one character class, so ``**`` joins the bare ``*`` as a
configuration error. Registry coverage stays exact with
several stars on either side: both patterns are read as
small automata over the finitely many kinds of character the
two patterns can tell apart, and a search over pairs of
automaton states either finds a counterexample id or proves
there is none. These tests pin the validation, the matching,
the filtered views, the scoped prune, and the registry
coverage on both backends.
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

MULTI_CLIENTS = {
    "multi-machine": {
        "token": "multi-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-*-eu-*"],
    },
    "double-machine": {
        "token": "double-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-**"],
    },
    "class-machine": {
        "token": "class-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-[0-9]-*-x-*"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
MULTI = {"Authorization": "Bearer multi-token"}
DOUBLE = {"Authorization": "Bearer double-token"}
CLASS = {"Authorization": "Bearer class-token"}
ADMIN = {"Authorization": "Bearer admin-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation -----------------------------------------------------------------


@pytest.mark.parametrize("entry", [
    "cred-*-eu-*",
    "cred-*-*",
    "a*b*c",
    "cred**",
    "cred-**-eu",
    "*-eu-*",
    "cred-[0-9]-*-*",
    "cred-?*-*",
    "cred-*-*-*",
])
def test_multi_star_pattern_shapes_pass_validation(entry):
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
    "***",
    "*?*",
    "?*?",
    "cred-[]-*-*",
    "cred-*-\\",
    "cred-[0-9-*-*",
    "",
])
def test_malformed_multi_star_patterns_are_rejected(entry):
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


def test_multi_star_matches_a_middle_part():
    client = _client(state_clients=MULTI_CLIENTS)
    made = client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-9-eu-1"}, headers=MULTI,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-fleet-9-eu-1", headers=MULTI
    ).json()["revoked"] is True
    for outside in (
        "cred-fleet-9-us-1",
        "cred-fleet-9-eu",
        "eu-cred-1",
        "cred-fleet-9-eux-1",
    ):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=MULTI,
        ).status_code == 403
        assert client.get(
            "/state/revocations/" + outside, headers=ADMIN
        ).json()["revoked"] is False


def test_multi_star_stars_may_stand_for_empty_runs():
    client = _client(state_clients=MULTI_CLIENTS)
    # Both stars empty: the id is exactly cred- plus the -eu- part.
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred--eu-"}, headers=MULTI,
    ).status_code == 200
    # One star empty at a time.
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred--eu-west-1"}, headers=MULTI,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-eu-"}, headers=MULTI,
    ).status_code == 200


def test_stars_side_by_side_match_like_one_star():
    client = _client(state_clients=MULTI_CLIENTS)
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-9-eu-1"}, headers=DOUBLE,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-"}, headers=DOUBLE,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-other-1"}, headers=DOUBLE,
    ).status_code == 403


def test_class_and_question_tokens_work_between_stars():
    client = _client(state_clients=MULTI_CLIENTS)
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-9-foo-x-1"}, headers=CLASS,
    ).status_code == 200
    for outside in ("cred-a-foo-x-1", "cred-9-foo-y-1", "cred-99-foo-x-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=CLASS,
        ).status_code == 403


def test_multi_star_list_views_are_filtered():
    client = _client(state_clients=MULTI_CLIENTS)
    for cred in ("cred-a-eu-1", "cred-a-us-1", "cred-b-eu-2"):
        client.post(
            "/state/revocations", json={"credential_id": cred},
            headers=ADMIN,
        )
    view = client.get("/state/revocations", headers=MULTI).json()
    assert [e["credential_id"] for e in view["entries"]] == [
        "cred-a-eu-1",
        "cred-b-eu-2",
    ]


def test_multi_star_client_prunes_only_matching_replay_entries():
    client = _client(state_clients=MULTI_CLIENTS)
    for cred, pid in (("cred-a-eu-1", "p-1"), ("cred-a-us-1", "p-2")):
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
        json={"seen_before": "2026-12-01T00:00:00Z"}, headers=MULTI,
    )
    assert pruned.json() == {"pruned": 1}
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert [e["credential_id"] for e in admin_view["entries"]] == [
        "cred-a-us-1"
    ]


# -- in-process backend -----------------------------------------------------------


def test_multi_star_remote_stores_work_and_fail_closed():
    backend = InProcessTransport(auth_clients=MULTI_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="multi-token"
    )
    assert revocations.revoke("cred-fleet-9-eu-1") is True
    assert revocations.is_revoked("cred-fleet-9-eu-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-fleet-9-us-1")
    with pytest.raises(RemoteStateError):
        revocations.is_revoked("cred-fleet-9-us-1")
    replay = RemoteReplayStore(
        transport=backend, auth_token="multi-token"
    )
    assert replay.check_and_record("cred-fleet-9-eu-1", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-fleet-9-us-1", "p-2")
    admin = RemoteRevocationList(
        transport=backend, auth_token="admin-token"
    )
    assert admin.is_revoked("cred-fleet-9-us-1") is False


def test_registered_multi_star_pattern_widens_a_client_set():
    backend = InProcessTransport(auth_clients=MULTI_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert registry.register("multi-machine", "cred-*-west-*") is True
    revocations = RemoteRevocationList(
        transport=backend, auth_token="multi-token"
    )
    assert revocations.revoke("cred-a-west-1") is True
    assert revocations.is_revoked("cred-a-west-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-a-east-1")


def test_remote_registry_validates_multi_star_patterns_locally():
    backend = InProcessTransport(auth_clients=MULTI_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(ValueError):
        registry.register("multi-machine", "**")
    with pytest.raises(ValueError):
        registry.unregister("multi-machine", "*?*")
    assert registry.entries() == []


# -- registry: coverage with several stars -----------------------------------------

COVERAGE_CLIENTS = {
    "eu-admin": {
        "token": "eu-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-*-eu-*"],
    },
    "cred-admin": {
        "token": "cred-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-*"],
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
EU_ADMIN = {"Authorization": "Bearer " + COVERAGE_CLIENTS["eu-admin"]["token"]}
CRED_ADMIN = {"Authorization": "Bearer " + COVERAGE_CLIENTS["cred-admin"]["token"]}
FLEET_ADMIN = {"Authorization": "Bearer " + COVERAGE_CLIENTS["fleet-admin"]["token"]}


def _register(client, headers, entry):
    return client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": entry},
        headers=headers,
    )


def test_restricted_admin_passes_on_covered_multi_star_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    for entry in (
        "cred-fleet-*-eu-west-*",
        "cred-*-eu-9",
        "cred-fleet-eu-*",
        "cred-a-eu-b",
        "cred-*-*-eu-*",
        "cred-*-eu-*-x",
    ):
        assert _register(client, EU_ADMIN, entry).status_code == 200, entry


def test_restricted_admin_cannot_pass_on_uncovered_multi_star_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    for entry in (
        "cred-*-us-*",
        "cred-*-eu",
        "*-eu-*",
        "cred-*-e*",
        "cred-**-eu",
    ):
        assert _register(client, EU_ADMIN, entry).status_code == 403, entry


def test_single_star_holder_covers_a_multi_star_entry():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(client, CRED_ADMIN, "cred-*-eu-*").status_code == 200
    assert _register(client, CRED_ADMIN, "other-*-eu-*").status_code == 403


def test_multi_star_entry_is_not_covered_by_a_narrower_holder():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # cred-fleet-* says nothing about an eu part in the middle.
    assert _register(client, FLEET_ADMIN, "cred-*-eu-*").status_code == 403
    assert _register(
        client, FLEET_ADMIN, "cred-fleet-*-eu-*"
    ).status_code == 200
