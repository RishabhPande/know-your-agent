"""Tests for nested brace alternatives in credential patterns.

A brace group used to be flat: an alternative could carry
stars, classes, question marks, and escapes, but not a group
of its own, so naming the eu-west, eu-north, and us families
took the flat entry ``cred-{eu-west,eu-north,us}-*`` with the
shared ``eu-`` text repeated, or two entries. An alternative
may now carry a nested group, so
``cred-{eu-{west,north},us}-*`` is one entry naming those
three families, and deeper nesting works level by level.
The no-comma and empty-group rules are read at each group's
own level, commas inside a nested group split that group
rather than the one holding it, and the 32-alternative cap
counts the fully expanded pattern. Matching tries every
expansion, and registry coverage stays exact, because a
nested pattern expands to the same flat alternatives a flat
pattern with the shared text repeated would have produced.
These tests pin the validation, the matching, the filtered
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

NESTED_CLIENTS = {
    "nested-machine": {
        "token": "nested-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-{eu-{west,north},us}-*"],
    },
    "deep-machine": {
        "token": "deep-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-{a,{b,{c,d}}}-*"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
NESTED = {"Authorization": "Bearer " + NESTED_CLIENTS["nested-machine"]["token"]}
DEEP = {"Authorization": "Bearer " + NESTED_CLIENTS["deep-machine"]["token"]}
ADMIN = {"Authorization": "Bearer " + NESTED_CLIENTS["admin-machine"]["token"]}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


def _assert_entry_valid(entry):
    clients = {
        "a": {
            "token": "t",
            "scopes": ["read"],
            "credential_ids": [entry],
        }
    }
    _private_key, public_key = generate_keypair()
    assert create_app(public_key, state_clients=clients) is not None
    assert InProcessTransport(auth_clients=clients) is not None
    registry = CredentialRegistry()
    assert registry.register("machine", entry) is True


def _assert_entry_invalid(entry):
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


# -- validation -----------------------------------------------------------------


@pytest.mark.parametrize("entry", [
    "cred-{eu-{west,north},us}-*",
    "cred-{{a,b},{c,d}}-*",
    "cred-{a,{b,{c,d}}}-*",
    "cred-{eu-{,west},us}-*",
    "cred-{eu-{[0-9],x},us}-*",
    "cred-{e*,{u?,v[0-9]}}-*",
    "cred-{eu-{a\\,b,c},us}-*",
    "cred-{eu-{-,-west},us}-*",
    "cred-{eu-{west,north},us}-{a,b}-*",
    "{cred-,x{eu,us}}-*",
])
def test_nested_brace_pattern_shapes_pass_validation(entry):
    _assert_entry_valid(entry)


@pytest.mark.parametrize("entry", [
    # A nested group with no comma of its own.
    "cred-{eu-{west},us}-*",
    # An outer group whose only alternative is the nested
    # group itself has no comma at its own level.
    "cred-{{eu,us}}-*",
    # Unterminated at the outer level and at the nested level.
    "cred-{eu-{west,north},us-*",
    "cred-{eu-{west,north}-*",
    # A closing brace past the group that opened it.
    "cred-{eu,{west,north}}}-*",
    # An empty nested group.
    "cred-{eu-{},us}-*",
])
def test_malformed_nested_brace_patterns_are_rejected(entry):
    _assert_entry_invalid(entry)


def test_nested_alternative_of_wildcards_alone_is_rejected():
    # The nested group {x,} expands the second outer
    # alternative to x and to nothing, so one full expansion
    # of the entry is a bare star, and the whole entry is a
    # configuration error even though the other expansions
    # are well formed.
    _assert_entry_invalid("{cred-,{x,}}*")


def test_nested_expansion_cap_is_a_configuration_error():
    # Nested groups count toward the cap of 32 fully expanded
    # alternatives: 2 x 4 x 2 x 2 is exactly 32 and passes,
    # and one more two-way group past it fails, as does a
    # nested cross product of 2 x 3 x 2 x 2 x 2 = 48.
    _assert_entry_valid("x-{a,b}-{c,{d,e,f}}-{g,h}-{i,j}-*")
    _assert_entry_invalid("x-{a,b}-{c,{d,e}}-{f,g}-{h,i}-{j,k}-*")
    _assert_entry_invalid("x-{a,b}-{c,d}-{e,f}-{g,h}-{i,j}-{k,l}-*")


def test_nested_braces_without_a_star_are_an_exact_id():
    _assert_entry_valid("cred-{eu-{west,north},us}")
    client = _client(state_clients={
        "exact-machine": {
            "token": "exact-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-{eu-{west,north},us}"],
        },
        "admin-machine": NESTED_CLIENTS["admin-machine"],
    })
    headers = {"Authorization": "Bearer exact-token"}
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-{eu-{west,north},us}"},
        headers=headers,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-eu-west"}, headers=headers,
    ).status_code == 403


# -- service side: matching -------------------------------------------------------


def test_nested_pattern_matches_each_expanded_family():
    client = _client(state_clients=NESTED_CLIENTS)
    for inside in ("cred-eu-west-1", "cred-eu-north-1", "cred-us-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=NESTED,
        ).status_code == 200
        assert client.get(
            "/state/revocations/" + inside, headers=NESTED
        ).json()["revoked"] is True
    for outside in (
        "cred-eu-south-1", "cred-eu-1", "cred-ap-1", "cred-eu-west",
    ):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=NESTED,
        ).status_code == 403
        assert client.get(
            "/state/revocations/" + outside, headers=ADMIN
        ).json()["revoked"] is False


def test_deeply_nested_pattern_matches_at_every_level():
    client = _client(state_clients=NESTED_CLIENTS)
    for inside in ("cred-a-1", "cred-b-1", "cred-c-1", "cred-d-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=DEEP,
        ).status_code == 200
    for outside in ("cred-e-1", "cred-ab-1", "cred--1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=DEEP,
        ).status_code == 403


def test_nested_alternatives_may_carry_stars_classes_and_questions():
    clients = {
        "mix-machine": {
            "token": "mix-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-{e*,{u?,v[0-9]}}-*"],
        },
        "admin-machine": NESTED_CLIENTS["admin-machine"],
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer mix-token"}
    for inside in ("cred-ezz-1", "cred-ua-1", "cred-v9-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=headers,
        ).status_code == 200
    for outside in ("cred-uab-1", "cred-vx-1", "cred-w-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=headers,
        ).status_code == 403


def test_empty_nested_alternative_matches_the_part_omitted():
    clients = {
        "opt-machine": {
            "token": "opt-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-{eu-{,west},us}-x-*"],
        },
        "admin-machine": NESTED_CLIENTS["admin-machine"],
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer opt-token"}
    # The empty nested alternative leaves the text around the
    # group in place, so its family is cred-eu--x- (the eu-
    # prefix, then the -x- that follows the outer group).
    for inside in ("cred-eu--x-1", "cred-eu-west-x-1", "cred-us-x-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=headers,
        ).status_code == 200
    for outside in ("cred-eu-north-x-1", "cred-ap-x-1", "cred-eu-x-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=headers,
        ).status_code == 403


def test_escaped_commas_inside_a_nested_group_are_literals():
    clients = {
        "comma-machine": {
            "token": "comma-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-{eu-{a\\,b,c},us}-*"],
        },
        "admin-machine": NESTED_CLIENTS["admin-machine"],
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer comma-token"}
    for inside in ("cred-eu-a,b-1", "cred-eu-c-1", "cred-us-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=headers,
        ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-eu-a-1"}, headers=headers,
    ).status_code == 403


def test_nested_list_views_are_filtered():
    client = _client(state_clients=NESTED_CLIENTS)
    for cred in ("cred-eu-west-1", "cred-eu-south-1", "cred-us-2"):
        client.post(
            "/state/revocations", json={"credential_id": cred},
            headers=ADMIN,
        )
    view = client.get("/state/revocations", headers=NESTED).json()
    assert [e["credential_id"] for e in view["entries"]] == [
        "cred-eu-west-1",
        "cred-us-2",
    ]


def test_nested_client_prunes_only_matching_replay_entries():
    client = _client(state_clients=NESTED_CLIENTS)
    for cred, pid in (("cred-eu-north-1", "p-1"), ("cred-ap-1", "p-2")):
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
        json={"seen_before": "2026-12-01T00:00:00Z"}, headers=NESTED,
    )
    assert pruned.json() == {"pruned": 1}
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert [e["credential_id"] for e in admin_view["entries"]] == [
        "cred-ap-1"
    ]


# -- in-process backend -----------------------------------------------------------


def test_nested_remote_stores_work_and_fail_closed():
    backend = InProcessTransport(auth_clients=NESTED_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="nested-token"
    )
    assert revocations.revoke("cred-eu-north-1") is True
    assert revocations.is_revoked("cred-eu-north-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-eu-south-1")
    with pytest.raises(RemoteStateError):
        revocations.is_revoked("cred-eu-south-1")
    replay = RemoteReplayStore(
        transport=backend, auth_token="nested-token"
    )
    assert replay.check_and_record("cred-us-1", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-ap-1", "p-2")
    admin = RemoteRevocationList(
        transport=backend, auth_token="admin-token"
    )
    assert admin.is_revoked("cred-eu-south-1") is False


def test_registered_nested_pattern_widens_a_client_set():
    backend = InProcessTransport(auth_clients=NESTED_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert registry.register(
        "nested-machine", "cred-{ap-{sg,my},zz}-*"
    ) is True
    revocations = RemoteRevocationList(
        transport=backend, auth_token="nested-token"
    )
    assert revocations.revoke("cred-ap-sg-1") is True
    assert revocations.is_revoked("cred-ap-sg-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-ap-th-1")


def test_remote_registry_validates_nested_patterns_locally():
    backend = InProcessTransport(auth_clients=NESTED_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(ValueError):
        registry.register("nested-machine", "cred-{eu-{west},us}-*")
    with pytest.raises(ValueError):
        registry.unregister("nested-machine", "cred-{{eu,us}}-*")
    assert registry.entries() == []


# -- registry: coverage with nested brace alternatives ----------------------------

COVERAGE_CLIENTS = {
    "regions-admin": {
        "token": "regions-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-{eu-{west,north},us}-*"],
    },
    "flat-admin": {
        "token": "flat-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-{eu-west,eu-north,us}-*"],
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
REGIONS = {
    "Authorization": "Bearer " + COVERAGE_CLIENTS["regions-admin"]["token"]
}
FLAT = {
    "Authorization": "Bearer " + COVERAGE_CLIENTS["flat-admin"]["token"]
}


def _register(client, headers, entry):
    return client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": entry},
        headers=headers,
    )


def test_nested_holder_passes_on_a_single_nested_family():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(client, REGIONS, "cred-eu-west-*").status_code == 200
    assert _register(client, REGIONS, "cred-us-west-*").status_code == 200


def test_nested_holder_passes_on_a_narrower_nested_entry():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(
        client, REGIONS, "cred-{eu-north,us}-*"
    ).status_code == 200
    assert _register(
        client, REGIONS, "cred-{eu-{west,north},us}-west-*"
    ).status_code == 200


def test_nested_holder_refuses_an_entry_with_an_outside_alternative():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(
        client, REGIONS, "cred-{eu-south,us}-*"
    ).status_code == 403
    assert _register(
        client, REGIONS, "cred-eu-*"
    ).status_code == 403


def test_flat_holder_with_the_same_families_covers_the_nested_entry():
    # The flat spelling and the nested spelling name the same
    # three families, so each holder passes on the other
    # spelling: coverage reads the expansions, not the text.
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(
        client, FLAT, "cred-{eu-{west,north},us}-*"
    ).status_code == 200
    assert _register(
        client, REGIONS, "cred-{eu-west,eu-north,us}-*"
    ).status_code == 200
