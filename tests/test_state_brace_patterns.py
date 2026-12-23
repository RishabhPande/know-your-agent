"""Tests for brace alternatives in credential patterns.

A pattern used to name one family per entry, so two sibling
families, the eu fleet and the us fleet, took two entries
everywhere an entry is named. A pattern may now carry
``{...}`` groups, each naming comma separated alternatives
for its place in the pattern, so ``cred-{eu,us}-*`` is one
entry naming both families, and two groups in one pattern
combine as a cross product. An alternative may be empty and
may carry stars, classes, question marks, and escapes;
groups may not nest, a group needs at least one comma, and a
pattern may expand to at most 32 alternatives. The
literal-or-class rule is read per alternative, so no
alternative may be wildcards alone. Matching tries every
expansion, and registry coverage stays exact: each side
reads as the union of its expansions, and an entry is
covered when every one of its alternatives sits inside a
holder entry's union. These tests pin the validation, the
matching, the filtered views, the scoped prune, and the
registry coverage on both backends.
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

BRACE_CLIENTS = {
    "brace-machine": {
        "token": "brace-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-{eu,us}-*"],
    },
    "pair-machine": {
        "token": "pair-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-{eu,us}-{a,b}-*"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
BRACE = {"Authorization": "Bearer " + BRACE_CLIENTS["brace-machine"]["token"]}
PAIR = {"Authorization": "Bearer " + BRACE_CLIENTS["pair-machine"]["token"]}
ADMIN = {"Authorization": "Bearer " + BRACE_CLIENTS["admin-machine"]["token"]}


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
    "cred-{eu,us}-*",
    "cred-{eu,us}-{a,b}-*",
    "cred-{,eu}-*",
    "cred-{-,-eu}-*",
    "cred-{e*,u?}-x-*",
    "cred-{[0-9],x}-*",
    "cred-{a\\,b,c}-*",
    "cred-\\{eu,us\\}-*",
    "cred-{eu,us}-*-x",
    "{cred-,}-fleet-*",
])
def test_brace_pattern_shapes_pass_validation(entry):
    _assert_entry_valid(entry)


@pytest.mark.parametrize("entry", [
    "cred-{eu}-*",
    "cred-{}-*",
    "cred-{eu,us-*",
    "cred-eu,us}-*",
    "cred-{e{u,s}}-*",
    "{*,*}*",
    "{*,eu}*",
    "cred-{eu,us}-*\\",
])
def test_malformed_brace_patterns_are_rejected(entry):
    _assert_entry_invalid(entry)


def test_brace_alternative_of_wildcards_alone_is_rejected():
    # The second alternative of {cred-,} followed by * is a
    # bare star, so the whole entry is a configuration error
    # even though its first alternative is well formed.
    _assert_entry_invalid("{cred-,}*")


def test_brace_expansion_cap_is_a_configuration_error():
    # Six two-way groups expand to 64 alternatives, past the
    # cap of 32; five groups expand to exactly 32 and pass.
    _assert_entry_valid("x-{a,b}-{c,d}-{e,f}-{g,h}-{i,j}-*")
    _assert_entry_invalid("x-{a,b}-{c,d}-{e,f}-{g,h}-{i,j}-{k,l}-*")
    group = ",".join("alt-%d" % n for n in range(33))
    _assert_entry_invalid("cred-{%s}-*" % group)


def test_braces_without_a_star_are_an_exact_id():
    _assert_entry_valid("cred-{eu,us}")
    client = _client(state_clients={
        "exact-machine": {
            "token": "exact-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-{eu,us}"],
        },
        "admin-machine": BRACE_CLIENTS["admin-machine"],
    })
    headers = {"Authorization": "Bearer exact-token"}
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-{eu,us}"}, headers=headers,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-eu"}, headers=headers,
    ).status_code == 403


# -- service side: matching -------------------------------------------------------


def test_brace_pattern_matches_each_alternative():
    client = _client(state_clients=BRACE_CLIENTS)
    for inside in ("cred-eu-1", "cred-us-1", "cred-eu-"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=BRACE,
        ).status_code == 200
        assert client.get(
            "/state/revocations/" + inside, headers=BRACE
        ).json()["revoked"] is True
    for outside in ("cred-ap-1", "cred-e-1", "cred-eus-1", "cred-eu"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=BRACE,
        ).status_code == 403
        assert client.get(
            "/state/revocations/" + outside, headers=ADMIN
        ).json()["revoked"] is False


def test_two_brace_groups_combine_as_a_cross_product():
    client = _client(state_clients=BRACE_CLIENTS)
    for inside in (
        "cred-eu-a-1", "cred-eu-b-1", "cred-us-a-1", "cred-us-b-1",
    ):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=PAIR,
        ).status_code == 200
    for outside in ("cred-eu-c-1", "cred-ap-a-1", "cred-eu-ab-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=PAIR,
        ).status_code == 403


def test_empty_alternative_matches_the_part_omitted():
    clients = {
        "opt-machine": {
            "token": "opt-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred{-eu,}-x-*"],
        },
        "admin-machine": BRACE_CLIENTS["admin-machine"],
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer opt-token"}
    for inside in ("cred-x-1", "cred-eu-x-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=headers,
        ).status_code == 200
    for outside in ("cred-us-x-1", "cred-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=headers,
        ).status_code == 403


def test_alternatives_may_carry_stars_classes_and_questions():
    clients = {
        "mix-machine": {
            "token": "mix-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-{[0-9],x?}-*"],
        },
        "admin-machine": BRACE_CLIENTS["admin-machine"],
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer mix-token"}
    for inside in ("cred-9-1", "cred-xa-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=headers,
        ).status_code == 200
    for outside in ("cred-a-1", "cred-x-1", "cred-99-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=headers,
        ).status_code == 403


def test_escaped_braces_and_commas_are_literals():
    clients = {
        "esc-machine": {
            "token": "esc-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-\\{eu,us\\}-*"],
        },
        "comma-machine": {
            "token": "comma-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-{a\\,b,c}-*"],
        },
        "admin-machine": BRACE_CLIENTS["admin-machine"],
    }
    client = _client(state_clients=clients)
    esc = {"Authorization": "Bearer esc-token"}
    comma = {"Authorization": "Bearer comma-token"}
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-{eu,us}-1"}, headers=esc,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-eu-1"}, headers=esc,
    ).status_code == 403
    for inside in ("cred-a,b-1", "cred-c-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=comma,
        ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-a-1"}, headers=comma,
    ).status_code == 403


def test_braces_and_commas_inside_a_class_are_class_characters():
    clients = {
        "cls-machine": {
            "token": "cls-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-[{,]-*"],
        },
        "admin-machine": BRACE_CLIENTS["admin-machine"],
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer cls-token"}
    for inside in ("cred-{-1", "cred-,-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": inside}, headers=headers,
        ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-a-1"}, headers=headers,
    ).status_code == 403


def test_comma_outside_a_group_is_a_literal_comma():
    clients = {
        "lit-machine": {
            "token": "lit-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-a,b-*"],
        },
        "admin-machine": BRACE_CLIENTS["admin-machine"],
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer lit-token"}
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-a,b-1"}, headers=headers,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-ab-1"}, headers=headers,
    ).status_code == 403


def test_brace_list_views_are_filtered():
    client = _client(state_clients=BRACE_CLIENTS)
    for cred in ("cred-eu-1", "cred-ap-1", "cred-us-2"):
        client.post(
            "/state/revocations", json={"credential_id": cred},
            headers=ADMIN,
        )
    view = client.get("/state/revocations", headers=BRACE).json()
    assert [e["credential_id"] for e in view["entries"]] == [
        "cred-eu-1",
        "cred-us-2",
    ]


def test_brace_client_prunes_only_matching_replay_entries():
    client = _client(state_clients=BRACE_CLIENTS)
    for cred, pid in (("cred-eu-1", "p-1"), ("cred-ap-1", "p-2")):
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
        json={"seen_before": "2026-12-01T00:00:00Z"}, headers=BRACE,
    )
    assert pruned.json() == {"pruned": 1}
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert [e["credential_id"] for e in admin_view["entries"]] == [
        "cred-ap-1"
    ]


# -- in-process backend -----------------------------------------------------------


def test_brace_remote_stores_work_and_fail_closed():
    backend = InProcessTransport(auth_clients=BRACE_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="brace-token"
    )
    assert revocations.revoke("cred-us-1") is True
    assert revocations.is_revoked("cred-us-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-ap-1")
    with pytest.raises(RemoteStateError):
        revocations.is_revoked("cred-ap-1")
    replay = RemoteReplayStore(
        transport=backend, auth_token="brace-token"
    )
    assert replay.check_and_record("cred-eu-1", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-ap-1", "p-2")
    admin = RemoteRevocationList(
        transport=backend, auth_token="admin-token"
    )
    assert admin.is_revoked("cred-ap-1") is False


def test_registered_brace_pattern_widens_a_client_set():
    backend = InProcessTransport(auth_clients=BRACE_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert registry.register("brace-machine", "cred-{ap,sg}-*") is True
    revocations = RemoteRevocationList(
        transport=backend, auth_token="brace-token"
    )
    assert revocations.revoke("cred-sg-1") is True
    assert revocations.is_revoked("cred-sg-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-zz-1")


def test_remote_registry_validates_brace_patterns_locally():
    backend = InProcessTransport(auth_clients=BRACE_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(ValueError):
        registry.register("brace-machine", "cred-{eu}-*")
    with pytest.raises(ValueError):
        registry.unregister("brace-machine", "cred-{eu,us-*")
    assert registry.entries() == []


# -- registry: coverage with brace alternatives -----------------------------------

COVERAGE_CLIENTS = {
    "regions-admin": {
        "token": "regions-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-{eu,us}-*"],
    },
    "wide-admin": {
        "token": "wide-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-*-*"],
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
WIDE = {
    "Authorization": "Bearer " + COVERAGE_CLIENTS["wide-admin"]["token"]
}


def _register(client, headers, entry):
    return client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": entry},
        headers=headers,
    )


def test_brace_holder_passes_on_a_single_alternative_family():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(client, REGIONS, "cred-eu-*").status_code == 200
    assert _register(client, REGIONS, "cred-us-west-*").status_code == 200


def test_brace_holder_passes_on_a_narrower_brace_entry():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(
        client, REGIONS, "cred-{eu,us}-west-*"
    ).status_code == 200
    assert _register(
        client, REGIONS, "cred-{eu,eu}-*"
    ).status_code == 200


def test_brace_holder_refuses_an_entry_with_an_outside_alternative():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(
        client, REGIONS, "cred-{eu,ap}-*"
    ).status_code == 403
    assert _register(
        client, REGIONS, "cred-ap-*"
    ).status_code == 403


def test_wide_holder_passes_on_a_brace_entry():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(
        client, WIDE, "cred-{eu,us}-*"
    ).status_code == 200
    assert _register(
        client, WIDE, "cred-{eu,us}-{a,b}-*"
    ).status_code == 200


def test_brace_holder_refuses_a_wider_brace_entry():
    client = _client(state_clients=COVERAGE_CLIENTS)
    assert _register(
        client, REGIONS, "cred-{eu,us,ap}-*"
    ).status_code == 403
    assert _register(
        client, REGIONS, "{cred-,xcred-}{eu,us}-*"
    ).status_code == 403
