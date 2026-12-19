"""Tests for bang negation in credential pattern classes.

A class used to negate in one spelling only: a leading
``^``. A leading ``!`` now negates the set exactly the same
way, so ``cred-fleet-[!0-9]-eu-*`` names the same family as
``cred-fleet-[^0-9]-eu-*``, the ids whose middle is not a
digit, in the spelling most glob languages use. The two
spellings are one token internally, so matching and registry
coverage treat them identically, and a holder of either
spelling can pass on an entry written in the other. A ``!``
anywhere else in a class is an ordinary class character, an
escaped ``\\!`` at the front is a literal bang instead of a
negation, and ``[!]`` joins ``[^]`` as an empty, malformed
class. A ``!`` in an entry with no wildcard ``*`` is not
special at all: that entry is an exact id and the bang is
one of its literal characters. These tests pin the
validation, the matching, the filtered views, the scoped
prune, and the registry coverage on both backends.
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

BANG_CLIENTS = {
    "bang-machine": {
        "token": "bang-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-[!0-9]-eu-*"],
    },
    "caret-machine": {
        "token": "caret-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-[^0-9]-eu-*"],
    },
    "mid-machine": {
        "token": "mid-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-[a!]-*"],
    },
    "escaped-machine": {
        "token": "escaped-token",
        "scopes": ["read", "write"],
        "credential_ids": [r"cred-[\!0]-*"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
BANG = {"Authorization": "Bearer bang-token"}
CARET = {"Authorization": "Bearer caret-token"}
MID = {"Authorization": "Bearer mid-token"}
ESCAPED = {"Authorization": "Bearer escaped-token"}
ADMIN = {"Authorization": "Bearer admin-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation -----------------------------------------------------------------


@pytest.mark.parametrize("entry", [
    "cred-fleet-[!0-9]-eu-*",
    "cred-[!a-cx]-*",
    "cred-[!0-9a-z]-*",
    "[!0-9]*",
    "cred-fleet-[!9]-eu-*",
])
def test_bang_pattern_shapes_pass_validation(entry):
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
    "cred-[!]-*",
    "cred-[!9-0]-*",
    "cred-[!-*",
])
def test_malformed_bang_patterns_are_rejected(entry):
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


def test_bang_without_a_star_is_an_exact_id():
    clients = {
        "machine": {
            "token": "t",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-!-1"],
        },
        "admin": {
            "token": "a",
            "scopes": ["read", "write"],
        },
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer t"}
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-!-1"},
        headers=headers,
    ).status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-x-1"},
        headers=headers,
    ).status_code == 403


# -- service side: matching -------------------------------------------------------


def test_bang_class_matches_only_a_non_digit():
    client = _client(state_clients=BANG_CLIENTS)
    made = client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-x-eu-1"}, headers=BANG,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-fleet-x-eu-1", headers=BANG
    ).json()["revoked"] is True
    for outside in ("cred-fleet-9-eu-1", "cred-fleet-0-eu-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=BANG,
        ).status_code == 403
        assert client.get(
            "/state/revocations/" + outside, headers=ADMIN
        ).json()["revoked"] is False


def test_bang_and_caret_spellings_match_the_same_ids():
    client = _client(state_clients=BANG_CLIENTS)
    for headers in (BANG, CARET):
        assert client.post(
            "/state/revocations",
            json={"credential_id": "cred-fleet-q-eu-2"},
            headers=headers,
        ).status_code == 200
        assert client.post(
            "/state/revocations",
            json={"credential_id": "cred-fleet-7-eu-2"},
            headers=headers,
        ).status_code == 403


def test_bang_in_the_middle_of_a_class_is_a_literal():
    client = _client(state_clients=BANG_CLIENTS)
    # [a!] names a and a literal bang, it negates nothing.
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-!-1"}, headers=MID,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-a-1"}, headers=MID,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-x-1"}, headers=MID,
    ).status_code == 403


def test_escaped_bang_at_the_front_is_a_literal():
    client = _client(state_clients=BANG_CLIENTS)
    # [\!0] names a literal bang and zero, not a negation.
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-!-1"}, headers=ESCAPED,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-0-1"}, headers=ESCAPED,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-x-1"}, headers=ESCAPED,
    ).status_code == 403


def test_bang_list_views_are_filtered_to_matching_credentials():
    client = _client(state_clients=BANG_CLIENTS)
    for cred in ("cred-fleet-x-eu-a", "cred-fleet-9-eu-a", "cred-fleet-z-eu-b"):
        client.post(
            "/state/revocations", json={"credential_id": cred},
            headers=ADMIN,
        )
    bang_view = client.get("/state/revocations", headers=BANG).json()
    assert [e["credential_id"] for e in bang_view["entries"]] == [
        "cred-fleet-x-eu-a",
        "cred-fleet-z-eu-b",
    ]


def test_bang_client_prunes_only_matching_replay_entries():
    client = _client(state_clients=BANG_CLIENTS)
    for cred, pid in (("cred-fleet-x-eu-a", "p-1"), ("cred-fleet-9-eu-a", "p-2")):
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
        json={"seen_before": "2026-12-01T00:00:00Z"}, headers=BANG,
    )
    assert pruned.json() == {"pruned": 1}
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert [e["credential_id"] for e in admin_view["entries"]] == [
        "cred-fleet-9-eu-a"
    ]


# -- in-process backend -----------------------------------------------------------


def test_bang_remote_stores_work_and_fail_closed():
    backend = InProcessTransport(auth_clients=BANG_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="bang-token"
    )
    assert revocations.revoke("cred-fleet-x-eu-1") is True
    assert revocations.is_revoked("cred-fleet-x-eu-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-fleet-9-eu-1")
    with pytest.raises(RemoteStateError):
        revocations.is_revoked("cred-fleet-9-eu-1")
    replay = RemoteReplayStore(transport=backend, auth_token="bang-token")
    assert replay.check_and_record("cred-fleet-x-eu-1", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-fleet-9-eu-1", "p-2")
    admin = RemoteRevocationList(transport=backend, auth_token="admin-token")
    assert admin.is_revoked("cred-fleet-9-eu-1") is False


# -- registry: bang registrations take effect -------------------------------------


def test_registered_bang_pattern_widens_a_client_set():
    backend = InProcessTransport(auth_clients=BANG_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert registry.register("bang-machine", "cred-[!0-9]-*") is True
    revocations = RemoteRevocationList(
        transport=backend, auth_token="bang-token"
    )
    assert revocations.revoke("cred-x-1") is True
    assert revocations.is_revoked("cred-x-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-9-1")


def test_remote_registry_validates_bang_patterns_locally():
    backend = InProcessTransport(auth_clients=BANG_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(ValueError):
        registry.register("bang-machine", "cred-[!]-*")
    with pytest.raises(ValueError):
        registry.unregister("bang-machine", "cred-[!9-0]-*")
    assert registry.entries() == []


# -- registry: coverage across the two spellings ----------------------------------

COVERAGE_CLIENTS = {
    "bang-admin": {
        "token": "bang-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-[!0-9]-*"],
    },
    "caret-admin": {
        "token": "caret-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-[^0-9]-*"],
    },
    "digit-admin": {
        "token": "digit-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-[0-9]-*"],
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
BANG_ADMIN = {"Authorization": "Bearer bang-admin-token"}
CARET_ADMIN = {"Authorization": "Bearer caret-admin-token"}
DIGIT_ADMIN = {"Authorization": "Bearer digit-admin-token"}


def _register(client, headers, entry):
    return client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": entry},
        headers=headers,
    )


def test_restricted_admin_passes_on_covered_bang_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # The caret spelling of the holder's set, widened in its
    # excluded set, which narrows the admitted set.
    assert _register(client, BANG_ADMIN, "cred-[^0-9a-c]-*").status_code == 200
    # The bang spelling, from a caret holder.
    assert _register(client, CARET_ADMIN, "cred-[!0-9a-c]-*").status_code == 200
    # A positive entry whose characters all sit outside the
    # holder's excluded set, in either spelling.
    assert _register(client, BANG_ADMIN, "cred-[a-c]-*").status_code == 200
    assert _register(client, CARET_ADMIN, "cred-x-*").status_code == 200


def test_restricted_admin_cannot_pass_on_uncovered_bang_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # A digit sits inside the holder's excluded set.
    assert _register(client, BANG_ADMIN, "cred-[0-9]-*").status_code == 403
    # A narrower negation excludes less, so it admits more
    # than the holder does, in either spelling.
    assert _register(client, BANG_ADMIN, "cred-[!0-5]-*").status_code == 403
    assert _register(client, CARET_ADMIN, "cred-[!0-5]-*").status_code == 403
    # A positive holder never covers a negated entry.
    assert _register(client, DIGIT_ADMIN, "cred-[!0-9]-*").status_code == 403
    entries = client.get(
        "/state/registry", headers={"Authorization": "Bearer root-token"}
    ).json()["entries"]
    assert entries == []
