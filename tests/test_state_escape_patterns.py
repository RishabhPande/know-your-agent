"""Tests for backslash escapes in credential patterns.

Every pattern special character used to be unnameable as a
literal: a ``?`` inside a pattern could never name a literal
question mark, a class could never name a literal ``]``, and a
pattern could never name a literal ``[`` or ``*``. A backslash
in a pattern's fixed ends now escapes the character after it
into a plain literal, so ``cred-\\*-*`` matches
``cred-*-1`` and refuses ``cred-x-1``, ``cred-\\?-eu-*``
matches only the ids with a literal question mark in that
place, and ``cred-\\[-*`` names a literal bracket. Inside a
class the same rule applies: ``[\\]]`` names a literal closing
bracket, ``[a\\-z]`` names a literal dash instead of the
a-to-z range, and an escaped caret does not negate the set.
An escaped star is not the wildcard, and a star inside a
class is a class character, so only the one unescaped,
unbracketed ``*`` splits a pattern, and a trailing backslash
is a configuration error. An escaped literal counts as a
literal toward the rule that a pattern must carry one, so
``\\**`` passes while ``?*`` still fails. A backslash in an
entry with no wildcard ``*`` is not an escape at all: that
entry is an exact id and the backslash is one of its literal
characters. Coverage stays exact for free, because an escaped
character is an ordinary literal token: a holder of
``cred-\\*-*`` can pass on ``cred-\\*-eu-*`` but not
``cred-?-*``. These tests pin the validation, the matching,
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

ESCAPE_CLIENTS = {
    "star-machine": {
        "token": "star-token",
        "scopes": ["read", "write"],
        "credential_ids": [r"cred-\*-*"],
    },
    "question-machine": {
        "token": "question-token",
        "scopes": ["read", "write"],
        "credential_ids": [r"cred-\?-eu-*"],
    },
    "bracket-machine": {
        "token": "bracket-token",
        "scopes": ["read", "write"],
        "credential_ids": [r"cred-\[-*"],
    },
    "class-machine": {
        "token": "class-token",
        "scopes": ["read", "write"],
        "credential_ids": [r"cred-[\]]-*", r"cred-[a\-z]-*"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
STAR = {"Authorization": "Bearer star-token"}
QUESTION = {"Authorization": "Bearer question-token"}
BRACKET = {"Authorization": "Bearer bracket-token"}
CLASS = {"Authorization": "Bearer class-token"}
ADMIN = {"Authorization": "Bearer admin-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation -----------------------------------------------------------------


@pytest.mark.parametrize("entry", [
    r"cred-\*-*",
    r"cred-\?-eu-*",
    r"cred-\[-*",
    r"cred-\\-*",
    r"cred-[\]]-*",
    r"cred-[a\-z]-*",
    r"cred-[\^0]-*",
    r"cred-[*]-*",
    r"\**",
    r"cred-\*\?-*",
])
def test_escape_pattern_shapes_pass_validation(entry):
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
    "cred-**",
    "cred-*-\\",
    r"cred-[a\]*",
    "?*",
    "*",
])
def test_malformed_escape_patterns_are_rejected(entry):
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


def test_backslash_without_a_star_is_an_exact_id():
    # r"cred-\d-1" carries no wildcard *, so it is an exact id
    # whose characters happen to include a backslash, not a
    # pattern with an escaped d.
    clients = {
        "machine": {
            "token": "t",
            "scopes": ["read", "write"],
            "credential_ids": [r"cred-\d-1"],
        },
        "admin": {
            "token": "a",
            "scopes": ["read", "write"],
        },
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer t"}
    assert client.post(
        "/state/revocations", json={"credential_id": r"cred-\d-1"},
        headers=headers,
    ).status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-d-1"},
        headers=headers,
    ).status_code == 403


# -- service side: matching -------------------------------------------------------


def test_escaped_star_matches_only_a_literal_star():
    client = _client(state_clients=ESCAPE_CLIENTS)
    made = client.post(
        "/state/revocations",
        json={"credential_id": "cred-*-1"}, headers=STAR,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-*-1", headers=STAR
    ).json()["revoked"] is True
    for outside in ("cred-x-1", "cred--1", "cred-**-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=STAR,
        ).status_code == 403
        assert client.get(
            "/state/revocations/" + outside, headers=ADMIN
        ).json()["revoked"] is False


def test_escaped_question_mark_matches_only_a_literal_question_mark():
    client = _client(state_clients=ESCAPE_CLIENTS)
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-?-eu-1"}, headers=QUESTION,
    ).status_code == 200
    for outside in ("cred-9-eu-1", "cred-x-eu-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=QUESTION,
        ).status_code == 403


def test_escaped_bracket_matches_only_a_literal_bracket():
    client = _client(state_clients=ESCAPE_CLIENTS)
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-[-1"}, headers=BRACKET,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-x-1"}, headers=BRACKET,
    ).status_code == 403


def test_escapes_inside_a_class():
    client = _client(state_clients=ESCAPE_CLIENTS)
    # [\]] names a literal closing bracket.
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-]-1"}, headers=CLASS,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-x-1"}, headers=CLASS,
    ).status_code == 403
    # [a\-z] names a, a literal dash, and z, not the range.
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred---1"}, headers=CLASS,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-m-1"}, headers=CLASS,
    ).status_code == 403


def test_escape_list_views_are_filtered_to_matching_credentials():
    client = _client(state_clients=ESCAPE_CLIENTS)
    for cred in ("cred-*-a", "cred-x-a", "cred-*-b"):
        client.post(
            "/state/revocations", json={"credential_id": cred},
            headers=ADMIN,
        )
    star_view = client.get("/state/revocations", headers=STAR).json()
    assert [e["credential_id"] for e in star_view["entries"]] == [
        "cred-*-a",
        "cred-*-b",
    ]


def test_escape_client_prunes_only_matching_replay_entries():
    client = _client(state_clients=ESCAPE_CLIENTS)
    for cred, pid in (("cred-*-a", "p-1"), ("cred-x-a", "p-2")):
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
        json={"seen_before": "2026-12-01T00:00:00Z"}, headers=STAR,
    )
    assert pruned.json() == {"pruned": 1}
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert [e["credential_id"] for e in admin_view["entries"]] == [
        "cred-x-a"
    ]


# -- in-process backend -----------------------------------------------------------


def test_escape_remote_stores_work_and_fail_closed():
    backend = InProcessTransport(auth_clients=ESCAPE_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="star-token"
    )
    assert revocations.revoke("cred-*-1") is True
    assert revocations.is_revoked("cred-*-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-x-1")
    with pytest.raises(RemoteStateError):
        revocations.is_revoked("cred-x-1")
    replay = RemoteReplayStore(transport=backend, auth_token="bracket-token")
    assert replay.check_and_record("cred-[-1", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-x-1", "p-2")
    admin = RemoteRevocationList(transport=backend, auth_token="admin-token")
    assert admin.is_revoked("cred-x-1") is False


# -- registry: escape registrations take effect -----------------------------------


def test_registered_escape_pattern_widens_a_client_set():
    backend = InProcessTransport(auth_clients=ESCAPE_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert registry.register("star-machine", r"cred-\?-eu-*") is True
    revocations = RemoteRevocationList(
        transport=backend, auth_token="star-token"
    )
    assert revocations.revoke("cred-?-eu-1") is True
    assert revocations.is_revoked("cred-?-eu-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-9-eu-1")


def test_remote_registry_validates_escape_patterns_locally():
    backend = InProcessTransport(auth_clients=ESCAPE_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(ValueError):
        registry.register("star-machine", "cred-*-\\")
    with pytest.raises(ValueError):
        registry.unregister("star-machine", "cred-**")
    assert registry.entries() == []


# -- registry: coverage with escaped literals -------------------------------------

COVERAGE_CLIENTS = {
    "star-admin": {
        "token": "star-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": [r"cred-\*-*"],
    },
    "any-admin": {
        "token": "any-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-?-*"],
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
STAR_ADMIN = {"Authorization": "Bearer star-admin-token"}
ANY_ADMIN = {"Authorization": "Bearer any-admin-token"}


def _register(client, headers, entry):
    return client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": entry},
        headers=headers,
    )


def test_restricted_admin_passes_on_covered_escape_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # The same escaped star, narrowed by a suffix.
    assert _register(client, STAR_ADMIN, r"cred-\*-eu-*").status_code == 200
    # An exact id the holder's pattern matches.
    assert _register(client, ANY_ADMIN, "cred-x-9").status_code == 200
    # The holder's ? covers the entry's literal star.
    assert _register(client, ANY_ADMIN, r"cred-\*-*").status_code == 200


def test_restricted_admin_cannot_pass_on_uncovered_escape_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # The entry's ? also admits characters that are not stars.
    assert _register(client, STAR_ADMIN, "cred-?-*").status_code == 403
    # A different literal sits where the holder needs its star.
    assert _register(client, STAR_ADMIN, "cred-x-*").status_code == 403
    # An escaped question mark is a literal ?, which the
    # holder's literal star does not cover.
    assert _register(client, STAR_ADMIN, r"cred-\?-eu-*").status_code == 403
    entries = client.get(
        "/state/registry", headers={"Authorization": "Bearer root-token"}
    ).json()["entries"]
    assert entries == []
