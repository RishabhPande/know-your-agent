"""Tests for ``?`` single-character wildcards in credential patterns.

Glob patterns fixed both ends of an id with literal text, so a
family that differs in exactly one character position, like the
one-digit region codes in ``cred-fleet-9-eu``, could not be named
without also admitting its two-digit siblings, or listing every
id. A ``?`` in the text on either side of a pattern's single
``*`` now stands for exactly one character, whatever it is:
``cred-fleet-?-eu-*`` matches ``cred-fleet-9-eu-1`` and refuses
``cred-fleet-99-eu-1``. A pattern must still carry at least one
literal character, so ``?*`` is a configuration error next to the
bare ``*``. A ``?`` in an entry with no ``*`` is not a wildcard:
that entry is an exact id and the ``?`` is one of its literal
characters. Coverage between patterns stays exact, which the
registry rules use: a holder character covers the entry
character facing it when it is a ``?`` or the same literal, a
holder character reaching past the entry's fixed end must be a
``?`` because it faces the entry's arbitrary middle run, and the
holder's fixed ends together may not be longer than the
entry's. These tests pin the validation, the matching, the
filtered views, the scoped prune, and the registry coverage on
both backends.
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

QUESTION_CLIENTS = {
    "digit-machine": {
        "token": "digit-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-?-eu-*"],
    },
    "year-machine": {
        "token": "year-token",
        "scopes": ["read", "write"],
        "credential_ids": ["*-202?"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
DIGIT = {"Authorization": "Bearer digit-token"}
YEAR = {"Authorization": "Bearer year-token"}
ADMIN = {"Authorization": "Bearer admin-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation -----------------------------------------------------------------


@pytest.mark.parametrize("entry", [
    "cred-fleet-?-eu",
    "cred-?-*",
    "*-202?",
    "??-fleet-*",
    "cred-??-*",
    "a?*?",
])
def test_question_pattern_shapes_pass_validation(entry):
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
    "?*",
    "*?",
    "??*??",
    "?*?",
])
def test_wildcard_only_patterns_are_rejected(entry):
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


def test_question_mark_without_a_star_is_an_exact_id():
    # "cred-?" carries no *, so it is an exact id whose third
    # character happens to be a question mark, not a pattern.
    clients = {
        "machine": {
            "token": "t",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-?"],
        },
        "admin": {
            "token": "a",
            "scopes": ["read", "write"],
        },
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer t"}
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-?"},
        headers=headers,
    ).status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-a"},
        headers=headers,
    ).status_code == 403


# -- service side: matching -------------------------------------------------------


def test_question_pattern_matches_exactly_one_character():
    client = _client(state_clients=QUESTION_CLIENTS)
    made = client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-9-eu-1"}, headers=DIGIT,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-fleet-9-eu-1", headers=DIGIT
    ).json()["revoked"] is True
    # Any single character fits the ?, not just a digit.
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-x-eu-2"}, headers=DIGIT,
    ).status_code == 200
    # Two characters are one too many, none is one too few, and
    # a wrong literal end is outside however the middle fits.
    for outside in ("cred-fleet-99-eu-1", "cred-fleet-eu-1", "cred-fleet-9-us-1"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=DIGIT,
        ).status_code == 403
        assert client.get(
            "/state/revocations/" + outside, headers=ADMIN
        ).json()["revoked"] is False


def test_question_mark_in_the_suffix():
    client = _client(state_clients=QUESTION_CLIENTS)
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-alpha-2026"}, headers=YEAR,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-alpha-20266"}, headers=YEAR,
    ).status_code == 403
    # The ? covers the last digit only; the fixed 202 must hold.
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-alpha-2036"}, headers=YEAR,
    ).status_code == 403


def test_question_list_views_are_filtered_to_matching_credentials():
    client = _client(state_clients=QUESTION_CLIENTS)
    for cred in ("cred-fleet-1-eu-a", "cred-fleet-22-eu-a", "cred-fleet-3-us-a"):
        client.post(
            "/state/revocations", json={"credential_id": cred},
            headers=ADMIN,
        )
    digit_view = client.get("/state/revocations", headers=DIGIT).json()
    assert [e["credential_id"] for e in digit_view["entries"]] == [
        "cred-fleet-1-eu-a",
    ]


def test_question_client_prunes_only_matching_replay_entries():
    client = _client(state_clients=QUESTION_CLIENTS)
    for cred, pid in (("cred-fleet-1-eu-a", "p-1"), ("cred-fleet-22-eu-a", "p-2")):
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
        json={"seen_before": "2026-12-01T00:00:00Z"}, headers=DIGIT,
    )
    assert pruned.json() == {"pruned": 1}
    admin_view = client.get("/state/replay", headers=ADMIN).json()
    assert [e["credential_id"] for e in admin_view["entries"]] == [
        "cred-fleet-22-eu-a"
    ]


# -- in-process backend -----------------------------------------------------------


def test_question_remote_stores_work_and_fail_closed():
    backend = InProcessTransport(auth_clients=QUESTION_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="digit-token"
    )
    assert revocations.revoke("cred-fleet-9-eu-1") is True
    assert revocations.is_revoked("cred-fleet-9-eu-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-fleet-99-eu-1")
    with pytest.raises(RemoteStateError):
        revocations.is_revoked("cred-fleet-99-eu-1")
    replay = RemoteReplayStore(transport=backend, auth_token="year-token")
    assert replay.check_and_record("cred-alpha-2026", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-alpha-20266", "p-2")
    admin = RemoteRevocationList(transport=backend, auth_token="admin-token")
    assert admin.is_revoked("cred-fleet-99-eu-1") is False


# -- registry: question registrations take effect ----------------------------------


def test_registered_question_pattern_widens_a_client_set():
    backend = InProcessTransport(auth_clients=QUESTION_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert registry.register("digit-machine", "cred-fleet-?-us-*") is True
    revocations = RemoteRevocationList(
        transport=backend, auth_token="digit-token"
    )
    assert revocations.revoke("cred-fleet-9-us-1") is True
    assert revocations.is_revoked("cred-fleet-9-us-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-fleet-99-us-1")


def test_remote_registry_validates_question_patterns_locally():
    backend = InProcessTransport(auth_clients=QUESTION_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(ValueError):
        registry.register("digit-machine", "?*")
    with pytest.raises(ValueError):
        registry.unregister("digit-machine", "*?")
    assert registry.entries() == []


# -- registry: coverage with question marks -----------------------------------------

COVERAGE_CLIENTS = {
    "digit-admin": {
        "token": "digit-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-?9-*"],
    },
    "eu-admin": {
        "token": "eu-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-?-eu-*"],
    },
    "any-admin": {
        "token": "any-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-?*-eu"],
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
DIGIT_ADMIN = {"Authorization": "Bearer digit-admin-token"}
EU_ADMIN = {"Authorization": "Bearer eu-admin-token"}
ANY_ADMIN = {"Authorization": "Bearer any-admin-token"}


def _register(client, headers, entry):
    return client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": entry},
        headers=headers,
    )


def test_restricted_admin_passes_on_covered_question_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # The holder's ? takes the entry's literal a, and its
    # literal 9 takes the entry's 9.
    assert _register(client, DIGIT_ADMIN, "cred-a9-*").status_code == 200
    assert _register(client, DIGIT_ADMIN, "cred-a9-eu").status_code == 200
    # A holder pattern passes on the exact ids it matches.
    assert _register(client, EU_ADMIN, "cred-fleet-9-eu-1").status_code == 200
    # The holder's ? reaches one place past the entry's prefix
    # and faces its arbitrary middle run, which a ? may do; the
    # entry's long suffix keeps its shortest matches long
    # enough for the holder's fixed ends.
    assert _register(client, ANY_ADMIN, "cred-*long-eu").status_code == 200


def test_restricted_admin_cannot_pass_on_uncovered_question_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # The entry's ? at the place of the holder's literal 9
    # ranges over characters the 9 refuses.
    assert _register(client, DIGIT_ADMIN, "cred-??-*").status_code == 403
    # The entry's literal x sits where the holder demands a 9.
    assert _register(client, DIGIT_ADMIN, "cred-?x-*").status_code == 403
    # A two-character middle is outside the holder's one.
    assert _register(client, EU_ADMIN, "cred-fleet-99-eu-1").status_code == 403
    # The holder's fixed ends (16 characters) are longer than
    # the entry's shortest matches (9), so the wider both-ends
    # pattern is not covered however its ends look.
    assert _register(client, EU_ADMIN, "cred-*-eu").status_code == 403
    entries = client.get(
        "/state/registry", headers={"Authorization": "Bearer root-token"}
    ).json()["entries"]
    assert entries == []
