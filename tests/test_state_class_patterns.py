"""Tests for ``[...]`` character classes in credential patterns.

The ``?`` wildcard accepts any single character, so a family
whose variable position holds only digits, like the region
codes in ``cred-fleet-9-eu``, could not be named without also
admitting its letter siblings. A ``[...]`` in the text on
either side of a pattern's single ``*`` now stands for exactly
one character from a named set: the brackets hold single
characters and ``lo-hi`` ranges, and a leading ``^`` negates
the set, so ``cred-fleet-[0-9]-eu-*`` matches
``cred-fleet-9-eu-1`` and refuses ``cred-fleet-x-eu-1``. A
class counts as one character position, so the fixed ends
keep their token lengths. A pattern must still carry at least
one literal character or one class, so ``?*`` stays a
configuration error while ``[0-9]*`` passes. An empty,
unterminated, or backwards class is a configuration error, a
range may span at most 256 characters, and there is no
escaping: a class can never name a literal ``]`` and a
pattern can never name a literal ``[``. A ``[`` in an entry
with no ``*`` is not a class: that entry is an exact id and
the bracket is one of its literal characters. Coverage
between patterns stays exact, which the registry rules use:
a class covers a literal it names, a positive class covers
another by set inclusion, a negated class covers a positive
one whose characters all sit outside its excluded set, and
two negated classes compare in reverse. These tests pin the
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

CLASS_CLIENTS = {
    "digit-machine": {
        "token": "digit-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-[0-9]-eu-*"],
    },
    "nondigit-machine": {
        "token": "nondigit-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-[^0-9]-*"],
    },
    "year-machine": {
        "token": "year-token",
        "scopes": ["read", "write"],
        "credential_ids": ["*-[a-c][0-9]"],
    },
    "admin-machine": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
}
DIGIT = {"Authorization": "Bearer digit-token"}
NONDIGIT = {"Authorization": "Bearer nondigit-token"}
YEAR = {"Authorization": "Bearer year-token"}
ADMIN = {"Authorization": "Bearer admin-token"}


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    return TestClient(create_app(public_key, **kwargs))


# -- validation -----------------------------------------------------------------


@pytest.mark.parametrize("entry", [
    "cred-fleet-[0-9]-eu-*",
    "[0-9]*",
    "cred-[^0-9]-*",
    "*-[a-c][0-9]",
    "cred-[a-cx]-*",
    "cred-[-a]-*",
    "cred-[a-]-*",
    "cred-?-[0-9]*",
    "cred-[--0]-*",
])
def test_class_pattern_shapes_pass_validation(entry):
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
    "cred-[]-*",
    "cred-[^]-*",
    "cred-[0-9-*",
    "cred-[9-0]-*",
    "cred-[a-\U00010fff]-*",
    "*[",
    "cred-[0-9]-**",
])
def test_malformed_class_patterns_are_rejected(entry):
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


def test_bracket_without_a_star_is_an_exact_id():
    # "cred-[9]" carries no *, so it is an exact id whose
    # characters happen to include brackets, not a pattern.
    clients = {
        "machine": {
            "token": "t",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-[9]"],
        },
        "admin": {
            "token": "a",
            "scopes": ["read", "write"],
        },
    }
    client = _client(state_clients=clients)
    headers = {"Authorization": "Bearer t"}
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-[9]"},
        headers=headers,
    ).status_code == 200
    assert client.post(
        "/state/revocations", json={"credential_id": "cred-9"},
        headers=headers,
    ).status_code == 403


# -- service side: matching -------------------------------------------------------


def test_class_pattern_matches_only_named_characters():
    client = _client(state_clients=CLASS_CLIENTS)
    made = client.post(
        "/state/revocations",
        json={"credential_id": "cred-fleet-9-eu-1"}, headers=DIGIT,
    )
    assert made.status_code == 200
    assert client.get(
        "/state/revocations/cred-fleet-9-eu-1", headers=DIGIT
    ).json()["revoked"] is True
    # A letter, two digits, and no digit at all are all outside
    # the one-digit class, and a wrong literal end is outside
    # however the class position fits.
    for outside in (
        "cred-fleet-x-eu-1",
        "cred-fleet-99-eu-1",
        "cred-fleet-eu-1",
        "cred-fleet-9-us-1",
    ):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=DIGIT,
        ).status_code == 403
        assert client.get(
            "/state/revocations/" + outside, headers=ADMIN
        ).json()["revoked"] is False


def test_negated_class_matches_everything_it_does_not_exclude():
    client = _client(state_clients=CLASS_CLIENTS)
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-x-1"}, headers=NONDIGIT,
    ).status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-9-1"}, headers=NONDIGIT,
    ).status_code == 403


def test_classes_in_the_suffix_and_side_by_side():
    client = _client(state_clients=CLASS_CLIENTS)
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-alpha-b7"}, headers=YEAR,
    ).status_code == 200
    # d is outside a-c, and a letter cannot fill the digit
    # class beside it.
    for outside in ("cred-alpha-d7", "cred-alpha-bx", "cred-alpha-b77"):
        assert client.post(
            "/state/revocations",
            json={"credential_id": outside}, headers=YEAR,
        ).status_code == 403


def test_class_list_views_are_filtered_to_matching_credentials():
    client = _client(state_clients=CLASS_CLIENTS)
    for cred in ("cred-fleet-1-eu-a", "cred-fleet-x-eu-a", "cred-fleet-3-us-a"):
        client.post(
            "/state/revocations", json={"credential_id": cred},
            headers=ADMIN,
        )
    digit_view = client.get("/state/revocations", headers=DIGIT).json()
    assert [e["credential_id"] for e in digit_view["entries"]] == [
        "cred-fleet-1-eu-a",
    ]


def test_class_client_prunes_only_matching_replay_entries():
    client = _client(state_clients=CLASS_CLIENTS)
    for cred, pid in (("cred-fleet-1-eu-a", "p-1"), ("cred-fleet-x-eu-a", "p-2")):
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
        "cred-fleet-x-eu-a"
    ]


# -- in-process backend -----------------------------------------------------------


def test_class_remote_stores_work_and_fail_closed():
    backend = InProcessTransport(auth_clients=CLASS_CLIENTS)
    revocations = RemoteRevocationList(
        transport=backend, auth_token="digit-token"
    )
    assert revocations.revoke("cred-fleet-9-eu-1") is True
    assert revocations.is_revoked("cred-fleet-9-eu-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-fleet-x-eu-1")
    with pytest.raises(RemoteStateError):
        revocations.is_revoked("cred-fleet-x-eu-1")
    replay = RemoteReplayStore(transport=backend, auth_token="nondigit-token")
    assert replay.check_and_record("cred-x-1", "p-1") is True
    with pytest.raises(RemoteStateError):
        replay.check_and_record("cred-9-1", "p-2")
    admin = RemoteRevocationList(transport=backend, auth_token="admin-token")
    assert admin.is_revoked("cred-fleet-x-eu-1") is False


# -- registry: class registrations take effect ------------------------------------


def test_registered_class_pattern_widens_a_client_set():
    backend = InProcessTransport(auth_clients=CLASS_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert registry.register("digit-machine", "cred-fleet-[0-9]-us-*") is True
    revocations = RemoteRevocationList(
        transport=backend, auth_token="digit-token"
    )
    assert revocations.revoke("cred-fleet-9-us-1") is True
    assert revocations.is_revoked("cred-fleet-9-us-1") is True
    with pytest.raises(RemoteStateError):
        revocations.revoke("cred-fleet-x-us-1")


def test_remote_registry_validates_class_patterns_locally():
    backend = InProcessTransport(auth_clients=CLASS_CLIENTS)
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(ValueError):
        registry.register("digit-machine", "cred-[]-*")
    with pytest.raises(ValueError):
        registry.unregister("digit-machine", "cred-[9-0]-*")
    assert registry.entries() == []


# -- registry: coverage with character classes --------------------------------------

COVERAGE_CLIENTS = {
    "digit-admin": {
        "token": "digit-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-[0-9]-*"],
    },
    "alnum-admin": {
        "token": "alnum-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-[^a-z]-*"],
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
ALNUM_ADMIN = {"Authorization": "Bearer alnum-admin-token"}
ANY_ADMIN = {"Authorization": "Bearer any-admin-token"}


def _register(client, headers, entry):
    return client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": entry},
        headers=headers,
    )


def test_restricted_admin_passes_on_covered_class_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # A narrower range sits inside the holder's digits, and a
    # digit literal is one of the characters the class names.
    assert _register(client, DIGIT_ADMIN, "cred-[3-5]-*").status_code == 200
    assert _register(client, DIGIT_ADMIN, "cred-7-*").status_code == 200
    # The singleton class [7] names exactly the literal 7.
    assert _register(client, DIGIT_ADMIN, "cred-[7]-*").status_code == 200
    # A positive class whose characters all sit outside the
    # negated holder's excluded letters is covered.
    assert _register(client, ALNUM_ADMIN, "cred-[0-9]-*").status_code == 200
    # Two negated classes compare in reverse: excluding every
    # letter covers excluding only the lowercase ones.
    assert _register(client, ALNUM_ADMIN, "cred-[^a-z]-*").status_code == 200
    # The holder's ? reaches one place past the entry's prefix
    # and faces its arbitrary middle run, which a ? may do.
    assert _register(client, ANY_ADMIN, "cred-*long-eu").status_code == 200


def test_restricted_admin_cannot_pass_on_uncovered_class_entries():
    client = _client(state_clients=COVERAGE_CLIENTS)
    # Letters sit outside the holder's digits.
    assert _register(client, DIGIT_ADMIN, "cred-[0-9a-z]-*").status_code == 403
    # The entry's ? ranges over characters the class refuses.
    assert _register(client, DIGIT_ADMIN, "cred-?-*").status_code == 403
    # A negated entry ranges over nearly every character, far
    # outside the holder's finite digits.
    assert _register(client, DIGIT_ADMIN, "cred-[^x]-*").status_code == 403
    # A positive class naming a letter meets the negated
    # holder's excluded set.
    assert _register(client, ALNUM_ADMIN, "cred-[a-c]-*").status_code == 403
    # The negated entry excludes fewer characters than the
    # holder, so it admits the letters n to z, which the
    # holder refuses. (Excluding more, like [^a-z0-9], would
    # be covered: its language is smaller, not larger.)
    assert _register(client, ALNUM_ADMIN, "cred-[^a-m]-*").status_code == 403
    # The holder's class faces the entry's literal dash,
    # which the digits refuse, and its own dash reaches past
    # the entry's prefix into the arbitrary middle run, which
    # only a ? may face.
    assert _register(client, DIGIT_ADMIN, "cred-*-eu").status_code == 403
    entries = client.get(
        "/state/registry", headers={"Authorization": "Bearer root-token"}
    ).json()["entries"]
    assert entries == []
