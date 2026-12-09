"""Tests for the credential registry.

A state client's credential set used to live only in the backend
configuration: a credential minted under a prefix no client held
extended nobody's set until the configuration was edited. The
backend now also holds a CredentialRegistry, runtime
registrations that add one credential entry to one named client's
effective set. These tests pin the shape on the service and on
the InProcessTransport backend: a registration takes effect on
the next call everywhere the set is used (per-credential checks,
filtered list views, scoped prune), administration needs the
broad scopes, no client may administer its own set, a restricted
administrator passes on only what it holds, the registry exists
only in per-client mode, and the registry store itself validates
strictly on load.
"""

import pytest
from fastapi.testclient import TestClient

from kya import (
    CREDENTIAL_REGISTRY_VERSION,
    CredentialRegistry,
    InProcessTransport,
    RemoteCredentialRegistry,
    RemoteReplayStore,
    RemoteRevocationList,
    RemoteStateError,
    generate_keypair,
)
from service.app import create_app

CLIENTS = {
    "admin": {
        "token": "admin-token",
        "scopes": ["read", "write"],
    },
    "machine": {
        "token": "machine-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-m-1"],
    },
    "fleet-admin": {
        "token": "fleet-admin-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-fleet-*"],
    },
    "reader": {
        "token": "reader-token",
        "scopes": ["read"],
    },
    "store-writer": {
        "token": "store-writer-token",
        "scopes": ["revocations:write"],
    },
}
ADMIN = {"Authorization": "Bearer admin-token"}
MACHINE = {"Authorization": "Bearer machine-token"}
FLEET_ADMIN = {"Authorization": "Bearer fleet-admin-token"}
READER = {"Authorization": "Bearer reader-token"}
STORE_WRITER = {"Authorization": "Bearer store-writer-token"}


def _client(state_clients=CLIENTS, **kwargs):
    _private_key, public_key = generate_keypair()
    app = create_app(public_key, state_clients=state_clients, **kwargs)
    return TestClient(app, raise_server_exceptions=False)


def _backend():
    return InProcessTransport(auth_clients=CLIENTS)


def _register(client, headers, target="machine", entry="cred-m-2"):
    return client.post(
        "/state/registry",
        json={"client": target, "credential_id": entry},
        headers=headers,
    )


# -- the registry store itself ------------------------------------


def test_registry_register_and_entries_for():
    registry = CredentialRegistry()
    assert registry.register("machine", "cred-m-2", registered_by="admin") is True
    assert registry.register("machine", "cred-m-2", registered_by="admin") is False
    assert registry.entries_for("machine") == frozenset({"cred-m-2"})
    assert registry.entries_for("other") == frozenset()
    assert len(registry) == 1
    entry = registry.get("machine", "cred-m-2")
    assert entry["registered_by"] == "admin"
    assert entry["registered_at"].endswith("Z")


def test_registry_unregister():
    registry = CredentialRegistry()
    registry.register("machine", "cred-m-2")
    assert registry.unregister("machine", "cred-m-2") is True
    assert registry.unregister("machine", "cred-m-2") is False
    assert registry.entries_for("machine") == frozenset()


def test_registry_register_validates_arguments():
    registry = CredentialRegistry()
    with pytest.raises(ValueError):
        registry.register("", "cred-m-2")
    with pytest.raises(ValueError):
        registry.register("machine", "*")
    with pytest.raises(ValueError):
        registry.register("machine", "cred-*-x")
    with pytest.raises(ValueError):
        registry.register("machine", "cred-m-2", registered_at="not-a-time")
    assert len(registry) == 0


def test_registry_json_round_trip():
    registry = CredentialRegistry()
    registry.register(
        "machine", "cred-m-2", registered_by="admin",
        registered_at="2026-12-09T00:00:00Z",
    )
    registry.register("machine", "cred-x-*", registered_by="admin")
    restored = CredentialRegistry.from_json(registry.to_json())
    assert restored.to_dict() == registry.to_dict()
    assert restored.to_dict()["version"] == CREDENTIAL_REGISTRY_VERSION


def test_registry_from_dict_rejects_bad_data():
    with pytest.raises(ValueError):
        CredentialRegistry.from_dict({"version": 99, "entries": []})
    with pytest.raises(ValueError):
        CredentialRegistry.from_dict({"version": 1, "entries": [], "extra": 1})
    with pytest.raises(ValueError):
        CredentialRegistry.from_dict({"version": 1, "entries": "nope"})
    entry = {
        "client": "machine",
        "credential_id": "cred-m-2",
        "registered_by": "admin",
        "registered_at": "2026-12-09T00:00:00Z",
    }
    with pytest.raises(ValueError):
        CredentialRegistry.from_dict(
            {"version": 1, "entries": [entry, dict(entry)]}
        )
    with pytest.raises(ValueError):
        CredentialRegistry.from_dict(
            {"version": 1, "entries": [dict(entry, credential_id="*")]}
        )
    with pytest.raises(ValueError):
        CredentialRegistry.from_json("not json")


# -- service: registration takes effect ----------------------------


def test_service_registration_widens_machine_set():
    client = _client()
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-m-2"},
        headers=MACHINE,
    ).status_code == 403
    response = _register(client, ADMIN)
    assert response.status_code == 200
    assert response.json()["registered"] is True
    assert response.json()["entry"]["registered_by"] == "admin"
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-m-2"},
        headers=MACHINE,
    ).status_code == 200
    lookup = client.get("/state/revocations/cred-m-2", headers=MACHINE)
    assert lookup.status_code == 200
    assert lookup.json()["revoked"] is True


def test_service_registration_is_idempotent():
    client = _client()
    assert _register(client, ADMIN).json()["registered"] is True
    again = _register(client, ADMIN)
    assert again.status_code == 200
    assert again.json()["registered"] is False
    listing = client.get("/state/registry", headers=ADMIN)
    assert len(listing.json()["entries"]) == 1


def test_service_removal_takes_the_grant_back():
    client = _client()
    _register(client, ADMIN)
    removed = client.post(
        "/state/registry/remove",
        json={"client": "machine", "credential_id": "cred-m-2"},
        headers=ADMIN,
    )
    assert removed.status_code == 200
    assert removed.json()["removed"] is True
    assert client.get(
        "/state/revocations/cred-m-2", headers=MACHINE
    ).status_code == 403
    again = client.post(
        "/state/registry/remove",
        json={"client": "machine", "credential_id": "cred-m-2"},
        headers=ADMIN,
    )
    assert again.json()["removed"] is False


def test_service_registered_pattern_covers_new_ids():
    client = _client()
    _register(client, ADMIN, entry="cred-new-*")
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-new-7"},
        headers=MACHINE,
    ).status_code == 200


def test_service_list_view_includes_registered_credentials():
    client = _client()
    client.post(
        "/state/revocations",
        json={"credential_id": "cred-m-2"},
        headers=ADMIN,
    )
    before = client.get("/state/revocations", headers=MACHINE)
    assert before.json()["entries"] == []
    _register(client, ADMIN)
    after = client.get("/state/revocations", headers=MACHINE)
    assert [e["credential_id"] for e in after.json()["entries"]] == ["cred-m-2"]


def test_service_scoped_prune_covers_registered_credentials():
    client = _client()
    client.post(
        "/state/replay/check-and-record",
        json={
            "credential_id": "cred-m-2",
            "presentation_id": "order-1",
            "seen_at": "2026-01-01T00:00:00Z",
        },
        headers=ADMIN,
    )
    _register(client, ADMIN)
    pruned = client.post(
        "/state/replay/prune",
        json={"seen_before": "2026-06-01T00:00:00Z"},
        headers=MACHINE,
    )
    assert pruned.status_code == 200
    assert pruned.json()["pruned"] == 1


# -- service: administration rules ---------------------------------


def test_service_no_self_registration():
    client = _client()
    response = _register(client, ADMIN, target="admin", entry="cred-z-1")
    assert response.status_code == 403
    assert client.get("/state/registry", headers=ADMIN).json()["entries"] == []


def test_service_restricted_admin_passes_on_only_what_it_holds():
    client = _client()
    ok = _register(client, FLEET_ADMIN, entry="cred-fleet-9")
    assert ok.status_code == 200
    assert ok.json()["registered"] is True
    narrower = _register(client, FLEET_ADMIN, entry="cred-fleet-eu-*")
    assert narrower.status_code == 200
    outside = _register(client, FLEET_ADMIN, entry="cred-other-1")
    assert outside.status_code == 403
    wider = _register(client, FLEET_ADMIN, entry="cred-*")
    assert wider.status_code == 422 or wider.status_code == 403
    entries = client.get("/state/registry", headers=ADMIN).json()["entries"]
    assert {e["credential_id"] for e in entries} == {
        "cred-fleet-9",
        "cred-fleet-eu-*",
    }


def test_service_registry_needs_broad_scopes():
    client = _client()
    assert _register(client, READER).status_code == 403
    assert _register(client, STORE_WRITER).status_code == 403
    assert client.get("/state/registry", headers=READER).status_code == 200
    assert client.get(
        "/state/registry", headers=STORE_WRITER
    ).status_code == 403


def test_service_registry_unknown_client_and_bad_entry_are_422():
    client = _client()
    assert _register(client, ADMIN, target="ghost").status_code == 422
    assert _register(client, ADMIN, entry="*").status_code == 422
    assert _register(client, ADMIN, entry="cred-*-x").status_code == 422


def test_service_registry_unknown_token_is_401():
    client = _client()
    response = client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": "cred-m-2"},
        headers={"Authorization": "Bearer nope"},
    )
    assert response.status_code == 401


def test_service_registry_requires_per_client_mode():
    _private_key, public_key = generate_keypair()
    open_app = TestClient(
        create_app(public_key), raise_server_exceptions=False
    )
    response = open_app.post(
        "/state/registry",
        json={"client": "machine", "credential_id": "cred-m-2"},
    )
    assert response.status_code == 422
    shared_app = TestClient(
        create_app(public_key, state_token="shared-token"),
        raise_server_exceptions=False,
    )
    response = shared_app.post(
        "/state/registry",
        json={"client": "machine", "credential_id": "cred-m-2"},
        headers={"Authorization": "Bearer shared-token"},
    )
    assert response.status_code == 422
    assert shared_app.get(
        "/state/registry", headers={"Authorization": "Bearer shared-token"}
    ).json()["entries"] == []


def test_service_registration_survives_token_rotation():
    rotated = {
        "admin": {"token": "admin-token", "scopes": ["read", "write"]},
        "machine": {
            "token": "machine-new-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-m-1"],
            "previous_token": "machine-old-token",
            "previous_token_expires_at": "2100-01-01T00:00:00Z",
        },
    }
    client = _client(state_clients=rotated)
    _register(client, ADMIN)
    old = {"Authorization": "Bearer machine-old-token"}
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-m-2"},
        headers=old,
    ).status_code == 200


# -- in-process backend and remote client --------------------------


def test_backend_registration_widens_machine_set():
    backend = _backend()
    machine = RemoteRevocationList(
        transport=backend, auth_token="machine-token"
    )
    with pytest.raises(RemoteStateError):
        machine.revoke("cred-m-2")
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert registry.register("machine", "cred-m-2") is True
    assert registry.register("machine", "cred-m-2") is False
    machine.revoke("cred-m-2")
    assert machine.is_revoked("cred-m-2") is True
    assert registry.unregister("machine", "cred-m-2") is True
    with pytest.raises(RemoteStateError):
        machine.is_revoked("cred-m-2")


def test_backend_registry_rules_match_service():
    backend = _backend()
    own = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(RemoteStateError):
        own.register("admin", "cred-z-1")
    fleet = RemoteCredentialRegistry(
        transport=backend, auth_token="fleet-admin-token"
    )
    assert fleet.register("machine", "cred-fleet-3") is True
    with pytest.raises(RemoteStateError):
        fleet.register("machine", "cred-other-1")
    reader = RemoteCredentialRegistry(
        transport=backend, auth_token="reader-token"
    )
    with pytest.raises(RemoteStateError):
        reader.register("machine", "cred-m-9")
    with pytest.raises(ValueError):
        own.register("ghost", "cred-m-9")
    with pytest.raises(ValueError):
        own.register("machine", "*")


def test_backend_registered_entries_filter_list_and_prune():
    backend = _backend()
    admin_revocations = RemoteRevocationList(
        transport=backend, auth_token="admin-token"
    )
    admin_revocations.revoke("cred-m-2")
    admin_replay = RemoteReplayStore(
        transport=backend, auth_token="admin-token"
    )
    admin_replay.check_and_record(
        "cred-m-2", "order-1", seen_at="2026-01-01T00:00:00Z"
    )
    machine = RemoteRevocationList(
        transport=backend, auth_token="machine-token"
    )
    assert machine.entries() == []
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    registry.register("machine", "cred-m-2")
    assert [e["credential_id"] for e in machine.entries()] == ["cred-m-2"]
    machine_replay = RemoteReplayStore(
        transport=backend, auth_token="machine-token"
    )
    assert machine_replay.prune(seen_before="2026-06-01T00:00:00Z") == 1


def test_remote_registry_validates_locally():
    backend = _backend()
    registry = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    with pytest.raises(ValueError):
        registry.register("machine", "cred-m-2", registered_at="junk")
    with pytest.raises(ValueError):
        registry.unregister("machine", "*")
    assert registry.entries() == []
    assert registry.entries_for("machine") == frozenset()
    assert len(registry) == 0


def test_remote_registry_unknown_token_fails_closed():
    backend = _backend()
    with pytest.raises(RemoteStateError):
        RemoteCredentialRegistry(transport=backend, auth_token="nope")
