"""Tests for the persistent credential registry.

The credential registry shipped as an in-memory object held by the
state backend, so a backend restart forgot every runtime
registration while the client configuration those registrations
widen survived, because it is configuration. ``FileCredentialRegistry``
backs the registry with a shared JSON file, the same treatment
``FileRevocationList`` and ``FileReplayStore`` already give the
other two stores: every read reloads, every mutation rewrites
atomically under a lock, a damaged file fails closed, and a missing
file starts empty. ``InProcessTransport`` and the demo service both
gain a ``registry_path`` that builds one, and neither combines it
with a registry instance.
"""

import json

import pytest
from fastapi.testclient import TestClient

from kya import (
    CredentialRegistry,
    FileCredentialRegistry,
    InProcessTransport,
    RemoteCredentialRegistry,
    RemoteRevocationList,
    RemoteStateError,
    generate_keypair,
)
from service.app import create_app

AT = "2026-12-11T00:00:00Z"

CLIENTS = {
    "admin": {"token": "admin-token", "scopes": ["read", "write"]},
    "machine": {
        "token": "machine-token",
        "scopes": ["read", "write"],
        "credential_ids": ["cred-persist-1"],
    },
}


def make_registry(path):
    return FileCredentialRegistry(path)


# -- the file-backed store itself -------------------------------------


def test_missing_file_starts_empty_and_creates_no_file(tmp_path):
    path = tmp_path / "registry.json"
    registry = make_registry(path)
    assert len(registry) == 0
    assert registry.entries() == []
    assert not path.exists()


def test_register_persists_and_a_fresh_instance_sees_it(tmp_path):
    path = tmp_path / "registry.json"
    first = make_registry(path)
    assert first.register(
        "machine", "cred-persist-2", registered_by="admin", registered_at=AT
    ) is True
    second = make_registry(path)
    assert len(second) == 1
    assert second.get("machine", "cred-persist-2") == {
        "client": "machine",
        "credential_id": "cred-persist-2",
        "registered_by": "admin",
        "registered_at": AT,
    }
    assert second.entries_for("machine") == frozenset({"cred-persist-2"})
    assert ("machine", "cred-persist-2") in second


def test_two_live_instances_agree_without_recreating(tmp_path):
    path = tmp_path / "registry.json"
    first = make_registry(path)
    second = make_registry(path)
    first.register("machine", "cred-fleet-*", registered_at=AT)
    assert second.entries_for("machine") == frozenset({"cred-fleet-*"})
    assert second.unregister("machine", "cred-fleet-*") is True
    assert first.entries() == []


def test_reregister_is_a_noop_and_keeps_the_original_entry(tmp_path):
    path = tmp_path / "registry.json"
    registry = make_registry(path)
    assert registry.register(
        "machine", "cred-persist-2", registered_by="admin", registered_at=AT
    ) is True
    text_before = path.read_text(encoding="utf-8")
    assert registry.register(
        "machine", "cred-persist-2",
        registered_by="someone-else", registered_at="2026-12-12T00:00:00Z",
    ) is False
    assert path.read_text(encoding="utf-8") == text_before
    assert registry.get("machine", "cred-persist-2")["registered_by"] == "admin"


def test_unregister_of_a_missing_pair_changes_no_file(tmp_path):
    path = tmp_path / "registry.json"
    registry = make_registry(path)
    assert registry.unregister("machine", "cred-nope") is False
    assert not path.exists()


def test_file_format_is_the_in_memory_format(tmp_path):
    path = tmp_path / "registry.json"
    registry = make_registry(path)
    registry.register("machine", "cred-persist-2", registered_at=AT)
    on_disk = CredentialRegistry.from_json(path.read_text(encoding="utf-8"))
    assert on_disk.entries() == registry.entries()
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == 1


def test_state_moves_freely_between_memory_and_file(tmp_path):
    path = tmp_path / "registry.json"
    memory = CredentialRegistry()
    memory.register("machine", "cred-persist-2", registered_at=AT)
    path.write_text(memory.to_json(), encoding="utf-8")
    registry = make_registry(path)
    assert registry.entries() == memory.entries()


def test_damaged_file_fails_closed_at_construction(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        make_registry(path)


def test_malformed_entries_in_file_fail_closed(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text(
        json.dumps({"version": 1, "entries": [{"client": "machine"}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        make_registry(path)


def test_file_damaged_after_construction_fails_closed_on_read(tmp_path):
    path = tmp_path / "registry.json"
    registry = make_registry(path)
    registry.register("machine", "cred-persist-2", registered_at=AT)
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        registry.entries()


def test_bad_path_is_rejected():
    with pytest.raises(ValueError):
        FileCredentialRegistry("")
    with pytest.raises(ValueError):
        FileCredentialRegistry(None)


def test_path_property_reports_the_given_path(tmp_path):
    path = tmp_path / "registry.json"
    assert make_registry(path).path == str(path)


# -- the in-process backend over a registry file -----------------------


def test_backend_registrations_survive_a_backend_restart(tmp_path):
    path = str(tmp_path / "registry.json")
    backend = InProcessTransport(auth_clients=CLIENTS, registry_path=path)
    admin = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert admin.register("machine", "cred-persist-2") is True

    # A new backend over the same file is the restart: the stores it
    # holds are fresh, but the registry file is not.
    restarted = InProcessTransport(auth_clients=CLIENTS, registry_path=path)
    machine = RemoteRevocationList(
        transport=restarted, auth_token="machine-token"
    )
    machine.revoke("cred-persist-2", reason="reported stolen")
    assert machine.is_revoked("cred-persist-2") is True


def test_backend_without_a_path_still_forgets_on_restart(tmp_path):
    backend = InProcessTransport(auth_clients=CLIENTS)
    admin = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert admin.register("machine", "cred-persist-2") is True
    restarted = InProcessTransport(auth_clients=CLIENTS)
    machine = RemoteRevocationList(
        transport=restarted, auth_token="machine-token"
    )
    with pytest.raises(RemoteStateError):
        machine.revoke("cred-persist-2", reason="reported stolen")


def test_backend_registry_and_registry_path_cannot_be_combined(tmp_path):
    with pytest.raises(ValueError):
        InProcessTransport(
            registry=CredentialRegistry(),
            registry_path=str(tmp_path / "registry.json"),
        )


def test_backend_accepts_a_file_registry_instance_directly(tmp_path):
    path = tmp_path / "registry.json"
    backend = InProcessTransport(
        auth_clients=CLIENTS, registry=FileCredentialRegistry(path)
    )
    admin = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    assert admin.register("machine", "cred-persist-2") is True
    assert len(FileCredentialRegistry(path)) == 1


def test_backend_removal_persists_too(tmp_path):
    path = str(tmp_path / "registry.json")
    backend = InProcessTransport(auth_clients=CLIENTS, registry_path=path)
    admin = RemoteCredentialRegistry(
        transport=backend, auth_token="admin-token"
    )
    admin.register("machine", "cred-persist-2")
    assert admin.unregister("machine", "cred-persist-2") is True
    restarted = InProcessTransport(auth_clients=CLIENTS, registry_path=path)
    admin_again = RemoteCredentialRegistry(
        transport=restarted, auth_token="admin-token"
    )
    assert admin_again.entries() == []


# -- the demo service over a registry file -----------------------------


def build_client(tmp_path, **kwargs):
    _private, public = generate_keypair()
    app = create_app(public, state_clients=CLIENTS, **kwargs)
    return TestClient(app, raise_server_exceptions=False)


def auth(token):
    return {"Authorization": "Bearer %s" % token}


def test_service_registrations_survive_an_app_rebuild(tmp_path):
    path = str(tmp_path / "registry.json")
    client = build_client(tmp_path, registry_path=path)
    response = client.post(
        "/state/registry",
        json={"client": "machine", "credential_id": "cred-persist-2"},
        headers=auth("admin-token"),
    )
    assert response.status_code == 200

    rebuilt = build_client(tmp_path, registry_path=path)
    response = rebuilt.get("/state/registry", headers=auth("admin-token"))
    assert response.status_code == 200
    entries = response.json()["entries"]
    assert [e["credential_id"] for e in entries] == ["cred-persist-2"]

    # And the rebuilt app applies the registration, not just lists it.
    response = rebuilt.post(
        "/state/revocations",
        json={"credential_id": "cred-persist-2"},
        headers=auth("machine-token"),
    )
    assert response.status_code == 200


def test_service_registry_and_registry_path_cannot_be_combined(tmp_path):
    _private, public = generate_keypair()
    with pytest.raises(ValueError):
        create_app(
            public,
            state_clients=CLIENTS,
            registry=CredentialRegistry(),
            registry_path=str(tmp_path / "registry.json"),
        )


def test_service_accepts_a_registry_instance(tmp_path):
    registry = CredentialRegistry()
    registry.register("machine", "cred-persist-2", registered_at=AT)
    client = build_client(tmp_path, registry=registry)
    response = client.get("/state/registry", headers=auth("admin-token"))
    assert response.status_code == 200
    assert len(response.json()["entries"]) == 1


def test_service_with_a_damaged_registry_file_fails_at_build(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text("{broken", encoding="utf-8")
    _private, public = generate_keypair()
    with pytest.raises(ValueError):
        create_app(public, state_clients=CLIENTS, registry_path=str(path))
