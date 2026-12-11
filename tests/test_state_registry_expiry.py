"""Tests for expiring credential registry registrations.

A registration used to widen a client's effective credential set
forever, until somebody remembered to remove it. A registration
can now carry an expires_at: once that time passes it stops
widening the set on the registry itself, on the file-backed
registry, on the InProcessTransport backend, and on the demo
service, even before prune_expired drops the entry. A
registration with no expires_at never expires, entries written
before expiry existed load unchanged, and a bad expiry is a
ValueError at register or load time, never a silent grant.
"""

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
    "reader": {
        "token": "reader-token",
        "scopes": ["read"],
    },
}
ADMIN = {"Authorization": "Bearer admin-token"}
MACHINE = {"Authorization": "Bearer machine-token"}
READER = {"Authorization": "Bearer reader-token"}
PAST = "2000-01-01T00:00:00Z"
PAST_END = "2000-01-02T00:00:00Z"
FAR = "2999-01-01T00:00:00Z"


def _client(**kwargs):
    _private_key, public_key = generate_keypair()
    app = create_app(public_key, state_clients=CLIENTS, **kwargs)
    return TestClient(app, raise_server_exceptions=False)


def _backend():
    return InProcessTransport(auth_clients=CLIENTS)


# -- the registry store itself ------------------------------------


def test_register_with_expiry_records_normalized_expiry():
    registry = CredentialRegistry()
    assert registry.register(
        "machine", "cred-m-2", registered_by="admin",
        registered_at=PAST, expires_at=FAR,
    ) is True
    entry = registry.get("machine", "cred-m-2")
    assert entry["expires_at"] == FAR
    assert entry["registered_at"] == PAST


def test_register_without_expiry_has_no_expiry_key():
    registry = CredentialRegistry()
    registry.register("machine", "cred-m-2", registered_at=PAST)
    assert "expires_at" not in registry.get("machine", "cred-m-2")


def test_entries_for_drops_registration_after_its_expiry():
    registry = CredentialRegistry()
    registry.register(
        "machine", "cred-m-2", registered_at=PAST, expires_at=PAST_END
    )
    assert registry.entries_for("machine") == frozenset()
    assert len(registry) == 1


def test_entries_for_keeps_live_and_unexpiring_registrations():
    registry = CredentialRegistry()
    registry.register(
        "machine", "cred-m-2", registered_at=PAST, expires_at=FAR
    )
    registry.register("machine", "cred-m-3", registered_at=PAST)
    assert registry.entries_for("machine") == frozenset(
        {"cred-m-2", "cred-m-3"}
    )


def test_entries_for_now_argument_asks_about_a_moment():
    registry = CredentialRegistry()
    registry.register(
        "machine", "cred-m-2",
        registered_at="2026-01-01T00:00:00Z",
        expires_at="2026-06-01T00:00:00Z",
    )
    from datetime import datetime, timezone

    before = datetime(2026, 3, 1, tzinfo=timezone.utc)
    after = datetime(2026, 7, 1, tzinfo=timezone.utc)
    assert registry.entries_for("machine", now=before) == frozenset({"cred-m-2"})
    assert registry.entries_for("machine", now=after) == frozenset()


def test_expiry_at_the_exact_moment_still_counts():
    registry = CredentialRegistry()
    registry.register(
        "machine", "cred-m-2",
        registered_at="2026-01-01T00:00:00Z",
        expires_at="2026-06-01T00:00:00Z",
    )
    from datetime import datetime, timezone

    moment = datetime(2026, 6, 1, tzinfo=timezone.utc)
    assert registry.entries_for("machine", now=moment) == frozenset({"cred-m-2"})


def test_register_rejects_expiry_not_after_registration():
    registry = CredentialRegistry()
    with pytest.raises(ValueError):
        registry.register(
            "machine", "cred-m-2", registered_at=PAST, expires_at=PAST
        )
    with pytest.raises(ValueError):
        registry.register(
            "machine", "cred-m-2", registered_at=PAST_END, expires_at=PAST
        )
    assert len(registry) == 0


def test_register_rejects_a_malformed_expiry():
    registry = CredentialRegistry()
    with pytest.raises(ValueError):
        registry.register("machine", "cred-m-2", expires_at="not-a-time")
    assert len(registry) == 0


def test_duplicate_register_keeps_the_original_expiry():
    registry = CredentialRegistry()
    registry.register(
        "machine", "cred-m-2", registered_at=PAST, expires_at=FAR
    )
    assert registry.register(
        "machine", "cred-m-2", registered_at=PAST, expires_at=PAST_END
    ) is False
    assert registry.get("machine", "cred-m-2")["expires_at"] == FAR


def test_json_round_trip_preserves_expiry():
    registry = CredentialRegistry()
    registry.register(
        "machine", "cred-m-2", registered_by="admin",
        registered_at=PAST, expires_at=FAR,
    )
    registry.register("machine", "cred-m-3", registered_at=PAST)
    restored = CredentialRegistry.from_json(registry.to_json())
    assert restored.to_dict() == registry.to_dict()
    assert restored.get("machine", "cred-m-2")["expires_at"] == FAR


def test_old_entry_without_expiry_still_loads():
    registry = CredentialRegistry.from_dict({
        "version": 1,
        "entries": [{
            "client": "machine",
            "credential_id": "cred-m-2",
            "registered_by": "admin",
            "registered_at": PAST,
        }],
    })
    assert registry.entries_for("machine") == frozenset({"cred-m-2"})


def test_load_rejects_a_bad_expiry():
    with pytest.raises(ValueError):
        CredentialRegistry.from_dict({
            "version": 1,
            "entries": [{
                "client": "machine",
                "credential_id": "cred-m-2",
                "registered_by": "admin",
                "registered_at": PAST,
                "expires_at": "junk",
            }],
        })


def test_prune_expired_drops_only_expired_entries():
    registry = CredentialRegistry()
    registry.register(
        "machine", "cred-old", registered_at=PAST, expires_at=PAST_END
    )
    registry.register(
        "machine", "cred-live", registered_at=PAST, expires_at=FAR
    )
    registry.register("machine", "cred-plain", registered_at=PAST)
    assert registry.prune_expired() == 1
    assert registry.get("machine", "cred-old") is None
    assert len(registry) == 2
    assert registry.prune_expired() == 0


# -- the file-backed registry -------------------------------------


def test_file_registry_expiry_survives_a_reload(tmp_path):
    path = str(tmp_path / "registry.json")
    registry = FileCredentialRegistry(path)
    registry.register(
        "machine", "cred-m-2", registered_at=PAST, expires_at=PAST_END
    )
    registry.register(
        "machine", "cred-m-3", registered_at=PAST, expires_at=FAR
    )
    reloaded = FileCredentialRegistry(path)
    assert reloaded.entries_for("machine") == frozenset({"cred-m-3"})
    assert reloaded.get("machine", "cred-m-2")["expires_at"] == PAST_END


def test_file_registry_prune_expired_persists(tmp_path):
    path = str(tmp_path / "registry.json")
    registry = FileCredentialRegistry(path)
    registry.register(
        "machine", "cred-old", registered_at=PAST, expires_at=PAST_END
    )
    assert registry.prune_expired() == 1
    assert FileCredentialRegistry(path).get("machine", "cred-old") is None


# -- the in-process backend ---------------------------------------


def test_backend_expired_registration_does_not_widen_the_set():
    backend = _backend()
    registry = RemoteCredentialRegistry(transport=backend, auth_token="admin-token")
    registry.register(
        "machine", "cred-m-2", registered_at=PAST, expires_at=PAST_END
    )
    store = RemoteRevocationList(transport=backend, auth_token="machine-token")
    with pytest.raises(RemoteStateError):
        store.revoke("cred-m-2", reason="reported stolen")


def test_backend_live_registration_widens_the_set():
    backend = _backend()
    registry = RemoteCredentialRegistry(transport=backend, auth_token="admin-token")
    assert registry.register(
        "machine", "cred-m-2", registered_at=PAST, expires_at=FAR
    ) is True
    entry = registry.entries()[0]
    assert entry["expires_at"] == FAR
    store = RemoteRevocationList(transport=backend, auth_token="machine-token")
    store.revoke("cred-m-2", reason="reported stolen")
    assert store.is_revoked("cred-m-2") is True


def test_backend_remote_prune_expired_reports_the_count():
    backend = _backend()
    registry = RemoteCredentialRegistry(transport=backend, auth_token="admin-token")
    registry.register(
        "machine", "cred-old", registered_at=PAST, expires_at=PAST_END
    )
    registry.register(
        "machine", "cred-live", registered_at=PAST, expires_at=FAR
    )
    assert registry.prune_expired() == 1
    assert [e["credential_id"] for e in registry.entries()] == ["cred-live"]


def test_backend_register_rejects_a_bad_expiry_locally():
    backend = _backend()
    registry = RemoteCredentialRegistry(transport=backend, auth_token="admin-token")
    with pytest.raises(ValueError):
        registry.register("machine", "cred-m-2", expires_at="junk")
    assert registry.entries() == []


# -- the demo service ---------------------------------------------


def test_service_expired_registration_does_not_widen_the_set():
    client = _client()
    response = client.post(
        "/state/registry",
        json={
            "client": "machine", "credential_id": "cred-m-2",
            "registered_at": PAST, "expires_at": PAST_END,
        },
        headers=ADMIN,
    )
    assert response.status_code == 200
    assert response.json()["entry"]["expires_at"] == PAST_END
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-m-2"},
        headers=MACHINE,
    ).status_code == 403


def test_service_live_registration_widens_the_set():
    client = _client()
    response = client.post(
        "/state/registry",
        json={
            "client": "machine", "credential_id": "cred-m-2",
            "registered_at": PAST, "expires_at": FAR,
        },
        headers=ADMIN,
    )
    assert response.status_code == 200
    assert client.post(
        "/state/revocations",
        json={"credential_id": "cred-m-2"},
        headers=MACHINE,
    ).status_code == 200


def test_service_bad_expiry_is_a_422_and_registers_nothing():
    client = _client()
    response = client.post(
        "/state/registry",
        json={
            "client": "machine", "credential_id": "cred-m-2",
            "registered_at": PAST, "expires_at": PAST,
        },
        headers=ADMIN,
    )
    assert response.status_code == 422
    assert client.get("/state/registry", headers=ADMIN).json()["entries"] == []


def test_service_prune_expired_drops_expired_entries():
    client = _client()
    client.post(
        "/state/registry",
        json={
            "client": "machine", "credential_id": "cred-old",
            "registered_at": PAST, "expires_at": PAST_END,
        },
        headers=ADMIN,
    )
    client.post(
        "/state/registry",
        json={
            "client": "machine", "credential_id": "cred-live",
            "registered_at": PAST, "expires_at": FAR,
        },
        headers=ADMIN,
    )
    response = client.post("/state/registry/prune-expired", headers=ADMIN)
    assert response.status_code == 200
    assert response.json() == {"pruned": 1}
    entries = client.get("/state/registry", headers=ADMIN).json()["entries"]
    assert [e["credential_id"] for e in entries] == ["cred-live"]


def test_service_prune_expired_needs_the_write_scope():
    client = _client()
    response = client.post("/state/registry/prune-expired", headers=READER)
    assert response.status_code == 403
