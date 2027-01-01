"""FastAPI demo service for Know Your Agent.

This is the merchant side of the toolkit: a small HTTP service that
verifies agent credentials and authorizes purchases against them, using
exactly the same fail-closed checks as the library. It holds no private
keys and issues no credentials. It trusts one issuer public key, given
to ``create_app()`` at startup, plus a ``RevocationList`` and, optionally,
an ``AuditLog``.

Endpoints:

- ``GET /health``: liveness, no credential needed.
- ``POST /verify``: verify one credential, returns ``ok`` and ``reason``.
- ``POST /verify-chain``: verify a delegation chain, same shape.
- ``POST /checkout``: verify a credential and check one purchase against
  its scope, returns ``accepted`` and ``reason``. An optional
  ``presentation_id`` turns on replay protection for that presentation:
  the same id authorized twice under one credential is rejected as
  ``replay``.
- ``POST /checkout-chain``: verify every delegation link, then check the leaf purchase scope.
  ``presentation_id`` works the same way, keyed by the leaf credential.
- ``POST /revoke``: revoke a credential id (or a full credential, which
  also records the revocation in the audit log when one is configured).
- ``GET /audit``: the audit log entries plus their verification result,
  when an audit log is configured; 404 otherwise.
- ``GET/POST /state/revocations``, ``GET /state/revocations/<id>``,
  ``GET /state/replay``, ``POST /state/replay/check-and-record``,
  ``POST /state/replay/lookup``, ``POST /state/replay/prune``: this
  service's revocation list and replay store served as the shared
  backend that ``RemoteRevocationList`` and ``RemoteReplayStore`` in
  ``kya/remote.py`` check against, so machines that cannot share a
  file can still share one state. When ``create_app()`` is given a
  ``state_token``, every one of these endpoints requires an
  ``Authorization: Bearer <token>`` header and answers 401 without
  it; with no token configured they stay open, like ``/revoke``,
  for trusted networks only. ``create_app()`` may instead take
  ``state_clients``, a map of named clients each with its own
  token and scopes (``read`` for GETs and the replay lookup,
  ``write`` for revoking, check-and-record, and prune, plus the
  per-store forms ``revocations:read``, ``revocations:write``,
  ``replay:read``, and ``replay:write`` that satisfy only their
  own store): an unknown token is a 401, a known client without
  the needed scope is a 403, and revoking one client's token
  leaves the others working.
- ``GET /state/registry``, ``POST /state/registry``,
  ``POST /state/registry/remove``: the credential registry the
  backend holds alongside the two stores. A registration adds one
  credential entry to one named client's effective credential
  set at runtime, so a newly minted credential no longer waits
  for a configuration edit. Listing needs the broad ``read``
  scope and administering needs the broad ``write`` scope; no
  client may administer its own set, and a credential-restricted
  administrator may only pass on entries its own effective set
  covers. The registry exists only in per-client mode. With
  ``registry_path`` the registry is backed by a shared JSON file,
  so registrations survive a service restart; without one it
  lives in this app's memory and a restart forgets them.
- ``POST /benchmark``: score a fraud model against KYA-labeled records
  (``{"records": [...], "threshold": 0.5}``), returning the confusion
  matrix, precision, recall, F1, accuracy, and AUC. A malformed record
  is a 422, never a score.
- ``POST /benchmark/agentrisk``: score one AgentRisk policy with the
  benchmark hook, either on caller-supplied rows or, when ``rows`` is
  omitted, on the bundled AgentRisk snapshot. With ``per_seed`` set,
  each seed is scored separately and every metric comes back with a
  confidence interval, computed from the bundled per-seed snapshot
  when ``rows`` is omitted. A malformed row, an unknown policy, or
  an unsupported option is a 422, never a score.
- ``POST /evaluate``: run the gate over a whole corpus with
  ``evaluate_corpus`` and return its result: headline counts, per
  class and per family breakdowns, and the missed and falsely
  rejected transaction ids. Send ``{"corpus": {...}}`` for a corpus
  built elsewhere, or ``{"seed": ..., "counts": {...}}`` and the
  service builds the seeded corpus itself; with neither, the default
  corpus is built and evaluated. ``corpus`` cannot be combined with
  ``seed`` or ``counts``. An optional ``revoked_ids`` list overrides
  the corpus revocation state, so sending an empty list measures
  what revocation is worth on the same corpus. An optional
  ``replay_protection`` flag judges the corpus with a fresh replay
  store, which catches the in-window replay class. A malformed corpus,
  an unknown class in ``counts``, or a conflicting request is a 422,
  never a partial result.

  This endpoint is an evaluation harness, not an authorization
  path. It judges a corpus against the issuer key the corpus itself
  carries, and against the corpus revocation state unless
  ``revoked_ids`` overrides it, because a synthetic corpus is issued
  by its own seeded key, not by the key this service trusts for
  ``/verify`` and ``/checkout``. Its verdicts are measurements over
  supplied traffic; they authorize nothing, and the service
  revocation list and audit log are not touched.

Failure handling is fail-closed all the way down. A malformed credential
is a ``{"ok": false, "reason": "malformed"}`` response, never a 500 and
never an acceptance. A request that is not even valid JSON for the
endpoint shape (a list where a credential object belongs, a missing
field) is rejected by request validation with a 422, which is also a
rejection, not an acceptance. Nothing in this service ever accepts a
purchase on a best effort basis.

Run the runnable demo (fresh in-memory keys, a sample credential printed
to stdout) with::

    python -m service.demo

That demo is for trying the endpoints locally. Demo keys are generated
in memory and discarded on exit; never point this service at a real
issuer key and then reuse the demo credential for real authorization.
"""

import secrets

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from kya.remote import (
    _administer_registry,
    _check_state_auth,
    _client_allows_credential,
    _client_spec_for_token,
    _filter_state_entries,
    _prune_replay_store,
    _validate_state_clients,
)

from kya import (
    CredentialRegistry,
    FileCredentialRegistry,
    FileReplayStore,
    FileRevocationList,
    ReplayStore,
    RevocationList,
    authorize_purchase,
    authorize_purchase_chain,
    build_corpus,
    bundled_per_seed_results_path,
    bundled_results_path,
    evaluate_corpus,
    load_agentrisk_csv,
    score_agentrisk_policy,
    score_agentrisk_policy_per_seed,
    score_model,
    verify_chain,
    verify_credential,
)


class VerifyRequest(BaseModel):
    credential: dict


class VerifyChainRequest(BaseModel):
    chain: list


class CheckoutRequest(BaseModel):
    credential: dict
    # Strict: a JSON true or "30" is not an amount. Without this pydantic
    # would turn true into 1.0 and authorize a purchase the library rejects.
    amount_usd: float = Field(strict=True)
    category: str
    presentation_id: str | None = None


class CheckoutChainRequest(BaseModel):
    chain: list
    # Strict: a JSON true or "30" is not an amount. Without this pydantic
    # would turn true into 1.0 and authorize a purchase the library rejects.
    amount_usd: float = Field(strict=True)
    category: str
    presentation_id: str | None = None


class RevokeRequest(BaseModel):
    credential: dict | None = None
    credential_id: str | None = None
    reason: str | None = None


class BenchmarkRequest(BaseModel):
    records: list
    threshold: float = 0.5


class BenchmarkAgentRiskRequest(BaseModel):
    policy: str
    rows: list | None = None
    threshold: float = 0.5
    seed: int | str | None = None
    score_column: str | None = None
    per_seed: bool = False
    confidence: float = 0.95


class StateRevokeRequest(BaseModel):
    credential_id: str
    reason: str | None = None
    revoked_at: str | None = None


class StateCheckAndRecordRequest(BaseModel):
    credential_id: str
    presentation_id: str
    seen_at: str | None = None


class StateLookupRequest(BaseModel):
    credential_id: str
    presentation_id: str


class StatePruneRequest(BaseModel):
    seen_before: str


class StateRegistryRequest(BaseModel):
    client: str
    credential_id: str
    registered_at: str | None = None
    expires_at: str | None = None


class StateRegistryRemoveRequest(BaseModel):
    client: str
    credential_id: str


class EvaluateRequest(BaseModel):
    corpus: dict | None = None
    seed: int | None = None
    counts: dict | None = None
    revoked_ids: list | None = None
    replay_protection: bool = False


def _payload_of(credential):
    """Return the payload dict of a credential, or None when unusable."""
    if not isinstance(credential, dict):
        return None
    payload = credential.get("payload")
    return payload if isinstance(payload, dict) else None


def _auditable_payload(credential):
    """Return a payload usable for an audit entry, or None.

    An audit entry needs a credential id, an agent id, and a principal,
    all non-empty strings. A credential too malformed to supply those
    still gets its verify verdict from the endpoint, it just leaves no
    audit entry, because an entry with invented fields would be worse
    than no entry.
    """
    payload = _payload_of(credential)
    if payload is None:
        return None
    for field in ("credential_id", "agent_id", "principal"):
        value = payload.get(field)
        if not isinstance(value, str) or not value:
            return None
    return payload


def _record_verified(app, credential, ok, reason):
    """Record a verification in the app audit log when possible."""
    audit = getattr(app.state, "audit", None)
    if audit is None:
        return
    if _auditable_payload(credential) is None:
        return
    try:
        audit.record_verified(credential, ok, reason)
    except ValueError:
        # Audit recording must never change a verdict. The verify
        # result already went out; a log that cannot record the entry
        # is a logging problem, not a reason to flip an answer.
        pass


def _replay_kwargs(app, presentation_id):
    """Replay arguments for a checkout, or none when no id is carried.

    Replay protection in this service applies to presentations that
    carry a ``presentation_id``: with an id, the app replay store is
    consulted and a repeat is rejected as ``replay``; without one, the
    checkout behaves exactly as it did before replay protection
    existed. An empty string is an id the caller tried to carry, so it
    goes through and fails closed as ``missing_presentation_id``.
    """
    if presentation_id is None:
        return {}
    return {
        "replay_store": app.state.replay_store,
        "presentation_id": presentation_id,
    }


def create_app(
    public_key, *, revocations=None, audit=None, audit_public_key=None,
    replay_store=None, revocations_path=None, replay_store_path=None,
    state_token=None, state_clients=None, registry=None, registry_path=None,
):
    """Build the demo service app for one trusted issuer public key.

    Args:
        public_key: Ed25519 public key of the issuer whose credentials
            this service accepts.
        revocations: a ``RevocationList`` to check and to add to. A
            fresh empty list is created when omitted, so each app owns
            its revocation state unless the caller shares one.
        audit: an optional ``AuditLog``. When given, verifications,
            checkouts, and full-credential revocations are recorded in
            it, and ``GET /audit`` serves it. When omitted, the audit
            endpoint reports that no log is configured.
        audit_public_key: public key that signed the audit log, when
            it differs from the issuer key. Defaults to ``public_key``,
            which is the demo setup, where one key signs both.
        replay_store: a ``ReplayStore`` holding the presentations this
            service has already authorized. A fresh empty store is
            created when omitted, so each app owns its replay state
            unless the caller shares one, the same rule as revocations.
        revocations_path: path to a shared JSON file to back the
            revocation list with ``FileRevocationList``, so several
            service processes agree on revocations and they survive
            restarts. Cannot be combined with ``revocations``.
        replay_store_path: same idea for replay state, backed by
            ``FileReplayStore``. Cannot be combined with
            ``replay_store``.
        state_token: an optional shared bearer token for the
            ``/state/...`` backend endpoints. When set, every state
            request must carry ``Authorization: Bearer <token>`` and
            a missing or wrong token is a 401; the remote stores in
            ``kya/remote.py`` send it when built with the matching
            ``auth_token``. When omitted, the state endpoints stay
            open, which is only safe on a trusted network. The other
            endpoints are not affected either way.
        state_clients: an optional per-client alternative to
            ``state_token``: a dict mapping a client name to
            ``{"token": ..., "scopes": [...]}``, where scopes are
            drawn from ``read`` and ``write`` (both stores) and the
            per-store ``revocations:read``, ``revocations:write``,
            ``replay:read``, and ``replay:write`` (one store each).
            Each machine gets its own token, an unknown token is a
            401, and a known client asking for more than its scopes
            allow is a 403. A spec may also carry
            ``credential_ids``, the only credential ids that client
            may act on: a request naming another credential is a
            403 and changes no state, the whole-store list
            endpoints answer with only that client's entries, and
            prune drops only that client's own entries, never
            another client's. An entry with one or more ``*``
            characters is a glob pattern covering every credential
            id the pattern text fits end to end, each ``*``
            standing for any run of characters, with a ``?`` in
            the text between them standing for exactly one
            character. A spec may also carry ``expires_at``, a
            datetime or ISO 8601 string after which that client's
            token is answered 401, like an unknown token, on every
            state endpoint. A spec may also carry
            ``previous_token`` and ``previous_token_expires_at``
            together: during that grace window the previous token
            still authenticates as the same client, with the same
            scopes and credential restriction, and after it the
            previous token is answered 401. A spec may also carry
            ``previous_tokens``, a list of ``{"token": ...,
            "expires_at": ...}`` entries, one per earlier
            rotation, each keeping its own grace deadline; the
            singular pair and the list merge into one set of
            previous tokens. Cannot be combined with
            ``state_token``.

    The app also holds a ``CredentialRegistry`` (``app.state.registry``):
    runtime registrations that widen a named client's effective
    credential set beyond its configured ``credential_ids``, served
    at the ``/state/registry`` endpoints and applied to every
    per-credential check, filtered list view, and scoped prune
    this app performs. It starts empty, so an app whose clients
    are never registered for behaves exactly as before.
        registry: a ``CredentialRegistry`` to serve at the
            ``/state/registry`` endpoints. A fresh empty registry is
            created when omitted, so each app owns its registrations
            unless the caller shares one, the same rule as revocations.
        registry_path: path to a shared JSON file to back the
            registry with ``FileCredentialRegistry``, so several
            service processes agree on registrations and they
            survive restarts. Cannot be combined with ``registry``.

    Returns a FastAPI app. The app holds no private key material.
    """
    if revocations is not None and revocations_path is not None:
        raise ValueError("revocations and revocations_path cannot be combined")
    if replay_store is not None and replay_store_path is not None:
        raise ValueError("replay_store and replay_store_path cannot be combined")
    if registry is not None and registry_path is not None:
        raise ValueError("registry and registry_path cannot be combined")
    if state_token is not None and (
        not isinstance(state_token, str) or not state_token
    ):
        raise ValueError("state_token must be a non-empty string or None")
    if state_token is not None and state_clients is not None:
        raise ValueError("state_token and state_clients cannot be combined")
    state_clients = _validate_state_clients(state_clients)
    app = FastAPI(title="Know Your Agent demo service")
    app.state.public_key = public_key
    if revocations_path is not None:
        app.state.revocations = FileRevocationList(revocations_path)
    else:
        app.state.revocations = (
            revocations if revocations is not None else RevocationList()
        )
    if replay_store_path is not None:
        app.state.replay_store = FileReplayStore(replay_store_path)
    else:
        app.state.replay_store = (
            replay_store if replay_store is not None else ReplayStore()
        )
    app.state.audit = audit
    app.state.audit_public_key = (
        audit_public_key if audit_public_key is not None else public_key
    )
    app.state.state_token = state_token
    app.state.state_clients = state_clients
    if registry_path is not None:
        app.state.registry = FileCredentialRegistry(registry_path)
    else:
        app.state.registry = (
            registry if registry is not None else CredentialRegistry()
        )

    def _require_state_scope(store, scope):
        def guard(authorization: str | None = Header(default=None)):
            """Guard for one /state/... endpoint at one store scope.

            With no token config the guard passes everything,
            preserving the open trusted-network behaviour. With a
            shared token any exact bearer match passes at any scope.
            With per-client tokens, an unknown token is a 401 and a
            known client without this endpoint's scope is a 403: the
            broad ``read``/``write`` scopes satisfy any store, while
            a per-store scope such as ``revocations:write`` satisfies
            only its own store. Comparisons are constant-time.
            """
            token = app.state.state_token
            clients = app.state.state_clients
            if token is None and clients is None:
                return
            # _check_state_auth works out the required scopes from
            # method and path; here the endpoint's store and scope
            # are known directly, so present them through a synthetic
            # request shape for that same store.
            if store == "revocations":
                method = "GET" if scope == "read" else "POST"
                path = "/state/revocations"
            elif store == "registry":
                # The registry is not a store, so its synthetic path
                # maps to no per-store scope: only the broad scopes
                # satisfy it, which is the administration rule.
                method = "GET" if scope == "read" else "POST"
                path = "/state/registry"
            else:
                method = "GET" if scope == "read" else "POST"
                path = "/state/replay/lookup" if scope == "read" else "/state/replay/check-and-record"
            status, _client = _check_state_auth(
                authorization, token=token, clients=clients,
                method=method, path=path,
            )
            if status == 401:
                raise HTTPException(
                    status_code=401,
                    detail="state endpoints require authentication",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            if status == 403:
                raise HTTPException(
                    status_code=403,
                    detail="state client lacks the required scope",
                )
        return guard

    def _state_client_spec(authorization):
        found = _client_spec_for_token(app.state.state_clients, authorization)
        return found[1] if found else None

    def _state_client_identity(authorization):
        """(client_id, spec, registry entries) for a presented token.

        The registry entries are the registrations held for the
        resolved client, so every per-credential decision this app
        makes sees the client's effective set: its configuration
        entries plus its registrations. In the shared-token and
        open modes there is no named client, so all three come
        back empty.
        """
        found = _client_spec_for_token(app.state.state_clients, authorization)
        if not found:
            return None, None, None
        client_id, spec = found
        return client_id, spec, app.state.registry.entries_for(client_id)

    def _require_credential_access(authorization, credential_id):
        """403 when a credential-restricted client names another id.

        The scope guard has already authenticated the caller and
        checked its store scope; this is the per-credential layer.
        Unrestricted clients and the shared-token and open modes
        pass unchanged. A credential the client holds through a
        registry registration passes like a configured one.
        """
        _client_id, spec, extra = _state_client_identity(authorization)
        if spec is not None and not _client_allows_credential(
            spec, credential_id, extra
        ):
            raise HTTPException(
                status_code=403,
                detail="state client may not act on this credential",
            )

    def _prune_for_client(authorization, seen_before):
        """Prune replay state, scoped to the caller when restricted.

        An unrestricted caller (or the shared-token and open modes)
        prunes globally, as prune has always worked. A
        credential-restricted client prunes only its own entries:
        ``_prune_replay_store`` resolves its ids and patterns
        against the store and drops nothing outside them. Its
        registry registrations count toward its own entries.
        """
        _client_id, spec, extra = _state_client_identity(authorization)
        return _prune_replay_store(
            app.state.replay_store,
            spec,
            seen_before,
            extra,
        )

    def _administer_registry_for(authorization, action, client, credential_id, registered_at=None, expires_at=None):
        """Run one registry administration call for this app.

        The scope guard has already authenticated the caller and
        checked its broad scope; ``_administer_registry`` applies
        the administration rules shared with the in-process
        backend. A forbidden call is a 403 and a malformed one a
        422, and neither changes the registry.
        """
        actor_id, actor_spec, actor_extra = _state_client_identity(
            authorization
        )
        try:
            status, result = _administer_registry(
                app.state.registry,
                app.state.state_clients,
                actor_id=actor_id,
                actor_spec=actor_spec,
                actor_extra_entries=actor_extra,
                action=action,
                client=client,
                credential_id=credential_id,
                registered_at=registered_at,
                expires_at=expires_at,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if status == 403:
            raise HTTPException(status_code=403, detail=result)
        return result

    state_rev_read = [Depends(_require_state_scope("revocations", "read"))]
    state_rev_write = [Depends(_require_state_scope("revocations", "write"))]
    state_replay_read = [Depends(_require_state_scope("replay", "read"))]
    state_replay_write = [Depends(_require_state_scope("replay", "write"))]
    state_registry_read = [Depends(_require_state_scope("registry", "read"))]
    state_registry_write = [Depends(_require_state_scope("registry", "write"))]

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/verify")
    def verify(request: VerifyRequest):
        ok, reason = verify_credential(
            app.state.public_key,
            request.credential,
            revoked_ids=app.state.revocations,
        )
        _record_verified(app, request.credential, ok, reason)
        return {"ok": ok, "reason": reason}

    @app.post("/verify-chain")
    def verify_chain_endpoint(request: VerifyChainRequest):
        ok, reason = verify_chain(
            app.state.public_key,
            request.chain,
            revoked_ids=app.state.revocations,
        )
        if isinstance(request.chain, list) and request.chain:
            _record_verified(app, request.chain[-1], ok, reason)
        return {"ok": ok, "reason": reason}

    @app.post("/checkout")
    def checkout(request: CheckoutRequest):
        accepted, reason = authorize_purchase(
            app.state.public_key,
            request.credential,
            request.amount_usd,
            request.category,
            revoked_ids=app.state.revocations,
            **_replay_kwargs(app, request.presentation_id),
        )
        # Record the checkout verdict itself ("allowed" or the failure
        # reason), not just the verification verdict, so the log reads
        # the way the merchant decision read.
        audit = getattr(app.state, "audit", None)
        payload = _auditable_payload(request.credential)
        if audit is not None and payload is not None:
            try:
                audit.append(
                    "verified",
                    payload["credential_id"],
                    agent_id=payload["agent_id"],
                    principal=payload["principal"],
                    outcome=reason,
                    detail={"endpoint": "checkout"},
                )
            except ValueError:
                pass
        return {"accepted": accepted, "reason": reason}

    @app.post("/checkout-chain")
    def checkout_chain(request: CheckoutChainRequest):
        accepted, reason = authorize_purchase_chain(
            app.state.public_key,
            request.chain,
            request.amount_usd,
            request.category,
            revoked_ids=app.state.revocations,
            **_replay_kwargs(app, request.presentation_id),
        )
        # Record only a usable leaf identity; malformed chains still reject
        # without inventing an audit identity or changing their verdict.
        audit = getattr(app.state, "audit", None)
        leaf = request.chain[-1] if request.chain else None
        payload = _auditable_payload(leaf)
        if audit is not None and payload is not None:
            try:
                audit.append(
                    "verified", payload["credential_id"],
                    agent_id=payload["agent_id"], principal=payload["principal"],
                    outcome=reason, detail={"endpoint": "checkout-chain"},
                )
            except ValueError:
                pass
        return {"accepted": accepted, "reason": reason}

    @app.post("/revoke")
    def revoke(request: RevokeRequest):
        if request.credential is not None:
            payload = _payload_of(request.credential)
            if payload is None or not isinstance(
                payload.get("credential_id"), str
            ):
                raise HTTPException(
                    status_code=422, detail="credential has no credential_id"
                )
            credential_id = payload["credential_id"]
            try:
                newly_revoked = app.state.revocations.revoke_credential(
                    request.credential, reason=request.reason
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            audit = getattr(app.state, "audit", None)
            if audit is not None and _auditable_payload(request.credential):
                try:
                    audit.record_revoked(
                        request.credential, reason=request.reason
                    )
                except ValueError:
                    pass
            return {"revoked": newly_revoked, "credential_id": credential_id}
        if request.credential_id is not None:
            try:
                newly_revoked = app.state.revocations.revoke(
                    request.credential_id, reason=request.reason
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            return {"revoked": newly_revoked, "credential_id": request.credential_id}
        raise HTTPException(
            status_code=422,
            detail="revoke needs a credential or a credential_id",
        )

    # -- shared state backend (kya/remote.py speaks this contract) --
    # These endpoints expose this service's own revocation list and
    # replay store as the one shared state other machines check
    # against. When the app was built with a state_token, every one
    # of them requires that bearer token (require_state_token above);
    # without a token they are open, like /revoke above, and the
    # service belongs on a trusted network. That limit is stated,
    # not hidden.

    @app.get("/state/revocations", dependencies=state_rev_read)
    def state_revocations(authorization: str | None = Header(default=None)):
        _client_id, spec, extra = _state_client_identity(authorization)
        return _filter_state_entries(
            app.state.revocations.to_dict(), spec, extra
        )

    @app.get("/state/revocations/{credential_id}", dependencies=state_rev_read)
    def state_revocation_lookup(
        credential_id: str, authorization: str | None = Header(default=None)
    ):
        _require_credential_access(authorization, credential_id)
        entry = app.state.revocations.get(credential_id)
        return {"revoked": entry is not None, "entry": entry}

    @app.post("/state/revocations", dependencies=state_rev_write)
    def state_revoke(
        request: StateRevokeRequest,
        authorization: str | None = Header(default=None),
    ):
        _require_credential_access(authorization, request.credential_id)
        try:
            newly = app.state.revocations.revoke(
                request.credential_id,
                reason=request.reason,
                revoked_at=request.revoked_at,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "revoked": newly,
            "entry": app.state.revocations.get(request.credential_id),
        }

    @app.get("/state/replay", dependencies=state_replay_read)
    def state_replay(authorization: str | None = Header(default=None)):
        _client_id, spec, extra = _state_client_identity(authorization)
        return _filter_state_entries(
            app.state.replay_store.to_dict(), spec, extra
        )

    @app.post("/state/replay/check-and-record", dependencies=state_replay_write)
    def state_check_and_record(
        request: StateCheckAndRecordRequest,
        authorization: str | None = Header(default=None),
    ):
        _require_credential_access(authorization, request.credential_id)
        try:
            is_new = app.state.replay_store.check_and_record(
                request.credential_id,
                request.presentation_id,
                seen_at=request.seen_at,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"is_new": is_new}

    @app.post("/state/replay/lookup", dependencies=state_replay_read)
    def state_replay_lookup(
        request: StateLookupRequest,
        authorization: str | None = Header(default=None),
    ):
        _require_credential_access(authorization, request.credential_id)
        return {
            "seen": app.state.replay_store.is_seen(
                request.credential_id, request.presentation_id
            )
        }

    @app.post("/state/replay/prune", dependencies=state_replay_write)
    def state_replay_prune(
        request: StatePruneRequest,
        authorization: str | None = Header(default=None),
    ):
        try:
            pruned = _prune_for_client(authorization, request.seen_before)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"pruned": pruned}

    @app.get("/state/registry", dependencies=state_registry_read)
    def state_registry():
        return app.state.registry.to_dict()

    @app.post("/state/registry", dependencies=state_registry_write)
    def state_registry_register(
        request: StateRegistryRequest,
        authorization: str | None = Header(default=None),
    ):
        return _administer_registry_for(
            authorization,
            "register",
            request.client,
            request.credential_id,
            registered_at=request.registered_at,
            expires_at=request.expires_at,
        )

    @app.post("/state/registry/prune-expired", dependencies=state_registry_write)
    def state_registry_prune_expired():
        return {"pruned": app.state.registry.prune_expired()}

    @app.post("/state/registry/remove", dependencies=state_registry_write)
    def state_registry_remove(
        request: StateRegistryRemoveRequest,
        authorization: str | None = Header(default=None),
    ):
        return _administer_registry_for(
            authorization,
            "remove",
            request.client,
            request.credential_id,
        )

    @app.get("/audit")
    def audit_entries():
        audit = getattr(app.state, "audit", None)
        if audit is None:
            raise HTTPException(
                status_code=404, detail="audit log not configured"
            )
        ok, reason = audit.verify(app.state.audit_public_key)
        return {"ok": ok, "reason": reason, "entries": audit.entries()}

    @app.post("/benchmark")
    def benchmark(request: BenchmarkRequest):
        try:
            return score_model(request.records, threshold=request.threshold)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/benchmark/agentrisk")
    def benchmark_agentrisk(request: BenchmarkAgentRiskRequest):
        # Rows are optional on purpose: the package ships snapshots of
        # the AgentRisk results, so a caller can score a policy by name
        # alone. An explicit empty list is not the same as omitting
        # rows; it scores nothing and the library rejects it as a 422.
        try:
            if request.per_seed:
                if request.seed is not None:
                    raise ValueError(
                        "seed cannot be combined with per_seed scoring"
                    )
                rows = (
                    request.rows
                    if request.rows is not None
                    else load_agentrisk_csv(bundled_per_seed_results_path())
                )
                per_seed, summary = score_agentrisk_policy_per_seed(
                    rows,
                    request.policy,
                    threshold=request.threshold,
                    confidence=request.confidence,
                    score_column=request.score_column,
                )
                return {"per_seed": per_seed, "summary": summary}
            rows = (
                request.rows
                if request.rows is not None
                else load_agentrisk_csv(bundled_results_path())
            )
            _records, counts, result = score_agentrisk_policy(
                rows,
                request.policy,
                threshold=request.threshold,
                seed=request.seed,
                score_column=request.score_column,
            )
            return {"counts": counts, "result": result}
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/evaluate")
    def evaluate(request: EvaluateRequest):
        # A corpus built elsewhere and a corpus built here from a
        # seed are two ways to name the same input; asking for both
        # at once is ambiguous, so it is a 422, not a silent choice.
        try:
            if request.corpus is not None:
                if request.seed is not None or request.counts is not None:
                    raise ValueError(
                        "corpus cannot be combined with seed or counts"
                    )
                corpus = request.corpus
            else:
                kwargs = {}
                if request.seed is not None:
                    kwargs["seed"] = request.seed
                if request.counts is not None:
                    kwargs["counts"] = request.counts
                corpus = build_corpus(**kwargs)
            overrides = {}
            if request.revoked_ids is not None:
                overrides["revoked_ids"] = set(request.revoked_ids)
            if request.replay_protection:
                overrides["replay_protection"] = True
            return evaluate_corpus(corpus, **overrides)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    return app
