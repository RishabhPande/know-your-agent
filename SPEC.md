# Know Your Agent (KYA) - starter spec, v0.1

## Problem (README lead)
AI agents now shop, book, and pay on behalf of humans, but fraud systems still see
only a human account behind the transaction. When an agent acts, nobody can answer
three questions cryptographically: which agent is this, who authorized it, and what
exactly is it allowed to do? This toolkit gives every agent transaction a verifiable
identity: scoped, session-limited, and revocable.

## What v0.1 ships
1. Agent credential model: an agent credential binds an agent ID to a human principal,
   a scope (what it may do, e.g. "purchase up to $X in category Y"), a session window,
   and a revocation handle. Credentials are signed (Ed25519) and JSON-serializable.
2. Issue and verify: `issue_credential()` and `verify_credential()` with expiry,
   scope, and signature checks. Verification fails closed on any tampering or expiry.
3. Delegation chains: an agent may delegate a subset of its scope to a sub-agent.
   Verification walks the chain and enforces that scope only narrows, never widens.
4. Demo: a runnable end-to-end script. A shopping agent gets a credential, makes a
   purchase within scope (accepted), tries one outside scope (rejected), then gets
   revoked and retries (rejected). No servers, no accounts, runs in minutes.
5. Revocation management: a RevocationList owns the revoked ids, with a
   revoke API, verification-time lookup, and JSON persistence. Revocation is
   permanent: a revoked credential fails verification even inside its
   session window, and revoking any link in a delegation chain fails the
   whole chain.
6. Audit trail: an AuditLog records issuance, verification, and revocation
   as signed, hash-chained entries, with JSON persistence and fail-closed
   verification (malformed, bad_index, bad_hash_chain, bad_signature).
   Tampering with a middle entry breaks the chain; tail truncation is
   caught only by an external anchor passed as expected_last_hash.

## Planned next (not yet shipped)
- Backlog complete as of 2026-11-09 (see below), replay
  protection shipped 2026-11-19, shared persistent state shipped
  2026-11-21, remote shared state shipped 2026-11-23, state
  endpoint authentication shipped 2026-11-25, per-client
  state tokens shipped 2026-11-27, per-store state scopes
  shipped 2026-11-29, per-credential state scopes shipped
  2026-12-01, credential patterns and expiring state clients
  shipped 2026-12-03, token rotation shipped 2026-12-05,
  scoped prune shipped 2026-12-06, multiple previous
  tokens shipped 2026-12-07, the credential registry
  shipped 2026-12-09, and the persistent credential
  registry shipped 2026-12-11, expiring registry
  registrations shipped 2026-12-11, glob credential
  patterns shipped 2026-12-13, single-character
  wildcards in credential patterns shipped 2026-12-15,
  character classes in credential patterns shipped
  2026-12-17, escaped literals in credential patterns
  shipped 2026-12-19, and bang negation in credential
  pattern classes shipped 2026-12-19, and multiple
  wildcards in credential patterns shipped 2026-12-21,
  and brace alternatives in credential patterns shipped
  2026-12-23, and nested brace alternatives in credential
  patterns shipped 2026-12-25 (see below). No
  candidate is committed for the next loop yet.

## Shipped since v0.1
- State endpoint authentication (DONE 2026-11-25: one optional
  shared bearer token for the state contract; create_app gains
  state_token and every /state/... endpoint answers 401 without
  the exact Authorization: Bearer header, compared with
  secrets.compare_digest, while other endpoints are unaffected
  and no token configured keeps the old open behaviour;
  RemoteRevocationList, RemoteReplayStore, and InProcessTransport
  gain auth_token, sent as the Authorization header by the urllib
  transport or passed to a pluggable transport as a fourth
  headers argument; a 401 or 403 from the backend raises
  RemoteStateError, and a transport that cannot carry headers
  fails closed instead of sending the request unauthenticated;
  demo step 19. Honest limits: one shared token is one shared
  identity, not per-machine identity, and it encrypts nothing, so
  it belongs on a TLS-protected or trusted network; the service's
  other endpoints, including /revoke, stay unauthenticated).
- Remote shared state (DONE 2026-11-23: kya/remote.py,
  RemoteRevocationList and RemoteReplayStore with the local
  stores' exact behaviour; every read asks a shared backend and
  every mutation is performed by it, over HTTP via urllib by
  default or through a pluggable transport; check-and-record is
  one backend call so the check and record stay atomic where they
  are performed; the demo service serves the contract from its own
  revocation list and replay store at GET /state/revocations,
  GET /state/revocations/<id>, POST /state/revocations,
  GET /state/replay, POST /state/replay/check-and-record,
  POST /state/replay/lookup, and POST /state/replay/prune;
  InProcessTransport serves the same contract from local stores
  for the demo and tests; an unreachable backend, an error status,
  or a malformed answer raises RemoteStateError instead of falling
  back to a local guess, and backend validation rejections surface
  as ValueError; demo step 18; 17 new tests, 314 total green.
  Honest limit at the time: the state endpoints carried no
  authentication, so the backend belonged on a trusted network
  or behind an authenticating proxy; the optional bearer token
  above shipped 2026-11-25).
- Shared persistent state (DONE 2026-11-21: kya/shared.py,
  FileRevocationList and FileReplayStore with the in-memory
  stores' exact behaviour and JSON format; every read reloads
  from the file and every mutation rewrites it atomically under
  an exclusive advisory lock on a sibling .lock file, so
  processes sharing a path agree and state survives restarts; a
  damaged file raises ValueError instead of starting empty, a
  missing file starts empty; create_app gains revocations_path
  and replay_store_path, which cannot be combined with a store
  instance for the same state; demo step 17; 19 new tests, 297
  total green. Honest limit: the advisory lock covers one
  machine's filesystem, not stores on different machines).
- Replay protection (DONE 2026-11-19: kya/replay.py, ReplayStore
  keyed by (credential_id, presentation_id) with strict JSON
  persistence in the RevocationList pattern and a caller-cutoff
  prune; authorize_purchase and authorize_purchase_chain accept
  replay_store and presentation_id, consume the id only on an
  allowed purchase, and reject a repeat as replay and a missing id
  as missing_presentation_id; plain verify_credential never
  consumes an id; evaluate_corpus gains replay_protection=True,
  presenting each transaction under its own tx id and a replay
  transaction under its source tx id, which catches all 100
  in-window replays on the default corpus (attacks 1950/1950, no
  other verdict changes); the service accepts presentation_id on
  POST /checkout and POST /checkout-chain (keyed by the leaf for a
  chain, per-app store unless shared) and replay_protection on
  POST /evaluate; demo step 16; 20 new tests, 275 total green.
  Honest limit: unshared stores do not share replay state, so a
  replay aimed at a different process still passes).
- Gate evaluation endpoint (DONE 2026-11-17: POST /evaluate in
  service/app.py; runs evaluate_corpus over a caller-supplied corpus
  in {"corpus": {...}} form, or over a corpus the service builds
  itself from {"seed": ..., "counts": {...}}, or over the default
  corpus when neither is sent; corpus cannot be combined with seed
  or counts; an optional revoked_ids list overrides the corpus
  revocation state, so an empty list measures what revocation is
  worth; every library ValueError is a 422, matching POST
  /benchmark, and a wrong request shape is a 422 from validation;
  the endpoint is an evaluation harness, not an authorization path:
  it judges against the issuer key the corpus carries, not the
  service trusted key, and touches neither the service revocation
  list nor the audit log, which the tests pin down; 19 new tests,
  255 total green).
- Gate evaluation helper (DONE 2026-11-15: kya/evaluate.py,
  evaluate_corpus with evaluation_to_json and evaluation_from_json;
  runs the real gate over a built corpus at each transaction's own
  timestamp, with the corpus issuer key and revocation state unless
  overridden; per-class and per-family accepted, rejected, and
  correct counts with correct rates, attack catch rates, per-class
  reason tallies, full verdict list, and missed_attack_ids and
  false_reject_ids naming the misses; strict ValueError validation
  on malformed corpora, duplicate transaction ids, unknown kinds,
  and unparseable timestamps; unknown classes group by label; demo
  step 15; the corpus tests now delegate to it instead of their own
  gate loop; 16 new tests, 236 total green. Default corpus headline:
  legitimate 2500/2500 accepted, policy 650/650 rejected, attacks
  1850/1950 caught, every miss an in-window replay).
- Seeded evaluation corpus (DONE 2026-11-13: kya/corpus.py,
  build_corpus and corpus_to_json; deterministic, byte-identical
  rebuild from a seed; 5,100 transactions in 20 classes at the
  default seed 20261112: 2,500 legitimate, 650 policy violations
  with label None, 1,950 attacks across 15 classes including
  in-window replay, which the gate accepts and which is reported
  as a known v0.1 limitation (no nonce); counts validated as
  non-negative ints, unknown classes raise ValueError; demo step
  14; 13 corpus tests, 220 total green).
- Delegated checkout endpoint (DONE 2026-11-13 via PR #10:
  POST /checkout-chain in service/app.py, authorizing a purchase
  against the leaf of a delegation chain over HTTP with the same
  fail-closed reasons as the library, leaf audit recording when a
  log is configured; 15 new tests, 217 total green on sync).
- AgentRisk benchmark endpoint (DONE 2026-11-11: POST
  /benchmark/agentrisk in service/app.py, scoring one policy on
  caller-supplied rows or on the bundled snapshot when rows are
  omitted, with a per_seed mode returning per-seed results and
  confidence-interval summaries from the bundled per-seed snapshot;
  seed and per_seed cannot be combined; every library ValueError is
  a 422, matching POST /benchmark; 16 new tests, 192 total green).
- FastAPI demo service (DONE 2026-11-03: service/app.py, create_app
  with /health, /verify, /verify-chain, /checkout, /revoke, /audit;
  fail-closed HTTP answers matching the library reasons; revocation
  and audit wired in; service/demo.py runnable demo printing a sample
  credential; 18 new tests, 88 total green).
- Benchmark hook (DONE 2026-11-05: kya/benchmark.py, score_model with
  confusion matrix, precision, recall, F1, accuracy, and rank-based
  AUC; KYA verdicts as labels, purchase-policy rejections excluded as
  ambiguous and counted; records_from_audit pairs audit log entries
  with model scores by credential id; POST /benchmark endpoint;
  demo.py step 11; 23 new tests, 111 total green).

- Per-client state tokens (DONE 2026-11-27: state_clients on
  create_app and auth_clients on InProcessTransport replace the
  one shared token with named clients, each with its own token
  and scopes drawn from read and write; read covers GETs and the
  replay lookup, write covers revoking, check-and-record, and
  prune; an unknown token is a 401, a known client outside its
  scopes is a 403 and changes no state, and both surface as
  RemoteStateError on a remote store; tokens must be unique per
  client and the client map cannot be combined with the shared
  token; STATE_SCOPES exported from kya; demo step 20; 15 new
  tests, 346 total green including the synced demo-output test
  from PR #12. Honest limits: scopes are coarse (read or write
  over the whole state contract, not per-store or per-credential),
  and a token still encrypts nothing).

- Per-store state scopes (DONE 2026-11-29: STATE_SCOPES gains
  revocations:read, revocations:write, replay:read, and
  replay:write alongside the broad read and write; a per-store
  scope satisfies only requests against its own store, on both
  the InProcessTransport backend and the demo service, whose
  state guards are now per-store instead of collapsing every
  endpoint to the broad scopes; the broad scopes keep their
  both-stores meaning, so existing client maps work unchanged,
  and scopes stay exact, so a per-store write does not imply a
  read; a cross-store attempt is a 403 that changes no state and
  surfaces as RemoteStateError on a remote store, which cannot
  even build the other store's client; demo step 21; 18 new
  tests in tests/test_state_store_scopes.py, 364 total green.
  Honest limits at the time: scopes stopped at the store
  boundary, not the credential, so a revocations:write client
  could revoke any credential id, and a token still encrypts
  nothing; the per-credential item below shipped 2026-12-01).

- Per-credential state scopes (DONE 2026-12-01: a state client
  spec may carry credential_ids, the only credential ids that
  client may act on, validated at configuration time as a
  non-empty collection of non-empty strings; a request naming
  another credential is a 403 that changes no state, on both the
  InProcessTransport backend and the demo service; the
  whole-store list endpoints answer a restricted client with a
  filtered view of only its own credentials' entries, so a
  remote store built on its token works and never sees other
  clients' state; prune is a 403 for a restricted client because
  it is a global operation with no per-credential form; a spec
  without credential_ids is unrestricted, so existing client
  maps work unchanged, and the restriction combines with the
  per-store scopes; demo step 22; 20 new tests in
  tests/test_state_credential_scopes.py, 384 total green.
  Honest limits: the credential set is a static configuration
  list, not a registry, so issuing a new credential does not
  extend any client's set until the backend configuration is
  updated; ownership is by exact credential id, with no prefix
  or wildcard matching; and a token still encrypts nothing).

- Credential patterns (DONE 2026-12-03: a credential_ids entry
  ending in a single * is a prefix pattern covering every
  credential id that starts with the text before the *; the *
  may appear only once and only at the end, the prefix before
  it must be non-empty, and a bare * is rejected at
  configuration time, as are interior and repeated wildcards;
  exact entries keep their meaning and may be mixed with
  patterns in one set; a request naming an id no entry covers
  is a 403 that changes no state, on both the InProcessTransport
  backend and the demo service; list endpoints answer a
  pattern-restricted client with a filtered view of only the
  matching entries, and prune stays a 403 for pattern-restricted
  clients; demo step 23; 23 new tests in
  tests/test_state_credential_patterns.py, 407 total green.
  Honest limits: the credential set is still a static
  configuration list, not a registry, so a credential minted
  under a prefix no client holds extends nobody's set until the
  backend configuration is updated; patterns are prefix-only,
  with no suffix or interior matching; and a token still
  encrypts nothing).

- Expiring state clients (DONE 2026-12-03: a state client spec
  may carry expires_at, a datetime or an ISO 8601 string
  validated and normalized to a UTC Z string at configuration
  time; once the current UTC time is past that moment the
  client's token is answered 401, like an unknown token, on
  both the InProcessTransport backend and the demo service, and
  it changes no state; at the expiry moment itself the token
  still works, matching the credential rule for not_after; a
  spec without expires_at never expires, so existing client
  maps work unchanged; demo step 24; 18 new tests in
  tests/test_state_client_expiry.py, 425 total green.
  Honest limits: expiry is a wall-clock check on the backend,
  so machines still need roughly agreeing clocks, and expiring
  one client does not rotate any other client's token).
- Token rotation (DONE 2026-12-05: a state client spec may
  carry previous_token together with
  previous_token_expires_at, the end of a bounded grace window,
  both validated at configuration time and the deadline
  normalized to a UTC Z string; the two keys must be given
  together, the previous token must differ from the current
  one, and every token in the map, current or previous, must
  be unique across clients; during the window both tokens
  authenticate as the same client, with the same scopes and
  credential restriction, on both the InProcessTransport
  backend and the demo service, and the previous token
  resolves to its client for the filtered list views and
  per-credential checks; once the current UTC time is past
  the grace deadline the previous token is answered 401, like
  an unknown token, and changes no state, and at the deadline
  itself it still works; a client's own expires_at ends both
  of its tokens; a spec without either key has no previous
  token, so existing client maps work unchanged; demo step
  25; 23 new tests in tests/test_state_client_rotation.py,
  448 total green. Honest limit at the time: only one previous
  token was kept, so a second rotation stopped the first
  previous token at once rather than at its old grace
  deadline; that limit is closed by multiple previous tokens
  below. The grace check is a wall-clock check on the backend,
  so machines still need roughly agreeing clocks; and a token
  still encrypts nothing).
- Scoped prune (DONE 2026-12-06: ReplayStore.prune gains an
  optional credential_ids filter of exact credential ids, with
  the same filter on FileReplayStore; the state backends
  (InProcessTransport and the demo service) resolve a
  credential-restricted client's exact ids and prefix patterns
  against the entries the store holds and prune with that
  concrete id set, so a restricted client's prune drops only
  its own replay entries and reports only its own drops,
  instead of the 403 every restricted client got before;
  unrestricted clients, the shared token, and the open mode
  prune globally as before, prune still needs the replay write
  scope, and the wire contract is unchanged; the four legacy
  tests that pinned the old ban now pin the scoped behaviour;
  demo step 26; 22 new tests in
  tests/test_state_scoped_prune.py, 470 total green. Honest
  limits: the scoping is decided by the backend from the
  presented token, so it is only as strong as the backend's
  client map; a restricted client still cannot drop an entry
  whose credential id its set does not cover, even one its own
  machine recorded, if the id sits outside its set; and a token
  still encrypts nothing).
- Multiple previous tokens (DONE 2026-12-07: a state client
  spec gains an optional previous_tokens list of token and
  expires_at entries, one per earlier rotation, each validated
  and normalized at configuration time; the singular
  previous_token pair and the list merge into one set, and the
  normalized singular fields keep naming the first entry; each
  entry authenticates as the client until its own grace
  deadline passes and is a 401 that changes no state after it,
  on the backend and the service, with the client's scopes,
  credential restriction, scoped prune, and expires_at applying
  to every entry; every token must differ from the current
  token and repeat no token anywhere in the map; demo step 27;
  29 new tests in tests/test_state_client_multi_rotation.py,
  499 total green. Honest limits: the set is still a static
  configuration list, so rotating still means editing the
  backend configuration once per rotation, only less urgently;
  each grace check is a wall-clock check on the backend, so
  machines still need roughly agreeing clocks; and a token
  still encrypts nothing).
- Credential registry (DONE 2026-12-09: a CredentialRegistry
  held by the state backend (InProcessTransport and the demo
  service alike) carries runtime registrations, each adding one
  credential entry (an exact id or a prefix pattern, validated
  like configuration entries) to one named client's effective
  set, with strict JSON persistence on the store itself; the
  effective set, configuration plus registrations, is what the
  per-credential checks, the filtered list views, and the
  scoped prune all consult, on both backends; registrations are
  keyed by client name, so they survive token rotations;
  GET /state/registry lists and POST /state/registry and
  POST /state/registry/remove administer, needing the broad
  read and write scopes respectively, never a per-store scope;
  no client may administer its own set, and a
  credential-restricted administrator may only register entries
  its own effective set covers (a pattern covers the exact ids
  and narrower patterns under it); the target must be a named
  client, so in the open and shared-token modes a registration
  is a 422; RemoteCredentialRegistry is the client side, with
  local validation and the remote stores' fail-closed errors;
  demo step 28; 23 new tests in
  tests/test_state_credential_registry.py, 522 total green.
  Honest limits at the time: the registry lived in the
  backend's memory, so a backend restart forgot every
  registration while configuration sets survive; that limit
  is closed by the persistent registry below. Patterns are
  still prefix-only; and a token still encrypts nothing).
- Persistent credential registry (DONE 2026-12-11:
  FileCredentialRegistry in kya/shared.py backs a
  CredentialRegistry with a shared JSON file, with the file
  stores' exact rules: every read reloads, register and
  unregister rewrite atomically under an exclusive advisory
  lock on a sibling .lock file, a damaged file raises
  ValueError instead of starting empty, a missing file starts
  empty, and the on-disk format is the in-memory registry's
  own JSON so state moves freely between the two;
  InProcessTransport gains registry_path and create_app gains
  registry and registry_path, and neither backend combines a
  path with a registry instance; a backend rebuilt over the
  same path applies registrations made before the rebuild,
  which the tests pin on both backends, while an unconfigured
  in-memory backend still forgets, which the demo contrasts;
  demo step 29; 21 new tests in
  tests/test_state_registry_persistence.py, 543 total green.
  Honest limits: the advisory lock covers one machine's
  filesystem, so backend processes on different machines
  still share one backend process rather than a file each;
  patterns are still prefix-only; and a token still
  encrypts nothing).

## Design rules
- No real money, no real credentials, no vendor lock-in. Pure Python, minimal deps
  (cryptography only for v0.1). Every check is offline and deterministic.
- Fail closed: anything unverifiable is rejected, with a reason code.
- Spec-first: the credential format is documented in SPEC.md before code, so other
  implementations can interoperate.

## 48-hour improvement backlog (in order)
1. v0.1 core: credential model + issue/verify + demo + README (this spec).
2. Delegation chains (DONE 2026-10-28: kya/delegation.py, delegate_credential,
   verify_chain, authorize_purchase_chain; scope only narrows, window only
   shrinks, principal fixed; 16 new tests, 29 total green).
3. Revocation management (DONE 2026-10-30: kya/revocation.py, RevocationList
   with revoke/revoke_credential, permanent entries, JSON round-trip, and
   verification-time lookup in verify_credential, verify_chain, and the
   purchase authorizers; revoking a chain link fails the whole chain;
   14 new tests, 43 total green).
4. Audit trail (DONE 2026-11-01: kya/audit.py, AuditLog with
   record_issued / record_verified / record_revoked, hash-chained
   entries, Ed25519 signatures, JSON round-trip, and fail-closed
   verification with an external-anchor check for tail truncation;
   15 new tests, 70 total green).
5. FastAPI demo service (DONE 2026-11-03: service/app.py, create_app
   with /health, /verify, /verify-chain, /checkout, /revoke, /audit;
   fail-closed HTTP answers matching the library reasons; revocation
   and audit wired in; service/demo.py runnable demo; 18 new tests,
   88 total green).
6. Benchmark hook: score a fraud model on agent traffic using KYA verdicts as labels,
   linking back to the AgentRisk work (DONE 2026-11-05: kya/benchmark.py,
   score_model, records_from_audit, POST /benchmark, demo step 11;
   23 new tests, 111 total green).
- Per-seed AgentRisk scoring with confidence intervals (DONE
  2026-11-09: kya/agentrisk.py, score_agentrisk_policy_per_seed
  with summarize_values, Student's t intervals at 0.90/0.95/0.99
  clipped to [0, 1], per-metric defined-seed counts, bundled
  per-seed snapshot kya/agentrisk_per_seed_results.csv, 495 rows
  from results/main.csv in the AgentRisk repo; Legacy and AgentGate
  headlines are identical on all 5 seeds at threshold 0.5, so
  their 95 percent intervals have zero width; demo step 13; 16
  new tests, 159 total green).
7. AgentRisk link-up (DONE 2026-11-07: kya/agentrisk.py,
   records_from_agentrisk / load_agentrisk_csv /
   score_agentrisk_policy, class-to-KYA-reason mapping for all 9
   AgentRisk session classes, bundled 18-row snapshot of the
   RishabhPande/agentrisk results file; Legacy scores precision 0.75,
   AUC 0.89 and AgentGate precision 1.00, AUC 1.00 on the snapshot,
   reproducing the paper headline; demo step 12; 24 new tests,
   135 total green). Note: the published dataset is a results file
   (mean decline rate per policy x class), not per-case JSON, so
   records are class-level cells and the metrics measure class
   separation, not per-transaction discrimination.
8. AgentRisk benchmark endpoint (DONE 2026-11-11: POST
   /benchmark/agentrisk in service/app.py; policy scored on
   caller-supplied rows or the bundled snapshot, per_seed mode with
   confidence intervals from the bundled per-seed snapshot, seed
   filter for single scoring, all validation failures as 422;
   16 new tests, 192 total green).
9. Delegated checkout endpoint (DONE 2026-11-13 via PR #10: POST
   /checkout-chain in service/app.py; whole-chain verification,
   leaf scope enforcement, revoked-link rejection, leaf audit
   recording; 15 new tests, 217 total green on sync).
10. Seeded evaluation corpus (DONE 2026-11-13: kya/corpus.py,
    build_corpus / corpus_to_json, 20 classes, deterministic
    rebuild, in-window replay measured as a known limitation;
    demo step 14; 13 corpus tests, 220 total green).
11. Gate evaluation helper (DONE 2026-11-15: kya/evaluate.py,
    evaluate_corpus / evaluation_to_json / evaluation_from_json,
    per-class verdicts and catch rates over a built corpus, misses
    named by transaction id, corpus tests migrated onto it;
    demo step 15; 16 new tests, 236 total green).
12. Gate evaluation endpoint (DONE 2026-11-17: POST /evaluate in
    service/app.py; caller-supplied corpus, or server-built from
    seed and counts, or the default corpus; revoked_ids override;
    all failures as 422; evaluation harness only, service
    revocations and audit untouched; 19 new tests, 255 total
    green).
13. Replay protection (DONE 2026-11-19: kya/replay.py, ReplayStore
    with (credential_id, presentation_id) keys, strict JSON
    persistence, and prune; replay_store and presentation_id on
    authorize_purchase and authorize_purchase_chain, consumed only
    on an allowed purchase, reasons replay and
    missing_presentation_id; evaluate_corpus replay_protection
    mode presenting replays under their source transaction id,
    catching all 100 default-corpus in-window replays with no
    other verdict changed; presentation_id on POST /checkout and
    POST /checkout-chain and replay_protection on POST /evaluate;
    demo step 16; 20 new tests, 275 total green).
14. Shared persistent state (DONE 2026-11-21: kya/shared.py,
    FileRevocationList and FileReplayStore, reload on every read
    and atomic locked rewrite on every mutation, in-memory JSON
    format on disk, fail closed on a damaged file;
    revocations_path and replay_store_path on create_app; demo
    step 17; 19 new tests, 297 total green).
15. Remote shared state (DONE 2026-11-23: kya/remote.py,
    RemoteRevocationList and RemoteReplayStore backed by one
    shared backend over HTTP, /state/... endpoints on the demo
    service serving its own stores, InProcessTransport for the
    same contract without a network, fail closed with
    RemoteStateError on an unreachable or malformed backend and
    no local fallback; demo step 18; 17 new tests, 314 total
    green).
16. State endpoint authentication (DONE 2026-11-25: optional
    shared bearer token on the state contract, state_token on
    create_app guarding every /state/... endpoint with a 401,
    auth_token on the remote stores and InProcessTransport,
    RemoteStateError on a rejected or unpresentable token, no
    behaviour change with no token configured; demo step 19;
    15 new tests, 329 total green).
17. Per-client state tokens (DONE 2026-11-27: state_clients on
    create_app and auth_clients on InProcessTransport, named
    clients with unique tokens and read/write scopes, 401 for an
    unknown token and 403 for a known client outside its scopes,
    no state changed by a forbidden call, shared-token and open
    modes unchanged; demo step 20; 15 new tests, 346 total green).
18. Per-store state scopes (DONE 2026-11-29: STATE_SCOPES gains
    revocations:read, revocations:write, replay:read, and
    replay:write; a per-store scope satisfies only its own store
    on the backend and the service, broad read/write keep their
    both-stores meaning, a cross-store attempt is a 403 that
    changes no state; demo step 21; 18 new tests, 364 total
    green).
19. Per-credential state scopes (DONE 2026-12-01: an optional
    credential_ids set on a state client spec restricts it to
    its own credentials; a request naming another credential is
    a 403 that changes no state on the backend and the service,
    list endpoints answer restricted clients with a filtered
    view, prune is a 403 for restricted clients, unrestricted
    specs are unchanged; demo step 22; 20 new tests, 384 total
    green).
20. Credential patterns (DONE 2026-12-03: a credential_ids
    entry ending in a single * is a prefix pattern covering
    every credential id under that prefix; malformed patterns
    (a bare *, an interior *, or more than one *) are rejected
    at configuration time; exact entries and patterns may be
    mixed; a pattern-restricted client gets filtered list
    views and no prune, on the backend and the service; demo
    step 23; 23 new tests, 407 total green).
21. Expiring state clients (DONE 2026-12-03: an optional
    expires_at on a state client spec, validated and
    normalized at configuration time; a token past its expiry
    is a 401 that changes no state, on the backend and the
    service; specs without expires_at never expire; demo
    step 24; 18 new tests, 425 total green).
22. Token rotation (DONE 2026-12-05: an optional previous_token
    with a required previous_token_expires_at grace deadline
    on a state client spec, validated at configuration time;
    both tokens authenticate as the same client during the
    window, with the same scopes and credential restriction,
    and the previous token is a 401 that changes no state
    after it, on the backend and the service; specs without
    the pair have no previous token; demo step 25; 23 new
    tests, 448 total green).
23. Scoped prune (DONE 2026-12-06: an optional credential_ids
    filter on ReplayStore.prune and FileReplayStore.prune; a
    credential-restricted state client's prune drops only its
    own replay entries on the backend and the service, with
    its exact ids and prefix patterns resolved against the
    store's current entries, instead of the outright 403 from
    before; unrestricted clients prune globally as before;
    demo step 26; 22 new tests, 470 total green).
24. Multiple previous tokens (DONE 2026-12-07: an optional
    previous_tokens list on a state client spec, one token and
    expires_at entry per earlier rotation, merged with the
    singular pair into one previous-token set; each entry
    authenticates as the client until its own grace deadline
    and is a 401 after it, on the backend and the service, with
    the client's scopes, credential restriction, scoped prune,
    and expires_at applying to every entry; demo step 27; 29
    new tests, 499 total green).
25. Credential registry (DONE 2026-12-09: a CredentialRegistry
    on the state backend holds runtime registrations that widen
    a named client's effective credential set beyond its
    configuration; the effective set drives the per-credential
    checks, filtered list views, and scoped prune on the
    backend and the service; administration needs the broad
    scopes, forbids self-registration, and lets a restricted
    administrator pass on only what its own set covers;
    RemoteCredentialRegistry on the client side; demo step 28;
    23 new tests, 522 total green).
26. Persistent credential registry (DONE 2026-12-11:
    FileCredentialRegistry in kya/shared.py backs the registry
    with a shared JSON file under the file stores' locking and
    atomic-write rules, in the in-memory registry's own format;
    InProcessTransport gains registry_path and create_app gains
    registry and registry_path, neither combinable with a
    registry instance; registrations survive a backend rebuild
    over the same path on both backends, and a damaged file
    fails closed instead of silently dropping every grant;
    demo step 29; 21 new tests, 543 total green).
27. Expiring registry registrations (DONE 2026-12-11: an
    optional expires_at on a CredentialRegistry registration,
    validated at register and load time and required to fall
    after registered_at; entries_for and every effective-set
    check built on it stop counting a registration once its
    expiry passes, on the in-memory registry, the file-backed
    registry, the in-process backend, and the demo service;
    prune_expired on the registry and through
    POST /state/registry/prune-expired drops expired entries
    and reports the count; entries without expires_at never
    expire and old entries load unchanged; demo step 30; 24
    new tests, 567 total green).
28. Glob credential patterns (DONE 2026-12-13: a credential
    pattern's single * may now sit anywhere in the entry, not
    only at the end, so *-2026 names a suffix family and
    cred-*-eu pins both ends of an id at once, while cred-fleet-*
    keeps its prefix meaning; matching requires the id to hold
    both literal ends without overlap, and the * may stand for
    an empty run; a bare * and any entry with more than one *
    stay configuration errors, on client specs, on registry
    registrations, and on the RemoteCredentialRegistry client;
    registry coverage between patterns stays exact, a pattern
    covering another exactly when its literal prefix starts
    with the holder's prefix and its literal suffix ends with
    the holder's suffix; the two legacy tests that pinned
    interior patterns as malformed now pin repeated wildcards
    instead; demo step 31; 21 new tests in
    tests/test_state_glob_patterns.py, 587 total green.
    Honest limits: patterns are single-wildcard globs, with
    no repeated wildcards and no character classes; and a
    token still encrypts nothing).
29. Single-character wildcards in credential patterns
    (DONE 2026-12-15: a ? in the text on either side of a
    pattern's single * stands for exactly one character,
    whatever it is, so cred-fleet-?-eu-* matches
    cred-fleet-9-eu-1 and refuses cred-fleet-99-eu-1, a
    fixed-width family no glob form could name; a pattern
    must carry at least one literal character, so ?* joins
    the bare * as a configuration error, on client specs,
    on registry registrations, and on the
    RemoteCredentialRegistry client; a ? in an entry with
    no * is not a wildcard, the entry stays an exact id
    and the ? is one of its literal characters; registry
    coverage stays exact under three conditions together:
    a holder character covers the entry character facing
    it when it is a ? or the same literal, a holder
    character reaching past the entry's fixed end faces
    the entry's arbitrary middle run and must be a ?, and
    the holder's fixed ends together may not be longer
    than the entry's shortest matches; demo step 32; 20
    new tests in tests/test_state_question_patterns.py,
    607 total green. Honest limits at the time: patterns
    carry one * plus ? wildcards, with no repeated * and
    no character classes; the class limit is closed by
    item 30 below. A ? inside a pattern can never name a
    literal question mark, and a token still encrypts
    nothing).
30. Character classes in credential patterns
    (DONE 2026-12-17: a [...] in the text on either side
    of a pattern's single * stands for exactly one
    character from a named set: the brackets hold single
    characters and lo-hi ranges, and a leading ^ negates
    the set, so cred-fleet-[0-9]-eu-* matches
    cred-fleet-9-eu-1 and refuses cred-fleet-x-eu-1, a
    character-set family the ? form could not name; a
    class counts as one character position, so the fixed
    ends are counted in tokens, not source characters; a
    pattern must carry at least one literal character or
    one class, so [0-9]* passes while ?* stays a
    configuration error, on client specs, on registry
    registrations, and on the RemoteCredentialRegistry
    client; an empty, unterminated, or backwards class
    is a configuration error and a range may span at
    most 256 characters; a [ in an entry with no * is
    not a class, the entry stays an exact id and the
    bracket is one of its literal characters; registry
    coverage stays exact by set rules: a class covers a
    literal it names (and a positive singleton class is
    covered by that literal), a positive class covers
    another by set inclusion, a negated class covers a
    positive one whose characters all sit outside its
    excluded set, two negated classes compare in
    reverse, and no class is universal, so no class
    token can face an entry's arbitrary middle run;
    demo step 33; 27 new tests in
    tests/test_state_class_patterns.py, 634 total green.
    Honest limits at the time: patterns carry one * plus
    ? wildcards and classes, with no repeated *, no
    escaping, so a class can never name a literal ] and a
    pattern can never name a literal [; the escaping
    limit is closed by item 31 below. A token still
    encrypts nothing).
31. Escaped literals in credential patterns
    (DONE 2026-12-19: a backslash in a pattern's fixed
    ends escapes the character after it into a plain
    literal, so cred-\*-* matches cred-*-1 and refuses
    cred-x-1, cred-\?-eu-* names a literal question mark,
    cred-\[-* a literal bracket, and cred-\\-* a literal
    backslash, families no earlier form could name; inside
    a class the same rule applies, so [\]] names a literal
    closing bracket, [a\-z] names a literal dash instead
    of the a-to-z range, and an escaped caret does not
    negate the set, while an escaped character may still
    serve as a range endpoint; an escaped star is not the
    wildcard and a star inside a terminated class is a
    class character, so only the one unescaped,
    unbracketed * splits a pattern, and a star inside a
    class that never closes is still read as the wildcard,
    so that malformed entry is rejected as a pattern
    rather than slipping through as an exact id; a
    trailing backslash is a configuration error, on client
    specs, on registry registrations, and on the
    RemoteCredentialRegistry client; an escaped literal
    counts as a literal toward the rule that a pattern
    must carry one, so \** passes while ?* stays a
    configuration error; a backslash in an entry with no
    wildcard * is not an escape, the entry stays an exact
    id and the backslash is one of its literal characters;
    registry coverage stays exact for free, because an
    escaped character is an ordinary literal token, so a
    holder of cred-\*-* can pass on cred-\*-eu-* but not
    cred-?-*; demo step 34; 27 new tests in
    tests/test_state_escape_patterns.py, 661 total green.
    Honest limits: patterns still carry one wildcard *
    plus ? wildcards and classes, with no repeated
    wildcard *, and a token still encrypts nothing).
32. Bang negation in credential pattern classes
    (DONE 2026-12-19: a leading ! inside a class negates
    the set exactly like a leading ^, so
    cred-fleet-[!0-9]-eu-* names the same family as
    cred-fleet-[^0-9]-eu-*, the ids whose middle is not a
    digit, in the spelling most glob languages use; the
    two spellings are one token internally, so matching
    and registry coverage treat them identically, and a
    holder of either spelling can pass on an entry
    written in the other, on client specs, on registry
    registrations, and on the RemoteCredentialRegistry
    client; a ! anywhere else in a class is an ordinary
    class character, an escaped bang at the front is a
    literal bang instead of a negation, and [!] joins
    [^] as an empty, malformed class; a ! in an entry
    with no wildcard * is not special, the entry stays an
    exact id and the bang is one of its literal
    characters; demo step 35; 20 new tests in
    tests/test_state_bang_patterns.py, 681 total green.
    Honest limits at the time: patterns still carry one
    wildcard * plus ? wildcards and classes, with no
    repeated wildcard *; the repeated-star limit is
    closed by item 33 below. A token still encrypts
    nothing).
33. Multiple wildcards in credential patterns
    (DONE 2026-12-21: a pattern may carry any number of
    wildcard * characters, each standing for any run of
    characters, including an empty one, so cred-*-eu-*
    names the ids that carry eu as a whole middle part,
    with anything before and after it, a family no
    single-star pattern could name without also admitting
    ids whose only eu sits at an end; stars side by side
    match exactly what one star matches, so cred-fleet-**
    keeps its old meaning as cred-fleet-*; a pattern must
    still carry at least one literal character or one
    character class, so ** joins the bare * and ?* as
    configuration errors, on client specs, on registry
    registrations, and on the RemoteCredentialRegistry
    client; matching runs the whole pattern against the
    whole id as a token dynamic program; registry
    coverage stays exact with several stars on either
    side, because both patterns are read as small
    automata over the finitely many kinds of character
    the two patterns can tell apart (each literal stands
    alone, class membership splits the rest, and every
    unnamed character shares one kind), and a search
    over pairs of automaton states either finds an id
    the entry accepts and the holder rejects or proves
    there is none, so a holder of cred-*-eu-* can pass
    on cred-fleet-*-eu-west-* and cred-*-eu-*-x but not
    cred-*-us-*, cred-*-eu, or cred-**-eu; the search
    gives up past 20000 visited state pairs and refuses
    the grant, the safe direction for a registry grant;
    demo step 36; 31 new tests in
    tests/test_state_multi_star_patterns.py, plus five
    legacy malformed-entry cases retired across the
    pattern test files where the entries are now valid
    patterns, 707 total green. Honest limits: a token
    still encrypts nothing, and the coverage state cap
    can in principle refuse a grant that might have
    been good, never the other way round).
34. Brace alternatives in credential patterns
    (DONE 2026-12-23: a pattern may carry ``{...}``
    groups, each naming comma separated alternatives
    for its place in the pattern, so
    ``cred-{eu,us}-*`` is one entry naming the eu and
    us families, and ``cred-{eu,us}-{a,b}-*`` names the
    four combinations of its two groups; an alternative
    may be empty and may carry stars, classes, question
    marks, and escapes; groups may not nest; a group
    with no comma, an empty group, a nested or
    unterminated group, and a closing brace outside a
    group are configuration errors, on client specs, on
    registry registrations, and on the
    RemoteCredentialRegistry client, and a pattern may
    expand to at most 32 alternatives; escaped braces
    and commas are literals, braces and commas inside a
    class are class characters, and a comma outside a
    group is a literal comma; the literal-or-class rule
    is read per alternative, so ``{cred-,}*`` is a
    configuration error because its second alternative
    is a bare star; a ``{`` in an entry with no ``*``
    stays an exact id; matching tries every expansion,
    and registry coverage stays exact with brace groups
    on either side, because each side reads as the union
    of its expansions and an entry is covered when every
    one of its alternatives sits inside a holder entry's
    union, so a holder of ``cred-{eu,us}-*`` can pass on
    ``cred-eu-*`` and ``cred-{eu,us}-west-*`` but not
    ``cred-{eu,ap}-*``; demo step 37; 38 new tests in
    tests/test_state_brace_patterns.py, 745 total green.
    Honest limits at the time: groups could not nest, so
    naming sub-families of one alternative meant
    repeating the shared text around the group; that
    limit is closed by item 35 below. A token still
    encrypts nothing, and
    the coverage state cap can in principle refuse a
    grant that might have been good, never the other
    way round).
35. Nested brace alternatives in credential patterns
    (DONE 2026-12-25: an alternative in a ``{...}`` group
    may itself carry a group, so
    ``cred-{eu-{west,north},us}-*`` is one entry naming
    the eu-west, eu-north, and us families, the families
    the flat spelling ``cred-{eu-west,eu-north,us}-*``
    names with the shared ``eu-`` text repeated, and
    deeper nesting works level by level; the group scan
    tracks depth, so only commas at a group's own level
    split it and only the closing brace that returns the
    depth to zero closes it; the no-comma and
    empty-group rules are read at each group's own
    level, so ``cred-{eu-{west},us}-*`` and
    ``cred-{{eu,us}}-*`` are configuration errors, and
    an unterminated group at any depth is malformed, on
    client specs, on registry registrations, and on the
    RemoteCredentialRegistry client; the
    32-alternative cap counts the fully expanded
    pattern, nested groups included; escapes and
    classes work inside nested groups exactly as
    outside them, and an escaped comma inside a nested
    group is a literal; the literal-or-class rule stays
    per full expansion, so an entry one of whose
    expansions is wildcards alone is rejected; matching
    and registry coverage need no new rule, because a
    nested pattern expands to the same flat alternative
    list as its flat spelling, so a holder of
    ``cred-{eu-{west,north},us}-*`` can pass on
    ``cred-eu-west-*`` and ``cred-{eu-north,us}-*`` but
    not ``cred-{eu-south,us}-*``, and the flat holder
    ``cred-{eu-west,eu-north,us}-*`` covers the nested
    entry; a ``{`` in an entry with no ``*`` stays an
    exact id at any depth; demo step 38; 33 new tests in
    tests/test_state_nested_brace_patterns.py, 778 total
    green.
    Honest limits: a token still encrypts nothing, and
    the coverage state cap can in principle refuse a
    grant that might have been good, never the other
    way round).

## Naming and license (suggested)
- Repo: `know-your-agent` (public)
- License: MIT (widest adoption for a toolkit)
- Language: Python (matches his stack; cryptography lib for Ed25519)
