"""End-to-end demo: a shopping agent with a Know Your Agent credential.

Run: python demo.py

The demo issues a credential for a shopping agent (principal: a human user,
scope: purchases up to $50 in electronics, session: 1 hour), then runs five
checks against it. No servers, no accounts, no real money. Keys are generated
in memory and discarded when the demo exits.
"""

from datetime import datetime, timedelta, timezone

from kya import (
    AuditLog,
    RevocationList,
    authorize_purchase,
    authorize_purchase_chain,
    delegate_credential,
    generate_keypair,
    issue_credential,
    records_from_audit,
    score_model,
    verify_audit_entries,
    verify_chain,
    verify_credential,
)


def verdict(ok, reason):
    return "ACCEPTED (%s)" % reason if ok else "REJECTED (%s)" % reason


def main():
    now = datetime.now(timezone.utc)
    private_key, public_key = generate_keypair()

    credential = issue_credential(
        private_key,
        agent_id="agent-shopper-01",
        principal="user-123",
        scope={"max_amount_usd": 50.0, "categories": ["electronics"]},
        not_before=now - timedelta(minutes=5),
        not_after=now + timedelta(hours=1),
    )
    print("Issued credential for agent-shopper-01 (principal user-123).")
    print("Scope: up to $50 in electronics. Session: 1 hour.")
    print()

    ok, reason = authorize_purchase(public_key, credential, 30.0, "electronics")
    print("1. $30 electronics purchase: %s" % verdict(ok, reason))

    ok, reason = authorize_purchase(public_key, credential, 500.0, "electronics")
    print("2. $500 electronics purchase: %s" % verdict(ok, reason))

    ok, reason = authorize_purchase(public_key, credential, 30.0, "groceries")
    print("3. $30 groceries purchase: %s" % verdict(ok, reason))

    revocations = RevocationList()
    revocations.revoke_credential(credential, reason="reported stolen")
    ok, reason = authorize_purchase(
        public_key, credential, 30.0, "electronics", revoked_ids=revocations
    )
    print("4. $30 electronics purchase after revocation: %s" % verdict(ok, reason))

    tampered = {
        "payload": dict(credential["payload"], agent_id="agent-impostor-99"),
        "signature": credential["signature"],
        "algorithm": credential["algorithm"],
    }
    ok, reason = verify_credential(public_key, tampered)
    print("5. Tampered credential (agent id changed): %s" % verdict(ok, reason))

    # Delegation: the shopper delegates a narrowed scope ($20, same
    # categories, shorter window) to a sub-agent. The chain verifies, and
    # purchases are checked against the leaf's scope, not the root's.
    delegated = delegate_credential(
        private_key,
        credential,
        agent_id="agent-sub-01",
        scope={"max_amount_usd": 20.0, "categories": ["electronics"]},
        not_before=now,
        not_after=now + timedelta(minutes=30),
    )
    ok, reason = verify_chain(public_key, [credential, delegated])
    print("6. Delegated chain (root -> sub-agent, $20): %s" % verdict(ok, reason))

    ok, reason = authorize_purchase_chain(
        public_key, [credential, delegated], 15.0, "electronics"
    )
    print("7. $15 electronics purchase via sub-agent: %s" % verdict(ok, reason))

    ok, reason = authorize_purchase_chain(
        public_key, [credential, delegated], 30.0, "electronics"
    )
    print(
        "8. $30 electronics purchase via sub-agent (over leaf limit): %s"
        % verdict(ok, reason)
    )

    # Audit trail: the issuance, one verification, and the revocation go
    # into a signed, hash-chained log. The demo signs the log with the
    # issuer key for simplicity; a real deployment would use a separate
    # audit key. Tampering with any recorded entry breaks the chain.
    audit = AuditLog(private_key)
    audit.record_issued(credential)
    ok, reason = verify_credential(public_key, credential)
    audit.record_verified(credential, ok, reason)
    audit.record_revoked(credential, reason="reported stolen")
    ok, reason = audit.verify(public_key)
    print("9. Audit log (%d entries) verifies: %s" % (len(audit), verdict(ok, reason)))

    tampered_log = audit.entries()
    tampered_log[0]["outcome"] = "revoked"
    ok, reason = verify_audit_entries(public_key, tampered_log)
    print("10. Tampered audit entry (outcome rewritten): %s" % verdict(ok, reason))

    # Benchmark hook: KYA verdicts are labels for a fraud model. Four
    # fresh credentials stand in for four transactions, and the toy
    # model scores each one from its credential alone (0.1 when the
    # credential verified, 0.9 when it did not). A real model would
    # score from transaction features instead; the point here is the
    # plumbing: verdicts in, precision/recall/AUC out. The over-limit
    # purchase is a policy rejection, not fraud, so it is excluded
    # from the metrics and counted separately.
    bench_audit = AuditLog(private_key)

    def bench_credential(agent_id):
        return issue_credential(
            private_key,
            agent_id=agent_id,
            principal="user-123",
            scope={"max_amount_usd": 50.0, "categories": ["electronics"]},
            not_before=now - timedelta(minutes=5),
            not_after=now + timedelta(hours=1),
        )

    legit = bench_credential("agent-bench-legit")
    ok, reason = verify_credential(public_key, legit)
    bench_audit.record_verified(legit, ok, reason)
    forged = bench_credential("agent-bench-forged")
    forged = {
        "payload": dict(forged["payload"], agent_id="agent-impostor-99"),
        "signature": forged["signature"],
        "algorithm": forged["algorithm"],
    }
    ok, reason = verify_credential(public_key, forged)
    bench_audit.record_verified(forged, ok, reason)
    stolen = bench_credential("agent-bench-stolen")
    revocations.revoke_credential(stolen, reason="reported stolen")
    ok, reason = verify_credential(
        public_key, stolen, revoked_ids=revocations
    )
    bench_audit.record_verified(stolen, ok, reason)
    over_limit = bench_credential("agent-bench-over-limit")
    ok, reason = authorize_purchase(
        public_key, over_limit, 500.0, "electronics"
    )
    bench_audit.record_verified(over_limit, ok, reason)

    model_scores = {}
    for entry in bench_audit.entries():
        if entry["kind"] != "verified":
            continue
        model_scores[entry["credential_id"]] = (
            0.1 if entry["outcome"] == "ok" else 0.9
        )
    records, counts = records_from_audit(bench_audit.entries(), model_scores)
    result = score_model(records)
    print(
        "11. Benchmark (toy model, %d scored, %d ambiguous excluded): "
        "precision %.2f, recall %.2f, AUC %.2f"
        % (
            result["n_scored"],
            result["n_excluded_ambiguous"],
            result["precision"],
            result["recall"],
            result["auc"],
        )
    )

    # AgentRisk link-up: score the two published policies on the
    # AgentRisk results snapshot (18 rows, RishabhPande/agentrisk).
    # Each row is one (policy, class) cell; the policy's decline
    # rate for the class is its score and the class ground truth is
    # the label. Legacy declines legitimate verified agents almost
    # as often as fraud; AgentGate separates them.
    from kya.agentrisk import (
        bundled_results_path,
        load_agentrisk_csv,
        score_agentrisk_policy,
    )

    agentrisk_rows = load_agentrisk_csv(bundled_results_path())
    for policy in ("Legacy", "AgentGate"):
        _records, _counts, policy_result = score_agentrisk_policy(
            agentrisk_rows, policy
        )
        print(
            "12. AgentRisk %s (%d cells): precision %.2f, recall %.2f, "
            "AUC %.2f"
            % (
                policy,
                policy_result["n_scored"],
                policy_result["precision"],
                policy_result["recall"],
                policy_result["auc"],
            )
        )

    # Per-seed scoring: the means file collapses the 5 seeds, so step
    # 12 cannot say whether its headline is stable. Score each seed
    # separately and report the mean AUC with a 95 percent t
    # interval. On this snapshot both policies are identical on
    # every seed at threshold 0.5, so the intervals have zero width:
    # the headline is seed-stable, not a one-seed artifact.
    from kya.agentrisk import (
        bundled_per_seed_results_path,
        score_agentrisk_policy_per_seed,
    )

    per_seed_rows = load_agentrisk_csv(bundled_per_seed_results_path())
    for policy in ("Legacy", "AgentGate"):
        _per_seed, seed_summary = score_agentrisk_policy_per_seed(
            per_seed_rows, policy
        )
        auc = seed_summary["metrics"]["auc"]
        print(
            "13. AgentRisk %s per seed (%d seeds): mean AUC %.2f, "
            "95%% CI [%.2f, %.2f]"
            % (
                policy,
                seed_summary["n_seeds"],
                auc["mean"],
                auc["ci_low"],
                auc["ci_high"],
            )
        )

    # Seeded evaluation corpus: a labeled, fully synthetic set of
    # credential-layer transactions (legitimate traffic, policy
    # violations by valid agents, and 15 attack classes) generated
    # deterministically from a seed, so any result reported over it
    # can be regenerated byte for byte. Building it twice and
    # comparing the canonical JSON proves the determinism here.
    from kya import ATTACK_CLASSES, LEGIT_CLASSES, POLICY_CLASSES
    from kya import build_corpus, corpus_to_json

    corpus = build_corpus()
    rebuilt = build_corpus()
    family_counts = {"legitimate": 0, "policy": 0, "attack": 0}
    for tx in corpus["transactions"]:
        if tx["cls"] in LEGIT_CLASSES:
            family_counts["legitimate"] += 1
        elif tx["cls"] in POLICY_CLASSES:
            family_counts["policy"] += 1
        else:
            family_counts["attack"] += 1
    print(
        "14. Seeded corpus (seed %d, %d transactions, %d classes): "
        "%d legitimate, %d policy, %d attacks; deterministic rebuild "
        "matches: %s"
        % (
            corpus["seed"],
            len(corpus["transactions"]),
            len(corpus["counts"]),
            family_counts["legitimate"],
            family_counts["policy"],
            family_counts["attack"],
            corpus_to_json(corpus) == corpus_to_json(rebuilt),
        )
    )

    # Gate evaluation: run the gate itself over the corpus built in
    # step 14 and report per-family verdicts, instead of quoting
    # numbers produced by a one-off scoring loop. The only missed
    # attacks are the in-window replays from step 14's corpus: with
    # no nonce in v0.1 the gate cannot tell a replay from the genuine
    # presentation, and the evaluation names that class rather than
    # averaging it away.
    from kya import evaluate_corpus

    evaluation = evaluate_corpus(corpus)
    legit = evaluation["by_family"]["legitimate"]
    policy = evaluation["by_family"]["policy"]
    attack = evaluation["by_family"]["attack"]
    missed_classes = sorted(
        {
            verdict["cls"]
            for verdict in evaluation["verdicts"]
            if verdict["tx_id"] in set(evaluation["missed_attack_ids"])
        }
    )
    print(
        "15. Gate evaluation (default corpus): legitimate %d/%d "
        "accepted, policy %d/%d rejected, attacks %d/%d caught "
        "(%d missed: %s)"
        % (
            legit["accepted"],
            legit["n"],
            policy["rejected"],
            policy["n"],
            attack["correct"],
            attack["n"],
            attack["missed"],
            ", ".join(missed_classes),
        )
    )

    # Replay protection: the same evaluation with a ReplayStore
    # catches the replays step 15 missed. Each transaction presents
    # under its own id, and a replay presents under its source
    # transaction's id, the way a replayed presentation reuses the
    # original presentation id in the wild. At the library level the
    # same store rejects a second spend of one presentation id while
    # a fresh id under the same credential still goes through.
    from kya import ReplayStore

    protected = evaluate_corpus(corpus, replay_protection=True)
    protected_attack = protected["by_family"]["attack"]
    print(
        "16. Gate evaluation with replay protection: attacks %d/%d "
        "caught (%d missed)"
        % (
            protected_attack["correct"],
            protected_attack["n"],
            protected_attack["missed"],
        )
    )

    store = ReplayStore()
    fresh = bench_credential("agent-replay-demo")
    ok, reason = authorize_purchase(
        public_key, fresh, 30.0, "electronics",
        replay_store=store, presentation_id="demo-order-1",
    )
    first = verdict(ok, reason)
    ok, reason = authorize_purchase(
        public_key, fresh, 30.0, "electronics",
        replay_store=store, presentation_id="demo-order-1",
    )
    print(
        "16. Replay protection (presentation demo-order-1): first "
        "spend %s, replay %s" % (first, verdict(ok, reason))
    )

    # Shared persistent state: two file-backed store pairs pointing
    # at the same files act like two merchant processes. A revocation
    # and a spent presentation recorded through the first pair are
    # visible to the second pair, and both survive a restart because
    # the state lives in the files, not in either process.
    import os
    import tempfile

    from kya import FileReplayStore, FileRevocationList

    with tempfile.TemporaryDirectory() as state_dir:
        rev_path = os.path.join(state_dir, "revocations.json")
        replay_path = os.path.join(state_dir, "replay.json")
        proc_a_revocations = FileRevocationList(rev_path)
        proc_b_revocations = FileRevocationList(rev_path)
        proc_a_replay = FileReplayStore(replay_path)
        proc_b_replay = FileReplayStore(replay_path)

        shared = bench_credential("agent-shared-demo")
        ok, reason = authorize_purchase(
            public_key, shared, 30.0, "electronics",
            replay_store=proc_a_replay, presentation_id="shared-order-1",
        )
        first = verdict(ok, reason)
        ok, reason = authorize_purchase(
            public_key, shared, 30.0, "electronics",
            replay_store=proc_b_replay, presentation_id="shared-order-1",
        )
        print(
            "17. Shared state (two processes, one file): first spend "
            "%s, replay in other process %s" % (first, verdict(ok, reason))
        )

        proc_a_revocations.revoke_credential(shared, reason="reported stolen")
        ok, reason = verify_credential(
            public_key, shared, revoked_ids=proc_b_revocations
        )
        print(
            "17. Shared state: revocation in one process seen in the "
            "other: %s" % verdict(ok, reason)
        )

    # Cross-machine shared state: two remote store pairs talking to
    # one backend (an in-process transport stands in for the HTTP
    # state service here; a real deployment points the same classes
    # at the demo service base URL). A presentation spent through
    # one machine's remote store is a replay on the other machine,
    # and a revocation made on one machine is enforced on the other,
    # because neither machine keeps its own copy of the state.
    from kya import InProcessTransport, RemoteReplayStore, RemoteRevocationList

    backend = InProcessTransport()
    machine_a_revocations = RemoteRevocationList(transport=backend)
    machine_b_revocations = RemoteRevocationList(transport=backend)
    machine_a_replay = RemoteReplayStore(transport=backend)
    machine_b_replay = RemoteReplayStore(transport=backend)

    remote = bench_credential("agent-remote-demo")
    ok, reason = authorize_purchase(
        public_key, remote, 30.0, "electronics",
        replay_store=machine_a_replay, presentation_id="remote-order-1",
    )
    first = verdict(ok, reason)
    ok, reason = authorize_purchase(
        public_key, remote, 30.0, "electronics",
        replay_store=machine_b_replay, presentation_id="remote-order-1",
    )
    print(
        "18. Remote state (two machines, one backend): first spend "
        "%s, replay on other machine %s" % (first, verdict(ok, reason))
    )

    machine_a_revocations.revoke_credential(remote, reason="reported stolen")
    ok, reason = verify_credential(
        public_key, remote, revoked_ids=machine_b_revocations
    )
    print(
        "18. Remote state: revocation on one machine seen on the "
        "other: %s" % verdict(ok, reason)
    )

    # State endpoint authentication: the same backend pattern, now
    # behind a shared bearer token. A machine carrying the token
    # reads and writes as before; a machine without it cannot even
    # build its store, because the construction check is rejected
    # and the client fails closed instead of guessing.
    from kya import RemoteStateError

    guarded_backend = InProcessTransport(auth_token="demo-state-token")
    guarded_revocations = RemoteRevocationList(
        transport=guarded_backend, auth_token="demo-state-token"
    )
    guarded_revocations.revoke_credential(
        remote, reason="reported stolen"
    )
    ok, reason = verify_credential(
        public_key, remote, revoked_ids=guarded_revocations
    )
    print(
        "19. Authenticated state (correct token): revocation read "
        "back: %s" % verdict(ok, reason)
    )

    try:
        RemoteRevocationList(transport=guarded_backend)
        print("19. Authenticated state (no token): ACCEPTED (ok)")
    except RemoteStateError:
        print(
            "19. Authenticated state (no token): REJECTED "
            "(unauthenticated)"
        )

    # Per-client state tokens: the backend now knows two named
    # clients. The writer can read and revoke; the reader can only
    # read, so it sees the writer's revocation but its own attempt
    # to revoke is refused with a scope error, and it changes no
    # state. Each client carries only its own token.
    clients = {
        "machine-writer": {
            "token": "writer-token", "scopes": ["read", "write"],
        },
        "machine-reader": {
            "token": "reader-token", "scopes": ["read"],
        },
    }
    scoped_backend = InProcessTransport(auth_clients=clients)
    writer = RemoteRevocationList(
        transport=scoped_backend, auth_token="writer-token"
    )
    reader = RemoteRevocationList(
        transport=scoped_backend, auth_token="reader-token"
    )
    writer.revoke_credential(remote, reason="reported stolen")
    ok, reason = verify_credential(
        public_key, remote, revoked_ids=reader
    )
    print(
        "20. Per-client state (reader token): revocation by writer "
        "read back: %s" % verdict(ok, reason)
    )
    try:
        reader.revoke_credential(remote, reason="reader should not")
        print("20. Per-client state (reader revokes): ACCEPTED (ok)")
    except RemoteStateError:
        print(
            "20. Per-client state (reader revokes): REJECTED "
            "(forbidden)"
        )

    # Per-store state scopes: the broad read and write scopes split
    # per store. The revocation machine holds only the revocation
    # store's scopes, so it revokes and reads back as before, but
    # the replay store will not even build for it. The replay
    # machine holds only the replay store's scopes, so it records
    # a presentation, but the revocation list will not build for
    # it. Neither machine's token can touch the other store.
    store_clients = {
        "revocation-machine": {
            "token": "revocation-token",
            "scopes": ["revocations:read", "revocations:write"],
        },
        "replay-machine": {
            "token": "replay-token",
            "scopes": ["replay:read", "replay:write"],
        },
    }
    store_backend = InProcessTransport(auth_clients=store_clients)
    scoped_revocations = RemoteRevocationList(
        transport=store_backend, auth_token="revocation-token"
    )
    scoped_revocations.revoke_credential(
        remote, reason="reported stolen"
    )
    ok, reason = verify_credential(
        public_key, remote, revoked_ids=scoped_revocations
    )
    print(
        "21. Per-store state (revocations token): revocation read "
        "back: %s" % verdict(ok, reason)
    )
    try:
        RemoteReplayStore(
            transport=store_backend, auth_token="revocation-token"
        )
        print("21. Per-store state (revocations token reads replay): ACCEPTED (ok)")
    except RemoteStateError:
        print(
            "21. Per-store state (revocations token reads replay): "
            "REJECTED (forbidden)"
        )
    scoped_replay = RemoteReplayStore(
        transport=store_backend, auth_token="replay-token"
    )
    is_new = scoped_replay.check_and_record(
        "cred-store-demo", "store-order-1"
    )
    print(
        "21. Per-store state (replay token): presentation recorded: "
        "%s" % ("ACCEPTED (new)" if is_new else "REJECTED (replay)")
    )
    try:
        RemoteRevocationList(
            transport=store_backend, auth_token="replay-token"
        )
        print("21. Per-store state (replay token reads revocations): ACCEPTED (ok)")
    except RemoteStateError:
        print(
            "21. Per-store state (replay token reads revocations): "
            "REJECTED (forbidden)"
        )

    # Per-credential state scopes: a client can also be restricted
    # to a named set of credential ids. The own machine holds the
    # broad scopes but only for the remote demo credential, so it
    # revokes and reads that credential as before, its attempt to
    # revoke a credential it does not own is refused and changes
    # nothing, and its list view is filtered to its own credential
    # even though the admin machine has revoked another one on the
    # same backend.
    remote_id = remote["payload"]["credential_id"]
    cred_clients = {
        "own-machine": {
            "token": "own-token",
            "scopes": ["read", "write"],
            "credential_ids": [remote_id],
        },
        "admin-machine": {
            "token": "admin-token", "scopes": ["read", "write"],
        },
    }
    cred_backend = InProcessTransport(auth_clients=cred_clients)
    admin = RemoteRevocationList(
        transport=cred_backend, auth_token="admin-token"
    )
    admin.revoke("cred-someone-else", reason="admin revocation")
    own = RemoteRevocationList(
        transport=cred_backend, auth_token="own-token"
    )
    own.revoke_credential(remote, reason="reported stolen")
    ok, reason = verify_credential(
        public_key, remote, revoked_ids=own
    )
    print(
        "22. Per-credential state (own token): revocation read "
        "back: %s" % verdict(ok, reason)
    )
    try:
        own.revoke("cred-not-own", reason="should not work")
        print(
            "22. Per-credential state (own token revokes another "
            "credential): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "22. Per-credential state (own token revokes another "
            "credential): REJECTED (forbidden)"
        )
    print(
        "22. Per-credential state (own token): list filtered to "
        "own credentials: %s"
        % (
            "ACCEPTED (filtered)"
            if own.revoked_ids() == {remote_id}
            else "REJECTED (unfiltered)"
        )
    )

    # Credential patterns: a restricted client's credential_ids
    # entries may be prefix patterns instead of exact ids. The
    # fleet machine holds the broad scopes but only for ids under
    # the cred-fleet- prefix, so it revokes a fleet credential it
    # was never individually configured for, its attempt to revoke
    # a credential outside the prefix is refused and changes
    # nothing, and its list view shows only the fleet entries even
    # though the admin machine has revoked another one.
    pattern_clients = {
        "fleet-machine": {
            "token": "fleet-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-fleet-*"],
        },
        "admin-machine": {
            "token": "admin-token", "scopes": ["read", "write"],
        },
    }
    pattern_backend = InProcessTransport(auth_clients=pattern_clients)
    pattern_admin = RemoteRevocationList(
        transport=pattern_backend, auth_token="admin-token"
    )
    pattern_admin.revoke("cred-other-1", reason="admin revocation")
    fleet = RemoteRevocationList(
        transport=pattern_backend, auth_token="fleet-token"
    )
    fleet.revoke("cred-fleet-42", reason="reported stolen")
    print(
        "23. Credential patterns (fleet token, cred-fleet-*): "
        "revocation read back: %s"
        % (
            "REJECTED (revoked)"
            if fleet.is_revoked("cred-fleet-42")
            else "ACCEPTED (ok)"
        )
    )
    try:
        fleet.revoke("cred-other-2", reason="should not work")
        print(
            "23. Credential patterns (fleet token revokes outside "
            "its prefix): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "23. Credential patterns (fleet token revokes outside "
            "its prefix): REJECTED (forbidden)"
        )
    pattern_admin.revoke("cred-fleet-7", reason="admin revocation")
    print(
        "23. Credential patterns (fleet token): list filtered to "
        "matching credentials: %s"
        % (
            "ACCEPTED (filtered)"
            if fleet.revoked_ids() == {"cred-fleet-42", "cred-fleet-7"}
            else "REJECTED (unfiltered)"
        )
    )

    # Expiring state clients: a client spec may carry expires_at.
    # The live machine's token runs to 2100, so it revokes and
    # reads back as before. The retired machine's token expired in
    # 2020, so the backend answers it 401 like an unknown token
    # and a remote store built on it fails closed at construction
    # instead of keeping access it should no longer have.
    expiry_clients = {
        "live-machine": {
            "token": "live-token",
            "scopes": ["read", "write"],
            "expires_at": "2100-01-01T00:00:00Z",
        },
        "retired-machine": {
            "token": "retired-token",
            "scopes": ["read", "write"],
            "expires_at": "2020-01-01T00:00:00Z",
        },
    }
    expiry_backend = InProcessTransport(auth_clients=expiry_clients)
    live = RemoteRevocationList(
        transport=expiry_backend, auth_token="live-token"
    )
    live.revoke("cred-live-1", reason="reported stolen")
    print(
        "24. Expiring state clients (live token): revocation read "
        "back: %s"
        % (
            "REJECTED (revoked)"
            if live.is_revoked("cred-live-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        RemoteRevocationList(
            transport=expiry_backend, auth_token="retired-token"
        )
        print(
            "24. Expiring state clients (expired token): "
            "ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "24. Expiring state clients (expired token): "
            "REJECTED (expired)"
        )

    # Token rotation: a client spec may carry previous_token with
    # a grace deadline. The rotating machine's old token still
    # works inside its grace window (to 2100) and reads back the
    # revocation its new token made, because both tokens are the
    # same client. The rotated machine's grace window closed in
    # 2020, so its old token is answered like an unknown token
    # and a remote store built on it fails closed, while its new
    # token works as before.
    rotation_clients = {
        "rotating-machine": {
            "token": "new-token",
            "scopes": ["read", "write"],
            "previous_token": "old-token",
            "previous_token_expires_at": "2100-01-01T00:00:00Z",
        },
        "rotated-machine": {
            "token": "fresh-token",
            "scopes": ["read", "write"],
            "previous_token": "stale-token",
            "previous_token_expires_at": "2020-01-01T00:00:00Z",
        },
    }
    rotation_backend = InProcessTransport(auth_clients=rotation_clients)
    new_store = RemoteRevocationList(
        transport=rotation_backend, auth_token="new-token"
    )
    new_store.revoke("cred-rot-1", reason="reported stolen")
    old_store = RemoteRevocationList(
        transport=rotation_backend, auth_token="old-token"
    )
    print(
        "25. Token rotation (previous token, in grace): revocation "
        "read back: %s"
        % (
            "REJECTED (revoked)"
            if old_store.is_revoked("cred-rot-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        RemoteRevocationList(
            transport=rotation_backend, auth_token="stale-token"
        )
        print(
            "25. Token rotation (previous token, grace over): "
            "ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "25. Token rotation (previous token, grace over): "
            "REJECTED (expired)"
        )

    # Scoped prune: prune used to be refused to every
    # credential-restricted client, because dropping old replay
    # entries was a global operation and one client's prune could
    # forget another client's spent presentations. A restricted
    # client's prune now drops only its own entries. The admin
    # machine records an old presentation for a fleet credential
    # and one for its own; the fleet machine prunes with a cutoff
    # past both, its own entry drops, and the admin entry survives.
    prune_clients = {
        "fleet-machine": {
            "token": "prune-fleet-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-fleet-*"],
        },
        "admin-machine": {
            "token": "prune-admin-token",
            "scopes": ["read", "write"],
        },
    }
    prune_backend = InProcessTransport(auth_clients=prune_clients)
    prune_admin = RemoteReplayStore(
        transport=prune_backend, auth_token="prune-admin-token"
    )
    prune_admin.check_and_record(
        "cred-fleet-1", "order-1", seen_at="2026-01-01T00:00:00Z"
    )
    prune_admin.check_and_record(
        "cred-other-1", "order-2", seen_at="2026-01-01T00:00:00Z"
    )
    prune_fleet = RemoteReplayStore(
        transport=prune_backend, auth_token="prune-fleet-token"
    )
    dropped = prune_fleet.prune(seen_before="2026-06-01T00:00:00Z")
    print(
        "26. Scoped prune (fleet token): own old entry pruned: %s"
        % (
            "ACCEPTED (pruned)"
            if dropped == 1
            and not prune_admin.is_seen("cred-fleet-1", "order-1")
            else "REJECTED (unpruned)"
        )
    )
    print(
        "26. Scoped prune (other client's entry survives): %s"
        % (
            "ACCEPTED (kept)"
            if prune_admin.is_seen("cred-other-1", "order-2")
            else "REJECTED (dropped)"
        )
    )

    # Multiple previous tokens: a client spec may also carry
    # previous_tokens, one entry per earlier rotation, each with
    # its own grace deadline. The twice-rotated machine's middle
    # token still works inside its own window (to 2100) and reads
    # back the revocation its current token made, while its
    # oldest token, whose window closed in 2020, is answered like
    # an unknown token and a remote store built on it fails
    # closed, even though the middle token from the same client
    # still works.
    multi_clients = {
        "twice-rotated-machine": {
            "token": "multi-new-token",
            "scopes": ["read", "write"],
            "previous_tokens": [
                {
                    "token": "multi-mid-token",
                    "expires_at": "2100-01-01T00:00:00Z",
                },
                {
                    "token": "multi-old-token",
                    "expires_at": "2020-01-01T00:00:00Z",
                },
            ],
        },
    }
    multi_backend = InProcessTransport(auth_clients=multi_clients)
    multi_new = RemoteRevocationList(
        transport=multi_backend, auth_token="multi-new-token"
    )
    multi_new.revoke("cred-multi-1", reason="reported stolen")
    multi_mid = RemoteRevocationList(
        transport=multi_backend, auth_token="multi-mid-token"
    )
    print(
        "27. Multiple previous tokens (middle token, in grace): "
        "revocation read back: %s"
        % (
            "REJECTED (revoked)"
            if multi_mid.is_revoked("cred-multi-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        RemoteRevocationList(
            transport=multi_backend, auth_token="multi-old-token"
        )
        print(
            "27. Multiple previous tokens (oldest token, grace "
            "over): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "27. Multiple previous tokens (oldest token, grace "
            "over): REJECTED (expired)"
        )

    # Credential registry: a client's credential set used to live
    # only in the backend configuration, so a newly minted
    # credential waited for a configuration edit. The registry
    # machine is configured for cred-reg-1 only, so it cannot act
    # on cred-reg-2. The admin machine (unrestricted, broad
    # scopes) registers cred-reg-2 for it at runtime, and the
    # machine can then revoke it and read the revocation back.
    # The admin removes the registration, and the machine is
    # back to its configured set alone.
    from kya import RemoteCredentialRegistry

    registry_clients = {
        "registry-admin": {
            "token": "registry-admin-token",
            "scopes": ["read", "write"],
        },
        "registry-machine": {
            "token": "registry-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-reg-1"],
        },
    }
    registry_backend = InProcessTransport(auth_clients=registry_clients)
    machine_store = RemoteRevocationList(
        transport=registry_backend, auth_token="registry-machine-token"
    )
    try:
        machine_store.revoke("cred-reg-2", reason="reported stolen")
        print(
            "28. Credential registry (before registration): "
            "ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "28. Credential registry (before registration): "
            "REJECTED (forbidden)"
        )
    registry = RemoteCredentialRegistry(
        transport=registry_backend, auth_token="registry-admin-token"
    )
    registered = registry.register("registry-machine", "cred-reg-2")
    print(
        "28. Credential registry (admin registers cred-reg-2): %s"
        % ("ACCEPTED (registered)" if registered else "REJECTED (duplicate)")
    )
    machine_store.revoke("cred-reg-2", reason="reported stolen")
    print(
        "28. Credential registry (after registration): revocation "
        "read back: %s"
        % (
            "REJECTED (revoked)"
            if machine_store.is_revoked("cred-reg-2")
            else "ACCEPTED (ok)"
        )
    )
    registry.unregister("registry-machine", "cred-reg-2")
    try:
        machine_store.is_revoked("cred-reg-2")
        print(
            "28. Credential registry (after removal): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "28. Credential registry (after removal): "
            "REJECTED (forbidden)"
        )

    # Persistent credential registry: the registry above lives in
    # the backend's memory, so a backend restart forgets every
    # registration while the client configuration survives. A
    # backend built with a registry_path keeps its registrations
    # in a shared JSON file instead. The admin registers
    # cred-persist-2 for the machine, the backend is rebuilt over
    # the same file (the restart), and the machine can still act
    # on the credential. A rebuilt in-memory backend, by
    # contrast, has forgotten the registration it was given.
    import os
    import tempfile

    persist_clients = {
        "persist-admin": {
            "token": "persist-admin-token",
            "scopes": ["read", "write"],
        },
        "persist-machine": {
            "token": "persist-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-persist-1"],
        },
    }
    with tempfile.TemporaryDirectory() as persist_dir:
        persist_path = os.path.join(persist_dir, "registry.json")
        persist_backend = InProcessTransport(
            auth_clients=persist_clients, registry_path=persist_path
        )
        persist_registry = RemoteCredentialRegistry(
            transport=persist_backend, auth_token="persist-admin-token"
        )
        registered = persist_registry.register(
            "persist-machine", "cred-persist-2"
        )
        print(
            "29. Persistent registry (admin registers "
            "cred-persist-2): %s"
            % (
                "ACCEPTED (registered)"
                if registered
                else "REJECTED (duplicate)"
            )
        )
        restarted_backend = InProcessTransport(
            auth_clients=persist_clients, registry_path=persist_path
        )
        restarted_store = RemoteRevocationList(
            transport=restarted_backend,
            auth_token="persist-machine-token",
        )
        restarted_store.revoke(
            "cred-persist-2", reason="reported stolen"
        )
        print(
            "29. Persistent registry (after restart, registration "
            "kept): revocation read back: %s"
            % (
                "REJECTED (revoked)"
                if restarted_store.is_revoked("cred-persist-2")
                else "ACCEPTED (ok)"
            )
        )
    memory_backend = InProcessTransport(auth_clients=persist_clients)
    memory_registry = RemoteCredentialRegistry(
        transport=memory_backend, auth_token="persist-admin-token"
    )
    memory_registry.register("persist-machine", "cred-persist-2")
    forgotten_backend = InProcessTransport(auth_clients=persist_clients)
    forgotten_store = RemoteRevocationList(
        transport=forgotten_backend, auth_token="persist-machine-token"
    )
    try:
        forgotten_store.revoke("cred-persist-2", reason="reported stolen")
        print(
            "29. Persistent registry (in-memory registry, after "
            "restart): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "29. Persistent registry (in-memory registry, after "
            "restart): REJECTED (forbidden)"
        )


    # Expiring credential registry: a registration above never
    # expires, so a grant made for a short job stays in force
    # until somebody remembers to remove it. A registration can
    # now carry an expires_at instead. The admin registers
    # cred-exp-2 with a window that closed in January 2000, so
    # the machine is forbidden on it at once, and cred-exp-3
    # with a window that runs to 2999, so the machine can use
    # it. Pruning then drops the expired entry and keeps the
    # live one.
    exp_backend = InProcessTransport(auth_clients=registry_clients)
    exp_registry = RemoteCredentialRegistry(
        transport=exp_backend, auth_token="registry-admin-token"
    )
    exp_store = RemoteRevocationList(
        transport=exp_backend, auth_token="registry-machine-token"
    )
    exp_registry.register(
        "registry-machine", "cred-exp-2",
        registered_at="2000-01-01T00:00:00Z",
        expires_at="2000-01-02T00:00:00Z",
    )
    try:
        exp_store.revoke("cred-exp-2", reason="reported stolen")
        print(
            "30. Expiring registry (expired registration): "
            "ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "30. Expiring registry (expired registration): "
            "REJECTED (forbidden)"
        )
    exp_registry.register(
        "registry-machine", "cred-exp-3",
        registered_at="2000-01-01T00:00:00Z",
        expires_at="2999-01-01T00:00:00Z",
    )
    exp_store.revoke("cred-exp-3", reason="reported stolen")
    print(
        "30. Expiring registry (live registration): revocation "
        "read back: %s"
        % (
            "REJECTED (revoked)"
            if exp_store.is_revoked("cred-exp-3")
            else "ACCEPTED (ok)"
        )
    )
    pruned = exp_registry.prune_expired()
    print(
        "30. Expiring registry (prune expired): %s"
        % ("ACCEPTED (pruned)" if pruned == 1 else "REJECTED (kept)")
    )

    # Glob credential patterns: a pattern entry used to carry
    # its single * only at the end, so families that share a
    # suffix, or both ends, could not be named. The * may now
    # sit anywhere. This machine holds cred-*-eu, so it revokes
    # a credential that starts with cred- and ends with -eu,
    # and is refused on one that ends with -us instead.
    glob_clients = {
        "glob-machine": {
            "token": "glob-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-*-eu"],
        },
        "glob-admin": {
            "token": "glob-admin-token",
            "scopes": ["read", "write"],
        },
    }
    glob_backend = InProcessTransport(auth_clients=glob_clients)
    glob_store = RemoteRevocationList(
        transport=glob_backend, auth_token="glob-machine-token"
    )
    glob_store.revoke("cred-fleet-9-eu", reason="reported stolen")
    print(
        "31. Glob patterns (machine token, cred-*-eu): revocation "
        "read back: %s"
        % (
            "REJECTED (revoked)"
            if glob_store.is_revoked("cred-fleet-9-eu")
            else "ACCEPTED (ok)"
        )
    )
    try:
        glob_store.revoke("cred-fleet-9-us", reason="reported stolen")
        print(
            "31. Glob patterns (machine token revokes outside "
            "the pattern): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "31. Glob patterns (machine token revokes outside "
            "the pattern): REJECTED (forbidden)"
        )

    # Single-character wildcards: a ? in a pattern's fixed ends
    # stands for exactly one character, so this machine, holding
    # cred-fleet-?-eu-*, acts on the one-character middle family
    # only. It revokes cred-fleet-9-eu-1 and is refused on
    # cred-fleet-99-eu-1, whose middle is one character too long.
    question_clients = {
        "question-machine": {
            "token": "question-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-fleet-?-eu-*"],
        },
        "question-admin": {
            "token": "question-admin-token",
            "scopes": ["read", "write"],
        },
    }
    question_backend = InProcessTransport(auth_clients=question_clients)
    question_store = RemoteRevocationList(
        transport=question_backend, auth_token="question-machine-token"
    )
    question_store.revoke("cred-fleet-9-eu-1", reason="reported stolen")
    print(
        "32. Question-mark patterns (machine token, "
        "cred-fleet-?-eu-*): revocation read back: %s"
        % (
            "REJECTED (revoked)"
            if question_store.is_revoked("cred-fleet-9-eu-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        question_store.revoke("cred-fleet-99-eu-1", reason="reported stolen")
        print(
            "32. Question-mark patterns (machine token revokes "
            "a two-character middle): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "32. Question-mark patterns (machine token revokes "
            "a two-character middle): REJECTED (forbidden)"
        )

    # Character classes: a [...] in a pattern's fixed ends
    # stands for exactly one character from a named set, so
    # this machine, holding cred-fleet-[0-9]-eu-*, acts on the
    # digit region codes only. It revokes cred-fleet-9-eu-1
    # and is refused on cred-fleet-x-eu-1, whose middle is a
    # letter the ? form would have let through.
    class_clients = {
        "class-machine": {
            "token": "class-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-fleet-[0-9]-eu-*"],
        },
        "class-admin": {
            "token": "class-admin-token",
            "scopes": ["read", "write"],
        },
    }
    class_backend = InProcessTransport(auth_clients=class_clients)
    class_store = RemoteRevocationList(
        transport=class_backend, auth_token="class-machine-token"
    )
    class_store.revoke("cred-fleet-9-eu-1", reason="reported stolen")
    print(
        "33. Character classes (machine token, "
        "cred-fleet-[0-9]-eu-*): revocation read back: %s"
        % (
            "REJECTED (revoked)"
            if class_store.is_revoked("cred-fleet-9-eu-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        class_store.revoke("cred-fleet-x-eu-1", reason="reported stolen")
        print(
            "33. Character classes (machine token revokes "
            "a letter middle): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "33. Character classes (machine token revokes "
            "a letter middle): REJECTED (forbidden)"
        )

    # Escaped literals: the pattern language's own characters
    # used to be unnameable as literals, so a family whose ids
    # carry a literal star could not be named at all. A
    # backslash now escapes the next character, so this
    # machine, holding cred-\*-*, acts on the ids with a
    # literal star after the prefix only. It revokes cred-*-1
    # and is refused on cred-x-1, whose middle is an ordinary
    # character the escaped star does not name.
    escape_clients = {
        "escape-machine": {
            "token": "escape-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": [r"cred-\*-*"],
        },
        "escape-admin": {
            "token": "escape-admin-token",
            "scopes": ["read", "write"],
        },
    }
    escape_backend = InProcessTransport(auth_clients=escape_clients)
    escape_store = RemoteRevocationList(
        transport=escape_backend, auth_token="escape-machine-token"
    )
    escape_store.revoke("cred-*-1", reason="reported stolen")
    print(
        "34. Escaped literals (machine token, "
        "cred-\\*-*): revocation read back: %s"
        % (
            "REJECTED (revoked)"
            if escape_store.is_revoked("cred-*-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        escape_store.revoke("cred-x-1", reason="reported stolen")
        print(
            "34. Escaped literals (machine token revokes "
            "a non-star middle): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "34. Escaped literals (machine token revokes "
            "a non-star middle): REJECTED (forbidden)"
        )

    # Bang negation: a leading ! inside a class negates the
    # set exactly like a leading ^, so this machine, holding
    # cred-fleet-[!0-9]-eu-*, acts on the non-digit region
    # codes only. It revokes cred-fleet-x-eu-1 and is refused
    # on cred-fleet-9-eu-1, whose middle is a digit.
    bang_clients = {
        "bang-machine": {
            "token": "bang-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-fleet-[!0-9]-eu-*"],
        },
        "bang-admin": {
            "token": "bang-admin-token",
            "scopes": ["read", "write"],
        },
    }
    bang_backend = InProcessTransport(auth_clients=bang_clients)
    bang_store = RemoteRevocationList(
        transport=bang_backend, auth_token="bang-machine-token"
    )
    bang_store.revoke("cred-fleet-x-eu-1", reason="reported stolen")
    print(
        "35. Bang negation (machine token, "
        "cred-fleet-[!0-9]-eu-*): revocation read back: %s"
        % (
            "REJECTED (revoked)"
            if bang_store.is_revoked("cred-fleet-x-eu-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        bang_store.revoke("cred-fleet-9-eu-1", reason="reported stolen")
        print(
            "35. Bang negation (machine token revokes "
            "a digit middle): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "35. Bang negation (machine token revokes "
            "a digit middle): REJECTED (forbidden)"
        )

    # Multiple wildcards: a pattern may carry several stars,
    # so this machine, holding cred-*-eu-*, acts on the ids
    # that carry eu as a whole middle part, with anything
    # before and after it. It revokes cred-fleet-9-eu-1 and
    # is refused on cred-fleet-9-us-1, which has no eu part.
    multi_clients = {
        "multi-machine": {
            "token": "multi-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-*-eu-*"],
        },
        "multi-admin": {
            "token": "multi-admin-token",
            "scopes": ["read", "write"],
        },
    }
    multi_backend = InProcessTransport(auth_clients=multi_clients)
    multi_store = RemoteRevocationList(
        transport=multi_backend,
        auth_token=multi_clients["multi-machine"]["token"],
    )
    multi_store.revoke("cred-fleet-9-eu-1", reason="reported stolen")
    print(
        "36. Multiple wildcards (machine token, "
        "cred-*-eu-*): revocation read back: %s"
        % (
            "REJECTED (revoked)"
            if multi_store.is_revoked("cred-fleet-9-eu-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        multi_store.revoke("cred-fleet-9-us-1", reason="reported stolen")
        print(
            "36. Multiple wildcards (machine token revokes "
            "a no-eu-middle credential): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "36. Multiple wildcards (machine token revokes "
            "a no-eu-middle credential): REJECTED (forbidden)"
        )

    # Brace alternatives: a {...} group names alternatives for
    # one place in a pattern, so this machine, holding
    # cred-{eu,us}-*, acts on both sibling families with one
    # entry. It revokes cred-us-1 and is refused on
    # cred-ap-1, whose region is in neither alternative.
    brace_clients = {
        "brace-machine": {
            "token": "brace-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-{eu,us}-*"],
        },
        "brace-admin": {
            "token": "brace-admin-token",
            "scopes": ["read", "write"],
        },
    }
    brace_backend = InProcessTransport(auth_clients=brace_clients)
    brace_store = RemoteRevocationList(
        transport=brace_backend,
        auth_token=brace_clients["brace-machine"]["token"],
    )
    brace_store.revoke("cred-us-1", reason="reported stolen")
    print(
        "37. Brace alternatives (machine token, "
        "cred-{eu,us}-*): revocation read back: %s"
        % (
            "REJECTED (revoked)"
            if brace_store.is_revoked("cred-us-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        brace_store.revoke("cred-ap-1", reason="reported stolen")
        print(
            "37. Brace alternatives (machine token revokes "
            "a neither-region credential): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "37. Brace alternatives (machine token revokes "
            "a neither-region credential): REJECTED (forbidden)"
        )

    # Nested brace alternatives: a group inside an
    # alternative names that alternative's sub-families, so
    # this machine, holding cred-{eu-{west,north},us}-*,
    # acts on the eu-west, eu-north, and us families with
    # one entry. It revokes cred-eu-west-1 and is refused
    # on cred-eu-south-1, whose sub-region is in neither
    # nested alternative.
    nested_clients = {
        "nested-machine": {
            "token": "nested-machine-token",
            "scopes": ["read", "write"],
            "credential_ids": ["cred-{eu-{west,north},us}-*"],
        },
        "nested-admin": {
            "token": "nested-admin-token",
            "scopes": ["read", "write"],
        },
    }
    nested_backend = InProcessTransport(auth_clients=nested_clients)
    nested_store = RemoteRevocationList(
        transport=nested_backend,
        auth_token=nested_clients["nested-machine"]["token"],
    )
    nested_store.revoke("cred-eu-west-1", reason="reported stolen")
    print(
        "38. Nested brace alternatives (machine token, "
        "cred-{eu-{west,north},us}-*): revocation read back: %s"
        % (
            "REJECTED (revoked)"
            if nested_store.is_revoked("cred-eu-west-1")
            else "ACCEPTED (ok)"
        )
    )
    try:
        nested_store.revoke("cred-eu-south-1", reason="reported stolen")
        print(
            "38. Nested brace alternatives (machine token revokes "
            "a neither-sub-region credential): ACCEPTED (ok)"
        )
    except RemoteStateError:
        print(
            "38. Nested brace alternatives (machine token revokes "
            "a neither-sub-region credential): REJECTED (forbidden)"
        )

if __name__ == "__main__":
    main()
