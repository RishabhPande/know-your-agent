# Know Your Agent (KYA)

[![Tests](https://github.com/RishabhPande/know-your-agent/actions/workflows/tests.yml/badge.svg)](https://github.com/RishabhPande/know-your-agent/actions/workflows/tests.yml)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/RishabhPande/know-your-agent)

AI agents now shop, book, and pay on behalf of humans, but fraud systems still
see only a human account behind the transaction. When an agent acts, nobody can
answer three questions cryptographically: which agent is this, who authorized
it, and what exactly is it allowed to do?

Know Your Agent (KYA) gives every agent transaction a verifiable identity:
scoped, session-limited, and revocable. A credential binds an agent ID to a
human principal, a scope, and a session window, and is signed with Ed25519.
Verification fails closed: anything unverifiable is rejected, with a reason
code, instead of raising or passing silently.

## Quickstart

Runs in minutes. No servers, no accounts, no real money.

```bash
git clone https://github.com/RishabhPande/know-your-agent.git
cd know-your-agent
pip install -r requirements.txt
python demo.py
```

Expected output:

```
Issued credential for agent-shopper-01 (principal user-123).
Scope: up to $50 in electronics. Session: 1 hour.

1. $30 electronics purchase: ACCEPTED (allowed)
2. $500 electronics purchase: REJECTED (amount_exceeds_scope)
3. $30 groceries purchase: REJECTED (category_not_allowed)
4. $30 electronics purchase after revocation: REJECTED (revoked)
5. Tampered credential (agent id changed): REJECTED (bad_signature)
6. Delegated chain (root -> sub-agent, $20): ACCEPTED (ok)
7. $15 electronics purchase via sub-agent: ACCEPTED (allowed)
8. $30 electronics purchase via sub-agent (over leaf limit): REJECTED (amount_exceeds_scope)
9. Audit log (3 entries) verifies: ACCEPTED (ok)
10. Tampered audit entry (outcome rewritten): REJECTED (bad_hash_chain)
11. Benchmark (toy model, 3 scored, 1 ambiguous excluded): precision 1.00, recall 1.00, AUC 1.00
12. AgentRisk Legacy (9 cells): precision 0.75, recall 1.00, AUC 0.89
12. AgentRisk AgentGate (9 cells): precision 1.00, recall 1.00, AUC 1.00
13. AgentRisk Legacy per seed (5 seeds): mean AUC 0.89, 95% CI [0.89, 0.89]
13. AgentRisk AgentGate per seed (5 seeds): mean AUC 1.00, 95% CI [1.00, 1.00]
14. Seeded corpus (seed 20261112, 5100 transactions, 20 classes): 2500 legitimate, 650 policy, 1950 attacks; deterministic rebuild matches: True
15. Gate evaluation (default corpus): legitimate 2500/2500 accepted, policy 650/650 rejected, attacks 1850/1950 caught (100 missed: attack_replay_in_window)
16. Gate evaluation with replay protection: attacks 1950/1950 caught (0 missed)
16. Replay protection (presentation demo-order-1): first spend ACCEPTED (allowed), replay REJECTED (replay)
17. Shared state (two processes, one file): first spend ACCEPTED (allowed), replay in other process REJECTED (replay)
17. Shared state: revocation in one process seen in the other: REJECTED (revoked)
18. Remote state (two machines, one backend): first spend ACCEPTED (allowed), replay on other machine REJECTED (replay)
18. Remote state: revocation on one machine seen on the other: REJECTED (revoked)
19. Authenticated state (correct token): revocation read back: REJECTED (revoked)
19. Authenticated state (no token): REJECTED (unauthenticated)
20. Per-client state (reader token): revocation by writer read back: REJECTED (revoked)
20. Per-client state (reader revokes): REJECTED (forbidden)
21. Per-store state (revocations token): revocation read back: REJECTED (revoked)
21. Per-store state (revocations token reads replay): REJECTED (forbidden)
21. Per-store state (replay token): presentation recorded: ACCEPTED (new)
21. Per-store state (replay token reads revocations): REJECTED (forbidden)
22. Per-credential state (own token): revocation read back: REJECTED (revoked)
22. Per-credential state (own token revokes another credential): REJECTED (forbidden)
22. Per-credential state (own token): list filtered to own credentials: ACCEPTED (filtered)
23. Credential patterns (fleet token, cred-fleet-*): revocation read back: REJECTED (revoked)
23. Credential patterns (fleet token revokes outside its prefix): REJECTED (forbidden)
23. Credential patterns (fleet token): list filtered to matching credentials: ACCEPTED (filtered)
24. Expiring state clients (live token): revocation read back: REJECTED (revoked)
24. Expiring state clients (expired token): REJECTED (expired)
25. Token rotation (previous token, in grace): revocation read back: REJECTED (revoked)
25. Token rotation (previous token, grace over): REJECTED (expired)
26. Scoped prune (fleet token): own old entry pruned: ACCEPTED (pruned)
26. Scoped prune (other client's entry survives): ACCEPTED (kept)
27. Multiple previous tokens (middle token, in grace): revocation read back: REJECTED (revoked)
27. Multiple previous tokens (oldest token, grace over): REJECTED (expired)
28. Credential registry (before registration): REJECTED (forbidden)
28. Credential registry (admin registers cred-reg-2): ACCEPTED (registered)
28. Credential registry (after registration): revocation read back: REJECTED (revoked)
28. Credential registry (after removal): REJECTED (forbidden)
29. Persistent registry (admin registers cred-persist-2): ACCEPTED (registered)
29. Persistent registry (after restart, registration kept): revocation read back: REJECTED (revoked)
29. Persistent registry (in-memory registry, after restart): REJECTED (forbidden)
30. Expiring registry (expired registration): REJECTED (forbidden)
30. Expiring registry (live registration): revocation read back: REJECTED (revoked)
30. Expiring registry (prune expired): ACCEPTED (pruned)
31. Glob patterns (machine token, cred-*-eu): revocation read back: REJECTED (revoked)
31. Glob patterns (machine token revokes outside the pattern): REJECTED (forbidden)
32. Question-mark patterns (machine token, cred-fleet-?-eu-*): revocation read back: REJECTED (revoked)
32. Question-mark patterns (machine token revokes a two-character middle): REJECTED (forbidden)
33. Character classes (machine token, cred-fleet-[0-9]-eu-*): revocation read back: REJECTED (revoked)
33. Character classes (machine token revokes a letter middle): REJECTED (forbidden)
34. Escaped literals (machine token, cred-\*-*): revocation read back: REJECTED (revoked)
34. Escaped literals (machine token revokes a non-star middle): REJECTED (forbidden)
35. Bang negation (machine token, cred-fleet-[!0-9]-eu-*): revocation read back: REJECTED (revoked)
35. Bang negation (machine token revokes a digit middle): REJECTED (forbidden)
36. Multiple wildcards (machine token, cred-*-eu-*): revocation read back: REJECTED (revoked)
36. Multiple wildcards (machine token revokes a no-eu-middle credential): REJECTED (forbidden)
37. Brace alternatives (machine token, cred-{eu,us}-*): revocation read back: REJECTED (revoked)
37. Brace alternatives (machine token revokes a neither-region credential): REJECTED (forbidden)
38. Nested brace alternatives (machine token, cred-{eu-{west,north},us}-*): revocation read back: REJECTED (revoked)
38. Nested brace alternatives (machine token revokes a neither-sub-region credential): REJECTED (forbidden)
```

Run the tests with:

```bash
python -m pytest tests/ -q
```

## Credential format

A credential is plain JSON with three keys: the payload, a base64url Ed25519
signature over the canonical payload (sorted keys, no whitespace), and the
algorithm name.

```json
{
  "payload": {
    "version": 1,
    "credential_id": "9f2c... (unique id; the revocation handle)",
    "agent_id": "agent-shopper-01",
    "principal": "user-123",
    "issuer": "kya",
    "scope": {"max_amount_usd": 50.0, "categories": ["electronics"]},
    "not_before": "2026-10-27T00:00:00Z",
    "not_after": "2026-10-27T01:00:00Z",
    "issued_at": "2026-10-27T00:00:00Z"
  },
  "signature": "BASE64URL_ED25519_SIGNATURE",
  "algorithm": "Ed25519"
}
```

Field notes:

- `credential_id` is unique per credential and serves as the revocation
  handle for `RevocationList`.
- `scope` describes what the agent may do. v0.1 supports purchase scope
  (`max_amount_usd`, `categories`); the shape is extensible.
- Times are UTC ISO 8601 strings. The session window is enforced at
  verification time.

## API

```python
from kya import (
    authorize_purchase,
    generate_keypair,
    issue_credential,
    verify_credential,
)

private_key, public_key = generate_keypair()
credential = issue_credential(
    private_key,
    agent_id="agent-shopper-01",
    principal="user-123",
    scope={"max_amount_usd": 50.0, "categories": ["electronics"]},
    not_before="2026-10-27T00:00:00Z",
    not_after="2026-10-27T01:00:00Z",
)

ok, reason = verify_credential(public_key, credential)
ok, reason = authorize_purchase(public_key, credential, 30.0, "electronics")
```

`verify_credential` returns `(True, "ok")` or `(False, reason)`, checked in
this order: `malformed`, `unsupported_algorithm`, `bad_signature`,
`revoked`, `expired` / `not_yet_valid`, `bad_scope`. It accepts an
optional `revoked_ids` argument: either a plain set of ids or a
`RevocationList` (see below). A credential whose id is revoked is
rejected as `revoked`, even inside its session window, and revocation
beats expiry in the check order.

`authorize_purchase` combines verification with a scope check and returns
`(True, "allowed")` only when both pass, otherwise the verification reason
or a scope reason: `amount_exceeds_scope`, `category_not_allowed`,
`no_purchase_scope`, `invalid_amount`.

## Delegation chains

An agent may delegate a subset of its authority to a sub-agent with
`delegate_credential()`. The delegated credential links back to its parent
via `delegated_from` (parent `credential_id`) and `delegator_agent_id`
(parent `agent_id`), keeps the same principal and issuer, and must narrow
the scope and shrink the session window - `delegate_credential()` raises
`ValueError` on any widening. `verify_chain()` walks `[root, ..., leaf]`
and fails closed: every link must verify individually, links must connect,
the principal must not change, windows may only shrink, and scopes may
only narrow, with reasons `bad_chain`, `principal_mismatch`,
`window_widened`, and `scope_widened`. `authorize_purchase_chain()`
verifies the chain and checks the purchase against the leaf's scope, so a
$30 purchase that the root allows is still rejected when the leaf's limit
is $20.

```python
from kya import delegate_credential, verify_chain, authorize_purchase_chain

delegated = delegate_credential(
    private_key,
    credential,
    agent_id="agent-sub-01",
    scope={"max_amount_usd": 20.0, "categories": ["electronics"]},
    not_before="2026-10-27T00:00:00Z",
    not_after="2026-10-27T00:30:00Z",
)
ok, reason = verify_chain(public_key, [credential, delegated])
ok, reason = authorize_purchase_chain(
    public_key, [credential, delegated], 15.0, "electronics"
)
```

```mermaid
flowchart TB
    R["Root credential<br/>agent-shopper-01<br/>up to $50, electronics, 1 hour"]
    L["Sub-agent credential<br/>agent-sub-01<br/>up to $20, electronics, 30 minutes"]
    A["$15 electronics purchase<br/>ACCEPTED"]
    B["$30 electronics purchase<br/>REJECTED (amount_exceeds_scope)"]
    R -->|"delegate_credential(): narrower scope, shorter window"| L
    L --> A
    L --> B
```

*The chain from `demo.py` (steps 6 to 8). The $30 purchase fits the root's $50 limit but not the leaf's $20 limit, so the chain rejects it.*

## Revocation management

Saved revocation JSON rejects duplicate keys, including inside entries, and requires an integer format version. Ambiguous input is an error rather than silently replacing recorded revocations.

`RevocationList` owns the revoked ids, so no caller has to maintain a set
by hand. Revoke by id or straight from a credential, pass the list itself
to any verify or authorize call, and save it to disk as JSON when it
needs to survive a restart. Revocation is permanent: there is no unrevoke,
so a mistaken revocation is fixed by issuing a fresh credential, not by
resurrecting the old one. Revoking any link in a delegation chain fails
the whole chain, root or leaf.

```python
from kya import RevocationList, verify_credential

revocations = RevocationList()
revocations.revoke_credential(credential, reason="reported stolen")
ok, reason = verify_credential(public_key, credential, revoked_ids=revocations)
# (False, "revoked")

saved = revocations.to_json()
restored = RevocationList.from_json(saved)
assert restored.is_revoked(credential["payload"]["credential_id"])
```

Re-revoking an id is a harmless no-op that returns `False` and keeps the
original entry, so repeated calls never rewrite history. Loading
validates strictly and raises `ValueError` on a bad version, a duplicate
id, or a malformed entry, instead of silently dropping entries.

## Audit trail

`AuditLog` records issuance, verification, and revocation as a signed,
hash-chained log, so a disputed transaction can be reconstructed from
the record instead of argued about. Each entry links to the previous
entry's hash and carries its own hash plus an Ed25519 signature, so
inserting, deleting, reordering, or editing a middle entry breaks the
chain, and a forged signature fails verification outright. `verify`
returns `(True, "ok")` or `(False, reason)` with reasons `malformed`,
`bad_index`, `bad_hash_chain`, and `bad_signature`, in that order.

```python
from kya import AuditLog

audit = AuditLog(private_key)
audit.record_issued(credential)
ok, reason = verify_credential(public_key, credential)
audit.record_verified(credential, ok, reason)
audit.record_revoked(credential, reason="reported stolen")
ok, reason = audit.verify(public_key)
# (True, "ok")

saved = audit.to_json()
restored = AuditLog.from_json(saved)
assert restored.verify(public_key) == (True, "ok")
```

Two honest limits. First, dropping entries from the tail still
verifies, because a shorter chain is still a valid chain, so anchor the
latest hash somewhere the auditor cannot rewrite (a timestamped post, a
second store, a periodic commit) and pass it as
`expected_last_hash` to `verify`: a truncated log then fails. Second,
the log proves the recorded history was not altered, not that the
history is complete: an event nobody recorded leaves no trace. The log
is append-only by construction, with no delete, truncate, or edit
method, and loading checks shape only, so always call `verify` before
trusting a loaded log. In the demo the issuer key signs the log for
simplicity; a real deployment should use a separate audit key.

## Benchmark hook

Every verification ends in a verdict, and that verdict is a ground-truth
label for the transaction it judged. `kya/benchmark.py` turns those
labels into a fraud-model scorecard: a credential that verifies (or a
purchase inside its scope) is legitimate, a credential rejected for a
credential reason (revoked, bad signature, expired, and so on) is a
fraud attempt, and a purchase-policy rejection (over the scope limit, a
category outside the scope) is ambiguous and excluded from the metrics,
counted separately.

```python
from kya import make_record, records_from_audit, score_model

records = [
    make_record(0.95, "revoked"),
    make_record(0.10, "ok"),
]
result = score_model(records)
# {"precision": 1.0, "recall": 1.0, "f1": 1.0, "accuracy": 1.0,
#  "auc": 1.0, "tp": 1, "tn": 1, "fp": 0, "fn": 0, ...}
```

`records_from_audit` builds records straight from an `AuditLog`:
hand it the log entries and a dict mapping credential id to the model's
score for that transaction, and it pairs them up, counting entries with
no score instead of guessing one. AUC is computed by the rank method in
pure Python, with ties as half wins, and comes back as `None` when the
records hold only one class, rather than a made-up number. The service
exposes the same scoring at `POST /benchmark`. The record format is
documented in `kya/benchmark.py` so other traffic sources can convert
to it.

## AgentRisk link-up

The first real traffic for the hook comes from the AgentRisk results
dataset (RishabhPande/agentrisk on Hugging Face): 18 rows, 2 policies
(Legacy, AgentGate) by 9 session classes, with each cell's mean decline
rate across 5 seeds. `kya/agentrisk.py` converts those cells into
benchmark records: the policy's decline rate for a class is its score,
and the class ground truth is the label (H, AU, AV legitimate; FH, FB,
FAU, FAV, FHJ, FSP fraud). Each fraud class maps to the KYA reason that
best describes how a KYA check would fail it (spoofed signature to
`bad_signature`, hijacked agent to `revoked`, and so on); the mapping is
documented in the module. One honest caveat: a cell is an aggregate,
not a transaction, so the numbers measure how well a policy's decline
behavior separates fraud classes from legitimate classes at the class
level, not per-transaction discrimination.

```python
from kya import load_agentrisk_csv, bundled_results_path, score_agentrisk_policy

rows = load_agentrisk_csv(bundled_results_path())
records, counts, result = score_agentrisk_policy(rows, "AgentGate")
# {"precision": 1.0, "recall": 1.0, "auc": 1.0, "tp": 6, "fp": 0, ...}
```

`bundled_results_path()` points at a snapshot of the published file
shipped with the package (`kya/agentrisk_results.csv`, copied
2026-11-07), so the demo and tests run offline. For fresh numbers,
download `data/results.csv` from the dataset and load that file with
`load_agentrisk_csv` instead. Per-seed rows from the AgentRisk repo's
`results/main.csv` work too: they carry `decline` as a fraction and a
`seed` column, and `records_from_agentrisk` accepts an optional seed
filter. The demo's step 12 scores both policies on the snapshot:
Legacy lands at precision 0.75 and AUC 0.89 (it false-declines the
legitimate agent classes), AgentGate at precision 1.00 and AUC 1.00.

### Per-seed scoring with confidence intervals

A headline from the means file cannot say whether the number is
stable or a one-seed artifact. `score_agentrisk_policy_per_seed`
scores each seed separately and summarizes every metric (precision,
recall, F1, accuracy, AUC) with a Student's t confidence interval,
so the headline comes with its spread. It needs rows with a `seed`
column; `bundled_per_seed_results_path()` points at a snapshot of
`results/main.csv` from the AgentRisk repo (`kya/agentrisk_per_seed_results.csv`,
copied 2026-11-09: 495 rows, 5 seeds, 11 policies). A metric
undefined on a seed (no fraud to find, say) is left out of that
metric's summary and counted, never treated as zero.

```python
from kya import load_agentrisk_csv, bundled_per_seed_results_path
from kya import score_agentrisk_policy_per_seed

rows = load_agentrisk_csv(bundled_per_seed_results_path())
per_seed, summary = score_agentrisk_policy_per_seed(rows, "Legacy")
# summary["metrics"]["auc"] is {"n": 5, "mean": 0.889, "std": 0.0,
#   "ci_low": 0.889, "ci_high": 0.889, ...}
```

On this snapshot both policies are identical on every seed at
threshold 0.5, so their 95 percent intervals have zero width. The
decline rates do vary by seed (88 of 99 cells), but none of that
variation crosses the threshold, so the honest reading is that the
headline is seed-stable, not seed-sensitive. The demo's step 13
prints the per-seed mean AUC with its interval for both policies.
Both scorings are also served over HTTP at
`POST /benchmark/agentrisk` (see the service section below): send
`{"policy": "Legacy"}` for the bundled headline, or add
`"per_seed": true` for the per-seed summary.

## Seeded evaluation corpus

AgentRisk measures policy behavior on simulated sessions. The corpus
in `kya/corpus.py` measures the credential gate itself: a labeled,
fully synthetic set of agent purchase transactions at the credential
layer, generated deterministically from a seed so any result reported
over it can be regenerated byte for byte.

The default corpus (seed 20261112) holds 5,100 transactions in 20
classes: 2,500 legitimate (valid single credentials and valid
delegation chains, in scope and in window), 650 policy violations by
valid agents (over the amount limit or a category outside the scope;
their label is None, the benchmark hook's ambiguous class, because a
legitimate agent overstepping is not a fraudster), and 1,950 attacks
across 15 classes: forged signatures, tampered scope, identity and
window fields, expired and not-yet-valid credentials, revoked
credential reuse, replay, malformed presentations, and delegation
chain attacks (widened scope, widened window, broken linkage,
principal mismatch, mid-chain revocation).

```python
from kya import build_corpus, corpus_to_json

corpus = build_corpus()  # seed 20261112, 5,100 transactions
corpus = build_corpus(99, counts={"legit_single": 10})  # custom mix
text = corpus_to_json(corpus)  # canonical JSON, sorted keys
```

One class is deliberately uncomfortable: `attack_replay_in_window`
replays a genuine presentation while the credential is still inside
its session window and the purchase is still in scope. The gate
without replay protection accepts these, because a bare credential
carries nothing that distinguishes a first presentation from a
repeat. The class exists so the gap is measured and reported, not
discovered by a reviewer, and so replay protection (see below) has a
number to move: with it on, the class is caught in full. Keys are derived from the seed, credential ids come from
a counter, and issuance runs under a fixed clock, so the same seed
regenerates the identical corpus, including the issuer key in PEM
form at `corpus["issuer_public_key_pem"]` and the revocation state at
`corpus["revoked_ids"]`. Counts must be non-negative ints and unknown
class names raise `ValueError`. The demo's step 14 builds the default
corpus twice and confirms the rebuild matches.

## Gate evaluation

Building a corpus is only half the job; someone still has to run the
gate over it and tally the verdicts. `evaluate_corpus` in
`kya/evaluate.py` is that loop, written once, so corpus results no
longer depend on ad hoc scoring code in each consumer (the corpus
tests now call it too). It judges every transaction with the real
gate, at the transaction's own timestamp, with the corpus issuer key
and revocation state unless the caller overrides either one, and
reports per-class and per-family accepted, rejected, and correct
counts with correct rates, attack catch rates, reason tallies per
class, and the full per-transaction verdict list. The misses are
named, not just counted: `missed_attack_ids` lists the attacks the
gate accepted and `false_reject_ids` lists the legitimate traffic it
turned away.

```python
from kya import build_corpus, evaluate_corpus

result = evaluate_corpus(build_corpus())
result["by_family"]["attack"]["catch_rate"]   # 0.9487...
result["missed_attack_ids"]                   # the 100 replay tx ids
result["by_class"]["attack_forged_signature"]["reasons"]
# {"bad_signature": 250}
```

On the default corpus the gate accepts all 2,500 legitimate
transactions, rejects all 650 policy violations, and catches 1,850 of
1,950 attacks. Every miss is an in-window replay, the gap above, now
reported as a measured 100 out of 100 for that class instead of a
caveat in prose. Passing `replay_protection=True` judges the same
corpus with a replay store and catches all 1,950 attacks; see the
next section. Passing an empty set as
`revoked_ids` measures what revocation is worth on the same corpus:
the revoked classes stop being caught. A malformed corpus raises
`ValueError` instead of producing partial numbers, and an empty
corpus reports its rates as `None`, never as a made-up zero. Results
round-trip through `evaluation_to_json` and `evaluation_from_json`.
The demo's step 15 prints the headline. The same evaluation is
available over HTTP at `POST /evaluate` in the demo service (see
below).

## Replay protection

A credential on its own is a bearer presentation: a copy of a genuine
credential, presented again inside its session window, looks exactly
like the original. `kya/replay.py` closes that gap the way payment
APIs close it, with an idempotency key. Each purchase presentation
carries a caller-chosen `presentation_id`, generated fresh for each
distinct purchase and reused only when retrying the same purchase.
`ReplayStore` remembers the (credential id, presentation id) pairs it
has already authorized; a second spend of the same pair is rejected
as `replay`.

```python
from kya import ReplayStore, authorize_purchase

store = ReplayStore()
ok, reason = authorize_purchase(
    public_key, credential, 30.0, "electronics",
    replay_store=store, presentation_id="order-1",
)  # (True, "allowed")
ok, reason = authorize_purchase(
    public_key, credential, 30.0, "electronics",
    replay_store=store, presentation_id="order-1",
)  # (False, "replay")
```

The rules are fail closed. Only an allowed purchase consumes an id,
so a rejected attempt cannot burn one and an attacker presenting
someone else's id with a bad credential cannot lock the genuine
holder out. Plain verification never consumes an id: asking
`verify_credential` twice is legitimate, only spending is a
presentation. Passing a store without an id rejects the purchase as
`missing_presentation_id` rather than silently skipping the check,
and the same id under a different credential is a different
presentation. Chain purchases work the same way, keyed by the leaf
credential id. The store saves and loads as JSON with the same strict
validation as the revocation list, and `prune` drops entries first
seen before a cutoff the caller chooses.

On the default corpus, `evaluate_corpus(corpus,
replay_protection=True)` catches all 1,950 attacks, against 1,850
without protection, and changes no other verdict. In the demo
service, `POST /checkout` and `POST /checkout-chain` accept an
optional `presentation_id`, and `POST /evaluate` accepts
`replay_protection`. The `/state/registry` endpoints list,
register, and remove credential registrations for named state
clients (see Remote shared state above).

A shared store serializes its check-and-record operation across threads
in one process, so simultaneous repeats have only one winner.

One honest limit: the store only knows what it has seen. Two merchant
processes that do not share a store do not share replay state, so a
replay aimed at a different process than the original presentation
still passes. A real deployment needs one shared store, and entries
must live at least as long as the credential they guard can still be
presented. The next section is that shared store.

## Shared persistent state

`kya/shared.py` adds file-backed versions of both stores for
multi-process deployments. `FileRevocationList` and
`FileReplayStore` behave exactly like `RevocationList` and
`ReplayStore`, with the same methods and the same fail-closed
validation, but every read reloads the state from a JSON file and
every change rewrites it, so processes that point at the same path
agree with each other and the state survives a restart.

```python
from kya import FileReplayStore, FileRevocationList, verify_credential

revocations = FileRevocationList("state/revocations.json")
replay = FileReplayStore("state/replay.json")
# In another process, the same paths see the same state:
other_revocations = FileRevocationList("state/revocations.json")
revocations.revoke_credential(credential)
ok, reason = verify_credential(
    public_key, credential, revoked_ids=other_revocations
)  # (False, "revoked")
```

Agreement rests on three rules. Each operation holds an exclusive
advisory lock on a sibling `.lock` file for its whole reload, change,
write cycle, so concurrent writers cannot lose each other's updates.
Writes are atomic: new state goes to a temporary file in the same
directory and replaces the old file, so no reader sees a half-written
file and a crash leaves the previous state intact. And a state file
that exists but is damaged raises `ValueError` instead of starting
empty, because starting empty would silently un-revoke credentials
and forget spent presentations. A missing file is the only empty
start, and it is created on the first change. The file format is
exactly the in-memory stores' JSON format, so state moves freely
between the two. The demo service takes the paths directly:
`create_app(public_key, revocations_path=..., replay_store_path=...)`
builds the file-backed stores for you, and refuses to combine a path
with a store instance for the same state.

One honest limit remains: the lock is an advisory file lock on one
machine's filesystem. Stores on different machines need a shared
backend instead, which is the next section.

## Remote shared state

`kya/remote.py` adds backend-backed versions of both stores for
deployments spread across machines. `RemoteRevocationList` and
`RemoteReplayStore` behave exactly like `RevocationList` and
`ReplayStore`, but every read asks a shared backend and every change
is made by that backend, so machines that share no filesystem still
agree on one revocation and replay state.

```python
from kya import RemoteReplayStore, RemoteRevocationList, verify_credential

revocations = RemoteRevocationList("http://state.internal:8000")
replay = RemoteReplayStore("http://state.internal:8000")
# On another machine, the same backend sees the same state:
other_revocations = RemoteRevocationList("http://state.internal:8000")
revocations.revoke_credential(credential)
ok, reason = verify_credential(
    public_key, credential, revoked_ids=other_revocations
)  # (False, "revoked")
```

The backend is the demo service below: its `/state/...` endpoints
serve the same revocation list and replay store the service itself
authorizes against, and `check-and-record` runs as one backend call
so two machines racing the same presentation cannot both be told it
is new. A remote store holds no copy of its own and never falls back
to one: an unreachable backend, an error status, or a malformed
answer raises `RemoteStateError` instead of guessing "not revoked"
or "not seen". Responses are parsed through the local stores' own
strict validation. The transport is pluggable (a callable taking
method, path, and payload), and `InProcessTransport` serves the same
contract from local stores, which is what the demo and the library
tests use in place of a network.

The state endpoints can be locked with one shared bearer token:
build the service with `create_app(public_key, state_token="...")`
and each remote store with the matching `auth_token="..."`, and
every state request must carry `Authorization: Bearer <token>`. A
missing or wrong token is a 401 from the service and a
`RemoteStateError` on the client, never an unauthenticated retry,
and a custom transport that cannot carry headers fails closed
instead of sending the request bare. `InProcessTransport` takes
the same `auth_token`. With no token configured, the endpoints
stay open, exactly as before.

Per-client tokens fix the shared-identity limit. Build the
service with `state_clients` instead of `state_token`: a map of
client names to `{"token": ..., "scopes": [...]}`, where `read`
covers the GET endpoints and the replay lookup and `write` covers
revoking, check-and-record, and prune. Each remote store still
presents its own token as `auth_token`; `InProcessTransport`
takes the same map as `auth_clients`. An unknown token is a 401,
a known client asking for more than its scopes allow is a 403,
and both are a `RemoteStateError` on the client. One client's
token can be rotated or revoked without touching the others.

Per-store scopes narrow a client to one store. Alongside the
broad `read` and `write`, a client may hold `revocations:read`,
`revocations:write`, `replay:read`, or `replay:write`, and each
of those satisfies only its own store: a revocations-only machine
can revoke and read revocations back but cannot read or burn
replay state, and a replay-only machine cannot even read the
revocation list. The broad scopes keep their both-stores meaning,
so older configurations work unchanged, and scopes stay exact,
so a per-store write does not imply a read on the same store.

Per-credential scoping narrows a client further. A client spec
may carry `credential_ids`, the only credential ids that client
may act on, so the backend models which client owns which
credentials. A request naming another credential is a 403 and
changes no state, the whole-store list endpoints answer a
restricted client with only its own credentials' entries, and
prune drops only that client's own entries (scoped prune,
below). A spec without `credential_ids` is unrestricted, so
older configurations work unchanged.

Credential patterns widen one entry in that set. An entry with
a single `*` is a glob pattern: the `*` stands for any run of
characters, including an empty one, and the literal text on
either side anchors the ends of the id. `cred-fleet-*` covers
every credential id that starts with `cred-fleet-`, so a fleet
machine whose credentials are minted under one prefix acts on
new ids without a configuration change; `*-2026` covers a
suffix family, and `cred-*-eu` pins both ends at once. The `*`
may appear only once, at least one literal character must sit
beside it, and a bare `*` is a configuration error, not a
pattern that matches everything. Exact entries and patterns may
be mixed in one set, and a pattern-restricted client gets the
same filtered list views and the same scoped prune as an
exact-id client.

Token rotation makes replacing a client token a two-step move
instead of a flag day. A client spec may carry `previous_token`
together with `previous_token_expires_at`, the end of a bounded
grace window. During the window both tokens authenticate as the
same client, with the same scopes and the same credential
restriction, so the machine can switch to the new token at any
point inside the window. After the deadline the previous token
is a 401, like an unknown token, and changes no state; at the
deadline itself it still works. The two keys must be given
together, so a previous token can never become a permanent
second token, and every token in the map, current or previous,
must be unique across clients. A client's own `expires_at`,
when set, ends both tokens.

Multiple previous tokens widen that grace to a fleet that
rotates more than once. A client spec may also carry
`previous_tokens`, a list of `{"token": ..., "expires_at": ...}`
entries, one per earlier rotation. Each entry keeps its own
grace deadline: the middle token from two rotations ago works
until its own deadline passes, and the oldest token stops at
its own earlier deadline, not at the moment the newer rotation
landed. The singular pair and the list may be given together
and merge into one set of previous tokens, each token still
unique across the whole map and each inheriting the client's
scopes, credential restriction, and `expires_at`. The demo's
step 27 rotates a machine twice and shows the middle token
reading back a revocation while the oldest token is refused.

Scoped prune closes the last all-or-nothing corner of the
per-credential rules. Prune used to be a 403 for every
credential-restricted client, because dropping old replay
entries was a global operation: one client pruning could
forget another client's spent presentations and reopen their
replay hole. A restricted client's prune now drops only its
own entries: the backend resolves the client's exact ids and
patterns against the entries the store holds and prunes
with that concrete id set, so the cutoff can be as aggressive
as the client likes and no other client's entry moves, and the
count it gets back counts only its own drops. Unrestricted
clients, the shared token, and the open mode prune globally,
exactly as before, and prune still needs the replay write
scope, so a read-only restricted client is still a 403.
`ReplayStore.prune` itself takes the optional `credential_ids`
filter, so the per-credential form exists at the store level
too, not only behind the backends. The demo's step 26 prunes
with a fleet token and shows the other client's entry
surviving the same cutoff.

The credential registry takes the per-credential set out of the
backend configuration. A backend also holds a
`CredentialRegistry`: runtime registrations, made through
`POST /state/registry` (or `RemoteCredentialRegistry` on the
client side), that add one credential entry, an exact id or a
glob pattern, to one named client's effective set, and
removals that take a registration back. The effective set is the
configuration set plus the client's registrations, everywhere
the set is used: the per-credential checks, the filtered list
views, and the scoped prune, so a credential minted today can
be handed to the machine that owns it today instead of waiting
for a configuration edit and a restart. Registrations are keyed
by client name, so they survive that client's token rotations.
Administration is narrow on purpose: listing needs the broad
`read` scope and registering or removing needs the broad
`write` scope, no client may administer its own set, and a
credential-restricted administrator may only pass on entries
its own effective set already covers, so it can delegate part
of what it holds but never mint access it does not have. The
target must be a named client, so the registry exists only in
per-client mode. The demo's step 28 registers a credential for
a restricted machine, shows it revoking under the grant, then
removes the registration and shows the machine forbidden again.

The persistent registry closes the restart gap in that design.
`FileCredentialRegistry` in `kya/shared.py` backs a registry
with a shared JSON file, with the same rules as the file-backed
revocation and replay stores: every read reloads from the file,
every registration or removal rewrites it atomically under an
advisory lock, a damaged file raises `ValueError` instead of
starting empty (starting empty would silently take back every
grant), and a missing file starts empty. The file format is the
in-memory registry's own JSON, so state moves freely between
the two. Both backends take it directly or build one from a
path: `InProcessTransport(..., registry_path=...)` and
`create_app(..., registry_path=...)`, and neither combines a
path with a registry instance for the same state.

```python
from kya import FileCredentialRegistry

registry = FileCredentialRegistry("state/registry.json")
# In another process, or after a restart, the same path:
same_registry = FileCredentialRegistry("state/registry.json")
assert same_registry.entries() == registry.entries()
```

The demo's step 29 registers a credential on a file-backed
backend, rebuilds the backend over the same file, and shows
the machine still acting under the grant, then shows a rebuilt
in-memory backend forgetting its registration instead.

A registration can now expire. `register` takes an optional
`expires_at`, which must fall after the registration time, and
once it passes the registration stops widening the client's
effective set everywhere the set is used, on the registry
itself, on both backends, and on the file-backed registry,
even though the entry stays listed until it is removed.
`prune_expired` drops the expired entries and reports how
many it dropped, through `POST /state/registry/prune-expired`
on both backends as well. A registration with no `expires_at`
never expires, and entries written before expiry existed load
unchanged. The demo's step 30 registers a credential inside a
window that closed in January 2000 and shows the machine
forbidden on it, registers one inside a window that runs to
2999 and shows it working, then prunes the expired entry. Two
honest limits remain for the registry itself: the file lock is
an advisory lock on one machine's filesystem, so backend
processes on different machines still need one backend process
(or a shared filesystem) rather than a file each, and patterns
carry a single `*` plus `?` single-character wildcards and
`[...]` character classes in their fixed ends, with no
repeated `*`.

Glob patterns close the prefix-only limit of the first pattern
form. Keeping the wildcard count at one is what keeps the
registry's coverage rule exact: a pattern covers another
pattern precisely when its literal prefix starts with the
holder's prefix and its literal suffix ends with the holder's
suffix, so a restricted administrator holding `cred-*-eu` can
pass on `cred-ab*-eu` and any matching exact id, but not
`cred-fleet-*`, whose matches need not end in `eu`. The demo's
step 31 gives a machine the pattern `cred-*-eu` and shows it
revoking a matching credential and refused on one ending in
`us`.

Single-character wildcards close the fixed-width limit of the
glob form. A `?` in the text on either side of a pattern's
`*` stands for exactly one character, whatever it is, so
`cred-fleet-?-eu-*` names the family whose region code is one
character long and no other: it matches `cred-fleet-9-eu-1`
and refuses `cred-fleet-99-eu-1`, a family no prefix, suffix,
or both-ends pattern could separate from its one-character
siblings without listing ids. A pattern must still carry at
least one literal character, so `?*` is a configuration error
next to the bare `*`. Coverage stays exact with `?` in play,
under three conditions together: a holder character covers
the entry character facing it when it is a `?` or the same
literal, a holder character reaching past the entry's fixed
end faces the entry's arbitrary middle run and so must be a
`?`, and the holder's fixed ends together may not be longer
than the entry's shortest matches. So a restricted
administrator holding `cred-?9-*` can pass on `cred-a9-*` but
not `cred-??-*`, whose character at the `9`'s place need not
be a `9`. A `?` in an entry with no `*` is not a wildcard:
the entry is an exact id and the `?` is one of its literal
characters, so exact ids keep their meaning, and a `?`
inside a pattern can never name a literal question mark.
The demo's step 32 gives a machine the pattern
`cred-fleet-?-eu-*` and shows it revoking a one-character
middle credential and refused on a two-character one.

Character classes close the any-character limit of the `?`
form. A `[...]` in the text on either side of a pattern's
`*` stands for exactly one character from a named set: the
brackets hold single characters and `lo-hi` ranges, and a
leading `^` or `!` negates the set, so `cred-fleet-[0-9]-eu-*`
matches `cred-fleet-9-eu-1` and refuses `cred-fleet-x-eu-1`,
a family the `?` form could not separate from its letter
siblings without listing ids, and `cred-[^0-9]-*` names the
ids whose first character after the prefix is not a digit.
A class counts as one character position, so the fixed ends
keep their lengths, counted in tokens rather than source
characters. A pattern must carry at least one literal
character or one class, so `[0-9]*` passes while `?*` stays
a configuration error. Coverage stays exact with classes in
play: a class covers a literal it names, a positive class
covers another by set inclusion, a negated class covers a
positive one whose characters all sit outside its excluded
set, and two negated classes compare in reverse, because
complementing reverses inclusion. So a restricted
administrator holding `cred-[0-9]-*` can pass on
`cred-[3-5]-*` and `cred-7-*` but not `cred-[0-9a-z]-*`,
whose letters sit outside the holder's digits. An empty,
unterminated, or backwards class is a configuration error,
and a range may span at most 256 characters. A `[` in an entry
with no `*` is not a class: the entry is an exact id and
the bracket is one of its literal characters. The demo's
step 33 gives a machine the pattern `cred-fleet-[0-9]-eu-*`
and shows it revoking a digit-middle credential and refused
on a letter one.

Escaped literals close the no-escaping limit of the class
form. A backslash in a pattern's fixed ends escapes the
character after it into a plain literal, so a pattern can
name the characters the pattern language itself uses:
`cred-\*-*` matches the ids that carry a literal star after
the prefix, `cred-\?-eu-*` a literal question mark,
`cred-\[-*` a literal bracket, and `cred-\\-*` a literal
backslash. Inside a class the same rule applies, so `[\]]`
names a literal closing bracket, `[a\-z]` names a literal
dash instead of a range, and an escaped caret does not
negate the set. An escaped star is not the wildcard, and a
star inside a class is a class character, so only the one
unescaped, unbracketed `*` splits a pattern, and a trailing
backslash is a configuration error. An escaped literal
counts as a literal toward the rule that a pattern must
carry one, so `\**` passes while `?*` still fails. Coverage
stays exact for free, because an escaped character is an
ordinary literal token: a holder of `cred-\*-*` can pass on
`cred-\*-eu-*` but not `cred-?-*`, whose question mark also
admits characters that are not stars. A backslash in an
entry with no wildcard `*` is not an escape at all: the
entry is an exact id and the backslash is one of its literal
characters, exactly as `?` and `[` already were. The demo's
step 34 gives a machine the pattern `cred-\*-*` and shows it
revoking a literal-star credential and refused on an
ordinary one.

Bang negation closes the one-marker limit of the class
form. A leading `!` inside a class negates the set exactly
like a leading `^`, so `cred-fleet-[!0-9]-eu-*` names the
same family as `cred-fleet-[^0-9]-eu-*`: the ids whose
middle is not a digit. The two spellings are one token
internally, so matching and registry coverage treat them
identically, and a holder of either spelling can pass on an
entry written in the other. A `!` anywhere else in a class
is an ordinary class character, an escaped `\!` at the
front is a literal bang instead of a negation, and `[!]`
joins `[^]` as an empty, malformed class. A `!` in an
entry with no `*` is not special at all: the entry is an
exact id and the bang is one of its literal characters.
The demo's step 35 gives a machine the pattern
`cred-fleet-[!0-9]-eu-*` and shows it revoking a
letter-middle credential and refused on a digit one.

Multiple wildcards close the one-star limit of the pattern
forms. A pattern may carry any number of `*` wildcards, each
standing for any run of characters, including an empty one,
so `cred-*-eu-*` names the ids that carry `eu` as a whole
middle part, with anything before and after it, a family no
single-star pattern could name without also admitting ids
whose only `eu` sits at an end. Stars side by side match
exactly what one star matches, and a pattern must still
carry at least one literal character or one character class,
so `**` joins the bare `*` as a configuration error.
Registry coverage stays exact with several stars on either
side: both patterns are read as small automata over the
finitely many kinds of character the two patterns can tell
apart, and a search over pairs of automaton states either
finds an id the entry accepts and the holder rejects, or
proves there is none, so a holder of `cred-*-eu-*` can pass
on `cred-fleet-*-eu-west-*` but not `cred-*-us-*`. The
search gives up past a generous state cap and refuses the
grant, so a pathological pair of patterns can lose a grant
that might have been good, but can never win one that is
not. The demo's step 36 gives a machine the pattern
`cred-*-eu-*` and shows it revoking a middle-eu credential
and refused on one with no eu part.

Brace alternatives close the one-family-per-entry limit of
the pattern forms. Naming two sibling families, the eu
fleet and the us fleet, used to take two entries everywhere
an entry is named: two lines in a client spec, two registry
registrations, two grants to pass on. A pattern may now
carry `{...}` groups, each naming comma separated
alternatives for its place in the pattern, so
`cred-{eu,us}-*` is one entry naming both families, and
`cred-{eu,us}-{a,b}-*` names the four combinations of its
two groups. An alternative may be empty and may carry
stars, classes, question marks, and escapes. A group with
no comma, an empty group, an unterminated group, and a
closing brace outside a group are
configuration errors, and a pattern may expand to at most
32 alternatives. Escaped braces and commas are literals,
braces and commas inside a class are class characters, and
a comma outside a group is a literal comma. The
literal-or-class rule is read per alternative, so no
alternative may be wildcards alone. Matching tries every
expansion, and registry coverage stays exact: each side
reads as the union of its expansions, and an entry is
covered when every one of its alternatives sits inside a
holder entry's union, so a holder of `cred-{eu,us}-*` can
pass on `cred-eu-*` and `cred-{eu,us}-west-*` but not
`cred-{eu,ap}-*`. A `{` in an entry with no `*` is not a
group: the entry is an exact id and the brace is one of its
literal characters. The demo's step 37 gives a machine the
pattern `cred-{eu,us}-*` and shows it revoking a us
credential and refused on an ap one.

Nested brace alternatives close the no-nesting limit of
the brace form. An alternative may itself carry a group,
so `cred-{eu-{west,north},us}-*` is one entry naming the
eu-west, eu-north, and us families: the nested group
names the sub-families of one alternative, which a flat
list could only name by repeating the shared `eu-` text,
and deeper nesting works the same way, level by level.
The no-comma and empty-group rules are read at each
group's own level, so `cred-{eu-{west},us}-*` is a
configuration error (its nested group names one
alternative only) and so is `cred-{{eu,us}}-*` (its outer
group names one alternative only, the nested group
itself), and an unterminated group at any depth is
malformed. Commas inside a nested group split that
group, not the one holding it, and the 32-alternative
cap counts the fully expanded pattern, nested groups
included. Escapes and classes work inside nested groups
exactly as outside them. Matching and registry coverage
need no new rule: a nested pattern expands to the same
flat list of alternatives a flat pattern with the shared
text repeated would have produced, so a holder of
`cred-{eu-{west,north},us}-*` can pass on
`cred-eu-west-*` and `cred-{eu-north,us}-*` but not
`cred-{eu-south,us}-*`, and the flat holder
`cred-{eu-west,eu-north,us}-*` covers the nested entry,
because coverage reads the expansions, not the text. The
demo's step 38 gives a machine the pattern
`cred-{eu-{west,north},us}-*` and shows it revoking an
eu-west credential and refused on an eu-south one.

Three honest limits remain. A token encrypts nothing, so tokens
belong on a TLS-protected or trusted network. The registry
starts in the backend's memory unless a registry path or a
file-backed registry is configured, like the service's
revocation and replay state in the demo, so an unconfigured
backend restart still forgets every registration while
configuration sets survive because they are configuration.
And the tokens cover only the state contract: the service's
other endpoints, like `/revoke`, stay unauthenticated, because
they are a local demo surface, not a deployment API.

## FastAPI demo service

`service/app.py` puts the same checks behind HTTP, so a merchant can
try the flow without writing Python. The service holds no private key
and issues nothing: it trusts one issuer public key given at startup,
checks a `RevocationList`, and records verifications in an `AuditLog`
when one is configured.

```bash
pip install -r requirements.txt
python -m service.demo
```

That prints a sample credential (valid about an hour, only against
that running demo) and serves on http://127.0.0.1:8000. Then:

```bash
curl -X POST http://127.0.0.1:8000/verify \
  -H 'Content-Type: application/json' \
  -d '{"credential": CREDENTIAL_JSON}'

curl -X POST http://127.0.0.1:8000/checkout \
  -H 'Content-Type: application/json' \
  -d '{"credential": CREDENTIAL_JSON, "amount_usd": 30.0, "category": "electronics"}'
```

Endpoints: `GET /health`, `POST /verify`, `POST /verify-chain`,
`POST /checkout`, `POST /checkout-chain`, `POST /revoke` (by credential id, or by full
credential, which also lands in the audit log), `GET /audit`
(entries plus their verification result, when a log is configured),
`POST /benchmark` (score a list of KYA-labeled records, with an
optional `threshold`, default 0.5; a malformed record is a 422), and
`POST /benchmark/agentrisk` (score one AgentRisk policy by name, with
optional caller-supplied `rows`; when `rows` is omitted the bundled
snapshot is scored, and with `per_seed` set each seed is scored
separately with confidence intervals from the bundled per-seed
snapshot; a malformed row, an unknown policy, or a bad option is a
422), and
`POST /evaluate` (run the gate over a whole corpus and return the
`evaluate_corpus` result: headline counts, per-class and per-family
breakdowns, and the missed and falsely rejected transaction ids;
send `{"corpus": {...}}` for a corpus built elsewhere, or
`{"seed": ..., "counts": {...}}` and the service builds the seeded
corpus itself, and with neither it builds and evaluates the default
corpus; `corpus` cannot be combined with `seed` or `counts`; an
optional `revoked_ids` list overrides the corpus revocation state,
so an empty list measures what revocation is worth on the same
corpus; an optional `replay_protection` flag judges the corpus with
a fresh replay store, which catches the in-window replay class; a
malformed corpus, an unknown class in `counts`, or a
conflicting request is a 422, never a partial result), and the
`/state/...` endpoints (the service's revocation list and replay
store served as the shared backend for `RemoteRevocationList` and
`RemoteReplayStore` on other machines; see Remote shared state
above).
`POST /checkout` and `POST /checkout-chain` accept an optional
`presentation_id`: when one is sent, the app's replay store is
consulted and a repeat spend of the same id under the same
credential (the leaf, for a chain) is rejected as `replay`; when no
id is sent, the checkout behaves exactly as before.
`POST /evaluate` is an evaluation harness, not an authorization
path: it judges a corpus against the issuer key the corpus itself
carries, because a synthetic corpus is issued by its own seeded
key, not by the key this service trusts for `/verify` and
`/checkout`. Its verdicts authorize nothing, and it touches neither
the service revocation list nor the audit log.
A verify or checkout answer is `{"ok": true, "reason": "ok"}` or
`{"accepted": true, "reason": "allowed"}` on success, and the
fail-closed reason otherwise: `malformed`, `bad_signature`, `revoked`,
`expired`, `amount_exceeds_scope`, `category_not_allowed`, and so on.
A malformed credential is a rejection with a reason, never a 500, and
never an acceptance. To embed the service in your own app instead of
the demo, call `create_app(public_key, revocations=..., audit=...,
replay_store=...)`
from `service.app` and serve the result with uvicorn. Invalid revocation
identifiers, including empty IDs in either request form, return 422 without
changing revocation or audit state. Revocation state
belongs to each app instance: two apps built without a shared list do
not share revocations, which the tests pin down. Replay state follows
the same rule: two apps built without a shared store do not share
seen presentations.

### Authorize a delegated purchase

`POST /checkout-chain` takes the whole root-to-leaf credential chain, not just
the leaf credential:

```json
{"chain": ["ROOT_CREDENTIAL_OBJECT", "LEAF_CREDENTIAL_OBJECT"],
 "amount_usd": 15.0, "category": "electronics"}
```

Replace both placeholder strings with credential JSON objects issued by your
trusted issuer. The endpoint uses `authorize_purchase_chain()` to verify every
signature, link, time window and revocation, then checks the purchase against the
leaf's narrowed scope. A $30 purchase fails for a $20 leaf even when its parent
allows $50. Revoking any ancestor blocks the purchase. A lone delegated leaf
cannot substitute for its missing parent. The response has the same
`accepted`/`reason` shape as `/checkout`; invalid request shapes return 422.

When audit is configured, a usable leaf identity is recorded with the actual
checkout verdict and `detail.endpoint` set to `checkout-chain`. This records the
service's decision, not a payment or proof that a merchant fulfilled an order.
No payment is executed and no real money is involved. Verification and revocation
state are still in memory in the demo. The demo's `/revoke` and `/audit` routes do
not add deployment authentication or access control; do not expose this demo as a
production authorization service.

## Security notes

- Fail closed, everywhere: unverifiable input is rejected, never accepted
  on a best effort basis.
- Demo keys are generated in memory and discarded on exit. Never reuse demo
  keys for real authorization, and never commit private keys to a repo.
- Ed25519 only. There is no password, token, or shared-secret path.
- Everything runs offline and deterministically; there is no network call
  in the issue, verify, or authorize path.

## What comes next

v0.1 is the core: credential model, issue and verify, purchase policy, demo,
and tests. Delegation chains, revocation management, the audit trail, the
FastAPI demo service, the benchmark hook, and the AgentRisk link-up have all
shipped since (see above). Per-seed AgentRisk scoring with confidence
intervals shipped 2026-11-09, and the `POST /benchmark/agentrisk`
endpoint shipped 2026-11-11. `POST /checkout-chain` now exposes the library's
whole-chain purchase authorization through the demo HTTP contract. The seeded
evaluation corpus shipped 2026-11-13, so the gate now has a deterministic
credential-layer test set of its own. The gate evaluation helper shipped
2026-11-15: `evaluate_corpus` runs the gate over a built corpus and
reports per-class verdicts and catch rates, and the corpus tests use it
instead of their own loop. `POST /evaluate` shipped 2026-11-17, so a
gate evaluation over a caller-supplied or server-built corpus is now
available over HTTP the same way benchmark scoring already is.
Replay protection shipped 2026-11-19: a `ReplayStore` keyed by
(credential id, presentation id) closes the in-window replay gap,
taking the default corpus from 100 missed attacks to none when the
evaluation runs with `replay_protection=True`. Shared persistent
state shipped 2026-11-21: `FileRevocationList` and
`FileReplayStore` keep revocation and replay state in a shared JSON
file with advisory locking and atomic writes, so the stores survive
restarts and agree across processes on one machine, and the demo
service can be built straight from the file paths. Remote shared
state shipped 2026-11-23: `RemoteRevocationList` and
`RemoteReplayStore` in `kya/remote.py` keep revocation and replay
state on one backend reached over HTTP (the demo service's
`/state/...` endpoints), so stores on different machines agree, and
an unreachable or malformed backend raises `RemoteStateError`
instead of falling back to a local guess. State endpoint
authentication shipped 2026-11-25: one optional shared bearer
token guards the `/state/...` endpoints on the service
(`state_token` on `create_app`) and is presented by the remote
stores (`auth_token`), with a 401 on the service and a
`RemoteStateError` on the client when it is missing or wrong.
Per-client state tokens shipped 2026-11-27: `state_clients` on
`create_app` (and `auth_clients` on `InProcessTransport`) give
each named client its own token and read or write scopes, with a
401 for an unknown token and a 403 for a known client outside
its scopes; demo step 20. Per-store state scopes shipped
2026-11-29: clients may instead hold `revocations:read`,
`revocations:write`, `replay:read`, or `replay:write`, each
satisfying only its own store, while the broad scopes keep their
both-stores meaning; demo step 21. Per-credential state scopes
shipped 2026-12-01: a client spec may carry `credential_ids`,
restricting it to its own credentials, with filtered list views
and prune refused for restricted clients; demo step 22.
Credential patterns shipped 2026-12-03: a `credential_ids`
entry ending in a single `*` is a prefix pattern covering every
credential id under that prefix, with malformed patterns
rejected at configuration time; demo step 23. Expiring state
clients shipped 2026-12-03: a client spec may carry
`expires_at`, and once that moment has passed the client's
token is answered 401, like an unknown token, on the backend
and the service, so a retired machine loses its state access
on schedule instead of whenever someone edits the
configuration; demo step 24. Token rotation shipped 2026-12-05:
a client spec may carry `previous_token` with
`previous_token_expires_at`, so the old token keeps working as
the same client through a bounded grace window and is answered
401 after it, which lets a machine move to its new token
without a flag day; demo step 25. Scoped prune shipped
2026-12-06: prune drops only a credential-restricted client's
own replay entries instead of being refused outright, on the
demo service and the in-process backend, with the store-level
`credential_ids` filter underneath; demo step 26. Multiple
previous tokens shipped 2026-12-07: a client spec may carry
`previous_tokens`, a list of token entries each with its own
grace deadline, merged with the singular pair, so a second
rotation no longer stops the first previous token at once;
demo step 27. The credential registry shipped 2026-12-09:
runtime registrations on the state backend widen a named
client's effective credential set beyond its configuration,
administered under the broad scopes with no self-registration
and a restricted administrator passing on only what it holds;
demo step 28. The persistent credential registry shipped
2026-12-11: `FileCredentialRegistry` backs a registry with a
shared JSON file under the file stores' locking and atomic
write rules, and both backends build one from a
`registry_path`, so runtime registrations survive a backend
restart instead of living only in its memory; demo step 29.
Expiring registry registrations shipped 2026-12-11: a
registration may carry an `expires_at`, after which it stops
widening the client's effective set, with `prune_expired` on
the registry, both backends, and the file-backed registry to
drop expired entries; demo step 30.
Glob credential patterns shipped 2026-12-13: a pattern's
single `*` may sit anywhere in the entry, so suffix families
and both-ends families are nameable as well as prefixes, with
registry coverage between patterns kept exact; demo step 31.
Single-character wildcards shipped 2026-12-15: a `?` in a
pattern's fixed ends stands for exactly one character, so
fixed-width families are nameable too, with registry coverage
kept exact under the three-condition rule; demo step 32.
Character classes shipped 2026-12-17: a `[...]` in a
pattern's fixed ends stands for exactly one character from a
named set of singles and ranges, negated with a leading `^`,
so character-set families are nameable too, with registry
coverage kept exact by the set-inclusion rules; demo step 33.
Escaped literals shipped 2026-12-19: a backslash in a
pattern's fixed ends escapes the next character into a
literal, inside a class as well as outside one, so the
pattern language's own characters are nameable literally
and only one unescaped, unbracketed `*` splits a pattern,
with registry coverage kept exact because an escaped
character is an ordinary literal token; demo step 34.
Bang negation shipped 2026-12-19: a leading `!` in a class
negates the set exactly like a leading `^`, so both
spellings name the same family, with registry coverage
kept exact because the two spellings are one token;
demo step 35.
The next loop has no committed candidate yet.
Production
authentication and merchant integration remain outside this
demo's guarantees.

## License

MIT. See LICENSE.
