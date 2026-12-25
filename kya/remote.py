"""Cross-machine shared state for Know Your Agent deployments.

``kya/shared.py`` made revocation and replay state agree across
processes on one machine, through a shared JSON file. Its stated
limit is the filesystem: processes on different machines do not see
the same file, so a credential revoked on one machine still verifies
on another, and a presentation spent on one machine can be replayed
on another.

This module closes that limit with a shared backend reached over
HTTP. One machine runs the state service (the demo service in
``service/app.py`` serves the endpoints below from the same
revocation list and replay store it authorizes against), and every
other machine uses ``RemoteRevocationList`` and ``RemoteReplayStore``
as drop-in replacements for the local stores. They keep the exact
public behaviour of ``RevocationList`` and ``ReplayStore`` - same
methods, same return values, same validation of the caller's own
arguments before any request is made - but every read asks the
backend and every mutation is performed by the backend, so all
machines agree on one state, held in one place.

The wire contract is small and is the same JSON the local stores
already speak:

- ``GET /state/revocations`` returns the revocation list in
  ``RevocationList.to_dict`` form.
- ``GET /state/revocations/<credential_id>`` returns
  ``{"revoked": bool, "entry": entry-or-null}``.
- ``POST /state/revocations`` with ``{"credential_id": ...,
  "reason": ..., "revoked_at": ...}`` revokes and returns
  ``{"revoked": newly, "entry": entry}``.
- ``GET /state/replay`` returns the replay store in
  ``ReplayStore.to_dict`` form.
- ``POST /state/replay/check-and-record`` with
  ``{"credential_id": ..., "presentation_id": ..., "seen_at": ...}``
  records a presentation atomically on the backend and returns
  ``{"is_new": bool}``. Atomicity matters here: two machines racing
  the same presentation must not both be told it is new, and only
  the backend can serialize that race.
- ``POST /state/replay/lookup`` returns ``{"seen": bool}``.
- ``POST /state/replay/prune`` with ``{"seen_before": ...}`` returns
  ``{"pruned": count}``.
- ``GET /state/registry`` returns the credential registry in
  ``CredentialRegistry.to_dict`` form.
- ``POST /state/registry`` with ``{"client": ..., "credential_id": ...,
  "registered_at": ...}`` registers one credential entry for one
  named client and returns ``{"registered": newly, "entry": entry}``.
- ``POST /state/registry/remove`` with ``{"client": ...,
  "credential_id": ...}`` removes one registration and returns
  ``{"removed": bool, "entry": entry-or-null}``.

Fail-closed rules:

1. No local fallback. A remote store holds no authoritative copy of
   its own. If the backend is unreachable, answers with an error
   status, or answers with malformed data, the call raises
   ``RemoteStateError`` (or ``ValueError`` for a backend validation
   rejection, matching the local stores). It never guesses from a
   stale cache, because a guessed "not revoked" or "not seen" is
   exactly the failure these stores exist to prevent.
2. Responses are validated strictly. A revocation or replay payload
   is parsed through the local stores' own ``from_dict`` validation,
   and single-value answers must carry the exact boolean or count
   they promise. Anything else is a ``RemoteStateError``.
3. Caller arguments are validated locally first, the same way the
   local stores validate them, so a bad id or time raises
   ``ValueError`` without a round trip.

Transport is pluggable so the contract can be tested without a
network: a transport is a callable ``(method, path, payload)`` that
returns ``(status, parsed_json)``, where ``payload`` is a dict or
None. When a store carries an ``auth_token``, the transport is
called with a fourth argument, ``headers``, a dict holding the
``Authorization`` header to send; a transport that cannot accept
that argument cannot carry authentication, and the store fails
closed with ``RemoteStateError`` instead of silently sending the
request unauthenticated. The default transport speaks HTTP with
``urllib`` to a ``base_url`` and sends the header itself.
``InProcessTransport`` runs the same contract against local stores
in this process; it is what the demo and the library tests use to
stand in for the backend, and it is also a reasonable way to give
several in-process consumers one shared state object with
remote-store semantics.

Authentication is one optional shared bearer token. Pass
``auth_token`` to a remote store and ``state_token`` to the demo
service's ``create_app()`` (or ``auth_token`` to an
``InProcessTransport``) and every state request must carry
``Authorization: Bearer <token>``; a missing or wrong token is a
401 from the backend and a ``RemoteStateError`` on the client,
never a fallback to an unauthenticated retry. The comparison on
the service side uses ``secrets.compare_digest``. With no token
configured anywhere, behaviour is exactly what it was before:
open, for trusted networks only.

Per-client tokens close the shared-identity limit of the single
token. A backend may instead be configured with named clients,
each with its own token and a set of scopes: ``read`` covers the
GET endpoints and the replay lookup, ``write`` covers revoking,
check-and-record, and prune. A caller presents its own token, so
revoking one machine's token does not disturb the others, and a
read-only machine cannot revoke or burn a presentation id even
with a valid token: the backend answers 403, and the client
raises ``RemoteStateError``, the same fail-closed shape as a 401.
``InProcessTransport`` accepts the same client map as
``auth_clients``; the demo service accepts it as ``state_clients``
on ``create_app()``. The two forms cannot be combined.

Per-store scopes narrow a client to one store. Alongside the
broad ``read`` and ``write``, a client may hold
``revocations:read``, ``revocations:write``, ``replay:read``, or
``replay:write``. A store-scoped scope satisfies only requests
against its own store: a client holding ``revocations:write``
can revoke, but it cannot read or burn replay state, and a
``replay:read`` client cannot even read the revocation list.
Scopes stay exact, as before: ``write`` never implied ``read``,
and the per-store forms keep that rule, so a client that must
both read and write one store holds both of its scopes. The broad scopes keep their old meaning (both
stores), so configurations written before per-store scopes keep
working unchanged. This is the least-privilege shape a real
deployment wants: a machine that only checks revocations never
holds a token that can record presentations, and a machine that
only records presentations never holds one that can revoke.

Per-credential scoping narrows a client further, to a named set
of credential ids. A client spec may carry ``credential_ids``:
the backend then models which client owns which credentials,
and a restricted client may only act on its own. A request that
names one credential outside the set is a 403 and changes no
state. The whole-store list endpoints answer a restricted
client with a filtered view holding only its own credentials'
entries, so a remote store built on its token works and simply
never sees the other clients' state. Prune was the one call a
restricted client could not make at all, because it was a
global operation with no per-credential form; scoped prune
(below) gives it one. A client spec without ``credential_ids``
is unrestricted, so configurations written before per-credential
scoping keep working unchanged.

Credential patterns widen one entry in that set from a single
exact id to a whole family of ids. An entry with a single
``*`` is a glob pattern: the ``*`` stands for any run of
characters, including an empty one, and the literal text on
either side must anchor the ends of the id. ``cred-fleet-*``
matches every credential id that starts with ``cred-fleet-``,
so a fleet machine whose credentials are minted under one
prefix no longer needs its configuration rewritten for every
new credential; ``*-2026`` matches by suffix, and
``cred-*-eu`` pins both ends at once. The ``*`` may appear
only once, and at least one literal character must sit beside
it, so a bare ``*`` (which would match everything and quietly
undo the restriction) and repeated wildcards are configuration
errors, not patterns. Keeping the ``*`` count at one also
keeps pattern coverage decidable, which is what the registry
administration rules below rely on. Exact entries keep their
old meaning, patterns and exact ids may be mixed in one set,
and a pattern-restricted client is restricted in every way an
exact-id client is, including the filtered list views and the
scoped prune described below.

Single-character wildcards widen the fixed ends of a pattern.
A ``?`` in the text on either side of the ``*`` stands for
exactly one character, whatever it is, so
``cred-fleet-?-eu-*`` names the family whose middle is one
character long and no other: it matches ``cred-fleet-9-eu-1``
and refuses ``cred-fleet-99-eu-1``, which no prefix, suffix, or
both-ends pattern could separate from its one-character
siblings without listing ids. A pattern must still carry at
least one literal character, so ``?*`` joins the bare ``*``
as a configuration error. Coverage stays exact with ``?``
in play: a holder character covers the entry character
facing it when it is a ``?`` or the same literal, a holder
character reaching past the entry's fixed end faces the
entry's arbitrary middle run and so must be a ``?``, and the
holder's fixed ends together may not be longer than the
entry's, which is the full rule the registry administration
below relies on. A ``?`` in an entry with no ``*`` is not a
wildcard: the entry is an exact id and the ``?`` is one of
its literal characters, so exact ids keep their meaning.

Character classes widen the fixed ends once more. A
``[...]`` in the text on either side of the ``*`` stands for
exactly one character from a named set: the brackets hold
single characters and ``lo-hi`` ranges, and a leading ``^``
or ``!`` negates the set, so ``cred-fleet-[0-9]-eu-*`` matches
``cred-fleet-9-eu-1`` and refuses ``cred-fleet-x-eu-1``, a
family the ``?`` form could not separate from its letter
siblings without listing ids, and ``cred-[^0-9]-*`` names
the ids whose first character after the prefix is not a
digit. A class still counts as one character position, so
the fixed ends keep their lengths, and coverage stays
exact: a class covers a literal it names, a positive class
covers another by set inclusion, a negated class covers a
positive one whose characters all sit outside its excluded
set, and two negated classes compare in reverse, because
complementing reverses inclusion. An empty, unterminated,
or backwards class is a configuration error, and a range may
span at most 256 characters. A ``[`` in an entry with no
``*`` is not a class: the entry is an exact id and the bracket
is one of its literal characters.

Escaped literals close the no-escaping limit of the class
form. A backslash in a pattern's fixed ends escapes the
character after it into a plain literal, so a pattern can
name the characters the pattern language itself uses:
``cred-\\*-*`` matches the ids that carry a literal star
after the prefix, ``cred-\\?-eu-*`` a literal question mark,
``cred-\\[-*`` a literal bracket, and ``cred-\\\\-*`` a
literal backslash. Inside a class the same rule applies, so
``[\\]]`` names a literal closing bracket, ``[a\\-z]`` names
a literal dash instead of a range, and an escaped caret or
bang does not negate the set. An escaped star is not the wildcard, and
a star inside a class is a class character, so only the one
unescaped, unbracketed ``*`` splits a pattern. A trailing
backslash with nothing after it is a configuration error.
Coverage stays exact for free: an escaped character is an
ordinary literal token, so a holder of ``cred-\\*-*`` can
pass on ``cred-\\*-eu-*`` but not ``cred-?-*``, whose question
mark also admits characters that are not stars. A backslash
in an entry with no wildcard ``*`` is not an escape at all:
the entry is an exact id and the backslash is one of its
literal characters, exactly as ``?`` and ``[`` already were.

Bang negation closes the one-marker limit of the class form.
A leading ``!`` inside a class negates the set exactly like a
leading ``^``, so ``cred-fleet-[!0-9]-eu-*`` names the same
family as ``cred-fleet-[^0-9]-eu-*``: the ids whose middle is
not a digit. The two spellings are one token internally, so
matching and registry coverage treat them identically, and a
holder of either spelling can pass on an entry written in
the other. A ``!`` anywhere else in a class is an ordinary
class character, an escaped ``\\!`` at the front is a literal
bang instead of a negation, and ``[!]`` joins ``[^]`` as an
empty, malformed class. A ``!`` in an entry with no ``*`` is
not special at all: the entry is an exact id and the bang is
one of its literal characters.

Expiring clients close the standing-token limit of the per-client
map. A client spec may carry ``expires_at``, a datetime or an
ISO 8601 string: once the current UTC time is past that moment,
the client's token stops working everywhere, on the backend and
on the service. An expired token is answered 401, exactly like
an unknown token, so a remote store built on it raises
``RemoteStateError`` and fails closed instead of quietly keeping
access, and an expired client changes no state. At the expiry
moment itself the token still works, matching the credential
rule that a credential is expired only once its ``not_after``
has passed. A spec without ``expires_at`` never expires, so
configurations written before expiring clients keep working
unchanged. Expiry is a wall-clock check on the backend, so the
machines still need roughly agreeing clocks, the same assumption
credential session windows already make.

Token rotation closes the all-or-nothing limit of replacing a
client token. Rotating a token used to mean editing the backend
configuration and the machine's configuration at the same
moment: get the order wrong and the machine either kept using a
dead token or the fleet ran two configurations at once. A client
spec may now carry ``previous_token`` together with
``previous_token_expires_at``, the end of a bounded grace window.
During the window both tokens authenticate as the same client,
with the same scopes and the same credential restriction, on the
backend and on the service, so the machine can be moved to the
new token at any point inside the window. Once the current UTC
time is past the grace deadline the previous token is answered
401, exactly like an unknown token, and it changes no state; at
the deadline itself it still works, matching the expiry rule.
The two keys must be given together, so a previous token can
never become a permanent second token, the previous token must
differ from the current one, and every token in the map, current
or previous, must be unique across clients, so one presented
token always names exactly one client. A spec without either key
has no previous token, so configurations written before rotation
keep working unchanged.

Multiple previous tokens close the one-previous-token limit of
the first rotation support. Keeping only one previous token
meant a second rotation stopped the first previous token at
once, not at its own grace deadline, so a slow machine that had
not yet moved off the oldest token lost access mid-rollout. A
client spec may now also carry ``previous_tokens``, a list of
``{"token": ..., "expires_at": ...}`` entries, one per earlier
rotation. Each entry keeps its own grace deadline: an entry
authenticates as the client until its own deadline passes, and
then it is answered 401 and changes no state, whatever the
other entries say. The singular pair and the list may be given
together and are merged into one set of previous tokens. Every
token in the set must differ from the current token and from
every other token in the whole client map, current or previous,
so one presented token still names exactly one client. An entry
with a missing or extra key, an empty token, or a bad deadline
is a configuration error. A spec with neither form has no
previous tokens, so older configurations keep working unchanged.

Scoped prune closes the last all-or-nothing corner of the
per-credential rules. Prune used to be refused to every
credential-restricted client (a 403), because dropping old
replay entries was a global operation: one client pruning
could forget another client's spent presentations and reopen
their replay hole. A restricted client's prune now drops only
its own entries. The backend resolves the client's exact ids
and patterns against the entries the store holds and
prunes with that concrete id set, so the cutoff can be as
aggressive as the client likes and no other client's entry
moves; the count it gets back counts only its own drops. An
unrestricted client, the shared token, and the open mode prune
globally, exactly as before, and prune still needs the replay
write scope, so a read-only restricted client is still a 403.
The wire contract is unchanged: the same endpoint, the same
``{"pruned": count}`` answer, with the scoping decided by the
backend from the presented token.

The credential registry closes the static-configuration limit of
the per-credential set. Until now a client's credential set lived
only in the backend configuration: a credential minted under a
prefix no client held extended nobody's set until someone edited
that configuration and restarted the backend. A backend now also
holds a ``CredentialRegistry``: runtime registrations that add one
credential entry (an exact id or a glob pattern, validated the
same way as configuration entries) to one named client's effective
set, and removals that take a registration back. The effective set
a request is checked against is the configuration set plus the
client's registrations, everywhere the set is used: the
per-credential checks, the filtered list views, and the scoped
prune. Registrations are keyed by client name, so they survive
that client's token rotations and apply to its previous tokens
inside their grace windows, exactly like its configuration set.

Administration is deliberately narrow, because a registry that
anyone can widen is worse than a static list. Registering and
removing need the broad ``write`` scope and listing needs the
broad ``read`` scope: the per-store scopes never administer the
registry. The acting client may never register for itself, so no
client can widen its own set. A credential-restricted acting
client may only register entries its own effective set already
covers, so a restricted administrator can pass on part of what it
holds but can never mint access it does not have; an unrestricted
acting client may register any well-formed entry. The target must
be a named client in the backend's client map, so the registry
exists only in per-client mode: in the open and shared-token modes
a registration is a validation error, not a grant to nobody.
Registering a pair that is already registered is a harmless
no-op that reports ``registered: False`` and keeps the original
registration.
``RemoteCredentialRegistry`` is the client side of the three
registry calls, with the same fail-closed behaviour as the remote
stores.

Multiple wildcards close the one-star limit of the pattern
forms above. A pattern may now carry any number of ``*``
wildcards, each standing for any run of characters, including
an empty one, so ``cred-*-eu-*`` names the ids that carry
``eu`` as a whole middle part, with anything before and after
it, a family no single-star pattern could name without also
admitting ids whose only ``eu`` sits at an end. Matching runs
the whole pattern against the whole id, and registry coverage
stays exact: both patterns are read as small automata over
the finitely many kinds of character the two patterns can
tell apart, and a search over pairs of automaton states
either finds an id the entry accepts and the holder rejects,
or proves there is none. A pattern must still carry at least
one literal character or one character class, so ``**`` joins
the bare ``*`` as a configuration error, and stars side by
side match exactly what one star matches.

Brace alternatives close the one-family-per-entry limit of
the pattern forms above. Naming two sibling families, the eu
fleet and the us fleet, used to take two entries everywhere
an entry is named: two lines in a client spec, two registry
registrations, two grants to pass on. A pattern may now carry
``{...}`` groups, each naming comma separated alternatives
for its place in the pattern, so ``cred-{eu,us}-*`` is one
entry naming both families, and ``cred-{eu,us}-{a,b}-*``
names the four combinations of its two groups. An alternative
may be empty and may carry stars, classes, question marks,
and escapes. A group with no comma, an
empty group, an unterminated group, and a closing
brace outside a group are configuration errors, and a pattern
may expand to at most 32 alternatives. Escaped braces and
commas are literals, braces and commas inside a class are
class characters, and a comma outside a group is a literal
comma. The literal-or-class rule is read per alternative, so
no alternative may be wildcards alone. Matching tries every
expansion, and registry coverage stays exact: each side reads
as the union of its expansions, and an entry is covered when
every one of its alternatives sits inside that union. A
``{`` in an entry with no ``*`` is not a group: the entry is
an exact id and the brace is one of its literal characters.

Nested brace alternatives close the no-nesting limit of the
brace form above. An alternative may itself carry a group,
so ``cred-{eu-{west,north},us}-*`` is one entry naming the
eu-west, eu-north, and us families: the nested group names
the sub-families of one alternative, which a flat list
could only name by repeating the shared ``eu-`` text, and
deeper nesting works the same way, level by level. The
no-comma and empty-group rules are read at each group's own
level, so ``cred-{eu-{west},us}-*`` is a configuration
error (its nested group names one alternative only) and so
is ``cred-{{eu,us}}-*`` (its outer group names one
alternative only, the nested group itself), and an
unterminated group at any depth is malformed. Commas inside
a nested group split that group, not the one holding it,
and the 32-alternative cap counts the fully expanded
pattern, nested groups included. Escapes and classes work
inside nested groups exactly as outside them. Matching and
registry coverage need no new rule: a nested pattern
expands to the same flat list of alternatives a flat
pattern with the shared text repeated would have produced,
so coverage stays exact for free. A ``{`` in an entry with
no ``*`` is still not a group at any depth: the entry is an
exact id and the braces are literal characters.

Two honest limits remain. First, a token still does not encrypt
anything, so tokens belong on a TLS-protected or trusted network.
Second, the registry starts in the backend's memory, like the
service's revocation and replay state in the demo: a backend
restart forgets every registration, while configuration sets
survive because they are configuration, unless the backend is
built with a ``registry_path`` (or a ``FileCredentialRegistry``
from ``kya/shared.py``), which keeps registrations in a shared
JSON file that survives the restart. Patterns carry any
number of wildcard ``*`` characters, brace groups naming
alternatives for one place in the pattern, plus any number of ``?``
single-character wildcards and ``[...]`` character classes
in the text between them, and a backslash
escapes the character after it into a literal, inside a
class as well as outside one, so the special characters can
all be named literally. The coverage search gives up past a
generous state cap and refuses the grant, so a pathological
pair of patterns can lose a grant that might have been good,
but can never win one that is not. This
also covers only the state contract:
the demo service's other
endpoints, including ``/revoke``, stay unauthenticated, because
they are a local demo surface, not a deployment API.
"""

import inspect
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .credentials import _parse_iso, _to_utc_iso
from .replay import ReplayStore, _validate_id
from .revocation import RevocationList, _validate_credential_id

REMOTE_STATE_VERSION = 1


class RemoteStateError(RuntimeError):
    """The shared backend could not be reached or answered badly.

    Raised instead of falling back to any local state: a caller that
    cannot learn the shared revocation or replay state must fail,
    not guess.
    """


def _validate_auth_token(auth_token):
    if auth_token is None:
        return None
    if not isinstance(auth_token, str) or not auth_token:
        raise ValueError("auth_token must be a non-empty string or None")
    return auth_token


STATE_SCOPES = frozenset({
    "read",
    "write",
    "revocations:read",
    "revocations:write",
    "replay:read",
    "replay:write",
})


def _validate_state_clients(clients, *, argument="state_clients"):
    """Validate a per-client token map, returning a normalized copy.

    The map names each client and gives it a token and scopes::

        {"machine-a": {"token": "...", "scopes": ["read", "write"]}}

    Scopes are drawn from STATE_SCOPES: the broad ``read`` and
    ``write`` cover both stores, and ``revocations:read``,
    ``revocations:write``, ``replay:read``, and ``replay:write``
    cover one store each.

    Client names and tokens must be non-empty strings, tokens must
    be unique across clients (one token must name one client), and
    scopes must be a non-empty collection drawn from STATE_SCOPES.
    Anything else is a ValueError at configuration time, not a
    surprise at request time.

    A spec may also carry ``credential_ids``: a non-empty
    collection of non-empty credential id strings naming the only
    credentials this client may act on. An entry with one or
    more ``*`` characters is a glob pattern matching every id
    the pattern text fits end to end, each ``*`` standing for
    any run of characters; at least one literal character or
    character class must appear in it, and a bare ``*`` is
    rejected. When the key is absent the client is unrestricted,
    matching configurations written before per-credential
    scoping existed.

    A spec may also carry ``expires_at``: a datetime or an
    ISO 8601 string after which the client's token stops
    working. It is normalized to a UTC ``Z`` string here, so the
    stored spec always carries one canonical form. When the key
    is absent the client never expires.

    A spec may also carry ``previous_token`` and
    ``previous_token_expires_at`` together: the token this
    client used before a rotation, and the end of the grace
    window during which it still authenticates as this client.
    The grace deadline is normalized the same way as
    ``expires_at``. Giving one key without the other is an
    error, the previous token must differ from the current
    token, and no token, current or previous, may repeat across
    clients.

    A spec may also carry ``previous_tokens``: a non-empty list
    of ``{"token": ..., "expires_at": ...}`` dicts, one per
    earlier rotation, each with its own grace deadline,
    normalized the same way. The singular pair and the list are
    merged: the normalized spec carries the merged set under
    ``previous_tokens``, and the singular fields keep naming the
    first entry, so older readers of the normalized spec keep
    working. Each list token must differ from the current token
    and repeat no token anywhere in the map.
    """
    if clients is None:
        return None
    if not isinstance(clients, dict) or not clients:
        raise ValueError(argument + " must be a non-empty dict or None")
    normalized = {}
    seen_tokens = set()
    for client_id, spec in clients.items():
        if not isinstance(client_id, str) or not client_id:
            raise ValueError(argument + " client names must be non-empty strings")
        if not isinstance(spec, dict):
            raise ValueError(argument + " entry for %r must be a dict" % client_id)
        token = spec.get("token")
        if not isinstance(token, str) or not token:
            raise ValueError(argument + " token for %r must be a non-empty string" % client_id)
        if token in seen_tokens:
            raise ValueError(argument + " tokens must be unique per client")
        seen_tokens.add(token)
        scopes = spec.get("scopes")
        if isinstance(scopes, (str, bytes)) or scopes is None:
            raise ValueError(argument + " scopes for %r must be a collection of scope names" % client_id)
        try:
            scope_set = frozenset(scopes)
        except TypeError as exc:
            raise ValueError(argument + " scopes for %r must be a collection" % client_id) from exc
        if not scope_set or not scope_set <= STATE_SCOPES:
            raise ValueError(argument + " scopes for %r must be a non-empty subset of STATE_SCOPES (read, write, revocations:read, revocations:write, replay:read, replay:write)" % client_id)
        credential_ids = spec.get("credential_ids")
        if credential_ids is not None:
            if isinstance(credential_ids, (str, bytes)):
                raise ValueError(argument + " credential_ids for %r must be a collection of credential ids" % client_id)
            try:
                credential_id_set = frozenset(credential_ids)
            except TypeError as exc:
                raise ValueError(argument + " credential_ids for %r must be a collection" % client_id) from exc
            if not credential_id_set or any(
                not _valid_credential_id_entry(item)
                for item in credential_id_set
            ):
                raise ValueError(argument + " credential_ids for %r must be a non-empty collection of non-empty strings, each an exact credential id or a glob pattern" % client_id)
            credential_ids = credential_id_set
        expires_at = spec.get("expires_at")
        if expires_at is not None:
            try:
                expires_at = _to_utc_iso(expires_at)
            except (TypeError, ValueError) as exc:
                raise ValueError(argument + " expires_at for %r must be a datetime or ISO 8601 string" % client_id) from exc
        previous_token = spec.get("previous_token")
        previous_expires_at = spec.get("previous_token_expires_at")
        if (previous_token is None) != (previous_expires_at is None):
            raise ValueError(argument + " previous_token and previous_token_expires_at for %r must be given together" % client_id)
        previous_tokens = []
        if previous_token is not None:
            if not isinstance(previous_token, str) or not previous_token:
                raise ValueError(argument + " previous_token for %r must be a non-empty string" % client_id)
            if previous_token == token:
                raise ValueError(argument + " previous_token for %r must differ from its current token" % client_id)
            if previous_token in seen_tokens:
                raise ValueError(argument + " tokens must be unique per client")
            seen_tokens.add(previous_token)
            try:
                previous_expires_at = _to_utc_iso(previous_expires_at)
            except (TypeError, ValueError) as exc:
                raise ValueError(argument + " previous_token_expires_at for %r must be a datetime or ISO 8601 string" % client_id) from exc
            previous_tokens.append({
                "token": previous_token,
                "expires_at": previous_expires_at,
            })
        previous_tokens_spec = spec.get("previous_tokens")
        if previous_tokens_spec is not None:
            if not isinstance(previous_tokens_spec, (list, tuple)) or not previous_tokens_spec:
                raise ValueError(argument + " previous_tokens for %r must be a non-empty list of token entries" % client_id)
            for entry in previous_tokens_spec:
                if not isinstance(entry, dict) or set(entry) != {"token", "expires_at"}:
                    raise ValueError(argument + " previous_tokens entries for %r must be dicts with exactly a token and an expires_at" % client_id)
                entry_token = entry.get("token")
                if not isinstance(entry_token, str) or not entry_token:
                    raise ValueError(argument + " previous_tokens token for %r must be a non-empty string" % client_id)
                if entry_token == token:
                    raise ValueError(argument + " previous_tokens token for %r must differ from its current token" % client_id)
                if entry_token in seen_tokens:
                    raise ValueError(argument + " tokens must be unique per client")
                seen_tokens.add(entry_token)
                try:
                    entry_expires_at = _to_utc_iso(entry.get("expires_at"))
                except (TypeError, ValueError) as exc:
                    raise ValueError(argument + " previous_tokens expires_at for %r must be a datetime or ISO 8601 string" % client_id) from exc
                previous_tokens.append({
                    "token": entry_token,
                    "expires_at": entry_expires_at,
                })
        if previous_tokens:
            previous_token = previous_tokens[0]["token"]
            previous_expires_at = previous_tokens[0]["expires_at"]
        normalized[client_id] = {
            "token": token,
            "scopes": scope_set,
            "credential_ids": credential_ids,
            "expires_at": expires_at,
            "previous_token": previous_token,
            "previous_token_expires_at": previous_expires_at,
            "previous_tokens": previous_tokens,
        }
    return normalized


def _client_expired(spec, now=None):
    """True when a client spec carries an expiry that has passed.

    The client is expired only once ``now`` (defaulting to the
    current UTC time) is past ``expires_at``; at the expiry
    moment itself the token still works, the same rule
    credentials use for ``not_after``. A spec with no
    ``expires_at`` never expires.
    """
    if not isinstance(spec, dict):
        return False
    expires_at = spec.get("expires_at")
    if expires_at is None:
        return False
    check_time = now if now is not None else datetime.now(timezone.utc)
    if check_time.tzinfo is None:
        check_time = check_time.replace(tzinfo=timezone.utc)
    check_time = check_time.astimezone(timezone.utc)
    return check_time > _parse_iso(expires_at)


def _client_previous_expired(spec, now=None):
    """True when a client spec's rotation grace window has passed.

    The previous token is expired only once ``now`` (defaulting
    to the current UTC time) is past
    ``previous_token_expires_at``; at that moment itself it still
    works, the same rule ``_client_expired`` uses. A spec with no
    previous token has no grace window to expire.
    """
    if not isinstance(spec, dict):
        return False
    grace_end = spec.get("previous_token_expires_at")
    if grace_end is None:
        return False
    check_time = now if now is not None else datetime.now(timezone.utc)
    if check_time.tzinfo is None:
        check_time = check_time.replace(tzinfo=timezone.utc)
    check_time = check_time.astimezone(timezone.utc)
    return check_time > _parse_iso(grace_end)


def _previous_entry_expired(entry, now=None):
    """True when one previous-token entry's grace window has passed.

    The entry is expired only once ``now`` (defaulting to the
    current UTC time) is past its ``expires_at``; at that moment
    itself the token still works, the same rule
    ``_client_previous_expired`` uses for the singular pair.
    """
    if not isinstance(entry, dict):
        return True
    grace_end = entry.get("expires_at")
    if grace_end is None:
        return True
    check_time = now if now is not None else datetime.now(timezone.utc)
    if check_time.tzinfo is None:
        check_time = check_time.replace(tzinfo=timezone.utc)
    check_time = check_time.astimezone(timezone.utc)
    return check_time > _parse_iso(grace_end)


def _previous_token_entries(spec):
    """All previous-token entries of a spec, as token/deadline dicts.

    Normalized specs carry the merged set under
    ``previous_tokens``. A hand-built spec that carries only the
    singular pair is read from that pair, so older callers and
    tests keep working.
    """
    if not isinstance(spec, dict):
        return []
    entries = spec.get("previous_tokens")
    if entries:
        return list(entries)
    previous = spec.get("previous_token")
    if previous is not None:
        return [{
            "token": previous,
            "expires_at": spec.get("previous_token_expires_at"),
        }]
    return []


def _presented_token_kind(spec, authorization):
    """Which of a client's tokens was presented: current or previous.

    Returns "current", "previous", or None. A previous token
    counts only while its own grace window is open; after it,
    that token names nobody, exactly like an unknown token,
    whatever the client's other previous tokens say. A client
    whose own ``expires_at`` has passed is handled by the
    caller: none of its tokens works then.
    """
    if not isinstance(spec, dict) or not isinstance(authorization, str):
        return None
    if secrets.compare_digest(authorization, "Bearer " + spec["token"]):
        return "current"
    for entry in _previous_token_entries(spec):
        entry_token = entry.get("token") if isinstance(entry, dict) else None
        if not isinstance(entry_token, str) or not entry_token:
            continue
        if _previous_entry_expired(entry):
            continue
        if secrets.compare_digest(authorization, "Bearer " + entry_token):
            return "previous"
    return None


def _scope_for_state_request(method, path):
    """The scope a state request needs: read or write.

    GETs and the replay lookup only read state. Revoking,
    check-and-record, and prune change it, so they need write.
    """
    if method == "GET":
        return "read"
    if method == "POST" and path == "/state/replay/lookup":
        return "read"
    return "write"


def _store_for_state_path(path):
    """The store a state path belongs to: revocations or replay."""
    if isinstance(path, str) and path.startswith("/state/revocations"):
        return "revocations"
    if isinstance(path, str) and path.startswith("/state/replay"):
        return "replay"
    return None


def _required_state_scopes(method, path):
    """The client scopes that satisfy one state request.

    A request is satisfied by the broad scope for its action
    (``read`` or ``write``, covering both stores) or by the
    per-store scope for its own store and action (for example
    ``revocations:write`` for a revocation POST). Any other
    scope, including the same action on the other store, does
    not satisfy it.
    """
    action = _scope_for_state_request(method, path)
    store = _store_for_state_path(path)
    if store is None:
        return frozenset({action})
    return frozenset({action, "%s:%s" % (store, action)})


_CREDENTIAL_UNSPECIFIED = object()


def _client_spec_for_token(clients, authorization):
    """Return (client_id, spec) for a presented bearer token, or None.

    A client's current token matches, and so does its previous
    token while the rotation grace window is open, so callers
    that resolve a token to its client (the filtered list views,
    the per-credential checks) treat both tokens as that client.
    """
    if not clients or not isinstance(authorization, str):
        return None
    for client_id, spec in clients.items():
        if _presented_token_kind(spec, authorization) is not None:
            return client_id, spec
    return None


_MAX_CLASS_CHARS = 256

_MAX_PATTERN_ALTERNATIVES = 32


def _star_positions(entry):
    """The indexes of the wildcard ``*`` characters in an entry.

    A ``*`` is a wildcard only when it is neither escaped with a
    backslash nor inside a ``[...]`` character class. An escaped
    star (``\\*``) is a literal star character, and a star inside
    a class names the star as one of the class characters. Every
    other character is skipped the way the pattern parser reads
    it, so an escaped character never opens a class and an
    escaped ``]`` never closes one.
    """
    positions, _in_class = _scan_stars(entry)
    return positions


def _scan_stars(entry):
    """Scan an entry for wildcard stars and class termination.

    Returns (positions, in_class): the wildcard ``*`` indexes
    (see ``_star_positions``) and whether the scan ends inside
    an unterminated class. Validation uses the second value: a
    star inside a class that never closes was counted as the
    wildcard before classes could hold stars at all, and it
    still makes the entry a (malformed) pattern rather than an
    exact id.
    """
    positions = []
    index = 0
    in_class = False
    while index < len(entry):
        char = entry[index]
        if char == "\\":
            index += 2
            continue
        if in_class:
            if char == "]":
                in_class = False
        elif char == "[":
            in_class = True
        elif char == "*":
            positions.append(index)
        index += 1
    return positions, in_class


def _parse_class(segment, start):
    """Parse one ``[...]`` class at ``start`` in a pattern segment.

    Returns (token, next_index) where the token is
    ``("class", negated, chars)`` with ``chars`` a frozenset of
    the characters the class names, or None when the class is
    malformed. The text between the brackets is a list of single
    characters and ``lo-hi`` ranges, with an optional leading
    ``^`` or ``!`` negating the set: ``[0-9]`` names the digits, ``[a-cx]``
    names a, b, c, and x, and ``[^0-9]`` and ``[!0-9]`` both name
    every character that is not a digit. A ``-`` at either end of the list is a
    literal dash, a range whose end sorts before its start is
    malformed, and a range may span at most ``_MAX_CLASS_CHARS``
    characters, so a class always expands to a finite set a
    caller can reason about. An empty class (``[]``, ``[^]``, or ``[!]``)
    and an unterminated ``[`` are malformed. A backslash inside
    the brackets escapes the character after it, so ``[\\]]``
    names a literal ``]``, ``[a\\-z]`` names a, a literal dash,
    and z instead of the a-to-z range, and ``[\\^0]`` names a
    literal caret and zero instead of negating the set, and
    ``[\\!0]`` names a literal bang and zero the same way. An
    escaped character may still serve as a range endpoint, and
    a backslash with no character after it is malformed.
    """
    end = -1
    scan = start + 1
    while scan < len(segment):
        if segment[scan] == "\\":
            scan += 2
            continue
        if segment[scan] == "]":
            end = scan
            break
        scan += 1
    if end == -1:
        return None
    body = segment[start + 1:end]
    items = []
    index = 0
    while index < len(body):
        if body[index] == "\\":
            if index + 1 >= len(body):
                return None
            items.append((body[index + 1], True))
            index += 2
        else:
            items.append((body[index], False))
            index += 1
    negated = bool(items) and items[0] in (("^", False), ("!", False))
    if negated:
        items = items[1:]
    if not items:
        return None
    chars = set()
    index = 0
    while index < len(items):
        if (
            index + 2 < len(items)
            and items[index + 1] == ("-", False)
        ):
            lo, hi = items[index][0], items[index + 2][0]
            if ord(hi) < ord(lo) or ord(hi) - ord(lo) + 1 > _MAX_CLASS_CHARS:
                return None
            chars.update(
                chr(code) for code in range(ord(lo), ord(hi) + 1)
            )
            index += 3
        else:
            chars.add(items[index][0])
            index += 1
    if len(chars) > _MAX_CLASS_CHARS:
        return None
    return ("class", negated, frozenset(chars)), end + 1


def _parse_segment(segment):
    """Tokenize one fixed end of a glob pattern, or None if bad.

    Each token matches exactly one character of a credential id:
    ``("lit", char)`` matches only itself, ``("any", None)`` (a
    ``?``) matches any single character, and a ``("class", ...)``
    token from ``_parse_class`` matches the characters its
    brackets name. An unescaped ``[`` always opens a class in a
    pattern, so a malformed class makes the whole segment
    malformed. A backslash escapes the character after it into
    a plain literal token, so ``\\[`` names a literal ``[``,
    ``\\*`` a literal star, ``\\?`` a literal question mark,
    and ``\\\\`` a literal backslash; a backslash with no
    character after it makes the whole segment malformed.
    """
    tokens = []
    index = 0
    while index < len(segment):
        char = segment[index]
        if char == "\\":
            if index + 1 >= len(segment):
                return None
            tokens.append(("lit", segment[index + 1]))
            index += 2
        elif char == "[":
            parsed = _parse_class(segment, index)
            if parsed is None:
                return None
            token, index = parsed
            tokens.append(token)
        elif char == "?":
            tokens.append(("any", None))
            index += 1
        else:
            tokens.append(("lit", char))
            index += 1
    return tokens


def _parse_pattern(entry):
    """Tokenize a whole glob pattern entry, or None if bad.

    Returns a flat token list: the single-character tokens of
    ``_parse_segment`` for the text between the wildcard stars,
    with a ``("star", None)`` token at each unescaped,
    unbracketed ``*``. A pattern may carry any number of stars,
    including none and including stars side by side (``**`` is
    two stars in a row, which match exactly what one star
    matches). Returns None when any segment is malformed.
    """
    stars = _star_positions(entry)
    tokens = []
    start = 0
    for position in stars:
        parsed = _parse_segment(entry[start:position])
        if parsed is None:
            return None
        tokens.extend(parsed)
        tokens.append(("star", None))
        start = position + 1
    parsed = _parse_segment(entry[start:])
    if parsed is None:
        return None
    tokens.extend(parsed)
    return tokens


def _expand_braces(entry):
    """Expand the brace groups in a pattern, or None if bad.

    Returns a list of pattern strings, one per combination of
    alternatives: a ``{eu,us}`` group stands for exactly one of
    its comma separated alternatives, so ``cred-{eu,us}-*``
    expands to ``cred-eu-*`` and ``cred-us-*``, and two groups
    in one pattern expand to the cross product of their
    alternatives. An alternative may be empty, may carry stars,
    classes, question marks, and escapes, and may carry a
    nested group of its own, so ``cred-{eu-{west,north},us}-*``
    expands to ``cred-eu-west-*``, ``cred-eu-north-*``, and
    ``cred-us-*``: a nested group names the sub-families of
    one alternative, which a flat list could only name by
    repeating the shared text around it. A backslash escapes
    the character after it, so ``\\{``, ``\\}``, and ``\\,``
    are literals rather than group syntax, and braces and
    commas inside a ``[...]`` class are class characters
    rather than group syntax. A group with no comma at its
    own level, an empty group, an unterminated group at any
    depth, and a ``}`` outside a group are all malformed, as
    is a pattern whose groups expand past
    ``_MAX_PATTERN_ALTERNATIVES`` alternatives, nested groups
    included: the cap keeps one entry from naming an
    unbounded family by accident. A comma outside a group,
    or inside a nested group, does not split the group that
    holds it. A comma outside any group is an ordinary
    literal character.
    """
    index = 0
    in_class = False
    while index < len(entry):
        char = entry[index]
        if char == "\\":
            index += 2
            continue
        if in_class:
            if char == "]":
                in_class = False
            index += 1
            continue
        if char == "[":
            in_class = True
            index += 1
            continue
        if char == "}":
            return None
        if char != "{":
            index += 1
            continue
        # Find this group's close and split its alternatives,
        # reading escapes and classes the same way as above.
        # A nested "{" raises the depth instead of failing:
        # only commas at this group's own depth split it, and
        # only the "}" that brings the depth back to zero
        # closes it, so a nested group stays whole inside the
        # alternative that carries it.
        scan = index + 1
        depth = 1
        group_class = False
        alternatives = []
        current = []
        commas = 0
        closed = False
        while scan < len(entry):
            inner = entry[scan]
            if inner == "\\":
                if scan + 1 >= len(entry):
                    return None
                current.append(entry[scan:scan + 2])
                scan += 2
                continue
            if group_class:
                if inner == "]":
                    group_class = False
                current.append(inner)
                scan += 1
                continue
            if inner == "[":
                group_class = True
                current.append(inner)
                scan += 1
                continue
            if inner == "{":
                depth += 1
                current.append(inner)
                scan += 1
                continue
            if inner == "}":
                depth -= 1
                if depth == 0:
                    closed = True
                    break
                current.append(inner)
                scan += 1
                continue
            if inner == "," and depth == 1:
                commas += 1
                alternatives.append("".join(current))
                current = []
                scan += 1
                continue
            current.append(inner)
            scan += 1
        if not closed or commas == 0:
            return None
        alternatives.append("".join(current))
        suffixes = _expand_braces(entry[scan + 1:])
        if suffixes is None:
            return None
        expanded = []
        for alternative in alternatives:
            pieces = _expand_braces(alternative)
            if pieces is None:
                return None
            for piece in pieces:
                for suffix in suffixes:
                    expanded.append(entry[:index] + piece + suffix)
                    if len(expanded) > _MAX_PATTERN_ALTERNATIVES:
                        return None
        return expanded
    return [entry]


def _parse_pattern_alternatives(entry):
    """Tokenize every brace expansion of a pattern, or None.

    Returns one flat token list (see ``_parse_pattern``) per
    brace alternative, in expansion order. A pattern with no
    brace group returns a single token list, exactly what
    ``_parse_pattern`` returns. Returns None when the brace
    syntax is malformed or any expansion is malformed.
    """
    expanded = _expand_braces(entry)
    if expanded is None:
        return None
    alternatives = []
    for text in expanded:
        tokens = _parse_pattern(text)
        if tokens is None:
            return None
        alternatives.append(tokens)
    return alternatives


def _valid_credential_id_entry(item):
    """True when one ``credential_ids`` entry is well formed.

    An entry is an exact credential id (any non-empty string
    without a wildcard ``*``) or a glob pattern: one or more
    wildcard ``*`` characters anywhere in the entry, each
    standing for any run of characters, including an empty
    one, with ``?`` in the text between them standing for
    exactly one character, whatever it is, and ``[...]`` in
    that text standing for exactly one character from a named
    set (see ``_parse_class``). A backslash in a pattern
    escapes the character after it into a literal, so ``\\*``
    is a literal star rather than the wildcard, ``\\?`` and
    ``\\[`` name a literal question mark and bracket, and a
    star inside a class is a class character rather than the
    wildcard. A pattern must carry at least one literal
    character or one character class, so a bare ``*`` and a
    pattern of wildcards alone, like ``?*`` or ``**``, are
    both rejected: a pattern can never silently match every
    credential, or nearly every one. An escaped literal
    counts toward that rule, so ``\\**`` is a pattern whose
    fixed end is one literal star. That rule is read per brace
    alternative, so ``{cred-,}*`` is rejected too: its second
    alternative is a bare star. A ``{...}`` group in a pattern
    names comma separated alternatives (see ``_expand_braces``),
    so ``cred-{eu,us}-*`` is one entry naming two families.
    A ``?``, a ``[``, a ``{``, or a
    backslash in an entry without a wildcard ``*`` is not
    special at all: the entry is an exact id and those
    characters are literal characters of that id.
    """
    if not isinstance(item, str) or not item:
        return False
    stars, in_class = _scan_stars(item)
    if in_class and "*" in item:
        # A class that never closes: the stars inside it are
        # read as wildcards, as they were before a class could
        # hold a star, so the entry is judged as a pattern and
        # its malformed class is rejected by the segment parse
        # below instead of slipping through as an exact id.
        stars = [index for index, char in enumerate(item) if char == "*"]
    if not stars:
        return True
    alternatives = _parse_pattern_alternatives(item)
    if alternatives is None:
        return False
    return all(
        any(token[0] in ("lit", "class") for token in tokens)
        for tokens in alternatives
    )


def _token_matches(token, char):
    """True when one pattern token matches one character."""
    kind, value = token[0], token[1]
    if kind == "any":
        return True
    if kind == "lit":
        return value == char
    negated, chars = value, token[2]
    return (char in chars) != negated


def _tokens_match_text(tokens, text):
    """True when a flat pattern token list matches a whole text.

    Single-character tokens consume exactly one character each
    (see ``_token_matches``); a ``("star", None)`` token consumes
    any run of characters, including an empty one. The match is
    a small dynamic program over (token index, text index)
    pairs, so several stars in one pattern match the way glob
    readers expect: each star takes the shortest run that lets
    the rest of the pattern fit, and a text fits when any split
    of it across the stars works.
    """
    memo = {}

    def fits(token_index, text_index):
        key = (token_index, text_index)
        if key in memo:
            return memo[key]
        if token_index == len(tokens):
            result = text_index == len(text)
        elif tokens[token_index][0] == "star":
            result = any(
                fits(token_index + 1, end)
                for end in range(text_index, len(text) + 1)
            )
        elif text_index < len(text) and _token_matches(
            tokens[token_index], text[text_index]
        ):
            result = fits(token_index + 1, text_index + 1)
        else:
            result = False
        memo[key] = result
        return result

    return fits(0, 0)


def _credential_entry_matches(entry, credential_id):
    """True when one ``credential_ids`` entry covers an id.

    An exact entry matches only itself. A glob pattern (an
    entry with one or more ``*``) matches every id the pattern
    text fits end to end, each ``*`` standing for any run of
    characters, including an empty one: so ``cred-fleet-*`` is
    the old prefix pattern, ``*-2026`` matches by suffix,
    ``cred-*-eu`` matches by both ends at once, and
    ``cred-*-eu-*`` names the ids that carry ``eu`` as a whole
    middle part, with anything before and after it. A ``?`` in
    the pattern text matches any single character in its
    place, so ``cred-fleet-?-eu-*`` matches ``cred-fleet-9-eu-1``
    but not ``cred-fleet-99-eu-1``, whose middle is one
    character too long for the pattern's fixed parts. A
    ``[...]`` class matches the one character it names at its
    place, so ``cred-fleet-[0-9]-eu-*`` matches
    ``cred-fleet-9-eu-1`` but not ``cred-fleet-x-eu-1``. The
    fixed parts are counted in tokens, not source characters,
    because a class is several source characters standing for
    one character of the id, and an escaped character is two
    source characters standing for one literal character of
    the id: ``cred-\\*-*`` matches ``cred-*-1`` but not
    ``cred-x-1``, because its first fixed character is a
    literal star. A ``*`` may stand for an empty run, so
    ``cred-fleet-*`` also matches the id ``cred-fleet-``
    itself, exactly as it did when it was prefix-only.
    A ``{...}`` group names alternatives, so
    ``cred-{eu,us}-*`` matches ``cred-eu-1`` and
    ``cred-us-1`` but not ``cred-ap-1``: the entry matches
    when any one of its brace expansions matches the whole
    id, and two groups in one entry combine as a cross
    product, so ``cred-{eu,us}-{a,b}-*`` names four families.
    A group inside an alternative expands in place, so
    ``cred-{eu-{west,north},us}-*`` matches
    ``cred-eu-west-1``, ``cred-eu-north-1``, and
    ``cred-us-1``, but not ``cred-eu-south-1``.
    """
    if not isinstance(entry, str) or not isinstance(credential_id, str):
        return False
    stars = _star_positions(entry)
    if not stars:
        return entry == credential_id
    alternatives = _parse_pattern_alternatives(entry)
    if alternatives is None:
        return False
    return any(
        _tokens_match_text(tokens, credential_id)
        for tokens in alternatives
    )


def _client_allows_credential(spec, credential_id, extra_entries=None):
    """True when a client spec may act on one credential id.

    A spec with no ``credential_ids`` is unrestricted. A restricted
    spec allows only the ids its entries cover: exact entries
    match themselves, and glob patterns match every id whose
    ends fit the pattern's literal prefix and suffix. ``extra_entries`` carries the client's registry
    registrations, which widen the configuration set in exactly
    the same way, entry for entry.
    """
    allowed = spec.get("credential_ids") if isinstance(spec, dict) else None
    if allowed is None:
        return True
    entries = list(allowed)
    if extra_entries:
        entries.extend(extra_entries)
    return any(
        _credential_entry_matches(entry, credential_id) for entry in entries
    )


def _filter_state_entries(data, spec, extra_entries=None):
    """A list-endpoint payload narrowed to one restricted client.

    Keeps the payload shape (version plus entries) and drops every
    entry whose credential id is outside the client's set. An
    unrestricted spec returns the payload unchanged.
    """
    if not isinstance(spec, dict) or spec.get("credential_ids") is None:
        return data
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return data
    filtered = dict(data)
    filtered["entries"] = [
        entry for entry in data["entries"]
        if isinstance(entry, dict)
        and _client_allows_credential(
            spec, entry.get("credential_id"), extra_entries
        )
    ]
    return filtered


def _prune_replay_store(store, spec, seen_before, extra_entries=None):
    """Prune a replay store, scoped to one client when restricted.

    An unrestricted spec (or no spec at all) prunes globally, the
    behaviour prune has always had. A credential-restricted spec
    prunes only its own entries: its exact ids and glob patterns
    are resolved against the entries the store currently holds,
    and the concrete ids go to the store's prune as its
    per-credential filter, so no other client's entry can drop
    whatever the cutoff says. The count returned is the count of
    entries actually dropped, so a restricted client's prune
    reports only its own drops.
    """
    if not isinstance(spec, dict) or spec.get("credential_ids") is None:
        return store.prune(seen_before=seen_before)
    own_ids = {
        entry["credential_id"]
        for entry in store.entries()
        if _client_allows_credential(
            spec, entry["credential_id"], extra_entries
        )
    }
    return store.prune(seen_before=seen_before, credential_ids=own_ids)


def _check_state_auth(authorization, *, token=None, clients=None, method=None, path=None, credential_id=_CREDENTIAL_UNSPECIFIED, extra_entries=None):
    """Check a presented Authorization header against token config.

    Returns (status, client_id): (None, client_id) when the request
    may proceed, (401, None) when no known token was presented, and
    (403, client_id) when a known client lacks the needed scope.
    With a single shared token the client id is "shared". A known
    client whose ``expires_at`` has passed is answered 401, like
    an unknown token: its access has ended, not merely narrowed.

    When ``credential_id`` names the one credential a request acts
    on, a client restricted by ``credential_ids`` also gets a 403
    for a credential outside its set. Leaving it unspecified skips
    the per-credential check, which is what callers that cannot
    name a single credential (the service guards, the whole-store
    list endpoints) rely on; those paths enforce or filter
    per-credential access themselves. ``extra_entries`` carries
    the resolved client's registry registrations, which count
    toward its set for this check.
    """
    if token is None and clients is None:
        return None, None
    presented = authorization if isinstance(authorization, str) else ""
    if token is not None:
        if secrets.compare_digest(presented, "Bearer " + token):
            return None, "shared"
        return 401, None
    for client_id, spec in clients.items():
        if _presented_token_kind(spec, presented) is not None:
            if _client_expired(spec):
                return 401, None
            if method:
                required = _required_state_scopes(method, path)
            else:
                required = frozenset({"read"})
            if not required & spec["scopes"]:
                return 403, client_id
            if (
                credential_id is not _CREDENTIAL_UNSPECIFIED
                and not _client_allows_credential(
                    spec, credential_id, extra_entries
                )
            ):
                return 403, client_id
            return None, client_id
    return 401, None


def _request_credential_id(method, path, payload):
    """The single credential a state request acts on, or None.

    List endpoints and prune act on the whole store, so they name
    no single credential and return None here.
    """
    payload = payload if isinstance(payload, dict) else {}
    if isinstance(path, str) and path.startswith("/state/registry"):
        # Registry calls name the credential entry being granted,
        # not a credential the caller acts on; the registry
        # administration rules check coverage themselves.
        return None
    if method == "GET" and isinstance(path, str) and path.startswith(
        "/state/revocations/"
    ):
        return urllib.parse.unquote(path[len("/state/revocations/"):])
    if method == "POST" and path in (
        "/state/revocations",
        "/state/replay/check-and-record",
        "/state/replay/lookup",
    ):
        credential_id = payload.get("credential_id")
        return credential_id if isinstance(credential_id, str) else None
    return None


CREDENTIAL_REGISTRY_VERSION = 1


class CredentialRegistry:
    """Runtime credential registrations held by a state backend.

    A registration adds one credential entry (an exact credential
    id or a glob pattern, the same entry forms a client spec's
    ``credential_ids`` accepts) to one named client's effective
    credential set, without editing the backend configuration.
    Each entry records the target ``client``, the ``credential_id``
    entry granted, who registered it (``registered_by``), and when
    (``registered_at``). Removing a registration takes only that
    grant back; a credential the client holds through its
    configuration is untouched, because the registry never owned
    it.

    Registering a (client, entry) pair that is already registered
    is a harmless no-op that returns False and keeps the original
    entry, the same idempotence rule the revocation list uses.
    Loading validates strictly and raises ``ValueError`` on a bad
    version, a duplicate pair, or a malformed entry, instead of
    silently dropping registrations.

    A registration may also carry ``expires_at``: after that time
    it stops widening the client's effective set, so
    ``entries_for`` no longer returns it, even though the entry
    itself stays listed until ``prune_expired`` drops it or it is
    unregistered. A registration with no ``expires_at`` never
    expires. Entries written before expiry existed, with no
    ``expires_at`` key at all, load as never expiring.
    """

    def __init__(self, entries=None):
        self._entries = {}
        if entries is not None:
            for entry in entries:
                parsed = self._parse_entry(entry)
                key = (parsed["client"], parsed["credential_id"])
                if key in self._entries:
                    raise ValueError(
                        "duplicate registry entry for client %r and "
                        "credential %r" % key
                    )
                self._entries[key] = parsed

    @staticmethod
    def _parse_entry(entry):
        if not isinstance(entry, dict):
            raise ValueError("registry entry must be a dict")
        if not {
            "client",
            "credential_id",
            "registered_by",
            "registered_at",
        } <= set(entry) <= {
            "client",
            "credential_id",
            "registered_by",
            "registered_at",
            "expires_at",
        }:
            raise ValueError(
                "registry entry must carry client, credential_id, "
                "registered_by, and registered_at, with an optional "
                "expires_at and nothing else"
            )
        client = entry.get("client")
        if not isinstance(client, str) or not client:
            raise ValueError("registry entry client must be a non-empty string")
        credential_id = entry.get("credential_id")
        if not _valid_credential_id_entry(credential_id):
            raise ValueError(
                "registry entry credential_id must be an exact "
                "credential id or a glob pattern"
            )
        registered_by = entry.get("registered_by")
        if registered_by is not None and (
            not isinstance(registered_by, str) or not registered_by
        ):
            raise ValueError(
                "registry entry registered_by must be a non-empty "
                "string or None"
            )
        registered_at = entry.get("registered_at")
        if registered_at is None:
            normalized_at = datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        else:
            try:
                normalized_at = _to_utc_iso(registered_at)
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    "registry entry has an invalid registered_at"
                ) from exc
        expires_at = entry.get("expires_at")
        if expires_at is None:
            normalized_expiry = None
        else:
            try:
                normalized_expiry = _to_utc_iso(expires_at)
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    "registry entry has an invalid expires_at"
                ) from exc
            if _parse_iso(normalized_expiry) <= _parse_iso(normalized_at):
                raise ValueError(
                    "registry entry expires_at must be after "
                    "registered_at"
                )
        parsed_entry = {
            "client": client,
            "credential_id": credential_id,
            "registered_by": registered_by,
            "registered_at": normalized_at,
        }
        if normalized_expiry is not None:
            parsed_entry["expires_at"] = normalized_expiry
        return parsed_entry

    @staticmethod
    def _entry_expired(entry, now=None):
        expires_at = entry.get("expires_at") if isinstance(entry, dict) else None
        if expires_at is None:
            return False
        check_time = now if now is not None else datetime.now(timezone.utc)
        if check_time.tzinfo is None:
            check_time = check_time.replace(tzinfo=timezone.utc)
        check_time = check_time.astimezone(timezone.utc)
        return check_time > _parse_iso(expires_at)

    def register(self, client, credential_id, *, registered_by=None, registered_at=None, expires_at=None):
        """Register one credential entry for one client.

        Returns True when the registration is new. Registering a
        pair that already exists returns False and keeps the
        original entry. Raises ``ValueError`` on a bad client
        name, entry, registrar, or time. ``expires_at``, when
        given, must be after ``registered_at`` (or after now when
        no ``registered_at`` is given).
        """
        parsed = self._parse_entry({
            "client": client,
            "credential_id": credential_id,
            "registered_by": registered_by,
            "registered_at": registered_at,
            "expires_at": expires_at,
        })
        key = (parsed["client"], parsed["credential_id"])
        if key in self._entries:
            return False
        self._entries[key] = parsed
        return True

    def unregister(self, client, credential_id):
        """Remove one registration. Returns True when one was removed."""
        if not isinstance(client, str) or not _valid_credential_id_entry(
            credential_id
        ):
            return False
        return self._entries.pop((client, credential_id), None) is not None

    def get(self, client, credential_id):
        """The registration entry for one pair, or None."""
        if not isinstance(client, str) or not isinstance(credential_id, str):
            return None
        entry = self._entries.get((client, credential_id))
        return dict(entry) if entry is not None else None

    def entries(self):
        """All registration entries, sorted by client then entry."""
        return [
            dict(self._entries[key]) for key in sorted(self._entries)
        ]

    def entries_for(self, client, now=None):
        """The live credential entries registered for one client.

        Expired registrations are left out: an expired grant no
        longer widens the client's effective set, even before it
        is pruned. ``now`` exists for tests and audits that need
        to ask about a specific moment.
        """
        if not isinstance(client, str):
            return frozenset()
        return frozenset(
            entry["credential_id"]
            for (owner, _entry), entry in self._entries.items()
            if owner == client and not self._entry_expired(entry, now)
        )

    def prune_expired(self, now=None):
        """Drop every expired registration. Returns the count dropped."""
        doomed = [
            key for key, entry in self._entries.items()
            if self._entry_expired(entry, now)
        ]
        for key in doomed:
            del self._entries[key]
        return len(doomed)

    def __len__(self):
        return len(self._entries)

    def __contains__(self, pair):
        return pair in self._entries

    def to_dict(self):
        return {
            "version": CREDENTIAL_REGISTRY_VERSION,
            "entries": self.entries(),
        }

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValueError("registry data must be a dict")
        if set(data) != {"version", "entries"}:
            raise ValueError(
                "registry data must carry exactly version and entries"
            )
        version = data.get("version")
        if version != CREDENTIAL_REGISTRY_VERSION or isinstance(version, bool):
            raise ValueError("unsupported registry version: %r" % (version,))
        entries = data.get("entries")
        if not isinstance(entries, list):
            raise ValueError("registry entries must be a list")
        return cls(entries=entries)

    def to_json(self):
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_json(cls, text):
        if not isinstance(text, str):
            raise ValueError("registry JSON must be a string")
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ValueError("registry JSON is not valid JSON") from exc
        return cls.from_dict(data)


_MAX_COVERAGE_STATES = 20000


def _pattern_atoms(holder_tokens, entry_tokens):
    """The character atoms two patterns can tell apart.

    Two characters are interchangeable for both patterns when
    every single-character token in either one treats them the
    same, so the characters split into finitely many atoms:
    each literal character stands alone, the characters a
    class names are told apart by which class sets hold them,
    and every character named nowhere shares one atom. The
    result is one representative character per atom, which is
    all the coverage search below needs to run on: a string
    over the representatives stands for every string whose
    characters sit in the same atoms, and both patterns accept
    either all or none of those strings.
    """
    single_tokens = []
    named = set()
    for token in holder_tokens + entry_tokens:
        if token[0] == "star":
            continue
        if token not in single_tokens:
            single_tokens.append(token)
        if token[0] == "lit":
            named.add(token[1])
        elif token[0] == "class":
            named.update(token[2])
    outside = None
    code = 0
    while outside is None:
        if chr(code) not in named:
            outside = chr(code)
        code += 1
    atoms = []
    seen = set()
    for char in sorted(named) + [outside]:
        signature = tuple(
            _token_matches(token, char) for token in single_tokens
        )
        if signature not in seen:
            seen.add(signature)
            atoms.append(char)
    return atoms


def _pattern_closure(tokens, states):
    """The NFA states reachable from ``states`` without input.

    A pattern read as an automaton has one state per token
    position, plus the end state; a star token loops on its
    own state for every character and also passes for free to
    the next state, so closure follows those free passes.
    """
    closure = set(states)
    queue = list(states)
    while queue:
        state = queue.pop()
        if (
            state < len(tokens)
            and tokens[state][0] == "star"
            and state + 1 not in closure
        ):
            closure.add(state + 1)
            queue.append(state + 1)
    return frozenset(closure)


def _pattern_move(tokens, states, char):
    """The closed NFA state set after reading one character."""
    moved = set()
    for state in states:
        if state >= len(tokens):
            continue
        token = tokens[state]
        if token[0] == "star":
            moved.add(state)
        elif _token_matches(token, char):
            moved.add(state + 1)
    return _pattern_closure(tokens, moved)


def _holder_closure(holder_alternatives, states):
    """Closure for a holder read as several alternative automata.

    Holder states are (alternative index, token position)
    pairs, so a holder with brace alternatives is the union of
    its alternatives' automata: a string the holder accepts is
    a string any one alternative accepts.
    """
    closed = set()
    for alternative, state in states:
        for reached in _pattern_closure(
            holder_alternatives[alternative], {state}
        ):
            closed.add((alternative, reached))
    return frozenset(closed)


def _holder_move(holder_alternatives, states, char):
    """The closed holder state set after reading one character."""
    moved = set()
    for alternative, state in states:
        tokens = holder_alternatives[alternative]
        if state >= len(tokens):
            continue
        token = tokens[state]
        if token[0] == "star":
            moved.add((alternative, state))
        elif _token_matches(token, char):
            moved.add((alternative, state + 1))
    return _holder_closure(holder_alternatives, moved)


def _holder_accepts(holder_alternatives, states):
    """True when any holder alternative can accept here."""
    return any(
        state == len(holder_alternatives[alternative])
        for alternative, state in states
    )


def _pattern_language_covers(holder_alternatives, entry_tokens):
    """True when a holder pattern's language holds an entry's.

    The holder side is a list of token lists, one per brace
    alternative, read as the union of their languages, and the
    entry side is one token list; a caller with several entry
    alternatives checks each one against the holder union.
    Both sides are small automata (see ``_pattern_closure``)
    and the check searches pairs of closed state sets, one per
    side, over the character atoms from ``_pattern_atoms``:
    a pair where the entry side can accept and the holder side
    cannot is a counterexample string, so coverage fails, and
    when no reachable pair is a counterexample the entry's
    language sits inside the holder's. The search is exact,
    not a sample, because the atoms make finitely many
    character kinds and the state sets are finite. One guard
    keeps a pathological pair of patterns from running away:
    past ``_MAX_COVERAGE_STATES`` visited pairs the check
    gives up and answers False, which is the safe direction
    for a registry grant, since it only ever refuses a grant
    that might have been good, never the other way round.
    """
    holder_tokens = [
        token
        for tokens in holder_alternatives
        for token in tokens
    ]
    atoms = _pattern_atoms(holder_tokens, entry_tokens)
    entry_accept = len(entry_tokens)
    start = (
        _pattern_closure(entry_tokens, {0}),
        _holder_closure(
            holder_alternatives,
            {(index, 0) for index in range(len(holder_alternatives))},
        ),
    )
    visited = {start}
    queue = [start]
    while queue:
        entry_states, holder_states = queue.pop()
        if entry_accept in entry_states and not _holder_accepts(
            holder_alternatives, holder_states
        ):
            return False
        for char in atoms:
            pair = (
                _pattern_move(entry_tokens, entry_states, char),
                _holder_move(holder_alternatives, holder_states, char),
            )
            if not pair[0]:
                continue
            if pair not in visited:
                visited.add(pair)
                if len(visited) > _MAX_COVERAGE_STATES:
                    return False
                queue.append(pair)
    return True


def _entry_covers(holder_entry, entry):
    """True when one held entry covers another credential entry.

    An exact entry covers only itself. A glob pattern covers
    every exact id it matches, and also a narrower pattern
    whose language sits inside its own, decided exactly by
    the automaton search in ``_pattern_language_covers``.
    That search is what lets a pattern carry several stars
    on either side: a holder of ``cred-*-eu-*`` can pass on
    ``cred-fleet-*-eu-west-*``, whose matches all carry the
    ``eu`` part in the middle, but not ``cred-*-us-*``, and a
    holder of ``cred-fleet-*`` can pass on
    ``cred-fleet-eu-*`` but not ``cred-*`` or a sibling
    prefix, and a holder of ``cred-?9-*`` can pass on
    ``cred-a9-*`` but not ``cred-??-*``, whose character at
    the ``9``'s place need not be a ``9``, and a holder of
    ``cred-[0-9]-*`` can pass on ``cred-[3-5]-*`` and
    ``cred-7-*`` but not ``cred-[0-9a-z]-*``, whose letters
    sit outside the holder's digits, and a holder of
    ``cred-\\*-*`` can pass on ``cred-\\*-eu-*``, because an
    escaped star is an ordinary literal token on both sides.
    Brace alternatives read as unions on both sides, so a
    holder of ``cred-{eu,us}-*`` can pass on
    ``cred-eu-*`` and on ``cred-{eu,us}-west-*`` but not on
    ``cred-{eu,ap}-*``, whose ap family sits outside the
    holder's two regions, and a holder of ``cred-*-*`` can
    pass on ``cred-{eu,us}-*`` because each entry alternative
    sits inside the holder's single wide pattern. Nested
    groups expand before either side is read, so a holder
    of ``cred-{eu-{west,north},us}-*`` can pass on
    ``cred-eu-west-*`` and on ``cred-{eu-north,us}-*`` but
    not on ``cred-{eu-south,us}-*``, whose eu-south family
    sits outside the holder's nested alternatives.
    """
    if not isinstance(holder_entry, str) or not isinstance(entry, str):
        return False
    holder_stars = _star_positions(holder_entry)
    if not holder_stars:
        return holder_entry == entry
    entry_stars = _star_positions(entry)
    if not entry_stars:
        return _credential_entry_matches(holder_entry, entry)
    holder_alternatives = _parse_pattern_alternatives(holder_entry)
    entry_alternatives = _parse_pattern_alternatives(entry)
    if holder_alternatives is None or entry_alternatives is None:
        return False
    return all(
        _pattern_language_covers(holder_alternatives, entry_tokens)
        for entry_tokens in entry_alternatives
    )


def _spec_covers_entry(spec, entry, extra_entries=None):
    """True when a client spec's effective set covers one entry.

    An unrestricted spec covers every entry. A restricted spec
    covers an entry when one of its configuration entries, or one
    of its registry registrations, covers it.
    """
    allowed = spec.get("credential_ids") if isinstance(spec, dict) else None
    if allowed is None:
        return True
    entries = list(allowed)
    if extra_entries:
        entries.extend(extra_entries)
    return any(_entry_covers(holder, entry) for holder in entries)


def _administer_registry(registry, clients, *, actor_id, actor_spec, actor_extra_entries, action, client, credential_id, registered_at=None, expires_at=None):
    """Apply one registry administration call for a state backend.

    Shared by ``InProcessTransport`` and the demo service so both
    backends enforce the same rules. Returns (status, payload):
    (None, payload) on success, (403, detail) when the acting
    client may not make this grant, and raises ``ValueError``
    for a malformed call (an unknown target client, a bad entry),
    which both backends surface as a 422.

    The rules, beyond the broad read/write scope the callers have
    already checked: the registry exists only in per-client mode,
    the target must be a named client, no client may administer
    its own set, and a credential-restricted acting client may
    only pass on entries its own effective set covers.
    """
    if clients is None:
        raise ValueError(
            "the credential registry requires per-client state clients"
        )
    if not isinstance(client, str) or client not in clients:
        raise ValueError("unknown state client: %r" % (client,))
    if not _valid_credential_id_entry(credential_id):
        raise ValueError(
            "credential_id must be an exact credential id or a "
            "glob pattern"
        )
    if actor_id is None or actor_id == client:
        return 403, "a state client cannot administer its own credential set"
    if not _spec_covers_entry(actor_spec, credential_id, actor_extra_entries):
        return (
            403,
            "state client may not register a credential outside "
            "its own credential set",
        )
    if action == "register":
        newly = registry.register(
            client,
            credential_id,
            registered_by=actor_id,
            registered_at=registered_at,
            expires_at=expires_at,
        )
        return None, {
            "registered": newly,
            "entry": registry.get(client, credential_id),
        }
    if action == "remove":
        entry = registry.get(client, credential_id)
        removed = registry.unregister(client, credential_id)
        return None, {"removed": removed, "entry": entry if removed else None}
    raise ValueError("unknown registry action: %r" % (action,))


def _auth_headers(auth_token):
    if auth_token is None:
        return None
    return {"Authorization": "Bearer " + auth_token}


def _transport_accepts_headers(transport):
    """True when a transport can be called with a headers argument."""
    try:
        parameters = inspect.signature(transport).parameters.values()
    except (TypeError, ValueError):
        return False
    positional = 0
    for parameter in parameters:
        if parameter.kind in (
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        ):
            return True
        if parameter.name == "headers":
            return True
        if parameter.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            positional += 1
    return positional >= 4


def _urllib_transport(base_url, timeout, auth_token=None):
    base = base_url.rstrip("/")

    def transport(method, path, payload, headers=None):
        data = None
        headers = {"Accept": "application/json"}
        if auth_token is not None:
            headers["Authorization"] = "Bearer " + auth_token
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            base + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                text = response.read().decode("utf-8")
                return response.status, (json.loads(text) if text else None)
        except urllib.error.HTTPError as exc:
            # An HTTP error status still carries a JSON answer the
            # caller should see (a 422 validation detail, say).
            try:
                parsed = json.loads(exc.read().decode("utf-8"))
            except Exception:
                parsed = None
            return exc.code, parsed
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise RemoteStateError(
                "shared state backend unreachable: %s" % exc
            ) from exc

    return transport


class InProcessTransport:
    """The state contract served from local stores, without a network.

    Holds one ``RevocationList`` and one ``ReplayStore`` and answers
    transport calls against them, exactly the way the HTTP endpoints
    in ``service/app.py`` answer against the service's stores. Two
    remote stores built on two transports that share one backend
    object therefore agree, which is the property the demo and the
    tests exercise.
    """

    def __init__(self, revocations=None, replay_store=None, *, auth_token=None, auth_clients=None, registry=None, registry_path=None):
        if registry is not None and registry_path is not None:
            raise ValueError("registry and registry_path cannot be combined")
        self.revocations = (
            revocations if revocations is not None else RevocationList()
        )
        self.replay_store = (
            replay_store if replay_store is not None else ReplayStore()
        )
        if registry_path is not None:
            # Imported here, not at module level: kya.shared imports
            # CredentialRegistry from this module, so a top-level
            # import back would be a cycle.
            from .shared import FileCredentialRegistry

            self.registry = FileCredentialRegistry(registry_path)
        else:
            self.registry = (
                registry if registry is not None else CredentialRegistry()
            )
        self._auth_token = _validate_auth_token(auth_token)
        self._auth_clients = _validate_state_clients(auth_clients, argument="auth_clients")
        if self._auth_token is not None and self._auth_clients is not None:
            raise ValueError("auth_token and auth_clients cannot be combined")

    def __call__(self, method, path, payload, headers=None):
        client_id = None
        client_spec = None
        extra_entries = None
        if self._auth_token is not None or self._auth_clients is not None:
            presented = headers.get("Authorization") if isinstance(
                headers, dict
            ) else None
            if self._auth_clients is not None:
                found = _client_spec_for_token(self._auth_clients, presented)
                if found:
                    client_id, client_spec = found
                    extra_entries = self.registry.entries_for(client_id)
            credential_id = _request_credential_id(method, path, payload)
            status, _client = _check_state_auth(
                presented, token=self._auth_token,
                clients=self._auth_clients, method=method, path=path,
                credential_id=(
                    credential_id
                    if credential_id is not None
                    else _CREDENTIAL_UNSPECIFIED
                ),
                extra_entries=extra_entries,
            )
            if status == 401:
                return 401, {"detail": "state backend requires authentication"}
            if status == 403:
                return 403, {"detail": "state client lacks the required scope"}
        payload = payload or {}
        try:
            if method == "GET" and path == "/state/registry":
                return 200, self.registry.to_dict()
            if method == "POST" and path == "/state/registry/prune-expired":
                return 200, {"pruned": self.registry.prune_expired()}
            if method == "POST" and path in (
                "/state/registry",
                "/state/registry/remove",
            ):
                status, result = _administer_registry(
                    self.registry,
                    self._auth_clients,
                    actor_id=client_id,
                    actor_spec=client_spec,
                    actor_extra_entries=extra_entries,
                    action=(
                        "register"
                        if path == "/state/registry"
                        else "remove"
                    ),
                    client=payload.get("client"),
                    credential_id=payload.get("credential_id"),
                    registered_at=payload.get("registered_at"),
                    expires_at=payload.get("expires_at"),
                )
                if status == 403:
                    return 403, {"detail": result}
                return 200, result
            if method == "GET" and path == "/state/revocations":
                return 200, _filter_state_entries(
                    self.revocations.to_dict(), client_spec, extra_entries
                )
            if method == "GET" and path.startswith("/state/revocations/"):
                credential_id = urllib.parse.unquote(
                    path[len("/state/revocations/"):]
                )
                entry = self.revocations.get(credential_id)
                return 200, {"revoked": entry is not None, "entry": entry}
            if method == "POST" and path == "/state/revocations":
                newly = self.revocations.revoke(
                    payload.get("credential_id"),
                    reason=payload.get("reason"),
                    revoked_at=payload.get("revoked_at"),
                )
                return 200, {
                    "revoked": newly,
                    "entry": self.revocations.get(payload.get("credential_id")),
                }
            if method == "GET" and path == "/state/replay":
                return 200, _filter_state_entries(
                    self.replay_store.to_dict(), client_spec, extra_entries
                )
            if method == "POST" and path == "/state/replay/check-and-record":
                is_new = self.replay_store.check_and_record(
                    payload.get("credential_id"),
                    payload.get("presentation_id"),
                    seen_at=payload.get("seen_at"),
                )
                return 200, {"is_new": is_new}
            if method == "POST" and path == "/state/replay/lookup":
                seen = self.replay_store.is_seen(
                    payload.get("credential_id"),
                    payload.get("presentation_id"),
                )
                return 200, {"seen": seen}
            if method == "POST" and path == "/state/replay/prune":
                pruned = _prune_replay_store(
                    self.replay_store,
                    client_spec,
                    payload.get("seen_before"),
                    extra_entries,
                )
                return 200, {"pruned": pruned}
        except ValueError as exc:
            return 422, {"detail": str(exc)}
        return 404, {"detail": "unknown state path: %s" % path}


def _resolve_transport(base_url, transport, timeout, auth_token=None):
    if transport is not None and base_url is not None:
        raise ValueError("pass either base_url or transport, not both")
    if transport is not None:
        if not callable(transport):
            raise ValueError("transport must be callable")
        return transport
    if not isinstance(base_url, str) or not base_url:
        raise ValueError("a non-empty base_url or a transport is required")
    return _urllib_transport(base_url, timeout, auth_token)


class _RemoteBase:
    def _request(self, method, path, payload=None):
        headers = _auth_headers(getattr(self, "_auth_token", None))
        try:
            if headers is None:
                status, parsed = self._transport(method, path, payload)
            elif _transport_accepts_headers(self._transport):
                status, parsed = self._transport(
                    method, path, payload, headers
                )
            else:
                raise RemoteStateError(
                    "transport cannot carry authentication headers; "
                    "refusing to call the shared state backend "
                    "unauthenticated"
                )
        except RemoteStateError:
            raise
        except Exception as exc:
            raise RemoteStateError(
                "shared state backend call failed: %s" % exc
            ) from exc
        if status == 401:
            raise RemoteStateError(
                "shared state backend rejected authentication "
                "(status %r) for %s %s" % (status, method, path)
            )
        if status == 403:
            raise RemoteStateError(
                "shared state backend accepted the token but the "
                "client lacks the scope for this call "
                "(status %r) for %s %s" % (status, method, path)
            )
        if status == 422:
            detail = parsed.get("detail") if isinstance(parsed, dict) else None
            raise ValueError(detail or "shared state backend rejected the request")
        if status != 200:
            raise RemoteStateError(
                "shared state backend answered status %r for %s %s"
                % (status, method, path)
            )
        if not isinstance(parsed, dict):
            raise RemoteStateError(
                "shared state backend answered a non-object payload for %s %s"
                % (method, path)
            )
        return parsed


class RemoteRevocationList(_RemoteBase, RevocationList):
    """A ``RevocationList`` whose state lives on a shared backend.

    Every method asks the backend; nothing is cached between calls,
    so a revocation made on another machine is visible on the very
    next check here.
    """

    def __init__(
        self, base_url=None, *, transport=None, timeout=5.0, auth_token=None
    ):
        self._auth_token = _validate_auth_token(auth_token)
        self._transport = _resolve_transport(
            base_url, transport, timeout, self._auth_token
        )
        super().__init__()
        # Fail fast at construction when the backend cannot serve
        # the contract, rather than at the first real check.
        self._fetch()

    def _fetch(self):
        data = self._request("GET", "/state/revocations")
        loaded = RevocationList.from_dict(data)
        self._entries = dict(loaded._entries)
        return loaded

    def revoke(self, credential_id, *, reason=None, revoked_at=None):
        _validate_credential_id(credential_id)
        if reason is not None and not isinstance(reason, str):
            raise ValueError("revocation reason must be a string or None")
        normalized_at = None
        if revoked_at is not None:
            # Validate (and normalize) locally, through the in-memory
            # store's own rules, before spending a round trip.
            probe = RevocationList()
            probe.revoke(credential_id, reason=reason, revoked_at=revoked_at)
            normalized_at = probe.get(credential_id)["revoked_at"]
        parsed = self._request(
            "POST",
            "/state/revocations",
            {
                "credential_id": credential_id,
                "reason": reason,
                "revoked_at": normalized_at,
            },
        )
        if not isinstance(parsed.get("revoked"), bool):
            raise RemoteStateError("backend revoke answer carries no boolean")
        entry = parsed.get("entry")
        if entry is not None:
            RevocationList(entries=[entry])
        return parsed["revoked"]

    def revoke_credential(self, credential, *, reason=None, revoked_at=None):
        if not isinstance(credential, dict):
            raise ValueError("credential must be a credential dict")
        payload = credential.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("credential has no payload")
        credential_id = payload.get("credential_id")
        _validate_credential_id(credential_id)
        return self.revoke(credential_id, reason=reason, revoked_at=revoked_at)

    def is_revoked(self, credential_id):
        if not isinstance(credential_id, str):
            return False
        parsed = self._request(
            "GET",
            "/state/revocations/" + urllib.parse.quote(credential_id, safe=""),
        )
        if not isinstance(parsed.get("revoked"), bool):
            raise RemoteStateError("backend lookup answer carries no boolean")
        return parsed["revoked"]

    def __contains__(self, credential_id):
        return self.is_revoked(credential_id)

    def __len__(self):
        return len(self._fetch())

    def revoked_ids(self):
        return self._fetch().revoked_ids()

    def get(self, credential_id):
        if not isinstance(credential_id, str):
            return None
        parsed = self._request(
            "GET",
            "/state/revocations/" + urllib.parse.quote(credential_id, safe=""),
        )
        entry = parsed.get("entry")
        if entry is None:
            return None
        return RevocationList(entries=[entry]).get(credential_id)

    def entries(self):
        return self._fetch().entries()

    def to_dict(self):
        return self._fetch().to_dict()

    def to_json(self):
        return self._fetch().to_json()


class RemoteReplayStore(_RemoteBase, ReplayStore):
    """A ``ReplayStore`` whose state lives on a shared backend.

    ``check_and_record`` is one backend call, so the check and the
    record are atomic where they are performed: on the backend, not
    split across a read here and a write there.
    """

    def __init__(
        self, base_url=None, *, transport=None, timeout=5.0, auth_token=None
    ):
        self._auth_token = _validate_auth_token(auth_token)
        self._transport = _resolve_transport(
            base_url, transport, timeout, self._auth_token
        )
        super().__init__()
        self._fetch()

    def _fetch(self):
        data = self._request("GET", "/state/replay")
        loaded = ReplayStore.from_dict(data)
        with self._lock:
            self._entries = dict(loaded._entries)
        return loaded

    def check_and_record(self, credential_id, presentation_id, *, seen_at=None):
        _validate_id(credential_id, "credential_id")
        _validate_id(presentation_id, "presentation_id")
        normalized_seen = None
        if seen_at is not None:
            probe = ReplayStore()
            probe.check_and_record(credential_id, presentation_id, seen_at=seen_at)
            normalized_seen = probe.entries()[0]["seen_at"]
        parsed = self._request(
            "POST",
            "/state/replay/check-and-record",
            {
                "credential_id": credential_id,
                "presentation_id": presentation_id,
                "seen_at": normalized_seen,
            },
        )
        if not isinstance(parsed.get("is_new"), bool):
            raise RemoteStateError("backend check-and-record answer carries no boolean")
        return parsed["is_new"]

    def is_seen(self, credential_id, presentation_id):
        if not isinstance(credential_id, str) or not isinstance(
            presentation_id, str
        ):
            return False
        parsed = self._request(
            "POST",
            "/state/replay/lookup",
            {"credential_id": credential_id, "presentation_id": presentation_id},
        )
        if not isinstance(parsed.get("seen"), bool):
            raise RemoteStateError("backend lookup answer carries no boolean")
        return parsed["seen"]

    def __len__(self):
        return len(self._fetch())

    def entries(self):
        return self._fetch().entries()

    def prune(self, *, seen_before):
        probe = ReplayStore()
        probe.check_and_record("probe", "probe", seen_at=seen_before)
        normalized = probe.entries()[0]["seen_at"]
        parsed = self._request(
            "POST", "/state/replay/prune", {"seen_before": normalized}
        )
        pruned = parsed.get("pruned")
        if not isinstance(pruned, int) or isinstance(pruned, bool) or pruned < 0:
            raise RemoteStateError("backend prune answer carries no count")
        return pruned

    def to_dict(self):
        return self._fetch().to_dict()

    def to_json(self):
        return self._fetch().to_json()


class RemoteCredentialRegistry(_RemoteBase):
    """A ``CredentialRegistry`` whose registrations live on a backend.

    The client side of the registry contract: ``register`` and
    ``unregister`` administer one named client's credential set on
    the shared backend, and ``entries`` reads the whole registry
    back through the backend's own strict validation. Nothing is
    cached, so a registration made by an administrator on another
    machine is in force on the very next state call here. The
    backend enforces the administration rules (broad scopes only,
    no self-registration, a restricted administrator passes on
    only what it holds); a refusal is a 403 and raises
    ``RemoteStateError``, and a malformed call is a 422 and raises
    ``ValueError``, matching the remote stores.
    """

    def __init__(
        self, base_url=None, *, transport=None, timeout=5.0, auth_token=None
    ):
        self._auth_token = _validate_auth_token(auth_token)
        self._transport = _resolve_transport(
            base_url, transport, timeout, self._auth_token
        )
        # Fail fast at construction when the backend cannot serve
        # the contract, rather than at the first real call.
        self._fetch()

    def _fetch(self):
        data = self._request("GET", "/state/registry")
        return CredentialRegistry.from_dict(data)

    def register(self, client, credential_id, *, registered_at=None, expires_at=None):
        """Register one credential entry for one client.

        Returns True when the registration is new. Arguments are
        validated locally first, through the registry's own rules,
        so a bad client name, entry, or time raises ``ValueError``
        without a round trip. ``expires_at`` is sent in its
        normalized form, like ``registered_at``.
        """
        probe = CredentialRegistry()
        probe.register(
            client, credential_id, registered_at=registered_at,
            expires_at=expires_at,
        )
        probe_entry = probe.entries()[0]
        normalized_at = probe_entry["registered_at"]
        payload = {
            "client": client,
            "credential_id": credential_id,
            "registered_at": normalized_at,
        }
        if probe_entry.get("expires_at") is not None:
            payload["expires_at"] = probe_entry["expires_at"]
        parsed = self._request(
            "POST",
            "/state/registry",
            payload,
        )
        if not isinstance(parsed.get("registered"), bool):
            raise RemoteStateError(
                "backend register answer carries no boolean"
            )
        entry = parsed.get("entry")
        if entry is not None:
            CredentialRegistry(entries=[entry])
        return parsed["registered"]

    def unregister(self, client, credential_id):
        """Remove one registration. Returns True when one was removed."""
        if not isinstance(client, str) or not client:
            raise ValueError("client must be a non-empty string")
        if not _valid_credential_id_entry(credential_id):
            raise ValueError(
                "credential_id must be an exact credential id or a "
                "glob pattern"
            )
        parsed = self._request(
            "POST",
            "/state/registry/remove",
            {"client": client, "credential_id": credential_id},
        )
        if not isinstance(parsed.get("removed"), bool):
            raise RemoteStateError(
                "backend unregister answer carries no boolean"
            )
        return parsed["removed"]

    def prune_expired(self):
        """Drop expired registrations on the backend. Returns the count."""
        parsed = self._request("POST", "/state/registry/prune-expired", {})
        pruned = parsed.get("pruned")
        if not isinstance(pruned, int) or isinstance(pruned, bool):
            raise RemoteStateError(
                "backend prune answer carries no count"
            )
        return pruned

    def entries(self):
        return self._fetch().entries()

    def entries_for(self, client):
        return self._fetch().entries_for(client)

    def __len__(self):
        return len(self._fetch())

    def to_dict(self):
        return self._fetch().to_dict()

    def to_json(self):
        return self._fetch().to_json()
