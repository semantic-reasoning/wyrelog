<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Service-Credential Threat Model (v1)

This document states the security boundaries, the deliberate v1 non-goals, and
the accepted limitations of the service-credential subsystem. It is a companion
to the operator runbook's "Service Credential Handoff" and "Key Rotation"
sections (`docs/operator-runbook.md`) and to the platform evidence matrix
(`docs/service-credential-platform-support.md`). Read those for the operator
procedures and for what kind of proof each platform provides; read this for what
the subsystem intentionally does **not** defend against and why.

The guiding principle is least authority: a service credential is a
data-plane-only principal whose live authorization is decided at `/decide`
against current policy, whose management is reserved to human SYSTEM admins in
`__wr_default`, and whose entire surface is loopback-only and file-mediated.

Owner-issued data credentials (#1341) are a separate credential kind with their
own boundaries. They are described under "Owner-issued data credentials" below.
The non-goals and the custody section below describe service credentials; where
one of them also binds data credentials, or is replaced for them, the data
credential section says so. The KeyProvider trust anchor and the
in-process-memory caveat apply to both kinds.

## V1 non-goals

These are out of scope for v1 by design, not defects. Each is a bounded,
documented limitation.

- **No workload refresh token.** A service token has a fixed, short server-side
  TTL and no refresh path. A workload re-exchanges its credential to obtain a
  new token. There is intentionally nothing that can silently extend or renew a
  live token's lifetime.
- **No secret recovery, redisplay, or replay.** The 32-byte credential secret is
  returned exactly once, out-of-band, into the owner-only escrow document. It is
  never re-derivable, re-displayable, or replayable from the authoritative
  store, which persists only a versioned salted verifier and lifecycle metadata.
  A lost secret is rotated, not recovered. A data credential's secret is never
  redisplayed or recovered either, but it is delivered differently; see
  "Secret delivery" under "Owner-issued data credentials".
- **No tenant-local management.** Principal and credential management is a human
  SYSTEM capability bound to the management resolver tenant `__wr_default`. There
  is no tenant-local management authority; a tenant cannot self-administer its
  own service principals. This non-goal does not cover data credentials. A
  tenant owner issues, lists, rotates and revokes those for their own tenant, so
  that a program can use the tenant's data without an administrator creating a
  principal for it. Service principals and service credentials stay
  SYSTEM-managed.
- **No remote / proxy / TLS / mTLS / Unix-socket transport.** The management
  routes and service-principal `/auth/service-token` exchange are loopback-only.
  Peer and listener addresses are validated against a canonical literal loopback address,
  and `Forwarded` / `X-Forwarded-*` are never trusted. There is no supported
  network, reverse-proxy, TLS/mTLS, or Unix-domain-socket transport for
  service credentials in v1.
- **No automated rotation.** Credential and KeyProvider-root rotation are
  operator-initiated. Nothing rotates on a schedule or on its own.
- **No multi-root auto-recovery at normal store open.** A normal single-root
  store open never auto-recovers an interrupted key rotation. Recovery is
  explicit (`wyctl key recover` / `resume`) and requires both provider roots;
  see the corrected disclosure below.
- **No cryptographic wipe of SQLite internal page memory.** The wyrelog-owned
  decrypted image buffer is zeroed on close, but the subsystem does not and
  cannot scrub SQLite's own internal page cache or other process-memory copies
  the library may retain. This is the accepted in-process-memory caveat below.

## Custody and transport boundaries

The subsystem's confidentiality rests on local file custody and loopback
confinement, not on a network security layer:

- **Escrow documents (`0600`).** The one-time secret is delivered only to the
  owner-only escrow document under `--credential-publication-root`. Anyone who
  can read that file before the workload consumes it holds the credential secret;
  protect it like the KeyProvider key file. It is never written to stdout, argv,
  or a query parameter. This applies to service credentials. A data
  credential's secret has no escrow document.
- **Owner-only roots (`0700`).** `--credential-publication-root`,
  `--operation-root`, and the fact root are each `0700` and must be mutually
  disjoint and disjoint from the policy/audit/event-spool paths; overlap fails
  startup closed. This keeps a delivered secret or a durable operation journal
  from sharing a directory with another store.
- **Loopback confinement.** Management and exchange trust only a real loopback
  transport. An attacker without local host access and without the ability to
  reach the loopback listener cannot present, mint, or manage credentials. The
  threat model assumes the host and its filesystem permissions are the trust
  boundary.
- **KeyProvider trust anchor.** The encrypted policy store, sealed under the
  KeyProvider, is the authority for verifier and CVK material. Whoever controls
  the KeyProvider key and the store path controls credential verification.

## Owner-issued data credentials (#1341)

**Status: implemented.** This section records the boundary that #1473
(storage), #1474 (management routes), #1475 (exchange and per-use checks),
#1476 (lifecycle revocation) and #1477 (`wyctl` and runbook) built. A tenant
owner issues, lists, rotates and revokes data credentials with
`wyctl tenant data-credential`, a program exchanges one at
`/auth/service-token` and uses its bearer on the data routes, and the lifecycle
events below revoke them. A credential's last-used time is the time of its
last exchange, or its creation if that is later. An exchange of an unknown
credential id is refused sooner than one with a wrong secret, so its timing can
tell whether an id exists; ids are not secrets, and the exchange limiter
applies. The operator runbook ("Data credentials") describes the commands and
their exit statuses.

### Why the boundary moves

Today a program cannot read or write a tenant's facts:

- A human bearer can, but obtaining one needs `/auth/login` and interactive
  TOTP MFA.
- A service credential cannot. A `svc:` principal's authority is confined to the
  data-plane allowlist in `templates/access/bootstrap.dl`
  (`approved_data_plane_permission`: `wr.stream.read`, `wr.stream.list`,
  `wr.svc.read_decision`). Every fact and datalog permission is control-plane,
  so a service bearer is denied them even when a role grants them, as
  `wr.svc_agent` does for the fact mutation permissions.

A data credential lets the tenant's owner give a program a fixed, narrow set of
data operations. It is a new credential kind, not a new use of service
principals.

### Credential kind

- **Bound at issuance** to `(tenant, issuer, operations, graphs, expiry)`. The
  tenant is the tenant that issued it. The issuer is the owner who issued it.
  The graph scope is either 1 to 64 named graphs or, chosen explicitly, every
  graph in the tenant (`"*"` on the route, `--all-graphs` in `wyctl`). An
  empty scope is refused, so a tenant-wide credential is never an accident. A
  named graph is bound by its graph id, and a scope is never emptied into
  "every graph". Graphs leave a tenant today only when the tenant is deleted,
  which revokes every credential in it. Any future operation that removes a
  single graph must revoke, in the same transaction, every credential whose
  scope names that graph, so that a later graph with the same id is never
  covered.
- **Not a principal.** It has no `svc:` subject, is never granted a role, and is
  never named in `approved_data_plane_permission`. The data-plane allowlist for
  ordinary service principals does not change.
- **Its own identity.** A bearer obtained from a data credential authenticates
  as that credential, under an identity distinct from every human and `svc:`
  subject. It never authenticates as its issuer. The issuer's subject id is
  consulted only for the issuer check at use (check 5 below). So a route that
  derives authority from the actor, such as ownership comparison against
  `tenants.owner_subject_id` or a `/decide` call on the actor, never sees the
  issuer through a data credential.
- **Immutable scope.** Nothing widens a credential after issuance. Changing the
  operations or graphs means issuing a new credential. Rotation issues a
  successor with the same scope and the original expiry, under a new credential
  id and the next generation, and revokes the old credential, so rotating never
  extends a credential's life. A program switches to the successor's id as
  well as its secret. Rotation is owner-initiated; nothing rotates a data
  credential automatically.
- **Stored as a verifier.** The store keeps a versioned salted verifier and
  lifecycle metadata, as for service credentials, and never the secret.

### Operations

The owner chooses any combination of five operations. Each one is exactly the
permission the existing route already checks:

| Operation | Permission | Routes |
|---|---|---|
| `query` | `wr.datalog.query`, `wr.fact.read` | `POST /datalog/...`; `GET /facts/verify` |
| `infer` | `wr.datalog.infer` | Inference-enabled Datalog queries on graphs with a published rule pack, including base relations. Also requires `query`. |
| `insert` | `wr.fact.append` | the facts `:append` route |
| `delete` | `wr.fact.retract` | the facts `:retract` route |
| `update` | `wr.fact.update` | the facts `:update` routes |

With `"infer":false`, a Datalog query uses the `query` operation and reads
stored rows without evaluating rules. Tenant, graph, guard and visibility
checks apply in both modes.

The check is per operation. An `insert`-only credential is refused on retract
and update, although all three are fact mutations.

### Never reachable

A data credential never authorizes any action outside the table above,
whatever its operations. In particular:

- `wr.fact.forget` (irreversible erasure) and `wr.fact.repair`;
- schema and rule-pack registration (`wr.schema.manage`), graph management
  (`wr.graph.manage`) and quota configuration;
- policy, audit, key and tenant actions;
- every service-principal, service-credential and data-credential management
  action, so a data credential can never issue, rotate or revoke a credential;
- the service data-plane permissions (`wr.stream.read`, `wr.stream.list`,
  `wr.svc.read_decision`);
- every other permission.

### Who manages them

- **Issue and rotate:** only the tenant's current owner
  (`tenants.owner_subject_id`, #1338). The owner needs a live, MFA-assured
  human session with the usual guard context. The authority comes from
  ownership. Neither a SYSTEM admin nor a holder of tenant-scoped
  `wr.system_admin` can issue on the owner's behalf. An owner who also holds
  SYSTEM authority issues as the owner. A SYSTEM admin can still become the
  owner through `/tenants/transfer-owner` and then issue; that transfer is
  audited and revokes the previous owner's credentials. Rotation re-checks the
  issuer requirements of issuance (see below), and only an active credential
  can be rotated, so a revoked one stays revoked. A sealed tenant refuses issue
  and rotate. The owner check and the credential insert run inside the same
  policy write, so an issue racing an ownership transfer either completes
  before the transfer, and is revoked by it, or is refused.
- **List and revoke:** the owner, and a SYSTEM admin for incident response. Here
  SYSTEM admin means a principal allowed `wr.tenant.manage` on `__wr_default`,
  the capacity the existing tenant routes already recognize. Both stay
  available while the tenant is sealed. A listing shows id, operations, graphs,
  issuer, generation, state, the created, expires and last-used times, the
  revocation time, actor and reason, and the predecessor of a rotated
  credential. It never shows the secret, salt or verifier.
- **Never a credential's bearer:** a `svc:` bearer and a data-credential bearer
  are refused on every management route.

### Never more than its issuer

- **At issuance,** the owner must currently hold, in the tenant, every
  permission mapped to each requested operation (both of them for `query`), and
  each named graph must exist in the tenant.
- **At every use,** the request is refused unless all of these hold:
  1. the credential is active and unexpired;
  2. the request's tenant is the credential's tenant;
  3. a graph-addressed request names a graph in the credential's scope, when
     the scope names graphs;
  4. the route's operation is in the credential's operations;
  5. the issuer is still the tenant's owner, is an active user whose principal
     is neither locked nor revoked, and currently holds, in the tenant, the
     permission the route checks;
  6. the tenant is not sealed.

  Revoking an owner's own permission therefore narrows their credentials on the
  next request. A sealed tenant refuses every operation, and unsealing restores
  the credentials that have not expired or been revoked meanwhile.
- **Lifecycle events revoke durably.** Ownership transfer revokes the previous
  owner's credentials in the tenant. Disabling or deleting a user revokes every
  credential that user issued. Deleting a tenant revokes every credential in
  it. Each revocation commits in the same transaction as the event, and the
  event fails if the revocation fails. A replay of an event that already
  committed revokes nothing, so a former owner replaying an old transfer
  cannot end credentials issued since. A revoked credential's bearer is
  refused at its next request, because every request looks the credential up.
  Credentials that have expired but are still active are revoked too, so the
  list shows why they ended. The per-use owner check stays as defence in depth
  against any owner change that does not go through a transfer.

### Use

A program exchanges the credential for a short-TTL bearer bound to the
credential id, by posting
`{"credential_id":"wdc_...","credential_secret":"..."}` to
`/auth/service-token`. The bearer lives at most 300 seconds and never past the
credential's expiry. As with service tokens, there is no refresh token: the
program exchanges again. A well-formed exchange that is refused answers
`401 service_token_auth_required` whatever the reason, and too many exchanges
answer `429 service_token_rate_limited`.

- The program presents the secret only in the body of the exchange request,
  never in a URL, a query parameter, a header, or argv. The daemon never logs
  it from the request.
- The existing service-token exchange rate limiter applies to data-credential
  exchange.
- There is no rate limit on the query routes today, for any caller. The rate
  of fact writes is limited only by the tenant's `write_rate` fact quota, which
  is off until an operator sets it (operator runbook, "Tenant Resource
  Quotas"). Their volume is limited separately by the `logical_bytes` and
  `physical_bytes` quotas, which are likewise unlimited until an operator sets
  them. A data-credential bearer is limited exactly as a human bearer is.
  This is accepted for this kind.
- Writes count against the tenant's fact quotas, including `write_rate`,
  exactly as human writes do. Those quotas are shared with the tenant's human
  writers.

### Secret delivery

The secret is returned exactly once, in the body of the authenticated issue or
rotate response, over the loopback listener.
There is no escrow document, because a tenant owner need not have shell access
to the daemon host.

- The daemon zeroizes every copy it owns once the response is sent: the
  generated secret, its encoded form and the response body. Copies held in the
  HTTP library's transport buffers fall under the in-process-memory caveat
  below. The daemon never writes the secret to a log line, an audit row, a
  header, or a later response.
- Every issue and rotate carries a request id. A request that repeats a
  committed id with the same parameters is a replay: it never returns the
  secret again and reports only the credential id and state. The same id with
  other parameters is refused, normally with
  `409 data_credential_request_conflict`.
- If the issue response is lost, the credential still exists and counts
  against the caps. The daemon can also fail after the commit and still answer
  with an error status. `wyctl` therefore prints the request id with every
  failure that could follow a commit, and tells the owner to re-run with the
  same `--request-id`: a committed credential then comes back as a replay,
  which names it, and the owner revokes it; an uncommitted request is decided
  again. `wyctl` leaves the hint out only for answers the daemon gives before
  it can commit, and only for an id it minted itself. The set of such answers,
  listed in the operator runbook, follows the order of the checks in the
  daemon's data-credential mutation handler, so a change to that order must
  revisit it. A listing does not show request ids; the audit row of the
  original issue or rotate carries one.
- `wyctl` writes the secret to the file named by `--output`, created
  exclusively with mode `0600` and without following a symlink, and refuses to
  overwrite an existing file. The file holds exactly the exchange body, so a
  program posts it unchanged. `wyctl` assembles the file in one fixed buffer
  and zeroizes it after writing, never prints the secret to stdout or stderr,
  never takes it in argv, and writes no file for a replay or an unknown
  outcome. Copies inside the HTTP library's buffers in the `wyctl` process fall
  under the in-process-memory caveat below, and `wyctl` does not disable core
  dumps, as no `wyctl` command does today.
- A lost secret is rotated, never redisplayed.

The response travels over loopback inside the host trust boundary described
above, so a process that can read the loopback traffic, or the memory of the
daemon or of the `wyctl` process that received it, is outside this boundary,
as it is for every other secret here. Once written, the secret is protected
on disk only by the `--output` file's `0600` mode.

### Blast radius and limits

Before this kind existed, no program identity could write a fact. A leaked
data credential therefore widens what a leak can do: until it expires or is
revoked, whoever holds it may perform its operations on its graphs, from any
process that can reach the loopback listener. It cannot erase, repair, change
schema, manage graphs or reach any control-plane action. Because the tenant's
fact quotas are shared, a leaked write-capable credential can also exhaust them
and so block the owner's own writes. Revoking it stops further consumption.
`write_rate` recovers as its bucket refills, but rows and bytes committed under
`logical_bytes` stay charged: nothing releases committed logical usage today,
not even `forget`, so the owner's writes stay blocked until an operator raises
that limit. Every operation it performs is audited with the credential id and
its issuer, so the owner or a SYSTEM admin can find and revoke it.

The limits bound that exposure:

- **Mandatory expiry.** Every data credential has an expiry, capped by a
  deployment-wide maximum. The default maximum is 90 days.
- **Per-tenant caps.** At most 32 live data credentials per tenant by default,
  of which at most 8 may be write-capable (holding `insert`, `delete` or
  `update`). Revoked and expired credentials do not count.
- **Fact quotas.** The tenant's existing fact quotas apply to writes made
  through a credential. A deployment that allows write-capable credentials
  should set `write_rate` to bound how fast a leaked one can write.

The store reads the expiry maximum and the caps from deployment settings, but
no route or command writes those settings yet, so every deployment runs on the
defaults above. The store enforces whatever values are configured, with two
exceptions, both from rotation, which matter once the settings can be changed:

- Rotation ignores caps lowered since issue. The old credential is revoked
  before its successor is inserted, so rotating never needs room under a cap.
- Rotation keeps the original absolute expiry, even when the maximum has been
  lowered since issue.

The fact quotas stay per tenant, configured as they are today.

### Audit

Issue, rotate and revoke are audited with the actor, issuer, tenant,
operations, graphs and credential id. A lifecycle revocation writes one audit
row per credential, with action `data_credential_lifecycle_revoke`: the event's
actor as subject, the credential's tenant as resource, the credential id as
origin and the event's request id. Its summary carries the credential's scope
as the route audits render it, then the acting capacity, the reason
(`ownership_transfer`, `issuer_disabled`, `issuer_deleted` or
`tenant_deleted`), the event's action and the event's audit id. A user delete
revokes the user's credentials under its own request first; each tenant it
deletes then revokes whatever else is still active there under that tenant
delete's request. A tenant delete revokes before it purges, so these audit rows
are the record of credentials the purge removed. A revocation, by a lifecycle
event, through the revoke route or of a rotated credential, is recorded at the
event's time, or at the credential's creation if that is later, so a clock that
stepped back can make neither the event, the revoke nor the rotation fail. Such
a revocation shows a time later than its audit row and than the clock that made
it. An exchange whose clock is behind the credential's creation records its last
use at the creation in the same way, so a credential created by a clock that ran
ahead can be exchanged at once, and its last use can then show a time later than
the exchange's audit row (#1497). A rotation's successor is created at the
rotation's time and keeps its predecessor's absolute expiry, not its creation
plus its lifetime, so after such a step it can show a creation earlier than its
predecessor's and a span to its expiry longer than the lifetime; its generation
and predecessor id, not its times, order the lineage. Every data operation made
through a credential is attributed to the credential id and its issuer.

### Interaction with tenant deletion

A data credential is not "another subject's permission" under the tenant-delete
refusal rule (#1340). It never blocks a tenant delete, and it is revoked with
the tenant, as the owner's own permissions are.

### Transport

Operators may opt in to a dedicated remote listener for data credential
exchange and Datalog queries. The listener uses the configured TLS or trusted
TLS-terminating proxy transport. The bound endpoint selects the policy.
The exchange rejects service credentials and the fact routes accept only
verified data-credential bearers. Existing per-use tenant, graph, issuer,
credential generation, expiry, operation and seal checks apply.
Human authentication and administration use their existing listeners.
An additional opt-in on the data listener permits append, retract and
relation or graph update, each subject to the credential's corresponding
operation and graph scope. Irreversible forget, repair and restore remain
on the existing operator paths. The remote exchange has a separate limiter
budget from loopback. Exchanges and data operations have bounded source
and credential budgets. The explicit trusted TCP proxy list controls whether
a single forwarded client address can replace the connected peer as the
source. The audit summary records both. See the [remote data runbook](operator-runbook.md#remote-data-access-from-an-application-backend).

Direct mTLS additionally validates the client's certificate against a
configured client CA before dispatch. The certificate identifies an
authorized TLS peer. The data credential independently supplies tenant,
graph and operation authority. Unix TLS data listeners load the certificate
and private key from checked regular files and refuse unsafe key permissions.


If the operator explicitly disables TLS for the data listener, the proxy-to-daemon
TCP hop is plaintext. The network must restrict access to that listener and
protect the hop. Forwarded HTTPS headers do not authenticate a caller on the
plaintext path. The data-only route and bearer restrictions still apply.

Clients verify HTTPS certificates and server names by default. A private trust
anchor preserves peer authentication. The explicit client HTTP and
verification-off options remove different protections. An HTTP connection
exposes credentials and tokens to the network, and unverified HTTPS exposes
them to an active impersonator. Data client instances scope these exceptions
to their configured origin and data operations, and refuse redirects. Callers
must supply data bearers to these operations. The data listener validates
the bearer type after the request reaches it.

## Accepted disclosures

### Encrypted stores operate in memory; no plaintext on disk (#363)

Encrypted policy stores operate on an in-memory SQLite connection: the
AEAD-authenticated canonical file is read through the retained parent directory
descriptor, deserialized into a `:memory:` connection, and re-serialized and
re-encrypted on persist. No plaintext database, journal, WAL/SHM, or temporary
artifact is ever created on disk
(`wyrelog/policy/store.c`: `:memory:` open at store.c:7205 / store.c:8599,
deserialize of the decrypted buffer at store.c:7214, canonical read through the
retained parent directory descriptor at store.c:8534-8538, serialize-and-encrypt
on persist at store.c:7487-7548). A legacy `.wyrelog-clear` file is swept if
present but is never created (best-effort `unlinkat` at store.c:8509 and on close
at store.c:8708; the plaintext work-file writers are defined but never called).
The wyrelog-owned decrypted image buffer is zeroed on close (`sodium_memzero`
at store.c:8698-8704). Provider-backed **plaintext** file stores are
unsupported and fail closed with a policy error *before* any SQLite open
(store.c:8584, backed by an always-false pinned-backend probe).

The accepted limitation: this zeroes only the application-owned decrypted image
buffer. It is **not** a claim that the decrypted data is wiped or scrubbed from
all process memory, and it provides **no** cryptographic erasure of SQLite's
internal page cache. An attacker who can read the daemon's live process memory
is outside this boundary. (Line numbers reflect the merged tree in this
worktree; the behavior, not any single line, is the contract.)

### Key rotation recovery is explicit and fails closed (#364)

Interrupted KeyProvider-root rotation is crash-recoverable, but recovery is
**explicit, not automatic**. A normal single-root store open does **not**
auto-recover an interrupted rotation. An operator must run `wyctl key recover`
(or its alias `wyctl key resume`) with both provider roots available, after
classifying the state with `wyctl key status --store …`. Recovery either
resumes an OLD-root store forward to the intended NEW generation or recognizes
an already-committed NEW result and completes only durable cleanup. When the
state is **AMBIGUOUS** — neither or both roots authenticate — recovery
deliberately **fails closed** without changing any canonical byte and **retains
both roots**. The canonical rename is the linearization point: there is no
rollback after it. These classifier and recovery paths are unit/library-proven
(`tests/test-policy-store-service-cvk.c`), not driven by a packaged e2e; the
packaged rotation e2e drives only `wyctl key rotate`.

## In-process-memory caveat

The subsystem protects secrets at rest (encrypted store, `0600`/`0700` custody)
and in transit (loopback confinement, secret never on argv/stdout/query). It
does **not** defend against an adversary who already reads the daemon's live
process memory. While secrets are held in locked, zeroized daemon memory where
the implementation controls the buffer, copies that libraries such as SQLite
keep in their own internal caches are outside the subsystem's control (see #363
above). The same holds for `wyctl`: it zeroizes the buffers it owns that hold
a data-credential secret, but not the HTTP library's copies in its process,
and it does not disable core dumps. Live-process-memory disclosure, of the
daemon or of a `wyctl` process, is an accepted out-of-scope threat for v1.

## Cross-references

- Operator procedures: `docs/operator-runbook.md` — "Service Credential
  Handoff" and "Key Rotation" (including "Interrupted rotation recovery").
- Evidence by platform and proof kind:
  `docs/service-credential-platform-support.md`.
- Criterion-to-evidence map: `docs/service-credential-traceability.md`.

> Documentation follow-up (flag only): `docs/developer-lifecycle.md:81-90`
> carries older prose that predates the in-memory encrypted-store behavior
> described under #363 above and should be reconciled in a separate change. This
> threat model describes the implemented in-memory behavior, which is
> authoritative.


Physical quota recompute requires guarded `wr.sys.admin` authority in the
effective tenant. The graph identity and materialization are revalidated in
the accounting transaction. Caller byte counts or historical inventory
evidence cannot lower a charge: the operation captures fresh evidence under
the exact exclusive namespace lease, refuses unresolved reservations, and
atomically persists its scoped old/new audit event with the ledger update.
