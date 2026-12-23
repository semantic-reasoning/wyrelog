# Offline restore operator runbook

This guide covers daemon-managed, staged restore of a tenant's selected graph set or one graph. It uses the shipped `wyctl fact restore` routes. The file-level disaster-recovery procedure in [Operator runbook](operator-runbook.md#backup-and-restore) replaces profile files while the daemon is stopped; it is a separate workflow and must not be mixed with this journaled restore.

## Before starting

A tenant or graph restore runs the whole lifecycle, `commit` and `resume` included, on Linux and on macOS (#1303 U6). Windows refuses `commit` (#1304). Once commit has been decided, on any platform, `abort` is refused and `resume` is the only forward action. Some requests run long on macOS, and the daemon answers nothing else meanwhile: a fresh graph `resume` hashes the restored main file several times, about 22 seconds per GiB; a tenant `commit` hashes every graph's stage once for each graph and once more, then replays each graph; and the tenant `resume` that promotes the restore compares every graph's main file, about 22 seconds per GiB of all of them together. For a large restore raise wyctl's 2000 ms default with the global option before `fact`, as in `wyctl --timeout-ms 600000 --daemon-url "$DAEMON_URL" fact restore resume ...`. A client timeout is a lost response, not a failure: read `status` with the same raised timeout, because the daemon answers it only after the request finishes (ADR 0006, #1571), and follow [macOS tenant restores after COMMIT](#macos-tenant-restores-after-commit). See [the daemon API](offline-restore-daemon-api.md). A successful `dry-run` does not mean `commit` or `resume` is supported on that platform.

Obtain the bundle manifest SHA-256 through a separately trusted channel, such as a signed backup receipt. Do not trust a digest copied from the bundle or restore journal. Put the bundle in the daemon-readable owner-only bundle directory, and use the exact same bundle and digest throughout this operation. Register every schema definition selected by the backup on the destination before sealing it; the backup manifest carries selected versions, not schema definitions. See [schema transition limits](fact-offline-restore-schema-transition.md).

Prepare the destination while it is sealed for maintenance. Ensure the caller has the control-plane `wr.tenant.manage` permission in `__wr_default` for a tenant restore, or `wr.graph.manage` there for a graph restore. The session and guard query must also use `__wr_default`; a grant scoped only to the sealed destination cannot authorize this operation. Use unique operation UUIDs, and record each UUID with the incident or change record.

Set the common shell values below before running either example. The guard values must satisfy the deployment's configured policy.

```sh
export DAEMON_URL='http://127.0.0.1:8080'
export TOKEN_FILE='/run/wyrelog/operator-access-token'
export GUARD_TIMESTAMP_US='1760000000000000'
export GUARD_LOC_CLASS='trusted'
export GUARD_RISK='0'
export TENANT='tenant-a'
export BUNDLE='/var/lib/wyrelog/restore/bundle'
export TRUSTED_SHA256='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
```

Use a fresh guard timestamp and values accepted by your policy at each invocation. The timestamp above is an example placeholder, not a reusable credential.

## Tenant restore

Tenant scope restores the selected graph set contained in the bundle. First check eligibility. This does not create a claim or alter the destination.

```sh
wyctl --daemon-url "$DAEMON_URL" fact restore dry-run \
  --scope tenant --tenant "$TENANT" --bundle "$BUNDLE" \
  --trusted-sha256 "$TRUSTED_SHA256" --format json \
  --access-token-file "$TOKEN_FILE" --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

Review the destination, schema transition, graph count, eligibility and any failure code. If eligible, record a new UUID and create the durable claim:

```sh
export OPERATION_UUID='11111111-2222-4333-8444-555555555555'
wyctl --daemon-url "$DAEMON_URL" fact restore begin \
  --scope tenant --tenant "$TENANT" --uuid "$OPERATION_UUID" \
  --bundle "$BUNDLE" --trusted-sha256 "$TRUSTED_SHA256" --confirm \
  --format json --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

Read status and pass its current `revision` to `prepare`:

```sh
wyctl --daemon-url "$DAEMON_URL" fact restore status \
  --scope tenant --tenant "$TENANT" --uuid "$OPERATION_UUID" \
  --format json --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"

export RESTORE_REVISION='1'
wyctl --daemon-url "$DAEMON_URL" fact restore prepare \
  --scope tenant --tenant "$TENANT" --uuid "$OPERATION_UUID" \
  --revision "$RESTORE_REVISION" --bundle "$BUNDLE" \
  --trusted-sha256 "$TRUSTED_SHA256" --format json \
  --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

After preflight succeeds, inspect status and review the prepared graph set. `PREPARED` is an operator decision point. Commit only after that review, using the latest returned revision:

```sh
export RESTORE_REVISION='2'
wyctl --daemon-url "$DAEMON_URL" fact restore commit \
  --scope tenant --tenant "$TENANT" --uuid "$OPERATION_UUID" \
  --revision "$RESTORE_REVISION" --bundle "$BUNDLE" \
  --trusted-sha256 "$TRUSTED_SHA256" --confirm --format json \
  --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

The revision values above illustrate the sequence. Always use the revision returned by the preceding command. A successful commit publishes the selected restore and automatically completes the normal lifecycle handoff, including unseal and replay. Do not manually unseal a successfully committed restore. A graph you seal after commit and before `resume` has finished is left sealed: the restore keeps your seal, terminalizes over it and records the graph as `sealed` in its terminal history (#1569). A graph seal is permanent; no daemon request or `wyctl` command unseals a graph.

## Graph restore

Graph scope follows the same sequence but includes `--graph` on every command and affects only that destination graph. For example, eligibility and begin are:

```sh
export GRAPH='orders'
wyctl --daemon-url "$DAEMON_URL" fact restore dry-run \
  --scope graph --tenant "$TENANT" --graph "$GRAPH" \
  --bundle "$BUNDLE" --trusted-sha256 "$TRUSTED_SHA256" --format json \
  --access-token-file "$TOKEN_FILE" --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"

export GRAPH_OPERATION_UUID='66666666-7777-4888-8999-aaaaaaaaaaaa'
wyctl --daemon-url "$DAEMON_URL" fact restore begin \
  --scope graph --tenant "$TENANT" --graph "$GRAPH" \
  --uuid "$GRAPH_OPERATION_UUID" --bundle "$BUNDLE" \
  --trusted-sha256 "$TRUSTED_SHA256" --confirm --format json \
  --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

Read status and prepare the graph using its current revision:

```sh
wyctl --daemon-url "$DAEMON_URL" fact restore status \
  --scope graph --tenant "$TENANT" --graph "$GRAPH" \
  --uuid "$GRAPH_OPERATION_UUID" --format json \
  --access-token-file "$TOKEN_FILE" --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"

export GRAPH_RESTORE_REVISION='1'
wyctl --daemon-url "$DAEMON_URL" fact restore prepare \
  --scope graph --tenant "$TENANT" --graph "$GRAPH" \
  --uuid "$GRAPH_OPERATION_UUID" --revision "$GRAPH_RESTORE_REVISION" \
  --bundle "$BUNDLE" --trusted-sha256 "$TRUSTED_SHA256" --format json \
  --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

After reviewing `PREPARED` from status, commit with the latest status revision:

```sh
export GRAPH_RESTORE_REVISION='2'
wyctl --daemon-url "$DAEMON_URL" fact restore commit \
  --scope graph --tenant "$TENANT" --graph "$GRAPH" \
  --uuid "$GRAPH_OPERATION_UUID" --revision "$GRAPH_RESTORE_REVISION" \
  --bundle "$BUNDLE" --trusted-sha256 "$TRUSTED_SHA256" --confirm \
  --format json --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

The revision values above illustrate the sequence; use the revision actually
returned by each preceding command. Successful commit performs the lifecycle
handoff for this graph.

## Restart and response-loss recovery

The durable journal records the operation tuple, revision, per-graph progress, selected schema, and decision. States exposed by status include `PREPARING`, `PREPARED`, `COMMITTING`, `ACTIVE`, `ABORTING`, `ABORTED`, `COMMITTED`, `COMMITTED_FORCED`, and `UNKNOWN`. `COMMITTED_FORCED` is a tenant restore finished by a [forced clear](#forced-clear); the daemon's own JSON says `committed` and adds the header `X-Wyrelog-Restore-Terminal-Proof: forced`. `PREPARING` means BEGIN was durably recorded and preparation can continue. `PREPARED` has no commit decision yet and can be aborted, including a tenant journal already bound to its old provisioning operations whose commit admission was refused. Once COMMIT is durable, `COMMITTING` must be resumed; it cannot be aborted. A terminal receipt remains after the live journal and claim are removed, so status can still confirm a completed operation by UUID.

### Restart immediately before COMMIT

If the process stops after preflight and before the COMMIT decision is
recorded, inspect status after restart. A `PREPARED` result means publication
has not been committed. Review the prepared graph set again, then either run
`commit` with the returned revision or abort with that same revision. The
abort command is only for an operation before COMMIT; use the same UUID and
explicit confirmation.

A failed graph commit request can leave a reservation before COMMIT is
decided. Status then reports `PREPARED_RESERVED`. Use the reported revision
to retry commit or abort. A successful abort releases the reservation and
records an aborted receipt. If the destination was remounted or its files
changed, recovery still requires the recorded identity of the active graph
and stage to match. On macOS a new device number alone does not break that
match; see [macOS after a remount or reboot](#macos-after-a-remount-or-reboot).
Investigate any evidence refusal before attempting further file changes.

```sh
wyctl --daemon-url "$DAEMON_URL" fact restore abort \
  --scope tenant --tenant "$TENANT" --uuid "$OPERATION_UUID" \
  --revision "$RESTORE_REVISION" --confirm --format json \
  --access-token-file "$TOKEN_FILE" --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

### Restart immediately after COMMIT

If the process stops after COMMIT was durably decided but before the response
or lifecycle handoff completes, status reports `COMMITTING`. Continue that
decision with `resume` and the latest revision. Never issue `abort` after
COMMIT. The daemon completes publication, unseal/replay and receipt recording.

```sh
wyctl --daemon-url "$DAEMON_URL" fact restore resume \
  --scope tenant --tenant "$TENANT" --uuid "$OPERATION_UUID" \
  --revision "$RESTORE_REVISION" --format json \
  --access-token-file "$TOKEN_FILE" --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

While a tenant restore is `COMMITTING`, `POST /graphs/create` for that
tenant is refused. Until promotion the tenant is still sealed, and the
route answers HTTP `409` (`graph_exists`), as for any sealed tenant. From
promotion until the terminal receipt it answers HTTP `503` with
`graph_mutation_unavailable`: the restore's publication proof counts the
tenant's graphs against its journal, so a graph created then would leave
the restore unable to finish. Run `resume` to completion, then create the
graph. A tenant seal is refused as busy for the same window, until
`resume` completes.

A graph you seal after promotion stays sealed: `resume`
finishes over it without unsealing it, records it as `sealed` in the
terminal history, and leaves its runtime closed (#1569). Sealing a graph is
permanent: no daemon request or `wyctl` command unseals a graph, and
`wyctl tenant unseal` does not clear a graph's seal
([operator runbook](operator-runbook.md)). The way back for its data is a
new restore.

A tenant `resume` runs one step of the restore per request and answers
`COMMITTING` with the journal's revision, which a companion step leaves
unchanged. Repeat `resume` with each returned revision. The restore has
finished only when the answer, or `status`, reports `COMMITTED` with
`publication_eligible: false`: that is the terminal receipt. `COMMITTED`
with `publication_eligible: true` is a live journal that is promoted but
not finished; run `resume` again. For the live tenant journal `wyctl` prints
`next_command` as `resume` with `--revision` set to the journal revision and
exits `8` (in progress). For the terminal receipt it prints `next_command=-`
and exits `0`. A graph restore's `COMMITTED` answer is final even with
`publication_eligible: true`, so it keeps `next_command=-` and exit `0`. If
that `resume` is refused again with `403 restore_refused`, the command
exits `4`: do not loop on it. Rule out the retryable causes below first;
only a refusal that persists without them calls for a
[forced clear](#forced-clear). A `resume` of an operation that has already
finished answers `200` and replays its terminal receipt.

### macOS after a remount or reboot

A remount or a reboot can give the volume another device number. A restore in
progress continues all the same: the daemon proves that the volume and the
graph directory are the recorded ones, by the volume UUID and the directory's
file ID, and then accepts the new number (ADR 0006, "Device-number rebase
after a remount"). This also holds for a restore that an older daemon refused
after a remount.

Stop the daemon before you unmount the volume. Mount the same volume writable
at the same path, start the daemon, read `status` with the original UUID, and
go on from the state it reports:

- `PREPARING`: run `prepare`, or abort.
- `PREPARED` or `PREPARED_RESERVED`: run `commit`, or abort.
- `COMMITTING`, or a tenant's `COMMITTED` with `publication_eligible: true`:
  run `resume`. After COMMIT, abort stays refused, remount or not.
- `ABORTING`: run `abort` again with the revision status reports.

The daemon does not start while the volume that holds its policy store is
mounted read-only. Its log then names the step, for example `handle open
failed at policy store`. Mount the volume writable and start it again.

These cases are refused:

| Case | HTTP | `failure_code` | Journal after it | Next action |
| --- | --- | --- | --- | --- |
| `begin` repeated under the same UUID after the remount | `409` | `restore_in_progress` | Unchanged | Do not repeat it and do not use a new UUID. Read `status` with the same UUID, then continue or abort from there. |
| Another volume at the fact root's path that holds a file-level copy of the fact root | `403` | `restore_refused` | Unchanged | Stop the daemon, mount the original volume at that path, start it, and repeat the request with the revision status reports. |
| A read-only or snapshot mount that a restore step reaches | `403` | `restore_refused` | Unchanged | Mount the original volume itself, writable, and repeat the request. |
| `abort` before COMMIT, with a stage or main that was replaced | `403` | `restore_refused` | Unchanged | Follow the [foreign artifact walkthrough](#foreign-artifact-walkthrough). |
| `resume` of a graph restore, with a stage that was replaced | `403` | `restore_refused` | The first refusal can leave a begun attempt, one revision later and still `COMMITTING`. A repeated `resume` is refused with no further change | Follow the [foreign artifact walkthrough](#foreign-artifact-walkthrough). Abort stays refused. |

Before it decides, an abort on macOS checks every graph of the restore, so a
refusal that this check can detect leaves the journal unchanged, and `commit`
stays possible. The check creates and removes two files in each graph
directory, `restore-<uuid>.duckdb.probe` and
`restore-<uuid>.duckdb.probe.moved`. It cannot detect a change made after it,
or a failure that only the retire itself meets. After such a refusal status
reports `ABORTING`: the decision is recorded, `commit` and `resume` cannot
move it forward, and only another `abort` goes forward. Read `status` after
every refused abort; do not assume that nothing changed.

From publication on, a tenant step can answer such a refusal with `409
restore_in_progress` or `404 restore_not_found` where a graph restore answers
`403 restore_refused`. The journal is unchanged either way. Retry a `409`
after a remount a few times at most. If it repeats while no other request
runs, check that the original volume is mounted writable at the fact root's
path, that the daemon was started after the mount, and that no graph
directory was replaced; then record the UUID, the revision and the
`failure_code`, and escalate.

Check the mount before you consider a [forced clear](#forced-clear). A wrong
or read-only volume is a cause you can remove; a forced clear seals graphs
for good.

### macOS tenant restores after COMMIT

On macOS a tenant `commit` request for two graphs with 2.8 MiB stages took
1.04 seconds, and the `resume` that promoted them 0.26 seconds, on one
Apple M2 Max (#1303 U6-12). Neither grows only with the data: a `commit`
hashes every stage once per graph plus once, and the promoting `resume`
compares every main file. Budget the client timeout for the largest
restore you run, as in [Before starting](#before-starting).

The daemon answers a refusal with a sanitized `failure_code` only; it does
not log the cause or name a file. Read `status` before the next step, and
use the revision it reports.

| HTTP | `failure_code` | Cause | Journal after it | Next action |
| --- | --- | --- | --- | --- |
| `409` | `restore_in_progress` | Another request holds the restore, or a step's drain deadline ran out, with the journal not moved | Unchanged | Retry the same step with the same revision. |
| `409` | `restore_conflict` | The revision is stale, including a busy step after the journal moved, by another request or by an earlier step of this request | Moved | Read `status` and retry with its revision. |
| `409` | `restore_cancelled` | The request was cancelled | Read `status` | Continue from the state status reports. |
| `403` | `restore_refused` | A proof or policy refusal | Read `status`: a refused `commit` can leave it bound to the old provisioning operations; see below for `resume` | See below. |
| `404` | `restore_not_found` | No live journal for the UUID; or, with the journal still live, a step that did not find something it needs (at the terminal proof a missing graph directory, a WAL file with no main, or the graph's runtime check) | Absent, terminal or live | Read `status` and apply the completion test above. |
| `500` | `restore_operation_failed` | An I/O or other failure | Unknown until read | Read `status`; do not assume a rollback. |
| `500` | `policy_write_cleanup_failed` | The daemon could not release the policy write the request held, including on a receipt replay | Unknown until read | Restart the daemon, which refuses policy writes until then, then read `status`. Do not retry under a new UUID. |

A `commit` refused with `403` before the COMMIT decision leaves a `PREPARED`
journal: retry `commit` with the revision status reports, or abort it. Read
status first: a `commit` at the revision status reports for a journal already
`COMMITTING` is also refused with `403`, or answers `409` (`restore_conflict`)
at an older revision, and there only `resume` goes forward. After a `500`,
status reports `PREPARED`, with the same choice, or `COMMITTING` if the COMMIT
decision became durable before the failure.

After COMMIT, abort is refused, and a [forced clear](#forced-clear) applies
only once the restore is promoted, so a file removed by mistake before then
can leave the restore unable to finish. While
status reports `COMMITTING`, the restore has not been promoted: do not move,
rename or remove any file in a graph directory or the tenant's directory.
The old main at its rollback name, among others, is required by a later
step. Retry `resume` after a `409`; if a `403`, `404` or `500` persists,
record the UUID, the revision and the `failure_code`, and escalate.

A refused promoting `resume` leaves the journal in one of two states. If
the promotion itself refused, the journal is unchanged and status still
reports `COMMITTING`: follow the paragraph above. If the promotion
committed and the terminal proof after it refused, status reports
`COMMITTED` with `publication_eligible: true`. Only in that state do these
causes clear on retry once they are gone:

- `409`: retry as soon as the other work finishes.
- A name in a graph directory other than `facts.duckdb`,
  `facts.duckdb.lock` and the WAL-family names: the terminal proof accepts
  only the first two there (ADR 0006, "macOS tenant terminal proof"). An
  operator who finds another name can, while no restore request is running,
  move it out of the fact root, then run `resume` again.
- A second hard link to `facts.duckdb` or `facts.duckdb.lock` made
  elsewhere: remove that other link, never the file in the graph
  directory, then run `resume` again.
- A WAL file the restore could not fold in because the tenant's concurrent-open
  quota is full: `wyctl fact quota status` for the tenant with
  `--dimension concurrent_opens` shows `charged` at or above `limit`. Wait
  until the tenant's other fact requests release their opens, or raise the
  limit with `wyctl fact quota configure` for the tenant with
  `--dimension concurrent_opens` and a higher `--limit`, then run `resume`
  again. Both quota commands need the `wr.sys.admin` permission,
  `--access-token-file` and the three `--guard-*` options
  (`docs/operator-runbook.md`, "Tenant Resource Quotas"). The fold also refuses
  a graph that is DEGRADED in policy, and no daemon request returns a graph
  from DEGRADED to ACTIVE; if the quota is not full, treat the refusal as one
  that persists (below). A forced clear then finishes the restore but leaves
  that graph DEGRADED, and it also permanently seals the tenant's healthy
  ACTIVE graphs; see [Forced clear](#forced-clear).

Never move or delete `facts.duckdb` or a WAL-family file
(`facts.duckdb.wal`, `facts.duckdb.wal.checkpoint` or
`facts.duckdb.wal.recovery`) to get past a refusal: a WAL-family file can
hold committed rows, and they are lost silently once the file is gone and
the proof passes. A refusal that persists when none of these causes is
present, such as a substituted or cloned main file, a volume migration or
snapshot rollback, or a replacement that diverged from its record, does not
clear on retry. Record the UUID, the revision and the `failure_code`; the way
forward is a [forced clear](#forced-clear).

The `resume` that retries a refused terminal proof and finishes the restore
answers `200` with the terminal receipt: `COMMITTED` with
`publication_eligible: false`. After any other answer, read `status` and apply
the completion test above. If the proof refused again, status still reports
`COMMITTED` with `publication_eligible: true`, and a `404` came from the proof.
If that `404` persists, record the UUID, the revision and the `failure_code`,
and escalate; a forced clear does not help, because it answers the proof's
`404` as is and forces only a refusal. Never recreate, move or remove
`facts.duckdb` or a WAL-family file.

If a mutation response is lost, malformed or mismatched, keep the original UUID and inspect status before retrying. Never create a new UUID for an uncertain operation. If BEGIN may not have reached the daemon, run status with `--retry-begin` and the original bundle tuple. The CLI offers a retry `begin` only when status returns `failure_code=restore_not_found`; an `UNKNOWN` state by itself is not sufficient:

```sh
wyctl --daemon-url "$DAEMON_URL" fact restore status \
  --scope tenant --tenant "$TENANT" --uuid "$OPERATION_UUID" \
  --bundle "$BUNDLE" --trusted-sha256 "$TRUSTED_SHA256" --retry-begin \
  --format json --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

Only this unknown-BEGIN recovery uses `--retry-begin`. It retains the original UUID, destination, bundle and digest. Follow the returned state; do not run a fresh begin with a different tuple.

### Forced clear

`force-clear` finishes a promoted tenant restore whose terminal proof keeps
refusing: status reports `COMMITTED` with `publication_eligible: true` and
each `resume` answers `403 restore_refused`. It seals graphs, and a sealed
graph stays sealed: no daemon request or `wyctl` command unseals a graph,
and `wyctl tenant unseal` does not clear a graph's seal. Use it only after
ruling out every retryable cause in [macOS tenant restores after
COMMIT](#macos-tenant-restores-after-commit): a busy graph (`409`), a full
concurrent-open quota, and the other refusals listed there that clear once
their cause is gone. Forcing past one of those seals graphs a later `resume`
would have finished. `wyctl` never suggests it in `next_command`.

It needs the `wr.sys.admin` permission in `__wr_default`, which is checked
there; `wr.tenant.manage` alone answers `403`. It takes tenant scope, the
UUID, the revision status reports and `--confirm`, and no bundle:

```sh
wyctl --daemon-url "$DAEMON_URL" fact restore force-clear \
  --scope tenant --tenant "$TENANT" --uuid "$OPERATION_UUID" \
  --revision 7 --confirm --format json \
  --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

It runs the normal terminal proof first; if that passes, the restore
finishes as a `resume` would and nothing is sealed. Only if the proof
refuses does it seal each ACTIVE graph whose sole provisioning operation is
still the restore's replacement, and write a committed receipt marked forced.
A DEGRADED graph, a graph already sealed, and a graph another operation has
taken over since are each left as they are. It does no file I/O beyond the
normal terminal proof, and it never moves or deletes a file.

The answer is `COMMITTED` with `publication_eligible: false`, and exit `0`
either way, with `next_command=-`. `wyctl` reports `COMMITTED_FORCED` in
`state` when the graphs were sealed, and `COMMITTED` when the proof passed;
`status` and `resume` for the same UUID report the same. Over HTTP the
forced receipt carries the header `X-Wyrelog-Restore-Terminal-Proof: forced`.
A `500` or a lost response is exit `9`: read `status` with the same UUID
before anything else.

Who forced a clear is recorded with it: one `restore_force_clear` audit event
per graph, with the actor, the request id, the operation UUID in
`deny_reason` and `forced` in `deny_origin`. It is there whenever `status`
reports `COMMITTED_FORCED`, also after a `500`, a lost response or a crash.
Read it with `wyctl audit query` and the filter
`deny_reason("<operation-uuid>")`; a query returns at most 100 events, so for
a larger tenant ask for one graph with
`resource_id("<tenant>/<graph>")`. The query needs `wr.audit.read`, which the
operator who forced the clear need not hold; use the separate auditor's
token. A daemon built without audit answers an empty list, though the events
are in its policy store. The policy store holds the authoritative copy. The
daemon's DuckDB audit log receives it at the next audit query or daemon start
at the latest, so query once before copying that file. If the delivery keeps
failing, the audit query fails and the daemon does not start; the events stay
in the policy store until the audit log accepts them (#1622).

The restores below do not need the `wr.sys.admin` grant, but `wyctl graph
reconcile` does. Revoke the grant once every reconcile the leftovers need
has run. Setting the permission's state to dormant does not withdraw it:
`wr.sys.admin` is a guarded permission, armed by its grant and the
request's guard alone, and any state recorded for it is ignored.

Afterwards each sealed graph refuses queries. To bring its data back,
restore it again from a trusted bundle of the same graphs: each graph's
`store_uuid` in the bundle must be the graph's own, or the begin is
refused with `403`. A restore begins only while the tenant is sealed
(`wyctl tenant seal`), and a restore that commits makes the tenant active
again:

- A [graph restore](#graph-restore) of each sealed graph, one at a time.
  Seal the tenant again before each graph restore begins: the commit of the
  previous one made it active. A graph the forced clear left ACTIVE,
  because another operation had taken it over, keeps its data and is not
  sealed; it serves again once the tenant is active.
- A new tenant restore with a new UUID, for which the tenant is sealed
  once. It needs every graph of the tenant sealed and error-free, so
  first, while the tenant is still active, seal any graph the forced clear
  left ACTIVE with `wyctl graph seal`. That seal is permanent too, and the
  tenant restore replaces that graph's data with the bundle's copy,
  discarding what the other operation wrote since. The daemon refuses a
  graph seal once the tenant is sealed (`400 tenant_sealed`).

A `403 restore_refused` at begin does not say whether the tenant or the
graph was refused. Check that the tenant is sealed before reading it as the
graph's refusal.

Two leftovers refuse a restore begin until `wyctl graph reconcile` has run
for the graph (see [Listing, sealing and reconciling
graphs](operator-runbook.md#listing-sealing-and-reconciling-graphs)). It
needs `wr.sys.admin`, works under a sealed tenant, never makes the graph
serve, and refuses with `graph_restore_pending` while a restore in the
tenant is pending. It validates or folds the graph inside the request; if
wyctl reports the outcome unknown because its timeout ran out, repeat it
with a larger `--timeout-ms`:

- A graph the forced clear left DEGRADED. The reconcile validates its
  files and seals it. Before a tenant restore, run it with the tenant
  already sealed, then begin the tenant restore.
- A sealed graph that still holds a WAL-family file
  (`facts.duckdb.wal`, `facts.duckdb.wal.checkpoint` or
  `facts.duckdb.wal.recovery`). The restore begin refuses with `403
  restore_refused` while such a file exists. The reconcile folds the WAL's
  committed rows into the main file, as the terminal proof's fold does, and
  the restore can then begin. The restore then replaces the main file with
  the bundle's copy, so rows that were only in the WAL are not kept.

Never move or delete `facts.duckdb` or a WAL-family file to get a restore
past a refusal. Record the tenant, the graph, the UUID and the revision,
and escalate, when:

- The reconcile answers `graph_not_reconcilable` for a sealed graph whose
  WAL-family file it cannot fold, such as one holding garbage. There is no
  supported path yet (#1624).
- The reconcile answers `graph_not_reconcilable` for a sealed graph whose
  main file is missing or, on Linux, is no longer hard-linked to the
  `provision-<uuid>.sqlite` name beside it, as after a copy replaced it.
- The graph's main file was replaced by a copy, a substituted or cloned
  main. Its restore begin is refused with `403` on Linux and macOS, and
  nothing recovers it yet (#1623).
- The reconcile answers `graph_not_reconcilable` for a DEGRADED graph: its
  files fail validation, its main file is missing, or it holds a
  WAL-family file.
- A restore of a forced graph is refused with `403` for any other reason,
  with the tenant sealed.

A graph whose provisioning record has left the active phase cannot be
restored or reconciled. Only SQL that bypasses the policy store's triggers
gets it there; recover it by restoring a policy-store backup.

## Failure responses and safe next actions

The command's exit code is authoritative for automation; also inspect its sanitized JSON fields. The response does not contain paths, tokens, digests or fact data.

| Exit | Meaning | Safe next action |
| --- | --- | --- |
| `0` | Requested step completed | Read the returned state and revision before the next step. |
| `2` | Invalid local arguments | Correct the command; no request was made. |
| `4` | Refused, cancelled or not found | Check authorization, destination scope and status. A not-found after an ambiguous release does not prove release succeeded; inspect destination and policy. |
| `5` | Other failure | Inspect the sanitized failure code; the daemon logs do not carry restore failure causes. Do not assume a mutation rolled back. Read status before deciding. |
| `6` | Authentication failed | Refresh the access token, then retry with the same UUID and tuple. |
| `7` | Revision or tuple conflict | Read status; use its revision and verify the original operation tuple. Do not replace the UUID. |
| `8` | Operation remains in progress or busy | Read status and continue the indicated durable phase. |
| `9` | Mutation outcome is unknown | Preserve the UUID, read status and resume or retry only the same operation as indicated. |

An exit `8` is not evidence of failure. Exit `9` requires inspection because the client could not prove what the daemon committed.

### Foreign artifact walkthrough

If status or a restore mutation refuses because a stage is foreign, replaced,
or has an unexpected identity, stop the operation. Preserve the bundle, stage,
claim and journal. Record the UUID and sanitized failure code, then have an
operator inspect the destination (the daemon logs do not name the cause). Do
not delete, rename, adopt or recreate the artifact, and do not release the
claim manually. Continue only through the daemon's verified recovery path after
the identity and policy checks succeed. A partial abort also retains its claim
and journal so a later abort retry can recheck completed graphs. See [abort
recovery](fact-offline-restore-abort-recovery.md).

## Schema and rollback boundary

All selected schema definitions must already be registered before the target is sealed. A legacy manifest without relation-version selection can be restored only when its active schema digest matches the destination. Schema changes selected by a new manifest are made active with the final publication; pre-COMMIT abort leaves the old activation in place.

Before the durable COMMIT decision, an authorized operator may choose abort using the revision returned by status. After COMMIT, the only safe path is forward recovery with `resume`; the daemon finishes publication, normal unseal/replay, and terminal receipt recording. This daemon-managed workflow does not replace the separate stopped-daemon file-level rollback procedure described in the operator runbook.
