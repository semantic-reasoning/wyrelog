# Offline restore daemon API

Offline restore operations are available under `/facts/restore/`:

| Route | Purpose |
| --- | --- |
| `dry-run` | Read-only eligibility observation |
| `begin` | Create the confirmed restore claim |
| `prepare` | Import and replay preflight |
| `commit` | Admit the durable commit decision |
| `resume` | Continue a decided commit after interruption |
| `abort` | Roll back an undecided operation and release it after proof |
| `status` | Inspect a journal by operation UUID |
| `force-clear` | Finish a published tenant restore whose terminal proof refuses (#1594) |

Calls use `POST` with a strict JSON object containing string-valued fields:
`scope` (`tenant` or `graph`), `tenant_id`, `graph_id` (empty for tenant
scope), `bundle_path`, `trusted_manifest_sha256`, `operation_uuid`,
`expected_revision` (decimal), and `confirmed` (`true` or `false`). Unknown,
duplicate, missing, or mistyped fields are refused. `status`, `abort`, and
`resume` do not consume a bundle; `force-clear` consumes none and is refused
with `400 restore_invalid_request` if it names a bundle or digest; other
operations require the daemon-readable owner-only bundle directory and a 64
digit SHA-256 digest.

The digest must come from a separately trusted channel. The daemon checks it
against the exact manifest bytes and validates the bundle inventory. A digest
or marker read only from inside the bundle or restore journal does not
authenticate the source. The caller remains responsible for establishing the
digest provenance.

Every request also carries the normal daemon guard query. Tenant restore is
authorized with `wr.tenant.manage` in the `__wr_default` control tenant; the
destination tenant is named in the body. The query tenant and authenticated
session must both be `__wr_default` for that control-plane action. Graph
restore also uses an active `__wr_default` session and query, and evaluates
`wr.graph.manage` in `__wr_default`. This is a global control-plane restore
privilege across destination tenants, including sealed targets. A grant scoped
only to a destination tenant cannot authorize its restore because sealed
tenant session state is closed. The body still binds each operation to its
destination tenant and graph; these must match the durable operation journal.
`force-clear` is
authorized with `wr.sys.admin` instead, checked in `__wr_default` like the
others; `wr.tenant.manage` alone is refused with `403 restore_denied`.
`begin`, `commit` and `force-clear` require
`confirmed: "true"`; other operations require false. Mutations use the
operation UUID as their idempotency key and the observed journal revision as
their compare-and-swap guard. A UUID replay with a different request tuple or
stale revision is a conflict. A request using a UUID from another scope returns
not found, so the daemon does not disclose an operation across scope
boundaries. After abort is proven complete, the daemon stores a terminal
receipt atomically with claim and journal removal. Status and an abort retry
with the same UUID return the receipt after rechecking the caller's
authorization and exact tenant/graph scope. The receipt permanently reserves
that UUID so a later begin cannot silently create a different operation. A
completed commit is also terminalized into a receipt after the lifecycle
handoff is durably recorded; the same transaction stores committed terminal
history and removes its journal and claims. Status and resume with the same UUID
then return the receipt, including after a lost COMMIT or resume response.
Terminal receipt responses retain the operation scope and destination, UUID,
final revision, and graph count, with `publication_eligible: false`, the
terminal state, and no failure code.
If the policy write a receipt replay holds cannot be released, the daemon
answers `500 policy_write_cleanup_failed` instead of the receipt, for
`status`, `resume` and `abort` in either scope and for `force-clear`. The
replay changed nothing, but this daemon now refuses policy writes,
`status` included: restart it, then read `status`.
New receipts persist the operation's graph count at terminalization. A
pre-existing tenant-scope aborted receipt can have `graph_count: 0` after
upgrade because its journal and terminal history were already removed, so no
durable source remains from which to reconstruct its original count. Committed
receipts are backfilled from terminal history, and graph-scope aborted receipts
have a count of one.
Terminal history also records each restored graph's lifecycle when its
restore terminalized (`active`, `sealed` or `degraded`); responses do not
expose it. The tenant `commit` or `resume` finishes over a graph an
operator sealed, or a direct caller degraded, after the restore was
published: it leaves that graph as it is and records its state there
(#1569). The JSON is unchanged. Rows written before that column existed
read `active`, which is what terminalization required of every graph then.
Tenant restore replacement rows also gain a Darwin evidence column, a column
that lets a macOS tenant restore carry its evidence into each restored
graph's `ACTIVE` provisioning row (#1303 U6-6); responses do not expose it.
Receipts also record whether the terminal proof was forced (#1594); rows
written before that column existed read as proved. These migrations are
one-way: an older daemon refuses to open a policy store that has been
upgraded, so going back means restoring a policy-store backup taken before
the upgrade.

Responses contain only the scope, destination identifiers, operation UUID,
revision, graph count, publication eligibility, stable state, and an optional
sanitized failure code. They never include bundle paths, tokens, or fact data.
The typed client is declared in `wyrelog/client.h`. If a mutation loses its
transport response, the client reports an unknown outcome and preserves the
same operation UUID; callers should inspect status or resume with that UUID
instead of starting a new operation.

## Forced clear (#1594)

`force-clear` finishes a tenant restore that is published (journal v8) and
whose terminal proof refuses, on Linux and macOS. It takes tenant scope,
the journal's revision as `expected_revision`, `confirmed: "true"` and no
bundle, and is authorized by `wr.sys.admin` in `__wr_default`. It first runs
the normal terminal proof: if that finishes the restore, nothing is forced.
Only if the proof refuses the graphs does it seal every `ACTIVE` graph the
restore still owns (its sole provisioning row is the restore's replacement
operation) and write a committed receipt marked forced, in one policy
transaction. A graph another operation has since taken over is left as it
is. It does no file I/O beyond the normal terminal proof and never
moves or deletes a file. A sealed graph stays sealed: there is no
unseal, and the way back is a new graph or tenant restore.

Every receipt response whose terminal proof was forced, from `force-clear`,
`resume` or `status`, carries the header
`X-Wyrelog-Restore-Terminal-Proof: forced`; a proved receipt has no such
header. The JSON is the same either way. The daemon reads this from the
durable receipt, so a retry after a lost response answers the same. As for
`resume`, a receipt replay does not compare `expected_revision`. A
`force-clear` sent for a tenant restore that already finished normally
replays its proved receipt, with no header.

| Answer | When |
| --- | --- |
| `200 committed`, `publication_eligible: false` | Cleared: the header is present if the proof was forced, absent if it passed; a retry, `resume` or `status` replays the receipt |
| `400 restore_invalid_request` | Graph scope, `confirmed` not `true`, no revision, or a bundle or digest named |
| `401` / `403 restore_denied` | No valid session, or no `wr.sys.admin` |
| `403 restore_refused` | Not a published tenant COMMIT, the fact root could not be bound, or the policy store refused the force (a claim left, another restore journal for the tenant, a journal graph without exactly one replacement row, or a graph whose lifecycle state and sealed flag are not active and unsealed, sealed and sealed, or degraded and unsealed). A graph another operation has taken over is skipped, not refused |
| `404 restore_not_found` | No journal and no committed receipt for the UUID, tenant and scope; or the terminal proof answered not found with the journal still live, so read `status` |
| `409 restore_conflict` / `restore_in_progress` | Stale revision / a graph still busy or the restore moved during the request |
| `409 restore_cancelled` | The terminal proof was cancelled; nothing was forced |
| `500 restore_operation_failed` | Outcome unknown: read `status` |
| `500 policy_write_cleanup_failed` | The policy write could not be released, including on a receipt replay, which changes nothing. A clear may have committed: read `status` after a daemon restart, since this daemon now refuses policy writes |

A forced clear also records one `restore_force_clear` audit event per graph,
with the actor, the request id, the operation UUID and the outcome `forced`,
in the same policy-store transaction. The events therefore exist exactly when
the forced receipt does, even if the request then answers with an error, and a
replay adds none. `GET /audit/events` shows them from the next query on, in a
daemon built with audit.
`wyctl fact restore force-clear` sends this request and reports a forced
receipt's state as `COMMITTED_FORCED`.

## `wyctl` workflow

For complete tenant and graph operator walkthroughs, restart and abort recovery, and safe next actions for each CLI exit code, see the [offline restore operator runbook](fact-offline-restore-runbook.md).

`wyctl fact restore` exposes these lifecycle routes. Every command needs the
daemon URL, an access-token file, and the normal guard values. Obtain the
64-character manifest digest through a separately trusted channel.

```sh
wyctl --daemon-url "$DAEMON_URL" fact restore dry-run \
  --scope tenant --tenant "$TENANT" --bundle "$BUNDLE" \
  --trusted-sha256 "$TRUSTED_SHA256" --format json \
  --access-token-file "$TOKEN_FILE" --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"

wyctl --daemon-url "$DAEMON_URL" fact restore begin \
  --scope tenant --tenant "$TENANT" --uuid "$OPERATION_UUID" \
  --bundle "$BUNDLE" --trusted-sha256 "$TRUSTED_SHA256" --confirm \
  --format json --access-token-file "$TOKEN_FILE" \
  --guard-timestamp "$GUARD_TIMESTAMP_US" \
  --guard-loc-class "$GUARD_LOC_CLASS" --guard-risk "$GUARD_RISK"
```

For graph scope, add `--graph "$GRAPH"` to each command. After `begin`, use
`status` to read the current revision, then pass that revision to `prepare`.
After successful preflight, inspect status again and use the returned revision
for `commit --confirm`. If commit was decided but interrupted, use `resume`;
use `abort --confirm` only before commit has been decided. Graph commit
admission may reserve a replacement before deciding COMMIT. For such an
undecided graph, the status response includes the header
`X-Wyrelog-Restore-Replacement: reserved` and its JSON state is `prepared`.
Current `wyctl` displays `PREPARED_RESERVED`. Use the reported revision to
retry `commit` or to `abort --confirm`. Each
mutation uses the same `--uuid` throughout the lifecycle. Do not replace it
after a lost response.

`status --retry-begin` is for an unknown BEGIN that may never have reached the
daemon. Supply the original `--bundle` and `--trusted-sha256`; its recovery
command retains that tuple. Replay `begin` only with the same UUID, scope,
destination, bundle, and digest. A status result of `PREPARING` means the BEGIN
was recorded and the next step is `prepare`.

On macOS the daemon admits every restore route for a tenant or graph restore,
as on Linux: `commit` and `resume` run for a graph restore since #1303 U5-16
and for a tenant restore since #1303 U6-12. A `commit` binds and admits the
restore and answers `committing`; `resume` then runs the commit steps to the
committed receipt and answers `committed`. A tenant `resume` runs one step per
request and answers `committing` with the journal's revision, which a companion
step leaves unchanged, so repeat it with each returned revision. Only
`committed` with `publication_eligible: false`, the terminal receipt, means a
tenant restore finished: a live journal that is promoted but not finished also
answers `committed`, with `publication_eligible: true`, and needs another
`resume`: for the live journal `wyctl` prints `next_command` as `resume` at the
journal revision and exits `8`, and for the receipt (and any graph restore,
whose `COMMITTED` is final) it prints `next_command=-` and exits `0`. A
`resume` refused again with `403 restore_refused` exits `4`: rule out the
retryable causes the runbook lists, and only then use its forced clear
(`wyctl fact restore force-clear`). A `resume` of a finished operation
answers `200` and replays its receipt. Once commit has been decided,
`abort --confirm` is refused with `403 restore_refused` and `resume` is the
only forward action.
Some macOS requests block the daemon's HTTP loop for a long time: a fresh graph
`resume` takes about 22 s per GiB of restored main; a tenant `commit` hashes
every stage once per graph plus once and replays each graph (1.04 s for two
graphs with 2.8 MiB stages on one Apple M2 Max); and the tenant `resume` that
promotes the restore compares every main, about 22 s per GiB of all of them
(0.26 s for the same two graphs). A client timeout there is a lost response
that `status`, sent with the same raised timeout, resolves once the request
finishes (ADR 0006, #1571). A promoting `resume` refused by the promotion
itself leaves the journal unpromoted, and status still reports `committing`;
one refused by the terminal proof after the promotion leaves it promoted, and
status reports `committed` with `publication_eligible: true`. The `resume` that
retries a refused terminal proof and finishes the restore answers `200` with
the receipt, `committed` with `publication_eligible: false`; the terminal proof
can also answer `404` with the journal still live, so read status after a `404`
and apply the same test. The daemon reports only a sanitized `failure_code`,
not the cause of a refusal. The [restore
runbook](fact-offline-restore-runbook.md#macos-tenant-restores-after-commit)
lists which refusals clear on retry and which files must never be touched.
Windows refuses every `commit` (#1304).

The CLI emits one JSON object or one text line. JSON keys are stable and
ordered: `operation`, `outcome`, `scope`, `tenant_id`, `graph_id`,
`operation_uuid`, `revision`, `expected_revision`, `graph_count`,
`publication_eligible`, `state`, `failure_code`, `next_command`. Text uses the
same order as `key=value` fields; string values are URI-escaped. Missing values
are JSON `null` and text `-`. Neither format includes bundle paths, digests,
tokens, or fact data. Treat `next_command` as guidance and review its
placeholders before running it.

| Exit | Meaning | Next action |
| --- | --- | --- |
| `0` | Step completed | Continue using the returned revision and state |
| `2` | Invalid CLI arguments | Correct the command before retrying |
| `4` | Refused, cancelled, or not found | Check authorization, scope, and recovery guidance |
| `5` | Other failure | Inspect the sanitized result; the daemon logs do not carry restore failure causes |
| `6` | Authentication failure | Refresh the access token |
| `7` | Revision or tuple conflict | Read status and reconcile the operation |
| `8` | Operation remains in progress | Read status; continue with the indicated step |
| `9` | Mutation outcome is unknown | Keep the UUID and inspect status before retrying |

An in-progress result can be returned with exit `8`; it is a durable state,
not proof that the operation failed. Exit `9` means a mutation's result could
not be trusted, including a lost, incomplete, malformed, or mismatched
response. Status failures use the non-mutation failure codes.
