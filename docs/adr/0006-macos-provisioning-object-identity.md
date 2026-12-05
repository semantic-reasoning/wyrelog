# ADR 0006: macOS Provisioning Object Identity Contract

Status: accepted

Related issues: #921, #923

## Context

Secure graph provisioning publishes a held staging object as
`facts.duckdb`. Linux can hard-link the held descriptor through
`/proc/self/fd`, retain the operation-derived stage name, and later prove that
the stage and final names still resolve to one inode at `nlink == 2`. Darwin
has no public `linkat` equivalent to Linux `AT_EMPTY_PATH`. Linking or renaming
a stage pathname after validating its descriptor would therefore reopen a
same-UID namespace substitution race.

The original macOS candidate paired `ATTR_VOL_UUID` with
`ATTR_CMN_OBJPERMANENTID`. That candidate is invalid for the hosted APFS class:
XNU documents that when `VOL_CAP_FMT_64BIT_OBJECT_IDS` is set,
`ATTR_CMN_FILEID` and `ATTR_CMN_PARENTID` are the only legitimate object-ID
attributes and the 32-bit fields returned by `ATTR_CMN_OBJPERMANENTID` are
undefined.

XNU also documents a stronger capability,
`VOL_CAP_FMT_PATH_FROM_ID`: a volume setting that bit has persistent object IDs
which are not recycled. This is the authoritative lifetime guarantee needed
to compare a descriptor captured before a restart with a descriptor opened
after it. A runtime observation cannot prove non-reuse, so the capability bit
is a mandatory semantic gate rather than an optimization.

The public contracts used by this decision are:

- [XNU `attr.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/attr.h), including the format-capability semantics and the 64-bit object-ID selection rule;
- [Darwin `getattrlist(2)`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2), including descriptor queries, returned-attribute reporting, attribute ordering, `ATTR_CMN_FILEID`, and `ATTR_VOL_UUID`.

## Decision

macOS provisioning may eventually use durable object evidence only on an APFS
volume whose descriptor reports `f_fstypename == "apfs"` and the `MNT_LOCAL`
mount flag. The volume must also satisfy every condition below at the time
evidence is captured and every time it is compared:

1. `ATTR_CMN_RETURNED_ATTRS` confirms every requested attribute was returned.
2. `ATTR_VOL_CAPABILITIES` marks both required capability bits valid and set:
   `VOL_CAP_FMT_64BIT_OBJECT_IDS` and `VOL_CAP_FMT_PATH_FROM_ID`.
3. `ATTR_VOL_UUID` is returned and is not the all-zero UUID.
4. `ATTR_CMN_FILEID` is returned for the held graph directory and held
   artifact descriptors, both IDs are nonzero, and the IDs are distinct.
5. The graph directory and artifact report the same volume UUID.

`VOL_CAP_FMT_PATH_FROM_ID` is consumed only for its documented persistence and
non-recycling guarantee. The runtime must not treat `/.vol`, a derived path, or
an ID-to-path API as authority. Recovery derives the canonical graph directory
from the configured fact root and logical identifiers, opens each component
through held directory descriptors, opens `facts.duckdb` relative to the held
graph descriptor, and compares evidence captured from those descriptors.

Non-APFS and non-local mounts, volumes without either capability, volumes which
omit a requested attribute, 32-bit object-ID volumes, zero or malformed
values, and cross-volume graph/artifact pairs fail closed. There is no
`ATTR_CMN_OBJPERMANENTID` fallback in evidence version 1.

The threat model covers unprivileged and same-UID namespace replacement within
one locally mounted APFS volume. It does not claim rollback resistance against
an actor able to clone, attach, or substitute a block-level volume while
preserving its filesystem UUID, object IDs, and store contents. Such an actor
already controls storage below the descriptor-relative namespace boundary.
Operators must not mount a duplicated volume UUID at the configured fact root;
trusted mount provenance and anti-rollback storage are separate controls.

This decision defines a platform contract. It does not by itself enable macOS
provisioning or change the current Linux or Windows runtime. The policy-store
columns that hold the evidence are added by the persistence work that
implements it: the provisioning row's column, and the restore replacement's
column described in the last section.

## Evidence version 1

The durable value is exactly 56 bytes. Integers use unsigned big-endian byte
order. UUIDs use the 16 RFC 4122/9562 network-order bytes, not a Darwin native
structure or textual spelling.

| Offset | Size | Field | Required value |
| ---: | ---: | --- | --- |
| 0 | 4 | `version` | `1` |
| 4 | 4 | `identity_kind` | `1` (`darwin-fileid64`) |
| 8 | 16 | `operation_uuid` | Canonical UUIDv7 bytes |
| 24 | 16 | `volume_uuid` | Nonzero filesystem UUID |
| 40 | 8 | `graph_file_id` | Nonzero `ATTR_CMN_FILEID` |
| 48 | 8 | `artifact_file_id` | Nonzero `ATTR_CMN_FILEID`, unequal to `graph_file_id` |

The operation UUID must have version nibble 7 and RFC variant bits `10`. It
binds the evidence to the durable provisioning operation in the same way as
the Windows operation-evidence tuple; a filesystem identity alone cannot be
relabelled as another operation. Decoders require the exact length and reject
trailing bytes, unknown versions or kinds, invalid UUID version or variant,
zero UUIDs or IDs, and equal graph/artifact IDs before performing filesystem
work.

The one volume UUID applies to both object IDs. Capture commits no evidence
unless independently queried graph and artifact descriptors return that exact
UUID. Reopen compares both descriptors against the same stored UUID and then
compares their individual file IDs.

Native `attribute_set_t`, `uuid_t`, structure padding, and host endianness
never enter durable storage. The future locator-private implementation owns
capture, encoding, strict decoding, and comparison. Policy storage owns only
the opaque versioned bytes; provisioning and DuckDB code must not inspect
Darwin attribute structures.

## Namespace and comparison protocol

The future implementation must maintain these boundaries:

- Create an absent final only with descriptor-relative
  `openat(O_CREAT | O_EXCL | O_NOFOLLOW)` through the validated graph
  directory. A pathname validated earlier is never a creation capability.
- Capture the graph and artifact IDs from held descriptors with
  `fgetattrlist`. Revalidate the full root, tenant, and graph chain around each
  irreversible step.
- On recovery, reopen the canonical graph chain and `facts.duckdb` or, after
  a restore's `RETAIN`, that restore's operation-derived rollback name (see
  "Restore witness"); compare descriptor-derived volume, graph, and artifact
  evidence. Never search for an object by ID and never accept any other name
  which happens to expose the expected ID.
- Require exact owner, type, mode, chain identity, operation UUID, evidence,
  and secure DuckDB identity together. Evidence is necessary but not
  sufficient authority.
- Refuse partial, malformed, unsupported, absent, foreign, cross-volume, or
  mismatched evidence without mutation.

## Durability and crash states

The existing provisioning phases keep one sequence but have Darwin-specific
evidence meanings:

| Phase | Darwin meaning |
| --- | --- |
| `RESERVED` | The durable operation exists. The final may be absent, or a crash may have left a final with no evidence. Exact evidence may have committed before the phase CAS. |
| `STAGED` | The complete evidence is durable and was re-read exactly; the direct final and graph directory were synced. No stage pathname is implied. |
| `PUBLISHED` | A canonical reopen through the held graph chain matched the durable evidence. Secure DuckDB identity may still be absent. |
| `VERIFIED` | Secure identity initialization/validation and a final canonical evidence comparison both succeeded. |
| `ACTIVE` | Policy authority admits consumers; every open still revalidates chain, evidence, and secure identity. |

Future runtime work must preserve this ordering:

1. Persist the complete `RESERVED` provisioning operation.
2. Create the absent final through the held graph directory with exclusive,
   no-follow semantics.
3. Initialize bytes required before exposure, sync the artifact, and capture
   graph/artifact evidence from the still-held descriptors.
4. Revalidate the complete directory chain and both descriptors, then sync the
   graph directory so final-name creation is durable.
5. Commit the complete 56-byte evidence atomically to the `RESERVED` operation.
   Re-read it exactly, then advance `RESERVED` to `STAGED`.
6. Canonically reopen the graph and final through the held chain, compare the
   complete evidence, and advance `STAGED` to `PUBLISHED`.
7. Initialize and durably validate the exact secure DuckDB store identity.
   Canonically reopen and compare evidence again before advancing `PUBLISHED`
   to `VERIFIED`.
8. Revalidate the chain, evidence, and secure identity at the admission
   boundary, then advance `VERIFIED` to `ACTIVE`.

Every consumer requires `ACTIVE` plus an exact evidence and store-identity
match. A visible file in any earlier phase has no read or write authority.

| Durable observation | Required recovery result |
| --- | --- |
| `RESERVED`, no final, no evidence | Exclusive final creation may start. |
| Final exists, evidence absent | Never adopt, delete, overwrite, or initialize automatically; fail closed for operator disposition. |
| Evidence exists, final absent | Fail closed and degrade; evidence cannot create or select a replacement. |
| Evidence partial, malformed, unsupported, cross-volume, or mismatched | Fail closed without filesystem or policy mutation. |
| `RESERVED`, final and evidence exact | Re-read evidence and advance to `STAGED`; the next rule owns canonical publication comparison. Do not initialize secure identity yet. |
| `STAGED`, final and evidence exact | Canonically compare and advance to `PUBLISHED`. |
| `PUBLISHED`, evidence exact, secure identity absent | Eligible only for bounded identity initialization; not active authority. |
| `PUBLISHED`, secure identity partial or foreign | Fail closed; never repair or adopt. |
| `PUBLISHED`, evidence and secure identity exact | Canonically revalidate both and advance to `VERIFIED` idempotently. |
| `VERIFIED`, evidence and secure identity exact | Revalidate at admission and advance to `ACTIVE` idempotently. |
| `ACTIVE` with any chain, evidence, or secure identity mismatch | Refuse open and require explicit remediation; never replace automatically. |

The unavoidable final-created/evidence-absent seam is intentionally a safe
operational wedge. Reopening the name and minting evidence after the held
descriptor was lost would adopt an object that could have been substituted.
Automatic unlink has the symmetric pathname race and is also forbidden.

## Consequences

Hosted macOS tests characterize the runner volume by checking APFS and
`MNT_LOCAL`, the required capability and returned-attribute masks, descriptor
stability after closing and reopening, rename and process boundaries, and
mismatch after deletion and replacement. That probe shows the runner supplies
the contract; it does not prove the XNU lifetime semantics, behavior on every
macOS filesystem, or privileged block-volume provenance. The authoritative
capability contract supplies persistence and non-reuse, and unsupported
environments remain closed.

Follow-up implementation must add the strict codec, atomic policy persistence,
locator-private capture/comparison, coordinator recovery, and secure bridge
integration before #921 can restore macOS provisioning runtime tests. Linux
retains its same-inode `nlink == 2` pair, and Windows retains its existing
operation-bound volume/file evidence unchanged.

## Restore witness

A restore proves the old provisioned main before it binds a journal to it.
Linux proves that object through its second name, the provisioning companion
at link count two. On macOS the final has one link under the canonical name,
so the restore witness holds a descriptor on `facts.duckdb` opened through
the validated graph chain and, on every revalidation, compares the
descriptor-derived evidence with the provisioning evidence together with the
journal-pinned device and inode, mode, owner, link count one and the absence
of any `provision-*.sqlite` directory entry. The witness also checks the
exact `ACTIVE` operation's basename by lookup so an alias on a
case-insensitive volume is refused.

Before `RETAIN` the witness holds `facts.duckdb`. After it, the witness holds
the old main at the restore operation's rollback name,
`restore-<operation>.duckdb.superseded`. Three of the reasons given under
"Windows rollback name" transfer unchanged. The name is derived from the
restore's canonical UUID, and nothing is looked up by its ID. The object has
one link, so while it is at the rollback name it is at no other name, and a
second link anywhere refuses the witness. Identity is compared through a held
descriptor, whose volume, graph and artifact evidence a rename cannot change.
Every revalidation runs the descriptor evidence, device, inode, mode, owner
and provisioning-name checks twice, and requires `facts.duckdb` to be absent
or a different one-link regular file with mode 0600 and the effective owner. The
inequality with the old object is load-bearing: a rename of the rollback name
onto `facts.duckdb` between the two name lookups keeps one link, and within a
pass only that comparison refuses it.

One Windows reason does not transfer. macOS checks the rollback name by a
lookup of that name, not by a correlated capture of the whole directory, and
the restore volume is usually case-insensitive. A case variant of the rollback
name is therefore the same directory entry the volume's own lookup resolves,
exactly as for the restore stage; it cannot name a different object, because
the entry and the held descriptor are the same object.

As on Windows, acceptance does not prove that `RETAIN` moved the object. The
owner, or root, can rename the evidenced main to that name under the
owner-only graph directory. That moves nothing the evidence does not already
name, so it grants no integrity the owner lacks, and the journal, not the
slot, records that `RETAIN` ran. The dual-companion witness has no macOS
meaning and stays refused.

The transition model is not told that the witness ran: a one-link old main,
at either name, is its ordinary shape, and the proof is the successful witness
call in the restore path, which must therefore use the evidence form of the
capture and of the execute.

## Windows rollback name

Windows accepts the `RETAINED_ROLLBACK` slot, and macOS accepts it under the
reasons that transfer (see "Restore witness"). Like a macOS main, a provisioned
Windows main has one link and is proved by its operation evidence, so the same
comparison rule applies: the evidenced object is never found by its ID, and a
name merely exposing the expected ID is not proof. The rollback name is
accepted because acceptance rests on the object and on a name the operation
fixes, not on a name that was searched for:

- The name is `restore-<operation>.duckdb.superseded`, derived from the
  restore operation's canonical UUID. The transition provider opens nothing
  else in that slot and never looks an object up by its ID.
- The object has one link, so while it is at the rollback name it is at no
  other name; a second link anywhere refuses the step.
- Every acceptance compares, from one correlated capture of the whole graph
  directory, the volume and FileId with the evidence and the request, with
  link count one, no reparse point and the conforming owner-only ACL. Case
  aliases, delete-pending entries and unknown names fail the capture's
  inventory, and the provider refuses any name component with a stream
  separator.

Acceptance does not prove how the object reached the rollback name. Only the
operation's own `RETAIN` is meant to move it there, by a no-replace rename of
the authorized, FileId-pinned main relative to the held graph directory
handle, but the owner-only graph DACL keeps out only other, non-administrative
principals (ADR 0005): a process running as the owner, an administrator, or a
holder of the backup and restore privileges can rename the evidenced main to
that name itself. That moves nothing the evidence does not already name, so it
grants no integrity the owner lacks; it does mean the slot is not evidence
that `RETAIN` was applied, and the journal, not the slot, is what records it.

So the evidence form of the provisioned capture and execute admit
`RETAINED_ROLLBACK` on Windows and authorize only the steps that follow
`RETAIN` (`SYNC_ROLLBACK_FILE`, `SYNC_RETAIN_DIR`, `PUBLISH`,
`SYNC_PUBLISH_DIR`, `ROLLBACK`) and `SYNC_STAGED`. The transition machine
holds durability only in memory, so a transition admitted afresh after
`RETAIN`, as each restarted commit step's is, flushes the stage again before
the steps that follow; the stage it flushes must be the request's staged main.
Every one of them renames onto an absent name
or flushes; `FINALIZE`, the only delete, stays refused for a provisioned main
until the provisioning record's cleanup is journaled. That is the transition
machine's `FINALIZE` operation, and it stays refused on macOS too: a
selected restore's cleanup is a locator path of its own (see "Restore
replacement evidence"), not that operation. `PUBLISH` re-pins the
stage it moves, not the object at the rollback name, so a caller must
recapture and reauthorize before each step rather than reuse an authorization
across a restart. macOS adopts this reasoning for its restore witness,
capture and evidence execute (see "macOS evidence execute").

A committed Windows graph restore therefore runs from the stage sync through
`RETAIN`, the rollback-side flushes, `PUBLISH` and the directory flush, and
stops at `PUBLISHED_DURABLE` with `FINALIZE` next. What follows on Linux stays
refused on Windows. Selection, `FINALIZE` and promotion retire or replace the
old main's provisioning record, and a Windows replacement main has no
operation evidence of its own yet: the capture below is the macOS form, and
nothing mints Windows evidence for the object `PUBLISH` placed at the main
name. Companion recovery rebuilds the Linux companion link, which a Windows
main does not have. Commit admission is refused on Windows as
well, until the replay-validation session it requires runs there, and it must
stay refused until the steps after `PUBLISHED_DURABLE` exist, so that no
decided restore is left with no way to finish. Until then a Windows graph
restore can be rolled back before commit but not committed, and the committed
steps above are proved by tests that reach the decision directly; tenant-scope
restores stay refused throughout.

## macOS evidence execute

The macOS evidence execute takes the active provisioning UUID and its stored
evidence, the pair the capture took. It infers the slot from where the
request's expected main sits in the authorized observation: one link under
`facts.duckdb` is `READY_MAIN`, and one link under this restore's rollback
name is `RETAINED_ROLLBACK`. The step list for each slot and the provenance
rule are the Windows ones: the observation is unmarked, directory and lease
are the request's, any stage is the request's staged main, and after `RETAIN`
any main is the request's staged main too.

Unlike Windows, which reopens no witness, the macOS execute reopens the
evidence witness for that slot and revalidates it before the public execute.
Darwin evidence is compared through a held descriptor and name lookups, not as
a value from a correlated directory capture, so the observation alone does not
bind the object. The public execute then revalidates authority and re-pins the
source by device, inode, link count one, mode and owner. The witness stays open
across that call, so its held descriptor keeps the old inode from being
recycled and a reused inode cannot satisfy the re-pin. A call refused before
the public execute touches nothing and reports `UNKNOWN`. `PUBLISH` and the
directory flushes pin no file at the rollback name; the witness pass just
before is what covers it, the residual Windows also accepts.

The public execute accepts the same unmarked one-link observation without
that proof, so the commit path must call the evidence form. Each commit step
names the provisioned capture and execute only through two helpers of the
commit authority, which on macOS call the evidence capture and the evidence
execute with the step's provenance: the operation UUID of the graph's single
`ACTIVE` provisioning record, which must be the journal's old provisioning
operation on the row's store, and that record's stored evidence, decoded
against the same UUID. Missing or malformed evidence, and evidence bound to
another operation, are refused before the provider opens and before any
journal change. Evidence that names another object is refused by the evidence
witness in the provider's capture, before the step's effect. The stage sync
captures before it journals its attempt, so there the refusal comes before
any journal change; `RETAIN`, the rollback-side syncs, `PUBLISH` and its
directory flush journal their attempt as `UNKNOWN` first, and that attempt
then refuses the same way.
`tests/test-darwin-restore-bind-wiring.py` pins the bind, both helpers, the
provenance decode and the routing of each ported step through the helpers.
The stage sync, `RETAIN`, the two rollback-side syncs (`SYNC_ROLLBACK_FILE`,
then `SYNC_RETAIN_DIR`), `PUBLISH` and its directory flush
(`SYNC_PUBLISH_DIR`) run on macOS from a decided journal, and the resume
dispatcher runs them in turn. After `RETAIN` each step re-proves the old main
at this restore's rollback name through the same evidence witness, so a
same-bytes object there, or evidence that names another volume, is refused.
`PUBLISH` renames the stage it re-pins by the journal's device and inode onto
`facts.duckdb` without replacing (`renameatx_np` with `RENAME_EXCL`): an
object already at `facts.duckdb` is refused before the rename, and one placed
there after the capture fails the no-replace rename. Until replacement
evidence exists (see "Restore replacement evidence") no evidence names the
object at `facts.duckdb`: the witness accepts there any one-link 0600 file of
the effective owner other than the old main, and only the journal-pinned
staged identity binds it, so a same-bytes substitute is refused by the
transition model rather than by evidence. Once the companion step persists
the replacement evidence, its compare form names that object too. The
evidence execute stops at `PUBLISHED_DURABLE` with `FINALIZE` next. The
companion step (see "Restore replacement evidence") then binds the replacement
evidence and advances the replacement row, and selection (see "Restore
replacement evidence") then takes the restore to `selected_pending_cleanup`,
and `FINALIZE` (see "Restore replacement evidence") then takes it to
`FINALIZED`, which the terminal proof (see "Restore replacement evidence")
proves, and promotion (see "Restore replacement evidence") then commits it,
which the published proof resolves after a lost response. The select resume
dispatcher drives the companion step and selection and replays a selected
restore; the `FINALIZE` resume dispatcher finalizes a selected restore and
proves it terminal; the promote resume dispatcher promotes a finalized
restore and answers its replay from the receipt; `RETIRE_STAGE` still
refuses. Since #1303 U5-16 the daemon's commit handler binds and admits a
macOS graph restore (see "Commit admission (macOS)") and its resume handler
drives these steps to the committed receipt. The per-step tests still reach
the decision directly, and the companion step, selection, the select resume
dispatcher, `FINALIZE`, the `FINALIZE` resume dispatcher, the terminal proof,
promotion, the published proof and the promote resume dispatcher are proved
by tests that call them directly; `daemon-macos-commit/*` and
`macos/commit-admit-*` in `tests/test-fact-offline-backup-source.c` cover
the operator path.

## Commit admission (macOS)

macOS graph commit admission
(`wyl_fact_offline_restore_graph_commit_admit_run`, #1303 U5-16) is the
Linux function opened in place: only its Windows gate remains, and the
daemon's commit handler (`wyrelog/daemon/http.c`) no longer refuses before
the bind. `commit` binds the prepared journal through the restore witness
(see "Restore witness"), then admits it. Admission's validation session
opens the pair through the `ACTIVE` record's evidence
(`offline-restore-validation-session-private.c`), so the device and inode
compare of its inventory is anchored to a descriptor the evidence proved,
not accepted by identity alone. It replays the stage inside the scheduler.
It then reserves the replacement row in its own write, and decides `COMMIT`
in one guarded write whose proof re-inventories the pair opened from
evidence. A refusal after the reservation leaves the row `reserved`, and a
retried admission accepts that row as `UNCHANGED_REPLAY`. A lost response
of the guarded write is accepted only as the exact canonical successor.
After the decision abort is barred (403, at the handler and at
`wyl_fact_offline_restore_rollback_recover_run` alike), and resume is the
only forward action; the daemon then answers `committing` at the bound
revision plus one, and resume answers `committed` at the selected revision
plus four.

The proof's closed-admission check runs while the session holds the
graph's quiescence token, which closes admission for as long as it is held,
so a runtime entry that was `OPEN` before admission does not stop it: the
proof decides, and releasing the token restores `OPEN`
(`macos/commit-admit-runtime-open`). The same holds on Linux, where the
code is shared. If admission left a reservation without deciding COMMIT,
rollback can retire the stage and release the reservation with an aborted
receipt. Linux and macOS regression tests cover a persistent refusal at
the admission proof and a retry of interrupted release (#1570).

Tenant-scope commit stays refused on macOS. The daemon now reaches
`wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run`, which
refuses on every host but Linux before it reads the journal, so a tenant
commit still answers 403 with the journal byte-identical, and tenant
admission refuses on macOS and Windows as well. Tenant resume through the
daemon refuses on macOS. The per-graph tenant bind that bind-all calls is
open on macOS since #1303 U6-1 (see "macOS tenant bind"), but only a
direct caller reaches it.
`tests/test-darwin-restore-bind-wiring.py` pins both gates
(E_TENANT_BIND_ALL_GATE, E_TENANT_ADMIT_GATE), and both open together in
#1303 U6-12. Windows still refuses commit, at the handler and at admission
(#1304).
The `G_OS_WIN32` blocks in `wyrelog/daemon/http.c` and
`wyrelog/fact/offline-restore-prepare-private.c` keep comments that still
name macOS, because the Windows view of both files stays byte-identical;
#1304 rewrites them. The guard pins the handler's gate, its bind-before-admit
order and the absence of any `__APPLE__` in `http.c`, and graph admission's
gate (E_HTTP_COMMIT_GATE, E_HTTP_COMMIT_ORDER, E_HTTP_NO_APPLE,
E_GRAPH_ADMIT_GATE).

### macOS tenant bind

`wyl_fact_offline_restore_tenant_bind_provisioned_old_run` binds one graph
of a prepared tenant journal to its `ACTIVE` provisioning operation (#1303
U6-1). On macOS it first reads every graph's `ACTIVE` record, before it
quiesces or opens any graph: exactly one row, `ACTIVE`, for the journal's
store, naming the operation the journal already binds where it binds one,
with version 1 evidence that decodes against that operation. A missing,
malformed or foreign record refuses with `WYRELOG_E_POLICY` and the journal
byte-identical. Inside the bind transaction the authority names each
graph's `ACTIVE` operation. It refuses the selected graph and an already
bound sibling with `WYRELOG_E_POLICY` when that operation is not the one
the bind or the journal names (`tenant_restore_bind_authority_locked` in
`wyrelog/policy/store.c`), so only an unbound sibling whose operation
differs from the earlier read reaches the effect's compare, which answers
`WYRELOG_E_BUSY`, for a retry to re-read, as in the graph bind. No test
reaches that compare; the guard pins it by its text only. Every graph of
the tenant, not only the one being bound, is then proved at `READY_MAIN`
through the restore witness by its own record's evidence (see "Restore
witness"), with its stage re-verified. A substituted, hard-linked or
symlinked main, a main with mode 0644, a stray inventory entry or a
changed stage in any graph refuses the bind with the journal
byte-identical. The witness also refuses every `provision-*.sqlite` entry,
including one whose UUID differs from that graph's `ACTIVE` operation.
As on Linux, each bind re-reads every graph's stage.

Bind-all still refuses on macOS, so the daemon still answers a tenant
commit with 403 and the journal byte-identical. A `TENANT_BOUND` journal
that has not reached the COMMIT decision can be aborted on every host
(#1575). The general journal store CAS takes no journal at or past
`WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION`, so rollback writes each
of its steps through a writer scoped to that one shape
(`wyl_policy_store_offline_restore_tenant_bound_rollback_guarded`): a
ROLLBACK successor of the exact stored `TENANT_BOUND` record, with no
replacement row for the operation. The `ACTIVE` provisioning rows the bind
proved are never written; release deletes the bindings with the journal. On
macOS only a direct caller of the per-graph bind can leave such a journal
until bind-all opens in #1303 U6-12. The guard pins the gate,
the Darwin arm and its stale-operation `WYRELOG_E_BUSY`, the Apple-only
capture helper and evidence read, and the read's order (E_TENANT_BIND_GATE,
E_TENANT_BIND_ARM, E_TENANT_CAPTURE_HELPER, E_TENANT_PROVENANCE,
E_TENANT_RUN_PROVENANCE_ORDER). `macos/tenant/bind*` in
`tests/test-fact-offline-backup-source.c` cover it; each refusal there is
followed by the same bind succeeding once the damage is undone.

### macOS tenant stage sync

The tenant `SYNC_STAGED` step,
`wyl_fact_offline_restore_tenant_commit_sync_staged_run`, runs on macOS by
evidence (#1303 U6-2). Like the bind, it reads every graph's `ACTIVE`
record and evidence before it quiesces or opens any graph, so a record
without evidence refuses with `WYRELOG_E_POLICY` and the journal
byte-identical. Both the `BEGIN` and the `COMPLETE` transaction run
`tenant_bind_effect`, which re-proves every graph at `READY_MAIN` by its
own record's evidence. A substituted main is refused there with the
journal unchanged: in the selected graph before the attempt begins and
while it is `UNKNOWN`, and in a sibling before it begins. The same loop
re-proves a sibling while the attempt is `UNKNOWN`, but only the selected
graph is tested in that state. The selected graph's sync then compares the
authority's `ACTIVE` operation with the earlier read, answering
`WYRELOG_E_BUSY` when they differ, and captures, flushes and captures again
through the Apple-only evidence helpers. The Linux name-only calls stay
verbatim under `#else`. No test reaches that compare or damages a graph
between `tenant_bind_effect` and the sync's own captures: the positive
cases, which would refuse if an arm kept a name-only call, and the guard
cover those arms.

`tenant_commit_step_run` serves all six tenant steps and is open on
macOS. At U6-2 it refused `RETAIN`, `SYNC_ROLLBACK_FILE`,
`SYNC_RETAIN_DIR`, `PUBLISH` and `SYNC_PUBLISH_DIR` there with
`WYRELOG_E_POLICY` as the first statement after argument validation,
before the root writer lease or any read; U6-3 narrowed that refusal, as
below, and U6-4b removed it, so all six steps run on macOS since U6-4b.
Until then the effects of a refused step compiled on macOS but were
unreachable there, and a direct caller could leave a journal short of
publication; U6-2 to U6-4b ship together for that reason. A decided macOS
tenant journal is still reachable only by a direct library caller, because
tenant admission still refuses (#1303 U6-12). Since #1303 U6-5 the
completion proof and the v5 resume dispatcher run there (see "macOS tenant
completion proof and resume"), since #1303 U6-7 the replacement
reservation (see "macOS tenant replacement reservation") and since #1303
U6-8 the companion step (see "macOS tenant companion step"), and since
#1303 U6-9 selection and the replacements dispatcher (see "macOS tenant
select step"), and since #1303 U6-10 the v7 proof, `FINALIZE` and the
selected-cleanup dispatcher (see "macOS tenant v7 proof", "macOS tenant
FINALIZE step" and "macOS tenant selected-cleanup dispatcher"). So a direct
caller of the steps or of the dispatchers can bring the journal to v7 with
every graph's replacement selected, its `restore_selected` record carrying
the replacement evidence, and then every graph `FINALIZED`, the journal
still at v7. Promotion and the v8 proof still refuse on macOS (#1303
U6-11), and bind-all, tenant admission and
`wyl_fact_offline_restore_tenant_commit_resume_one` still refuse until
#1303 U6-12.

The guard pins the step's gate and the form and position of an interim
refusal, and couples such a refusal to porting: an admitted step may reach
no function that still names a name-only provisioned call or a Linux-only
tenant or cleanup shape outside an `#else` of `#ifdef __APPLE__`, and a
refused step must still reach one, so the refusal shrank as each step was
ported and went once all six were. The rules stay, so a refusal cannot
come back malformed or for a ported step. The effects each step reaches
are derived from its two store calls (E_TENANT_STEP_GATE,
E_TENANT_STEP_INTERIM, E_TENANT_STEP_EFFECTS, E_TENANT_STEP_PORTED,
E_TENANT_STEP_INTERIM_STALE). It also pins the three Darwin arms of the
sync and their stale-operation `WYRELOG_E_BUSY` (E_TENANT_SYNC_STAGED_ARM),
the Apple-only execute helper (E_TENANT_EXECUTE_HELPER), and the evidence
read of every tenant run open on macOS, before any quiesce, open or
transaction (E_TENANT_RUN_PROVENANCE_ORDER). `macos/tenant/commit-*` in
`tests/test-fact-offline-backup-source.c` cover the step, each refusal
followed by the same step succeeding once the damage is undone, and run in
their own meson suite, `fact-offline-restore-macos-tenant`.

### macOS tenant retain and rollback syncs

The tenant `RETAIN`, `SYNC_ROLLBACK_FILE` and `SYNC_RETAIN_DIR` steps run
on macOS by evidence (#1303 U6-3). They share one proof,
`tenant_retain_prove_graph`, which both transactions of each step run for
every graph: it compares the authority's `ACTIVE` operation with the
earlier read, answering `WYRELOG_E_BUSY` when they differ, and captures the
graph by its own record's evidence at its own slot, `READY_MAIN` before
its `RETAIN` and its rollback name once `RETAINED`. So a sibling already
retained is proved by its evidence at its own rollback name.

The `RETAIN` transaction flushes the stage again, renames the old main to
the rollback name with `RENAME_EXCL` and flushes the directory, each
execute running on an observation the same transaction has just proved by
evidence. The directory flush is not authorized first: the evidence
execute infers the `RETAINED_ROLLBACK` slot from that observation. A
pending `RETAIN` whose rename happened finds the main absent, proves the
old main at the rollback name and only flushes the directory; one whose
rename was lost, the old main back at the main name, renames again. The
rollback-side syncs flush the stage, the old main at the rollback name and,
for `SYNC_RETAIN_DIR`, the directory, each re-proved there afterwards.

As in the graph steps (U5-4), a damage present before a step begins is
refused in its `BEGIN` transaction with the journal byte-identical: a
substituted main, a substituted, symlinked, hard-linked or wrong-mode
object at the rollback name and evidence naming another volume by the
evidence capture, a record without evidence by the pre-read, and a stray
entry at the rollback name or a new object at the main name after `RETAIN`
by the transition's classification. A damage made after `BEGIN` is refused
by the `COMPLETE` transaction's preflight proof with the attempt kept
`UNKNOWN`. A failed rename or flush answers `WYRELOG_E_BUSY` with the
attempt `UNKNOWN`, and the retry completes it.

The shared step eligibility check follows the resume dispatchers' order.
A graph can run a step only after every sibling has reached that phase or
later. If a sibling still needs to RETAIN, an earlier graph's attempt to
sync its rollback file is refused before BEGIN and leaves the journal
unchanged. The same rule covers the directory syncs and publication
(#1577). A sibling with an UNKNOWN attempt blocks other graphs until it
can be recovered. An older journal with an UNKNOWN attempt ahead of
another graph may still be refused. The phase check does not replace
filesystem evidence checks when a sibling is already farther ahead.

At U6-3 `tenant_commit_step_run` refused on macOS only `PUBLISH` and
`SYNC_PUBLISH_DIR`, whose effects still reached a name-only execute and the
Linux post-publish shape; #1303 U6-4b removed that refusal, as below. The
guard pins the Darwin arm of the proof, its stale-operation
`WYRELOG_E_BUSY` and its slot (E_TENANT_RETAIN_PROVE_ARM), the three
executes of the `RETAIN` transaction, their ops, their order, the
observation each runs on and the proof before each (E_TENANT_RETAIN_ARM),
and the one execute of the rollback-side syncs
(E_TENANT_SYNC_ROLLBACK_ARM); the coupling rules above admit the three
steps together because they share the proof. `macos/tenant/retain/*` in
`tests/test-fact-offline-backup-source.c` cover them, each refusal followed
by the same step succeeding once the damage is undone, and run in their own
meson suite, `fact-offline-restore-macos-tenant-retain`, which the suite
above excludes.

### macOS tenant publication

The tenant `PUBLISH` and `SYNC_PUBLISH_DIR` steps run on macOS by evidence
(#1303 U6-4b). A graph not yet published is proved, as before, by
`tenant_retain_prove_graph` at its rollback name. A published one, the
selected graph after its rename and a published sibling in every
transaction, is proved by `tenant_publish_prove_published` in three steps.
First the unreserved post-publish shape (see "Restore replacement
evidence"): the new main by device, inode and size, the old main at this
restore's rollback name by the held `ACTIVE` evidence, at most the lock
beside them and nothing else, with no replacement UUID, since reservation
comes later; every `provision-*.sqlite` name is refused. Then the evidence
capture at `RETAINED_ROLLBACK`, and then the shape again. Before the first
of them it compares the authority's `ACTIVE` operation with the earlier
read and answers `WYRELOG_E_BUSY` when they differ, so a stale pre-read is
a retry, not a mapped refusal.

The shape's `WYRELOG_E_NOT_FOUND`, `WYRELOG_E_BUSY` and
`WYRELOG_E_INVALID` reach the caller as `WYRELOG_E_POLICY`, through the
same `darwin_post_publish_refusal` as the graph steps after U5-6: once the
stage has been renamed, an absent rollback name or a namespace that moved
under the root writer lease and quiescence is an operator wedge, not a
retry for that journal. On Linux the shape's own code passes through. The
v5 resume dispatcher (#1303 U6-5) returns that `WYRELOG_E_POLICY` as is
and never retries it in process (see "macOS tenant completion proof and
resume").

`PUBLISH` flushes the stage, the rollback file and the directory again,
renames the stage onto `facts.duckdb` and flushes the directory, through
the evidence execute on observations each proved just before; on Darwin
the rename is `renameatx_np` with `RENAME_EXCL`. A pending `PUBLISH` whose
rename happened finds the main present, proves the published namespace and
only flushes the directory; one whose rename was lost, the stage back at
its own name as after a power loss, renames again. `SYNC_PUBLISH_DIR`
flushes the directory once more and leaves the graph `PUBLISHED_DURABLE`.

A damage present before a step begins is refused in its `BEGIN`
transaction with the journal byte-identical. For a graph not yet
published: a stage byte changed in place by the stage reader's content
check, the same bytes on a new inode at the stage name by its exact open,
a file at the empty main name by the transition's classification as a
foreign main, so the no-replace rename is never reached, and a record
without evidence by the pre-read. For a published graph, the selected one
at `SYNC_PUBLISH_DIR` or a sibling at its `PUBLISH`: a substituted main
and extraneous entries such as a sidecar or a recreated stage are refused
by the closed inventory. The witness inside the shape refuses provisioning
names, a missing or substituted rollback object and evidence naming another
volume. A damage made after
`BEGIN` is refused by the `COMPLETE` transaction's preflight with the
attempt kept `UNKNOWN`. A failed rename or flush answers `WYRELOG_E_BUSY`
with the attempt `UNKNOWN`, and the retry completes it.

The guard pins the three arms of the proof, the stale compare before the
first, the shape's held operation and evidence, its refusal mapping and
the capture's slot (E_TENANT_PUBLISH_PROVE_ARM), and the three executes of
the effect, their ops, the observation each runs on and the proof before
each (E_TENANT_PUBLISH_ARM); `E_DARWIN_UNRESERVED_SHAPE` keeps the shape on
the graph shape's core. `macos/tenant/publish/rename/*` and
`macos/tenant/publish/dir/*` in `tests/test-fact-offline-backup-source.c`
cover the two steps, each refusal followed by the same step succeeding
once the damage is undone, and run in their own meson suites,
`fact-offline-restore-macos-tenant-publish` and
`fact-offline-restore-macos-tenant-publish-dir`, which
`fact-offline-restore-macos-tenant` excludes.

### macOS tenant completion proof and resume

The tenant completion proof,
`wyl_fact_offline_restore_tenant_commit_v5_prove_complete`, runs on macOS
by evidence (#1303 U6-5), opened in place. It takes the root writer lease
and binds the fact root, loads the journal and answers `WYRELOG_E_BUSY` for
a stale revision, then refuses with `WYRELOG_E_POLICY` a journal that is
not a decided tenant `COMMIT` at the `TENANT_BOUND` version, or one with a
graph not `PUBLISHED_DURABLE` with `FINALIZE` next. It encodes the journal,
opens the resolver and reacquires: the lease and resolver, the stored
record equal to the journal, the sealed tenant, and every graph's sealed
authority and its one provisioning record, `ACTIVE` under the journal's old
operation. After the held allocation the Apple-only read loads every
graph's `ACTIVE` record and evidence, before any graph is quiesced or
opened, as in the bind. Then, graph by graph, the drain deadline, the
quiescence and the directory open; then, graph by graph, the unreserved
post-publish shape (see "macOS tenant publication") by the held operation
and evidence. A second reacquire follows, and the journal is decoded from
the canonical bytes. Nothing is written.

There is no stale-operation `WYRELOG_E_BUSY` compare as in the tenant
publication proof. That compare exists for a transaction authority: the
operation the bind authority names inside a store transaction, which may
differ from the pre-read. The completion proof runs no transaction. Both
reacquires pin each record to the journal's old operation, the first
before the read and the second after the shape, and the read refuses
any other, so the held operation is the journal's by construction and a
changed record answers `WYRELOG_E_POLICY`, as on Linux.

Only the shape is wrapped in `darwin_post_publish_refusal`, so its
`WYRELOG_E_NOT_FOUND`, `WYRELOG_E_BUSY` and `WYRELOG_E_INVALID` answer
`WYRELOG_E_POLICY`: namespace damage the shape detects is an operator
wedge. Every other refusal passes through with its own code, among them
the drain and deadline `WYRELOG_E_BUSY`, the reacquires' and the
evidence read's `WYRELOG_E_POLICY`, and `WYRELOG_E_IO` and
`WYRELOG_E_NOMEM`, so drain contention stays a retry. Unlike the graph
proofs, the directory open and the evidence decode are not mapped.

The v5 resume dispatcher, `wyl_fact_offline_restore_tenant_commit_v5_run`,
is open on macOS since #1303 U6-5 by its gate alone; the body is shared
and has no platform arm. Each round reloads the journal and the stored
record and answers `WYRELOG_E_BUSY` unless both are at the expected
revision and the record holds the journal's bytes. It then selects among
the eligible steps an `UNKNOWN` attempt first, then the lowest rank;
`step_eligible` already makes every sibling of an `UNKNOWN` attempt
ineligible, so that attempt is the only candidate. It runs the ported
step, and once every graph is `PUBLISHED_DURABLE` returns the
completion proof. A spent drain deadline answers `WYRELOG_E_BUSY` before
any step or the proof. Every refusal of a step or of the proof is
returned as is, with no retry in process, so a published proof's
`WYRELOG_E_POLICY` wedge reaches the caller unchanged and a second run
answers it again.

Lowest-rank selection completes the splits that journal-order selection
would wedge (#1577, see "macOS tenant retain and rollback syncs"): with
the first graph in journal order one step ahead, at phases (2,1), (3,2)
and (4,3), it runs the second graph's step first. The split (5,4)
completes in either order. `macos/tenant/v5/dispatch/mixed/*` pin all
four. A dispatcher handed a journal that direct steps have already
wedged still runs every step that stays eligible, lowest rank first, and
in each wedge that #1577 records this takes the graph ahead on to
`PUBLISHED_DURABLE`. Once no unfinished graph has an eligible step it
refuses with `WYRELOG_E_POLICY`, the steps it ran journaled. No test
reaches this; it follows from `step_eligible`.

The replacements dispatcher in `offline-restore-resume-private.c`, which
reaches the reservation, the companion sync and selection, is open on
macOS since #1303 U6-9 (see "macOS tenant select step"), and so is the
selected-cleanup dispatcher there, which reaches `FINALIZE` and promotion,
since #1303 U6-10 (see "macOS tenant selected-cleanup dispatcher"). The
one tenant dispatcher there that still refuses off Linux behind `#ifndef
__linux__` is `wyl_fact_offline_restore_tenant_commit_resume_one`, which
the daemon's tenant resume calls. The reservation runs on macOS since
#1303 U6-7, the companion sync since U6-8, selection since U6-9, and the
v7 proof and `FINALIZE` since U6-10, each also by direct call (see "macOS
tenant replacement reservation", "macOS tenant companion step", "macOS
tenant select step", "macOS tenant v7 proof" and "macOS tenant FINALIZE
step"), and bind-all and tenant admission refuse until U6-12 (see "Commit
admission (macOS)").

The guard pins the proof's gate (E_TENANT_V5_PROVE_GATE); its three
Darwin arms, the shape's arguments and refusal mapping, its order
between the two reacquires, and the evidence read after the first
(E_TENANT_V5_PROVE_ARM); and that nothing it reaches still names an
unported call outside an `#else` (E_TENANT_V5_PROVE_PORTED).
E_TENANT_RUN_PROVENANCE_ORDER now takes anchors per run, the directory
open for the proof, and still requires every anchor, a quiesce and, for
a transactional run, the effect call. Every tenant dispatcher in the
resume source is either open or fenced to Linux (E_TENANT_RESUME_FENCE).
The v5 dispatcher's shared body holds no preprocessor conditional
(E_TENANT_V5_RUN_ARMS), calls each of the six steps once and returns the
proof (E_TENANT_V5_RUN_STEPS), reaches the store only through the journal
and record loads and reads no graph itself (E_TENANT_V5_RUN_DIRECT), and
returns a step's refusal right after the step switch, with no compare of
`rc` against a refusal and no `continue` or `goto` after the switch
(E_TENANT_V5_RUN_NO_RETRY). The absence of a stale compare in the proof,
and of a retry on the selection path or inside a step's case, rest on
the code and review, not on the guard.
`macos/tenant/v5/prove/*` in `tests/test-fact-offline-backup-source.c`
cover the proof, each refusal followed by the same proof succeeding once
the damage is undone, and `macos/tenant/v5/dispatch/*` the dispatcher: a
full run, the four splits, a lost commit response with a store restart,
an `UNKNOWN` attempt, a namespace wedge and a spent deadline. They run in
their own meson suites, `fact-offline-restore-macos-tenant-v5-prove` and
`fact-offline-restore-macos-tenant-v5-dispatch`, which
`fact-offline-restore-macos-tenant` excludes.

### macOS tenant replacement reservation

The tenant replacement reservation,
`wyl_fact_offline_restore_tenant_reserve_replacements_run`, runs on macOS
by evidence (#1303 U6-7), opened in place. Its shared body is unchanged: it
takes the root writer lease and binds the fact root, answers
`WYRELOG_E_BUSY` unless the stored record holds the journal's bytes at the
expected revision, and refuses with `WYRELOG_E_POLICY` a journal that is
not a decided tenant `COMMIT` at the `TENANT_BOUND` version, or one with a
graph not `PUBLISHED_DURABLE` with `FINALIZE` next and its attempt
completed. After the held allocation the Apple-only read loads every
graph's `ACTIVE` record and evidence, before any graph is quiesced or
opened and so before the transaction, as in the other tenant runs. Then,
graph by graph, the drain deadline, the quiescence and the directory open,
and one store transaction,
`wyl_policy_store_tenant_restore_reserve_replacements_with_effect`. It
pins the record, rereads the bind authority, draws one replacement UUID
per graph and runs the effect, `tenant_reserve_effect`, before it binds
the v6 (`TENANT_REPLACEMENTS`) journal, swaps the record and inserts one
`reserved` row per graph, without evidence. It adds no provisioning row
and touches no file in any graph directory.

The effect proves every graph twice, in two passes, under the lease, the
resolver, its authority and the runtime. Its shared checks refuse with
`WYRELOG_E_POLICY` a missing replacement or `ACTIVE` operation, a held
graph that is not the journal's, a graph no longer `PUBLISHED_DURABLE`
with `FINALIZE` next, and an `ACTIVE` operation other than the journal's
old one. Its Apple arm then proves the published namespace by
`wyl_fact_graph_restore_darwin_post_publish_shape_open`, the graph shape,
with the held operation and evidence, the restore operation, the
replacement being reserved, the old and new mains and the logical size;
its `#else` keeps the Linux reserved shape. The graph shape is chosen over
the unreserved one for symmetry with a graph restore's `reserved` phase,
which the graph companion recovery proves by the same entry, and because
it refuses a replacement equal to the old operation and one that is not a
well-formed UUID. The replacement UUID is not what keeps the replacement's
provisioning name out: the closed post-publish inventory admits
`facts.duckdb`, the rollback name and the transition lock and nothing
else, so it refuses every `provision-*.sqlite`, whatever its UUID (see
"Restore replacement evidence"). The commit steps leave the lock,
`facts.duckdb.lock`, in each graph's directory, and the reservation
proves with it there.

As in the completion proof, there is no stale-operation `WYRELOG_E_BUSY`
compare. The read refuses an `ACTIVE` record other than the journal's old
operation, and the transaction's bind authority refuses one too, so the
operation the effect receives equals the held one by construction; an
`ACTIVE` record that changes between the read and the transaction answers
`WYRELOG_E_POLICY`, as on Linux.

Only the shape is wrapped in `darwin_post_publish_refusal`, so its
`WYRELOG_E_NOT_FOUND`, `WYRELOG_E_BUSY` and `WYRELOG_E_INVALID` answer
`WYRELOG_E_POLICY`. That includes a transient busy observation inside the
namespace check, such as `EBUSY` from the directory or a root or directory
change under it: after `SYNC_PUBLISH_DIR` every locator refusal of the
published namespace is an operator wedge (#1303 U5-6). Every other refusal
passes through with its own code: the lease, the drain and deadline
`WYRELOG_E_BUSY`, the runtime and authority checks, the evidence read's
`WYRELOG_E_POLICY`, `WYRELOG_E_IO` and `WYRELOG_E_NOMEM`, the shape's own
included, and a UUID collision's `WYRELOG_E_CONFLICT`. A store result
other than applied answers `WYRELOG_E_BUSY`. Unlike a refused step after a
commit, a reservation refused before its commit commits nothing: the
effect runs inside the transaction before the journal swap and the
inserts, so the journal stays at v5 with no replacement row. A
`WYRELOG_E_POLICY` there is still a wedge, but no journal or store state
needs repair: the operator inspects the graph, undoes any damage and
re-issues the same call at the same revision. A dispatcher must not retry
it. A lost commit response differs: the run answers
`WYRELOG_E_IO` while v6 is already durable at the next revision, so the
caller reloads the journal before it re-issues anything.

Since #1303 U6-9 the replacements dispatcher reaches the reservation on
macOS: it runs the reservation, then the companion step for one `reserved`
row at a time and then selection, and since #1303 U6-10 ends with the v7
proof's answer, `WYRELOG_E_OK` with the stored v7 journal (see "macOS
tenant select step" and "macOS tenant v7 proof"). No code outside
the tests calls that dispatcher, and
`wyl_fact_offline_restore_tenant_commit_resume_one`, bind-all and tenant
admission are closed (#1303 U6-12), so a macOS tenant journal reaches the
reservation only through a direct library call of the reservation or of
the dispatcher. A direct call of the reservation stops at v6 with every
row `reserved` and no evidence until the companion step binds each row
(see "macOS tenant companion step"); U6-7 shipped with U6-8 for that
reason. The completion proof, the v5 dispatcher and every
tenant step refuse a v6 journal on its version.

The guard pins the run's gate (E_TENANT_RESERVE_GATE); that the effect is
compiled for macOS, its one Darwin arm, the shape's arguments and refusal
mapping, the two passes, the shared `ACTIVE` compare and the runtime check
before the arm, and no `WYRELOG_E_BUSY` in it (E_TENANT_RESERVE_ARM); one
store call, made on macOS, naming the effect, since the port closure
cannot follow a function pointer (E_TENANT_RESERVE_EFFECTS); and that
nothing the run or the effect reaches still names an unported call outside
an `#else` (E_TENANT_RESERVE_PORTED). The run is the fourth entry of the
evidence read's order rule (E_TENANT_RUN_PROVENANCE_ORDER), which now also
requires, for every tenant run open on macOS, the clear of the held
evidence as a statement of its own directly in an unconditional cleanup
loop, so every refusal after the read releases it. That rule is textual:
it does not yet refuse the clear inside a nested conditional such as
`#if 0`, a `continue` or `break` before it, or the clear moved into a
loop after `g_free (held)`, which is a follow-up.
`macos/tenant/reserve/*` in `tests/test-fact-offline-backup-source.c` cover
the reservation, each refusal followed by the same reservation committing
once the damage is undone: a stale revision, a held lease and a spent
drain; a graph not yet durable; a substituted main on either graph; a
parked rollback name; stray entries; missing and wrong evidence; a stale
`ACTIVE` record; a provisioning name that appears inside the transaction,
before the first pass and before the second, which pins the closed
inventory there, not the shape choice; a lost commit response with a store
restart; the transition lock; and the v6 boundary: a replay, the
completion proof, the v5 dispatcher and one tenant step refuse it. The
replacements dispatcher, which advances such a journal since U6-9, has its
own cases (see "macOS tenant select step"). They run in their own meson
suite, `fact-offline-restore-macos-tenant-reserve`, which
`fact-offline-restore-macos-tenant` excludes. On macOS the effect's own
`ACTIVE` compare is unreachable, since the read and the bind authority
refuse first, so only the guard and the Linux suites cover it; no case
holds a graph open in the runtime or reaches an `WYRELOG_E_IO` or
`WYRELOG_E_NOMEM` pass-through from the shape. No tenant case damages
the lock: only the graph restore's `old-main-as-lock` cases refuse the
old main at the lock, through the same inventory, and no macOS case
covers a lock of the wrong type, link count, owner or mode.

### macOS tenant companion step

The tenant companion step,
`wyl_fact_offline_restore_tenant_companion_sync_run`, runs on macOS by
evidence (#1303 U6-8), opened in place: its gate now refuses only off
Linux and macOS. It is the tenant form of the graph companion step (see
"Restore replacement evidence"): for the one graph the caller names it
binds the replacement main by evidence and advances that graph's
replacement row from `reserved` to `companion_synced`. The journal never
changes, and the run returns the stored v6 journal at the same revision.

The shared Linux and macOS prologue takes the root writer lease and binds
the fact root. Like reservation, it answers `WYRELOG_E_BUSY` when the
journal's revision differs from the expected revision or its canonical
bytes differ from the separately loaded stored record. Callers can
reload the journal and retry. For a matching snapshot, the prologue
requires a decided tenant `COMMIT` at the `TENANT_REPLACEMENTS` (v6)
version with at least one graph and answers `WYRELOG_E_POLICY` if that
check fails. The store checks each graph's state, next step and attempt
both in `wyl_policy_store_tenant_restore_replacement_rows_load`, which the
step runs first, and in `tenant_restore_v6_published_locked`, which the
evidence setter and the companion transaction each run: every graph
`PUBLISHED_DURABLE` with `FINALIZE` next, nothing pending and its attempt
completed. After the held allocation the Apple-only read,
`tenant_darwin_provenance_load_all`, loads every graph's `ACTIVE` record
and evidence before any graph is quiesced or opened, as in the other
tenant runs. Then, graph by graph, the drain
deadline, `tenant_commit_v6_quiesce`, now compiled for macOS as well as
Linux, and the directory open.

Under the lease and every graph's quiescence, and before the store call,
the Apple-only `tenant_darwin_companion_evidence` binds the named graph.
It selects the first journal graph with that ID, so a graph the journal
does not name answers `WYRELOG_E_POLICY` before the rows are loaded or any
main is read. It loads the v6 rows by
`wyl_policy_store_tenant_restore_replacement_rows_load` and requires the
selected row to be that graph's. Then `check_runtime` for the graph, and
the published namespace by
`wyl_fact_graph_restore_darwin_post_publish_shape_open`, the graph shape,
with the held `ACTIVE` operation and evidence, the restore operation, the
graph's replacement, the old and new mains and the logical size. The
shape proves the pins only; the capture or the compare proves the bytes.
The selected row starts in one of four states, or carries, in either
phase, evidence that is not this main's:

- `reserved` without evidence: the step captures, decodes, sets, re-reads
  and compares, as below, and the transaction advances the row
  (`APPLIED`).
- `reserved` with evidence, after a crash past the setter or a lost
  setter response: no recapture; the stored bytes are compared and the
  transaction advances the row (`APPLIED`).
- `companion_synced` with evidence: the stored bytes are compared again,
  and the transaction runs the effect and writes nothing
  (`UNCHANGED_REPLAY`); the run answers `WYRELOG_E_OK`.
- `companion_synced` without evidence: `WYRELOG_E_POLICY` before the
  shape, so the main is never read, and nothing is recaptured; an
  operator wedge.
- Evidence of either phase that is not this main's, such as another
  graph's bytes written through the setter, which does not decode them:
  `WYRELOG_E_POLICY` at the compare, before the transaction; an operator
  wedge, since the evidence is write-once.

Only while the row has no evidence, the step captures it by
`wyl_fact_graph_directory_capture_darwin_replacement_evidence` against the
journal's staged identity, logical size and checksum, decodes it by
`wyl_fact_graph_darwin_evidence_decode` against the graph's replacement,
writes it once by
`wyl_policy_store_tenant_restore_replacement_set_darwin_evidence` and
re-reads the rows, requiring the row still the graph's, still `reserved`
and holding exactly the bytes it set. On both paths it then compares the
row's stored evidence, 56 bytes, by
`wyl_fact_graph_directory_compare_darwin_replacement_evidence` on a fresh
descriptor, and hands out a reference to the bytes the store loaded, never
the run's own copy. A capturing run therefore reads the main twice, by the
capture and by the compare; the double read is kept, as in the graph
companion step, so the compare always proves the bytes the store holds.

The shape, the capture, the decode and the compare are each wrapped in
`darwin_post_publish_refusal`, so their `WYRELOG_E_NOT_FOUND`,
`WYRELOG_E_BUSY` and `WYRELOG_E_INVALID` answer `WYRELOG_E_POLICY`,
including a transient busy while the main is hashed: after
`SYNC_PUBLISH_DIR` every locator refusal is an operator wedge. The
setter's `WYRELOG_E_INVALID` and `WYRELOG_E_NOT_FOUND`, and a `STALE`,
`NOT_FOUND` or `CONFLICT` result, answer `WYRELOG_E_POLICY` under the
held lease and quiescence; its other errors pass through. The rows load's
`WYRELOG_E_BUSY` for a changed record passes through; under the held
lease no case reaches it. Every other refusal passes through with its own
code: the lease, the drain and deadline `WYRELOG_E_BUSY`, the runtime and
authority checks, and the evidence read's `WYRELOG_E_POLICY`,
`WYRELOG_E_IO` and `WYRELOG_E_NOMEM`. On macOS the store refuses with
`WYRELOG_E_POLICY`, before the effect, a selected row without evidence
(see "Tenant restore replacement evidence"), and a store result other
than `APPLIED` or `UNCHANGED_REPLAY` answers `WYRELOG_E_BUSY`.

The store call,
`wyl_policy_store_tenant_restore_companion_sync_with_effect`, runs the
effect, `tenant_companion_effect`, inside the policy transaction, on a
replay too. Its Apple arm refuses with `WYRELOG_E_POLICY` unless the
selected row carries evidence equal to the bytes the run compared. Then,
for every row: the row and the held graph must be the journal's graph at
that position, a row without evidence must be `reserved`, and evidence a
row carries must decode against that graph's own replacement, so bytes
copied from a sibling refuse. It then proves every graph's published
namespace in two passes, each graph by `wyl_fact_root_writer_lease_verify`,
`wyl_fact_graph_resolver_revalidate`,
`wyl_fact_root_writer_lease_authorizes_resolver`, `check_runtime` and the
graph shape, wrapped as above, as the reservation proves it. The held
operation is the journal's by construction, so there is no
stale-operation `WYRELOG_E_BUSY`. A sibling's evidence is decoded, not
hashed again: its own companion step compared it. So the effect does not
prove that a sibling's evidence still names its main; the macOS
selection step compares every row's stored evidence on a fresh descriptor
before it deletes the old `ACTIVE` records (see "macOS tenant select
step"). The `#else` keeps the Linux body.

Nothing on disk changes: the step renames, links and unlinks nothing, and
the transition lock stays in place. The transaction changes only the
selected row's phase and `updated_at`, and only from `reserved`.

The crash windows each leave a state the same call resumes:

- before the capture: the row stays `reserved` without evidence, and the
  rerun captures;
- after the evidence is stored: the row is `reserved` with evidence, and
  the rerun compares it without recapture;
- a lost setter response, durable but answered `WYRELOG_E_IO`: after a
  store restart the row is `reserved` with evidence, and the rerun
  compares it without recapture;
- a lost sync response, durable but answered `WYRELOG_E_IO`: after a
  store restart the row is `companion_synced`, and the rerun is the
  store's `UNCHANGED_REPLAY` and answers `WYRELOG_E_OK`.

A macOS caller reaches the step by a direct call, one graph at a time,
or, since #1303 U6-9, through the replacements dispatcher, which runs it
for each `reserved` row in journal order (see "macOS tenant select step").
`wyl_fact_offline_restore_tenant_commit_resume_one` refuses behind
`#ifndef __linux__`. With every row `companion_synced`, the tenant
`FINALIZE`, which requires a v7 journal, promotion and
`wyl_fact_offline_restore_tenant_commit_resume_one` each refuse with
`WYRELOG_E_POLICY` and leave the journal byte for byte, while selection
and the replacements dispatcher select the vector.

The guard pins the run's gate, and that no store call precedes it
(E_TENANT_COMPANION_GATE). It pins the effect: compiled for macOS, its one
Darwin arm, the equality of the selected row's evidence with the compared
bytes, the per-row synced check and decode against the row's own
replacement, the four authority calls and the shape in each of the two
passes, the shape's arguments and refusal mapping, and no
`WYRELOG_E_BUSY` (E_TENANT_COMPANION_ARM). It pins the helper: Apple-only,
the synced-without-evidence refusal before any read of the main,
`check_runtime` before the shape, the capture, decode, setter and re-read
once each and in that order only while the row has no evidence, the
setter mapping, the re-read's still-`reserved` and equal-bytes checks, the
one compare after that branch, the replacement UUID passed to the
capture, decode and compare, the wrapped calls, the hand-out by
`g_bytes_ref` of the store-loaded row after the compare, and one call of
the helper on macOS, after the first directory open and before the store
call (E_TENANT_COMPANION_EVIDENCE). It pins one store call, made on
macOS, naming the effect (E_TENANT_COMPANION_EFFECTS), and that nothing
the run or the effect reaches on macOS names an unported call or a Linux
companion shape outside an `#else` (E_TENANT_COMPANION_PORTED). The run
is the fifth entry of the evidence read's order rule
(E_TENANT_RUN_PROVENANCE_ORDER), and `tenant_commit_v6_quiesce` is one of
its quiesce calls. The self-test holds 36 mutants under these five codes,
and four more for the run under E_TENANT_RUN_PROVENANCE_ORDER and
E_TENANT_HELD_ALLOC.

`macos/tenant/companion/*` in `tests/test-fact-offline-backup-source.c`
cover the step from a v6 journal with both graphs, alpha and zeta,
reserved. Most refusals end with the same step for alpha committing once
the damage is undone. They run in their own meson suite,
`fact-offline-restore-macos-tenant-companion`, which
`fact-offline-restore-macos-tenant` excludes: 19 cases, 61.1 seconds alone
and 166.2 inside the full run on one Apple M2 Max.

- `step/applied` expects `WYRELOG_E_BUSY` for a stale revision either way,
  a held lease and a spent drain. Alpha and then zeta sync. Every main,
  rollback name and lock keeps its identity, and the namespace still
  contains only the expected files. `FINALIZE`, promotion and `resume_one`
  refuse with the journal unchanged.
- `step/replay`: a synced row compares again and replays with the same
  bytes, without recapture.
- `step/crash-before-capture`, `step/resume-after-evidence`,
  `step/lost-setter-response` and `step/lost-sync-response`: the four
  crash windows above.
- `step/lock`: the lock is admitted and left in place, and the effect
  passes each graph once on its first pass.
- `refuse/substituted-main`: a same-bytes main on a new inode, before the
  capture and at the compare.
- `refuse/intruder`: the replacement's own provisioning name.
- `refuse/second-pass`: a stray placed in alpha after the first pass has
  proved alpha, refused by the second pass.
- `refuse/rollback-missing`: a parked rollback name on the selected graph
  and on its sibling.
- `refuse/wrong-phase`: a v5 journal, refused by the version check before
  any graph is read.
- `refuse/synced-without-evidence`: refused before the main is read.
- `refuse/foreign-evidence`: zeta's evidence written to alpha through the
  setter.
- `refuse/evidence-swapped`: the stored bytes replaced after the capture by
  bytes that still decode; the compare passes on the bytes the run
  re-read before the swap, and the effect's equality refuses.
- `refuse/tampered-evidence`: stored bytes that still decode against the
  replacement but name another file; only the compare refuses, before the
  transaction.
- `refuse/sibling-damaged`: zeta's main substituted, zeta synced without
  evidence and zeta synced with alpha's bytes, each refused by the effect.
- `refuse/unknown-graph`: a graph the journal does not name.
- `refuse/capture-busy`: the locator's busy while it hashes the main.

Residual risks and known gaps:

- The effect proves each main's pins, not its bytes. A rewrite in place
  that keeps the inode, size, link count, owner and mode between the
  compare and the transaction is excluded only by the root writer lease
  and every graph's quiescence.
- Foreign evidence and a synced row without evidence are permanent
  operator wedges: the evidence is write-once and a synced row takes
  none, so only a raw write clears either.
- Two checks are covered by the guard only: the re-read's
  still-`reserved` check, since no other writer can advance the row under
  the held lease, and the setter's mapping, since no case drives the
  setter to one of the mapped answers inside the run.
- Some defensive checks are covered by neither the guard nor a test: the
  effect's NULL tests, of the selected row's evidence and of the bytes the
  run handed it, and its per-row identity check against the journal graph
  and the held key; and the helper's graph-identity checks on both rows
  loads and its re-read NULL test. They are unreachable: the store's row
  scan already enforces journal order and graph IDs, the store refuses a
  row without evidence before the effect, and the helper always hands out
  bytes on success. Were the NULL tests removed, `g_bytes_equal` would
  still refuse a NULL argument through its `g_return_val_if_fail`,
  logging a critical, unless GLib is built with `G_DISABLE_CHECKS`.
- No case holds a graph open in the runtime or reaches an `WYRELOG_E_IO`
  or `WYRELOG_E_NOMEM` pass-through from the shape, the capture or the
  compare.
- The store's in-transaction checks of the `ACTIVE` records are not
  reached on macOS: the evidence read refuses a changed record first, and
  no case changes one.
- `step/lock` checks the lock's identity before and after the step, not
  its presence inside the effect.
- The suite's time on the macos-latest CI runner is not measured yet.

### macOS tenant select step

The tenant selection,
`wyl_fact_offline_restore_tenant_select_replacements_run`, runs on macOS by
evidence (#1303 U6-9), opened in place: its gate now refuses only off Linux
and macOS. It is the tenant form of the graph selection (see "Restore
replacement evidence"): with every graph's replacement row
`companion_synced`, it selects every replacement in one policy transaction
and takes the journal from v6 to v7 (`TENANT_SELECTED`,
`replacement_selected_pending_cleanup`).

Its shared prologue is unchanged. It takes the root writer lease and binds
the fact root, then answers `WYRELOG_E_POLICY` unless the journal is at the
expected revision, the stored record holds its canonical bytes, and it is a
decided tenant `COMMIT` at the `TENANT_REPLACEMENTS` (v6) version with at
least one graph. A stale revision therefore answers `WYRELOG_E_POLICY`, as
on Linux, where the replacements dispatcher's own reload answers
`WYRELOG_E_BUSY` (#1589); changing either would change the Linux body,
which stays byte for byte. After the held allocation the Apple-only read,
`tenant_darwin_provenance_load_all`, loads every graph's `ACTIVE` record
and evidence before any graph is quiesced or opened. Then, graph by graph,
the drain deadline, `tenant_commit_v6_quiesce` and the directory open.

Under the lease and every graph's quiescence, and before the store call,
the Apple-only `tenant_darwin_select_evidence` loads the v6 rows by
`wyl_policy_store_tenant_restore_replacement_rows_load`, refuses a row
count other than the graph count, and walks every graph in two loops.

The first loop does no I/O. For each graph it requires the row at that
position to be the journal graph's, `companion_synced`, and to carry
evidence of the envelope size, 56 bytes; the held `ACTIVE` operation to be
the journal's old one; and the old `ACTIVE` evidence rebuilt by
`wyl_fact_graph_darwin_evidence_rebind` from the row's bytes, the graph's
replacement, the journal's old operation and old main file ID to equal the
held `ACTIVE` evidence. Any failure answers `WYRELOG_E_POLICY`, so a wedge
on any row refuses before any main is hashed. The rebuild is not needed
for the bytes' sake: the rebuilt evidence differs from the row's only in
its operation and file ID, and the second loop's shape (by the held
`ACTIVE` evidence) and compare (by the row's bytes) already refuse a row
whose volume or graph directory is not the held one. It is kept because it
refuses that row before any read, and because it checks the premise
`FINALIZE` depends on, that the old evidence can be rebuilt from the
replacement evidence and the journal, against the stored bytes of the very
record the transaction is about to delete (see "Restore replacement
evidence").

The second loop, for every graph in journal order: `check_runtime`, the
published namespace by
`wyl_fact_graph_restore_darwin_post_publish_shape_open`, the graph shape,
with the held `ACTIVE` operation and evidence, the restore operation, the
graph's replacement, the old and new mains and the logical size, and the
row's stored bytes compared by
`wyl_fact_graph_directory_compare_darwin_replacement_evidence` on a fresh
descriptor. Every row is compared, not only the one a companion step last
compared, which discharges the companion effect's gap (see "macOS tenant
companion step"): a sibling's evidence that still decodes but names
another file is refused here. Only after the second loop does the helper
hand the rows, as loaded and compared, to the run. On any refusal it hands
out nothing.

The shape and the compare are wrapped in `darwin_post_publish_refusal`, so
their `WYRELOG_E_NOT_FOUND`, `WYRELOG_E_BUSY` and `WYRELOG_E_INVALID`
answer `WYRELOG_E_POLICY`, including the locator's busy while it hashes a
main: after `SYNC_PUBLISH_DIR` every locator refusal is an operator wedge.
Every other refusal passes through with its own code: the lease, the drain
and deadline `WYRELOG_E_BUSY`, the runtime and authority checks, the
evidence read's and the rows load's answers, `WYRELOG_E_IO` and
`WYRELOG_E_NOMEM`. A store result other than `APPLIED` answers
`WYRELOG_E_BUSY`.

The store call, `wyl_policy_store_tenant_restore_select_with_effect`, pins
the record, requires every graph `PUBLISHED_DURABLE` with `FINALIZE` next,
nothing pending and its attempt completed, and one replacement row per
graph. On macOS it refuses with `WYRELOG_E_POLICY`, before the effect, a
selection in which any row has no evidence. It then runs the effect,
`tenant_select_effect`, compiled for Linux and macOS. The effect's Apple arm
refuses with `WYRELOG_E_POLICY` rows or compared rows of another count, and
then, for every row, a row that is not the journal graph's or the held
graph's, a row without evidence, and a row whose bytes differ from the
compared bytes at the same position. Then it proves every graph's published
namespace in two passes, each graph by `wyl_fact_root_writer_lease_verify`,
`wyl_fact_graph_resolver_revalidate`,
`wyl_fact_root_writer_lease_authorizes_resolver`, `check_runtime` and the
graph shape, wrapped as above: the last proof of each old main before the
store deletes its `ACTIVE` record. The held operation is the journal's by
construction, so there is no stale-operation `WYRELOG_E_BUSY`. The effect
does not rebuild the old evidence again: every input is already pinned
inside the transaction, the row's bytes by the equality, the `ACTIVE`
evidence by the provisioning immutable trigger, and the journal by the
canonical compare, so a rebuild there would recompute the same values. The
`#else` keeps the Linux body. After the effect the store swaps the v7
journal, copies each row's evidence into the graph's `restore_selected`
record by a subquery, deletes the old `ACTIVE` record, advances every row,
and validates the rows (see "Tenant restore replacement evidence").

Nothing on disk changes: selection renames, links and unlinks nothing, and
the transition lock stays in place.

The starting states, all rows in journal order, v6 at the expected
revision:

- every row `companion_synced` with its own evidence, intact on disk:
  selection commits v7 at the next revision (`APPLIED`);
- a row still `reserved`, with or without evidence: `WYRELOG_E_POLICY` in
  the first loop, before any main is read;
- a `companion_synced` row without evidence, with bytes that do not decode
  against its replacement, or with bytes whose rebuilt old evidence
  differs from the held `ACTIVE` evidence: `WYRELOG_E_POLICY` in the first
  loop;
- a row whose bytes decode and rebuild but name another file, or a
  namespace that the shape refuses: `WYRELOG_E_POLICY` in the second loop,
  before the transaction;
- a row changed after its compare: `WYRELOG_E_POLICY` from the effect's
  equality, and the transaction rolls back.

Each refusal leaves the journal, the rows and the provisioning records as
they were, and the same call commits once the damage is undone. A
corrupted row is an operator wedge, since the evidence is write-once.

Selection has no replay. The store has no `UNCHANGED_REPLAY` for it, as on
Linux. The crash windows:

- before or during the compares: nothing is written, and the rerun
  selects;
- after every compare, before the transaction: nothing is written, and the
  rerun selects;
- inside the effect: the transaction rolls back, and the rerun selects;
- a lost commit response, durable but answered `WYRELOG_E_IO`: after a
  store restart the journal is v7, and a rerun at the earlier or at the
  selected revision answers `WYRELOG_E_POLICY`, on the revision or on the
  version. The caller
  reloads the journal rather than retrying; a durable v7 means the
  selection committed.

The replacements dispatcher,
`wyl_fact_offline_restore_tenant_replacements_run`, is open on macOS since
#1303 U6-9 by its gate alone; the body is shared and has no platform arm.
Each round reloads the journal and the stored record and answers
`WYRELOG_E_BUSY` unless both are at the expected revision and the record
holds the journal's bytes. On v5 (`TENANT_BOUND`) it runs the completion
proof and the reservation; on v6 it runs the companion step for the first
`reserved` row in journal order, reloading the phases before and after,
and once every row is `companion_synced` runs selection; on v7 it returns
`wyl_fact_offline_restore_tenant_commit_v7_prove_selected`. It is limited
to the graph count plus two steps, exactly the reservation, one companion
step per graph and selection. Every refusal of a step is returned as is,
with no retry in process.

Since #1303 U6-10 the v7 proof runs on macOS (see "macOS tenant v7
proof"), so a dispatcher run on macOS that reaches v7 returns the v7
proof's result, as on Linux: `WYRELOG_E_OK` with the stored v7 journal.
The proof writes nothing, so a later run at the v7 revision repeats it and
answers the same, until the first `FINALIZE` of a graph begins. After that
a run at the v7 revision answers `WYRELOG_E_BUSY` from the reload (#1589),
and a run at the current revision reaches the proof, which refuses with
`WYRELOG_E_POLICY`. That repeat also resolves a lost selection response:
the caller reloads the journal and runs the dispatcher at the v7 revision.
Every `WYRELOG_E_POLICY` from the dispatcher is now a refusal, of a step or
of the dispatcher's own checks: a journal that is not a decided tenant
`COMMIT` with at least one graph, one whose policy generation is published
or whose lifecycle handoff is complete, a version other than v5, v6 or v7,
a graph count that changed between rounds, a spent step limit, or a step
that did not advance. The comment on the
dispatcher's declaration does not list these refusals. The dispatcher
never calls `FINALIZE`. No code outside the tests calls the replacements
dispatcher, and it is the only caller of the v7 proof outside the tests,
so on macOS only a direct library caller reaches either while bind-all,
tenant admission and `resume_one` refuse there (#1303 U6-12).

The guard pins the selection's gate, and that no store call precedes it
(E_TENANT_SELECT_GATE). It pins the effect: compiled for macOS, its one
Darwin arm, the length checks, one row loop before the two passes that
refuses unless each row carries the compared bytes at the same index and
leaves only by that refusal, the four authority calls and the shape in each
pass, the shape's arguments and refusal mapping, no `WYRELOG_E_BUSY`, and no
read of the companion step's evidence (E_TENANT_SELECT_ARM). It pins the
helper: Apple-only, one rows load and the count check, exactly two loops
over every graph, the first loop's row checks, old-operation pin and rebuild
with its arguments, and the second loop's `check_runtime`, shape and
compare, each a statement of its own in that order and wrapped, neither loop
leaving early or singling out a row by its index, the rows handed out only
after the second loop, and one call of the helper on macOS, after the first
directory open and before the store call (E_TENANT_SELECT_EVIDENCE). It pins
one store call naming the effect and the compared rows handed to it on macOS
(E_TENANT_SELECT_EFFECTS), and that nothing the run or the effect reaches on
macOS names an unported call outside an `#else` (E_TENANT_SELECT_PORTED).
The run is the sixth entry of the evidence read's order rule
(E_TENANT_RUN_PROVENANCE_ORDER). The self-test holds 50 mutants under the
five selection codes, three of them a row skipped behind a `//` or `/*`
inside a string literal or a `//` comment, and five more for the run under
E_TENANT_RUN_PROVENANCE_ORDER and E_TENANT_HELD_ALLOC. The guard's comment
stripping is one pass over string and character literals and both comment
forms; it keeps literals, so a trap word inside a literal is read as code.

For the dispatcher the guard moves it to the tenant dispatchers open on
macOS (E_TENANT_RESUME_FENCE) and pins its shared body: no preprocessor
conditional (E_TENANT_REPLACEMENTS_RUN_ARMS); the completion proof, the
reservation, the companion step, selection and the v7 proof called once
each, the v7 proof as the operand of a `return`
(E_TENANT_REPLACEMENTS_RUN_STEPS); the store reached only through the
journal and record loads and two phase loads, in that order, no shape,
locator, provider or effect call, and of the
`wyl_fact_offline_restore_*` family only its five steps and the journal
helpers, each only called (E_TENANT_REPLACEMENTS_RUN_DIRECT); and the
refusal flow (E_TENANT_REPLACEMENTS_RUN_NO_RETRY). At U6-9 that flow rule
banned a compare of `rc` against a refusal, the literal `rc =
WYRELOG_E_OK`, `continue` and `goto`, and any loop beyond the reload loop
and its two phase counts. Since #1303 U6-10 it is the shared rc-pin runner
that the selected-cleanup dispatcher also uses (see "macOS tenant
selected-cleanup dispatcher"), and the DIRECT rule names the journal
helpers as above. The self-test holds 67 mutants for the dispatcher under
these five codes, 16 of them from U6-9.

The tests kill the selection's main checks, each removed in a behaviour
mutant run (#1303 U6-9): removing the rebuild is killed by
`evidence/rebuild-mismatch`, `evidence/active-evidence-changed` and
`evidence/foreign-evidence`, and removing the phase check by
`evidence/partial`'s reserved-with-evidence half, each through
`before-compare` firing where the case expects it never to; removing the
second loop's compare is killed by `evidence/sibling-tampered`, its shape by
`namespace/substituted-main`, the effect's equality by
`evidence/evidence-swapped` and its second pass by `namespace/second-pass`.

What the guard and the tests do not cover:

- Covered by the guard only, since no case reaches them: the first loop's
  graph-ID check (the store's row scan already refuses a row of another
  graph or out of journal order), size check and old-operation pin, the
  helper's row-count check and its `check_runtime` (the effect repeats it),
  and the effect's length checks.
  The first loop's NULL test is pinned by the guard; removing it is caught
  by a test only as a GLib fatal critical in `g_bytes_get_size`.
- Covered by the tests only: a check limited by graph ID, such as one that
  skips the row of a graph named `zeta`, passes the guard, which bans only
  index comparisons, in the effect's row loop and in the first loop. Three
  such forms were run as behaviour mutants and are killed: the effect's
  equality by `evidence/evidence-swapped`, which swaps alpha's and then
  zeta's bytes; the first loop's rebuild by `evidence/rebuild-mismatch` (its
  zeta half); and the first loop's phase check by `evidence/partial` (its
  reserved-with-evidence half, where `before-compare` fires twice instead of
  never). The other first-loop checks limited that way, the graph-ID check,
  the size check, the old-operation pin and the NULL test, were not run;
  those checks are unreachable or caught only as in the bullet above, so no
  test is credited with them. A graph-ID condition on the second loop's
  compare is refused by the guard.
- Covered by neither, and unreachable: the effect's per-row checks of the
  row's and the held graph's identity and its NULL test, the row's since the
  store's row scan enforces journal order and graph IDs, the held graph's by
  construction, since the run builds each held key from the journal graph at
  the same position, and the NULL test since the store refuses a row without
  evidence before the effect; and the dispatcher's check that every row was
  synced after selection, since the store refuses a selection otherwise. No
  behaviour mutant was run for these.
- At U6-9 the dispatcher's guard banned only the literal `rc =
  WYRELOG_E_OK`, so a refusal swallowed by `rc = 0`, a cast or a ternary
  passed it, and an `rc = 0` directly after selection's call or in the v5
  branch was caught by no test either; a direct call of a graph-scope run,
  such as `wyl_fact_offline_restore_graph_commit_promote_run`, passed it
  too. Since #1303 U6-10 the guard refuses each of these: an `rc = 0` after
  selection's call or after the reservation and an `rc =
  (wyrelog_error_t) 0` fail E_TENANT_REPLACEMENTS_RUN_NO_RETRY, and the
  direct promotion call fails E_TENANT_REPLACEMENTS_RUN_DIRECT, each
  checked on the source. The limits of that guard are under "macOS tenant
  selected-cleanup dispatcher".
- `DARWIN_MAIN_READ_CHUNK` is recorded and `namespace/compare-busy` acts
  on it, but no assertion on it kills any mutant: the select seam reaches a
  graph directory only in the second loop, so `before-compare` never
  firing is what shows a refusal in the first loop.

`macos/tenant/select/*` in `tests/test-fact-offline-backup-source.c` cover
selection from a v6 journal with both graphs, alpha and zeta, synced by
the companion step. Most refusals end with the same selection committing
once the damage is undone. They run in three meson suites, which
`fact-offline-restore-macos-tenant` excludes, on one Apple M2 Max:
`fact-offline-restore-macos-tenant-select` (`select/step`, 5 cases, 19.3
seconds alone and 56.2 inside the full run at #1303 U6-10),
`fact-offline-restore-macos-tenant-select-evidence` (`select/evidence`, 8
cases, 27.2 and 86.7) and
`fact-offline-restore-macos-tenant-select-namespace`
(`select/namespace`, 6 cases, 20.8 and 65.5).

- `step/applied`: a stale revision either way, a held lease and a spent
  drain refuse; selection compares both mains, every main, rollback name
  and lock keeps its identity, and the journal is v7 with both records
  `restore_selected` carrying the rows' bytes; neither revision selects
  again, the replacements dispatcher answers `WYRELOG_E_OK` by the v7
  proof, and promotion and `resume_one` answer `WYRELOG_E_POLICY`, each
  with the journal unchanged. `FINALIZE` and the selected-cleanup
  dispatcher have their own cases (see "macOS tenant FINALIZE step" and
  "macOS tenant selected-cleanup dispatcher").
- `step/crash-before-compare`, `step/crash-before-commit`,
  `step/crash-in-effect` and `step/lost-response`: the crash windows
  above; after the lost response the replacements dispatcher at the v7
  revision answers `WYRELOG_E_OK`.
- `evidence/wrong-version`: a v5 journal, refused by the prologue's
  version check before any graph is read, with no checkpoint firing.
- `evidence/partial`: zeta still `reserved`, without and then with
  evidence; `evidence/synced-without-evidence`;
  `evidence/rebuild-mismatch`: bytes that decode but carry another graph
  directory or volume; `evidence/active-evidence-changed`: zeta's `ACTIVE`
  evidence with its volume flipped; `evidence/foreign-evidence`: zeta's
  bytes on alpha. Each is refused in the first loop, with `before-compare`
  never firing.
- `evidence/sibling-tampered`: bytes that decode and rebuild but name
  another file, on alpha and then on zeta, refused by the compare;
  `evidence/evidence-swapped`: bytes changed after the compares, refused by
  the effect's equality.
- `namespace/substituted-main`, `namespace/rollback-missing` and
  `namespace/intruder`: refused by the second loop before the transaction;
  `namespace/commit-substitution` and `namespace/second-pass`: refused by
  the effect's passes; `namespace/compare-busy`: the locator's busy while
  it hashes a main, `WYRELOG_E_POLICY`.

`macos/tenant/replacements/*` cover the dispatcher and run in their own
meson suite, `fact-offline-restore-macos-tenant-replacements`, which
`fact-offline-restore-macos-tenant` excludes: 5 cases, 19.3 seconds alone
and 59.3 inside the full run on one Apple M2 Max at #1303 U6-10. Each ends
with the journal v7 and both replacements selected. Each dispatcher call
asserts its output cleared on a refusal and, on `WYRELOG_E_OK`, the stored
journal byte for byte.

- `from-durable`: from v5, one call runs the proof, the reservation, both
  companion steps, selection and the v7 proof, captures twice, keeps every
  file's identity and answers `WYRELOG_E_OK`; at v7 the dispatcher answers
  `WYRELOG_E_OK` again, and promotion and `resume_one` answer
  `WYRELOG_E_POLICY`, each with the journal unchanged.
- `from-reserved`: from v6, the second capture fails with `WYRELOG_E_IO`,
  which the dispatcher returns as is, leaving alpha synced and zeta
  `reserved`, which pins journal order; the next call captures zeta only
  and answers `WYRELOG_E_OK`.
- `from-partial`: alpha synced by a direct call; the dispatcher captures
  zeta only.
- `wedged-sibling`: alpha's bytes replaced by bytes that name another
  file; selection's compare of alpha refuses, `before-compare` fires once
  and the effect never runs, and the dispatcher returns that
  `WYRELOG_E_POLICY` with the journal and rows unchanged; once the bytes
  are restored it selects.
- `stale-revision`: an earlier revision answers `WYRELOG_E_BUSY` from the
  dispatcher's reload, with the journal unchanged.

Residual risks and known gaps:

- The effect proves each main's pins, not its bytes. A rewrite in place
  that keeps the inode, size, link count, owner and mode between a
  graph's compare and the transaction is excluded only by the root writer
  lease and every graph's quiescence, as in the companion step.
- Selection reads every main in full once, under quiescence and before
  the transaction; across the restore each main is read three times: the
  companion step's capture and compare, and selection's compare.
- A stale revision answers `WYRELOG_E_POLICY` at selection and
  `WYRELOG_E_BUSY` at the dispatcher (#1589; widened at U6-10, see the
  residuals under "macOS tenant selected-cleanup dispatcher").
- No test covers a lost commit response of the reservation or of
  selection inside a dispatcher run; the next run's reload answers
  `WYRELOG_E_BUSY` on the stale revision, as on Linux.
- No case holds a graph open in the runtime or reaches an `WYRELOG_E_IO`
  or `WYRELOG_E_NOMEM` pass-through from the shape or the compare.
- The four suites' times on the macos-latest CI runner are not measured
  yet.

### macOS tenant v7 proof

The tenant v7 proof,
`wyl_fact_offline_restore_tenant_commit_v7_prove_selected`, runs on macOS
by evidence (#1303 U6-10), opened in place: its gate now refuses only off
Linux and macOS. It is read-only. Its shared prologue is unchanged: under
the root writer lease it answers `WYRELOG_E_BUSY` unless the journal and
the stored record are at the expected revision and the record holds the
journal's bytes, and `WYRELOG_E_POLICY` unless the journal is a decided
tenant `COMMIT` at v7 (`TENANT_SELECTED`) with every graph
`PUBLISHED_DURABLE`, `FINALIZE` next, nothing pending and its attempt
completed. So the proof refuses with `WYRELOG_E_POLICY` once any graph's
`FINALIZE` has begun. It then runs the store's
`wyl_policy_store_tenant_restore_reacquire_v7_prove`, which requires each
`restore_selected` record's evidence to be the tenant row's under `IS`.

After the held allocation the Apple-only
`tenant_darwin_selected_provenance_load_all` reads, before any graph is
quiesced or opened, every graph's provisioning. Each graph must have
exactly one record, `RESTORE_SELECTED`, under the journal's replacement
operation and the graph's store, the journal must name an old operation,
and the record's evidence must be of the envelope size, 56 bytes. The
loader copies those bytes as the held replacement evidence and rebuilds the
old main's evidence from them with
`wyl_fact_graph_darwin_evidence_rebind`, the replacement, the journal's old
operation and old main file ID; bytes that do not decode against the
replacement refuse there. Any of these refusals answers
`WYRELOG_E_POLICY`, and an error from the store's provisioning list is
returned as is; neither does graph I/O. The rebuild is what selection
proved equal to the deleted `ACTIVE` record's evidence (see "macOS tenant
select step"). The loader
relies on that evidence being written once: the provisioning immutable
trigger refuses any change to a record's evidence once set, selection
inserts the only `restore_selected` record and no path before promotion
deletes one, and the tenant row admits only its first evidence write
(`tenant_restore_replacement_update_guard_sql` in `wyrelog/policy/store.c`;
the three phase updates that drop that guard write no evidence). The
store's `IS` check in the reacquire and inside each `FINALIZE` transaction
then holds the bytes the loader read.

Under every graph's quiescence, for every graph in journal order:
`check_runtime`, the Darwin selected-cleanup shape by the rebuilt old
evidence and the journal's pins, which must be `DUAL`, and the replacement
evidence compared on a fresh descriptor by
`wyl_fact_graph_directory_compare_darwin_replacement_evidence`. `DUAL`
proves the old main at the rollback name by its evidence but the new main
by device, inode and size only, so every graph's bytes are compared. The
shape and the compare are wrapped in `darwin_post_publish_refusal`, so a
locator `WYRELOG_E_NOT_FOUND`, `WYRELOG_E_BUSY` or `WYRELOG_E_INVALID`
answers `WYRELOG_E_POLICY`. The proof then reacquires the store's v7 claim
a second time and returns the stored journal. Every held evidence is
cleared on every path. The v7/v8 quiesce block is split so that the v7
quiesce compiles on macOS and the v8 one stays Linux-only.

The proof answers a stale revision `WYRELOG_E_BUSY`, where selection and
`FINALIZE` answer `WYRELOG_E_POLICY` (#1589). The only caller of the proof
outside the tests is the replacements dispatcher, which no code outside the
tests calls (see "macOS tenant select step").

The guard pins the gate, and that no store call precedes it
(E_TENANT_V7_PROVE_GATE). It pins the proof loop's one Apple arm: the
runtime check, the wrapped shape with the held old operation and rebuilt
evidence, the `DUAL` test and the wrapped compare against the held
replacement evidence, each a statement of its own in that order, with no
early exit and no use of the index but as an index; both reacquires and
the loader call as exact `if (rc == WYRELOG_E_OK) rc = ...;` statements;
and the two seams-only points, `tenant-select-darwin-v7-loaded` after the
loader and before the first quiesce, and `-v7-before-compare` between the
`DUAL` test and the compare (E_TENANT_V7_PROVE_ARM). It pins the loader:
Apple-only, the count refusal and one `||` chain of the six other pins as
two exact top-level statements before the copy, the rebuild's arguments,
the clear on its failure, the old operation kept only after it, and the
clear zeroing the replacement evidence (E_TENANT_SELECTED_PROVENANCE). It
pins that nothing the proof reaches on macOS names an unported call
outside an `#else` (E_TENANT_V7_PROVE_PORTED). The proof is the seventh
entry of the evidence read's order rule (E_TENANT_RUN_PROVENANCE_ORDER),
with the selected loader in place of the `ACTIVE` one. The self-test holds
53 mutants for the proof: 48 under its four codes and 5 under
E_TENANT_RUN_PROVENANCE_ORDER.

`macos/tenant/v7/*` in `tests/test-fact-offline-backup-source.c` cover the
proof from a v7 journal with both graphs, alpha and zeta, selected. Each
refusal leaves the journal and the provisioning records as they were and
is followed by the same proof answering `WYRELOG_E_OK`. They run in their
own meson suite, `fact-offline-restore-macos-tenant-v7`, which
`fact-offline-restore-macos-tenant` excludes: 11 cases, 36.3 seconds alone
and 105.5 inside the full run on one Apple M2 Max.

- `applied`: a v6 journal refuses before any graph is read; a stale
  revision, a held lease and a spent drain answer `WYRELOG_E_BUSY`; the
  proof loads once, compares both mains, keeps every file's identity and
  answers the same again; `FINALIZE` at the revision before selection
  answers `WYRELOG_E_POLICY` with the journal unchanged.
- `no-evidence` and `foreign-evidence`: zeta's row and record without
  evidence, or with alpha's bytes; refused by the loader, with no point
  firing.
- `rebuild-mismatch`: bytes that decode but carry another graph directory
  (alpha) or volume (zeta); refused by that graph's shape after the
  loaded point.
- `sibling-artifact`: bytes that rebuild but name another file, on zeta
  and then on alpha; refused by that graph's compare.
- `selected-diverged`: alpha's record alone, then its row alone, changed;
  refused by the store's first reacquire, before the loader.
- `main-bytes`: zeta's main rewritten in place; refused by zeta's compare.
- `shape-busy`: the locator's busy while alpha's shape binds its old main;
  `WYRELOG_E_POLICY` before any compare.
- `rollback-missing`: alpha's rollback name parked; the shape is not
  `DUAL`.
- `namespace`: a substituted main, a stray and an intruder; refused by
  that graph's shape.
- `compare-busy`: the locator's busy while it hashes a main;
  `WYRELOG_E_POLICY`.

Production mutants were run over the 11 cases (#1303 U6-10). The tests
kill:

- the loader call cast away, by `no-evidence` and `foreign-evidence`,
  where the loaded point fires;
- the rebuild's result ignored, by `foreign-evidence`;
- the loaded point dropped, by `applied`, `rebuild-mismatch`, `shape-busy`
  and `rollback-missing`;
- the `DUAL` test removed, by `rollback-missing`, and the shape's refusal
  mapping removed, by `shape-busy`;
- the compare removed, by `applied`, `sibling-artifact`, `main-bytes` and
  `compare-busy`; the compare of the first graph only, by the first three;
  the compare's refusal mapping removed, by `compare-busy`.

What the guard and the tests do not cover:

- Covered by the guard only, since no case can reach them without a store
  change: the loader's count, phase, operation, store and old-operation
  pins, its NULL and size test, and the weakened forms (a pin's `||`
  made `&&`, the pins made false, the count refusal assigning
  `WYRELOG_E_OK`), each run as a production mutant that every case
  survives; the rebuild already refuses a foreign operation pair or zeroed
  bytes. Also the runtime check's order, since no case holds a graph open
  in the runtime; the held evidence's clear, a leak; and the second
  reacquire, since nothing changes the store between the two.
- Covered by neither: the provisioning list's result. A mutant that
  discards it and keeps `rc` at `WYRELOG_E_OK` passes the guard, run on
  the source, and no case makes the list fail; a failure there would then
  dereference a NULL list rather than accept.
- The v7 quiesce's own store reacquire, run only when the runtime has no
  entry for a graph, is not reached in these fixtures: a probe that made
  it refuse survived every case. The store's `IS` check is exercised
  through the proof's first explicit reacquire (`selected-diverged`).

### macOS tenant FINALIZE step

The tenant `FINALIZE`, `wyl_fact_offline_restore_tenant_finalize_graph_run`,
runs on macOS by evidence (#1303 U6-10), opened in place: its gate now
refuses only off Linux and macOS. It takes one graph, the target, of a v7
journal from `PUBLISHED_DURABLE` with `FINALIZE` next to `FINALIZED`, and
unlinks that graph's rollback name. Its shared prologue is unchanged: under
the root writer lease it answers `WYRELOG_E_POLICY` unless the journal is at
the expected revision, the stored record holds its bytes, the journal is a
decided tenant `COMMIT` at v7, and the target is in it with `FINALIZE`
next, either fresh (nothing pending, attempt completed) or pending
(`FINALIZE` pending, attempt `UNKNOWN`). So a stale revision, an unknown
graph, a v6 journal and a `FINALIZED` target answer `WYRELOG_E_POLICY`.

After the held allocation the run calls the same Apple-only loader as the
v7 proof, `tenant_darwin_selected_provenance_load_all`, before any graph is
quiesced or opened, and passes the seams-only point
`tenant-finalize-darwin-loaded`. Then, under every graph's quiescence, the
shapes of every graph, `tenant_finalize_shapes`: `check_runtime` and the
Darwin selected-cleanup shape by the rebuilt old evidence and the journal's
pins, wrapped in `darwin_post_publish_refusal`. The Darwin shape is `DUAL`
or `TERMINAL`, never `PARTIAL`. A `DUAL` graph's old main is proved at the
rollback name by the rebuilt evidence; a `TERMINAL` graph, whose rollback
name is gone, is proved by its journaled main identities, valid, nonzero
and distinct, and an inventory of the graph directory against them and the
journaled logical size; the evidence is not read for it. The shared
acceptance predicate requires `TERMINAL` of a `FINALIZED` graph, `DUAL` of
a fresh one and `DUAL`, `PARTIAL` or `TERMINAL` of a pending one.

Then, after `tenant-finalize-darwin-before-compare`, the target's
replacement evidence is compared on a fresh descriptor, the target only.
The shapes prove the new main by device, inode and size only, and the
compare is the only proof of its bytes. It runs before `BEGIN` on a fresh
attempt and before `COMPLETE` on a pending one, so on both paths before
anything is journaled in that call. A sibling's bytes are not compared
with its main: `FINALIZE` unlinks only the target's rollback name, and that
sibling's own `FINALIZE` compares them. The store's `IS` check below still
covers every graph's record and row.

A fresh attempt journals `BEGIN` (the target `UNKNOWN`, `FINALIZE` pending);
the journal refuses a `BEGIN` while another graph is `UNKNOWN`, with
`WYRELOG_E_POLICY`. After `tenant-finalize-darwin-before-complete`, `COMPLETE`
runs the effect in the store's transaction. Before the effect the store
requires every graph's `restore_selected` record evidence to be its tenant
row's under `IS`, the target's and every sibling's; it runs the same check
before `BEGIN`'s journal advance. The effect's Apple arm runs the shapes
again, then `wyl_fact_graph_restore_darwin_selected_cleanup_execute` on the
target, wrapped: it holds the old main at the rollback name by the rebuilt
evidence, revalidates it, unlinks the name, flushes the directory and ends in
a `TERMINAL` proof (see "Restore replacement evidence"); then the shapes once
more, with the target taken as `FINALIZED`. The `#else` keeps the Linux
execute. A store result other than `APPLIED` answers `WYRELOG_E_BUSY`. The
lease, drain and deadline `WYRELOG_E_BUSY`, the runtime check, `WYRELOG_E_IO`,
`WYRELOG_E_NOMEM` and the store's own refusals pass through. Every held
evidence is cleared on every path.

There is no evidence equality inside the effect: the store passes the
finalize effect no rows. The premise is the loader's: the evidence is
written once, and the store's `IS` check inside the transaction holds the
bytes the loader read. The run calls the same locator shape, execute and
compare as the graph `FINALIZE`, and uses its checkpoint seam, whose
declarations now also compile on macOS.

The starting states, two graphs, v7 at revision S:

- both fresh and `DUAL`, evidence intact: `FINALIZE` of alpha commits S+2,
  alpha `FINALIZED` with its rollback name gone, zeta unchanged and every
  provisioning record as it was; `FINALIZE` of zeta at S+2 then commits
  S+4, alpha's `TERMINAL` accepted;
- a row and record without evidence, or bytes that do not decode against
  the replacement, on any graph: `WYRELOG_E_POLICY` at the loader;
- bytes that decode but carry another volume or graph directory, any
  namespace damage on any graph, or a fresh graph's rollback name missing:
  `WYRELOG_E_POLICY` at the shapes, before the compare;
- the target's bytes naming another file, or its main rewritten in
  place: `WYRELOG_E_POLICY` at the compare;
- the target's record diverged from its row: `WYRELOG_E_POLICY` at the
  compare when the runtime already holds every graph's entry, as in the
  cases; when an entry is missing, the v7 quiesce's
  `wyl_policy_store_tenant_restore_reacquire_v7_prove` refuses first,
  before the shapes;
- bytes naming another file, with record and row equal, or a main
  rewritten in place, on a sibling: the target is not stopped, and the
  sibling's own `FINALIZE` refuses them;
- the target's row diverged from its record, or a sibling's record and
  row diverged either way: `WYRELOG_E_POLICY` with nothing written and
  before any unlink. When the runtime already holds every graph's entry,
  every fact proof of the target passes and the store's `IS` check
  refuses, at `BEGIN` on a fresh attempt and before the effect on a
  pending one; when an entry is missing, the v7 quiesce's
  `wyl_policy_store_tenant_restore_reacquire_v7_prove` refuses first,
  before the shapes. The cases take the first path only, and no case
  covers the sibling form;
- another graph `UNKNOWN`: `WYRELOG_E_POLICY` at `BEGIN`, after the
  compare;
- the target `UNKNOWN` at S+1: no `BEGIN`; `DUAL` or `TERMINAL` accepted,
  and `COMPLETE` commits S+2.

Every refusal before `BEGIN` leaves the journal as it was, and every refusal
leaves the provisioning records as they were. The crash windows and lost
responses:

- before `BEGIN`: nothing is written, and the call at S finalizes;
- after `BEGIN`, before `COMPLETE`: the target is `UNKNOWN` at S+1 with
  its rollback name present; a call at S answers `WYRELOG_E_POLICY`, and
  the call at S+1 finalizes from `DUAL`;
- inside the effect, before the unlink: the transaction rolls back to S+1
  with the name present, and the call at S+1 finalizes;
- inside the effect, after the unlink: the transaction rolls back to S+1
  but the unlink stays, so the target is `TERMINAL` and `UNKNOWN`; the
  call at S+1 accepts `TERMINAL`, compares the new main and finalizes; a
  stray placed after the unlink makes the final `TERMINAL` proof refuse
  with `WYRELOG_E_POLICY`, and the call at S+1 finalizes once it is gone;
- a lost `BEGIN` response, durable but answered `WYRELOG_E_IO`: after a
  store restart the target is `UNKNOWN` at S+1, as above;
- a lost `COMPLETE` response, durable but answered `WYRELOG_E_IO`: after a
  store restart the target is `FINALIZED` at S+2 with its rollback name
  gone, and `FINALIZE` of it answers `WYRELOG_E_POLICY`. There is no
  replay and no tenant per-graph terminal proof, as on Linux: the caller
  reloads the journal, and the selected-cleanup dispatcher skips a
  `FINALIZED` graph (see "macOS tenant selected-cleanup dispatcher").

The guard pins the gate, and that no store call precedes it
(E_TENANT_FINALIZE_GATE). It pins `tenant_finalize_shapes`: compiled for
Linux and macOS, one Apple arm holding the one wrapped Darwin shape with
the held old operation and rebuilt evidence, and the runtime check and the
acceptance predicate as exact statements outside it
(E_TENANT_FINALIZE_SHAPES). It pins `tenant_finalize_effect`: one Apple
arm holding the one wrapped execute on the target with its held evidence,
the shapes called `(effect, FALSE)` before it and `(effect, TRUE)` after
it, and no compare, no `WYRELOG_E_BUSY` and no store call
(E_TENANT_FINALIZE_EFFECT). It pins the target's compare as one exact
statement in an Apple arm, after the first shapes call and before the first
store `FINALIZE` step, the only compare of the run, and the loader call
(E_TENANT_FINALIZE_COMPARE); the three points and their order
(E_TENANT_FINALIZE_POINTS); that `tenant_promotion_effect` stays under
`#ifdef __linux__` and promotion's gate refuses off Linux
(E_TENANT_FINALIZE_FENCE); and that nothing the run reaches names an
unported call outside an `#else`, directly or through a helper
(E_TENANT_FINALIZE_PORTED). The run is the eighth entry of the evidence
read's order rule (E_TENANT_RUN_PROVENANCE_ORDER), with the selected loader
and, beside the graph directory open, its own anchor, the store's
`FINALIZE` step. The self-test holds 39
mutants for it: 35 under its seven codes and 4 under
E_TENANT_RUN_PROVENANCE_ORDER.

`macos/tenant/finalize/*` in `tests/test-fact-offline-backup-source.c`
cover the step from a v7 journal with both graphs selected. Each call
asserts the provisioning records unchanged and, on a refusal, the output
cleared, and most refusals end with a `FINALIZE` that commits. They run in
four meson suites, which
`fact-offline-restore-macos-tenant` excludes, on one Apple M2 Max:
`fact-offline-restore-macos-tenant-finalize` (`finalize/step`, 4 cases,
13.0 seconds alone and 57.8 inside the full run),
`fact-offline-restore-macos-tenant-finalize-recovery`
(`finalize/recovery`, 4 cases, 13.2 and 52.4),
`fact-offline-restore-macos-tenant-finalize-evidence`
(`finalize/evidence`, 6 cases, 19.9 and 70.1) and
`fact-offline-restore-macos-tenant-finalize-namespace`
(`finalize/namespace`, 6 cases, 19.7 and 70.8).

- `step/applied`: a stale revision, an unknown graph, a held lease and a
  spent drain refuse; alpha and then zeta finalize; then `FINALIZE`, the
  v7 proof, promotion, the selected-cleanup dispatcher and `resume_one`
  answer `WYRELOG_E_POLICY` with the journal unchanged.
- `step/crash-before-compare`, `step/crash-before-complete`,
  `step/crash-before-unlink` and `recovery/crash-after-unlink`: the crash
  windows above; `recovery/lost-begin` and `recovery/lost-complete`: the
  lost responses.
- `recovery/sibling-pending`: alpha begun; zeta refused by `BEGIN` after
  its compare, with nothing written; then each finishes.
- `evidence/no-evidence` and `evidence/foreign-evidence`: refused by the
  loader; `evidence/rebuild-mismatch`: by the shapes.
- `evidence/sibling-artifact`: the target's bytes refused by its compare;
  a sibling's bytes do not stop the target and refuse at the sibling's
  own `FINALIZE`.
- `evidence/selected-diverged`: refused by the compare;
  `evidence/row-diverged`: refused by the store's `IS` check, fresh at
  `BEGIN` and pending before the effect.
- `namespace/substituted-main` and `namespace/rollback-missing`: refused by
  the shapes; `namespace/main-bytes`: the target's compare, for alpha and
  for zeta; `namespace/stray-in-effect`: the shapes inside the
  transaction, before the unlink; `namespace/stray-after-unlink`: the final
  `TERMINAL` proof; `namespace/compare-busy`: the locator's busy while it
  hashes the main, `WYRELOG_E_POLICY`.

Production mutants were run over the 20 cases (#1303 U6-10). The tests
kill, among others: the compare removed (by `evidence/row-diverged`,
`evidence/sibling-artifact`, `namespace/compare-busy`,
`namespace/main-bytes`, `recovery/crash-after-unlink` and `step/applied`),
the compare of the first graph instead of the target (by
`evidence/sibling-artifact`, `recovery/lost-complete`,
`recovery/sibling-pending` and `step/applied`), the compare's refusal
mapping removed (by `namespace/compare-busy`), a fresh graph accepted
`TERMINAL` (by `namespace/rollback-missing`) and the shapes before the
execute removed (by `namespace/stray-in-effect`). The compare on the
pending path alone is caught only through the main-read count of
`recovery/crash-after-unlink`; no case damages a main while the target is
`UNKNOWN`.

What the guard and the tests do not cover:

- Covered by the guard only: the shapes' refusal mapping and the
  execute's, since no `FINALIZE` or selected-cleanup case makes the
  locator answer `WYRELOG_E_NOT_FOUND`, `WYRELOG_E_BUSY` or
  `WYRELOG_E_INVALID` there; the shapes after the effect, since the
  execute ends in its own `TERMINAL` proof; and the held evidence's clear,
  a leak. Each survives every `FINALIZE` case as a production mutant and
  is killed by a guard mutant.
- A sibling's bytes are not re-proved by `FINALIZE`; after the last
  graph's `FINALIZE` nothing on macOS re-proves an earlier graph's bytes.
  Promotion is not ported (#1303 U6-11), and whether it compares every
  graph is open.

### macOS tenant selected-cleanup dispatcher

The selected-cleanup dispatcher,
`wyl_fact_offline_restore_tenant_selected_cleanup_run`, is open on macOS
since #1303 U6-10 by its gate alone; the body is shared and has no platform
arm. Each round reloads the journal and the stored record and answers
`WYRELOG_E_BUSY` unless both are at the expected revision and the record
holds the journal's bytes; at v8 it returns the v8 proof; at v7 it runs the
store's `wyl_policy_store_tenant_restore_reacquire_v7_prove` and walks the
graphs in journal order. It skips a `FINALIZED` graph, refuses with
`WYRELOG_E_POLICY` a graph that is neither fresh nor `UNKNOWN` with
`FINALIZE` pending, and picks the `UNKNOWN` graph before any fresh one, else
the first fresh one, and runs `FINALIZE` of it. The journal's single-`UNKNOWN`
rule makes that order necessary: `BEGIN` of a fresh graph refuses while a
sibling is `UNKNOWN`. With no graph left it runs promotion. It is limited to
the graph count plus one step. Every refusal of a step is returned as is,
with no retry in process.

On macOS promotion is not ported (#1303 U6-11) and answers
`WYRELOG_E_POLICY` before it takes the lease or reads anything. So a run on
macOS that finalizes every graph answers `WYRELOG_E_POLICY` with every
graph `FINALIZED`, the journal still at v7 and two revisions later per fresh
graph (S+4 for two), its output cleared, and so does every later run, with
the journal unchanged. This `WYRELOG_E_POLICY` is its own condition,
"promotion not yet ported", not an operator wedge: nothing is damaged and
nothing needs repair. A caller tells it apart by reloading the journal and
finding every graph `FINALIZED`; it reloads rather than retries. A
`FINALIZE` refusal is returned as is, leaving the graphs finalized before
it `FINALIZED`. The replacements dispatcher's "v7 proof not yet ported"
condition of #1303 U6-9 is gone, so this is now the only one.

The only production caller of the dispatcher is the daemon's tenant resume
in `wyrelog/daemon/http.c`, which calls it only after
`wyl_fact_offline_restore_tenant_commit_resume_one` returns a v8 journal.
`resume_one` still refuses on macOS, and macOS produces no v8 journal while
promotion refuses, so on macOS only a direct library caller reaches the
dispatcher. The v8 proof still refuses on macOS behind its own `#ifndef
__linux__`, which no guard rule pins: a mutant that opens that gate to
macOS passes the guard, run on the source. E_TENANT_FINALIZE_FENCE pins
promotion's gate, which keeps a macOS journal from reaching v8. A fence for
the v8 gate is open for #1303 U6-11.

The guard moves the dispatcher to the tenant dispatchers open on macOS
(E_TENANT_RESUME_FENCE) and pins its shared body: no preprocessor directive
(E_TENANT_SELECTED_CLEANUP_RUN_ARMS); the store's v7 proof, `FINALIZE` and
promotion called once each, each as `rc = <step> (`, and the v8 proof once,
as the operand of a `return` (E_TENANT_SELECTED_CLEANUP_RUN_STEPS); the
store reached only through the journal and record loads and the v7
reacquire, in that order, and of the `wyl_fact_offline_restore_*` family
only its three steps and the journal helpers, each only called
(E_TENANT_SELECTED_CLEANUP_RUN_DIRECT); exactly one `if (selected == NULL
|| (unknown && !selected_unknown))`
(E_TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST); and the refusal flow
(E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY).

The refusal flow of both tenant dispatchers is one runner,
`check_rc_pins`, on the `#else` with comments stripped and literals
blanked. It first removes every backslash-newline. It then applies the
bans: no compare of `rc` with a refusal, no `while`, `do`-`while` or
`switch`, and an exact number of `for` loops (three for the replacements
dispatcher, two for this one). Then the pins, each entry the heads that
control a statement with what it assigns, returns or jumps by: every
`continue`, `goto` and `break` in order (none in the replacements
dispatcher; here the graph loop's `continue` past a `FINALIZED` graph and
its two `break`s, each after `rc` is set to `WYRELOG_E_POLICY`); `rc`
assigned only a call of a store entry, step or journal helper,
`WYRELOG_E_BUSY` or `WYRELOG_E_POLICY`, never `0`, a cast, a ternary or a
compound write; one `rc` declarator; every `rc` assignment in order; and
every return in order. A mismatch prints the observed sequence ready to
paste after review. The self-test holds 19 mutants for this dispatcher
under these six codes.

The runner's limits, stated in the guard's docstring or found in review,
each checked as a mutant on the source:

- It is a regex guard, not a C parser. A macro defined elsewhere in the
  file and expanded in the body is invisible to it, and so is a helper
  outside the body that is handed `rc`'s value.
- Only `rc`'s own flow is pinned. A guard on another variable passes it:
  `steps++` dropped, `selected_unknown` always `TRUE` and the `revision =
  result.revision` update dropped each pass the guard. The C suite kills the
  second by `unknown-first`, which then runs `FINALIZE` of alpha while zeta is
  `UNKNOWN`, so that alpha's `BEGIN` refuses with `WYRELOG_E_POLICY`, and the
  third by `from-selected`, whose next reload answers `WYRELOG_E_BUSY`; no
  case reaches the step limit, so `steps++` dropped passes both. The bound is
  defence in depth behind the pinned check that each step advances the
  revision. A pin of `selected_unknown` is open for #1303 U6-11.
- The `rc` assignments, the returns and the jumps are three sequences, so
  their order within one block is not pinned: swapping `rc =
  WYRELOG_E_POLICY;` and `break;` in either graph-loop refusal passes the
  guard, and the run would act on a partial scan with `rc` still
  `WYRELOG_E_OK`. No case reaches either refusal. A pin of that order is
  open for #1303 U6-11.
- A retry by `setjmp` and `longjmp` around `FINALIZE` passes the guard.

`macos/tenant/selected-cleanup/*` in
`tests/test-fact-offline-backup-source.c` cover the dispatcher from a v7
journal with both graphs selected, and run in their own meson suite,
`fact-offline-restore-macos-tenant-selected-cleanup`, which
`fact-offline-restore-macos-tenant` excludes: 6 cases, 19.7 seconds alone
and 61.5 inside the full run on one Apple M2 Max. Each case ends with both
graphs `FINALIZED` at S+4, both rollback names gone and the
`restore_selected` records as selected. Each dispatcher call through the
case helper asserts its output cleared, the journal at the expected
revision and the provisioning records unchanged.

- `from-selected`: both fresh; one call finalizes alpha and then zeta in
  journal order and answers `WYRELOG_E_POLICY` at S+4; a call at S+4
  answers the same with the journal unchanged and no point firing, and
  `resume_one` answers `WYRELOG_E_POLICY`.
- `unknown-first`: zeta begun and `UNKNOWN` at S+1; the dispatcher
  finishes zeta before it begins alpha.
- `from-finalized-one`: alpha finalized by a direct call; the dispatcher
  finalizes zeta only.
- `lost-complete`: alpha `UNKNOWN`; the dispatcher's own `COMPLETE` of it
  is durable but answered `WYRELOG_E_IO`, which it returns as is; after a
  store restart alpha is `FINALIZED` at S+2, and the next call finalizes
  zeta only.
- `wedged-sibling`: zeta's main rewritten in place; alpha finalizes, zeta's
  own compare refuses before its `BEGIN`, and the dispatcher answers
  `WYRELOG_E_POLICY` at S+2 with alpha's rollback name gone and zeta's
  present; once the bytes are back it finishes zeta.
- `stale-revision`: the revision before selection answers `WYRELOG_E_BUSY`
  from the dispatcher's reload, before any `FINALIZE`.

Residual risks and known gaps of the v7 proof, `FINALIZE` and this
dispatcher:

- The shapes prove each main's pins, not its bytes. A rewrite in place
  that keeps the inode, size, link count, owner and mode between a
  compare and the `COMPLETE` effect is excluded only by the root writer
  lease and every graph's quiescence, as in the companion step.
- Each `FINALIZE` reads one main in full, the target's, so a restore reads
  each main once in `FINALIZE`, and each run of the v7 proof reads every
  main once.
- After an interfered call a retry from `TERMINAL` can finalize with the
  old main surviving outside the graph directory, as for the graph step
  (see "Restore replacement evidence").
- A stale revision answers `WYRELOG_E_BUSY` at the v7 proof and at both
  dispatchers, and `WYRELOG_E_POLICY` at selection and at `FINALIZE`
  (#1589). Changing any of them would change the Linux body.
- No case holds a graph open in the runtime or reaches an `WYRELOG_E_IO`
  or `WYRELOG_E_NOMEM` pass-through from the loader, a shape, the compare
  or the execute.
- The six suites' times on the macos-latest CI runner are not measured
  yet.

## Restore replacement evidence

A committed graph restore makes the published restore stage the graph's new
main. After promotion its replacement provisioning row is the `ACTIVE` row, so
on macOS it must carry version 1 evidence bound to the replacement UUID; store
open, backup and a later restore read only that row. The stage is not created
by the provisioning protocol above: the restore creates
`restore-<operation>.duckdb` exclusively through the held graph directory,
records its device and inode, logical size and checksum in the journal before
`RETAIN`, and `PUBLISH` renames that object onto `facts.duckdb`. For a restore
stage the journal pin stands in for the creation descriptor that step 3 of the
provisioning order requires.

Evidence is therefore captured after `SYNC_PUBLISH_DIR`, by reopening
`facts.duckdb` through the held graph chain, and is accepted only when that
descriptor shows the journal's device and inode, the journal's logical size
and checksum, link count one, mode 0600 and the effective owner, with the
replacement's legacy stage name, `provision-<replacement>.sqlite`, absent. A
mismatch fails closed for operator disposition; nothing is minted for an
object the journal does not name. The state is the same final-exists,
evidence-absent seam as above, and it is resolved by the journal pin rather
than refused. That departs from the provisioning rule deliberately: a live
device and inode name exactly one object, APFS does not recycle file IDs while
`ATTR_CMN_FILEID` lookup remains valid, and the full checksum re-read goes
through the same descriptor whose identity is compared. The re-read costs one
full read of the main.

The device number is not durable identity: it only has to match within the
restore that recorded it. A remount or reboot after the restore binds its
journal can change it. Every later step compares the journal's device and
inode, both the restore witness on each revalidation and this capture, so each
refuses rather than weakening the comparison, and the restore is an operator
wedge, not a retry. Once captured, the volume UUID and `ATTR_CMN_FILEID` pair
is the durable identity, under the same capability gate as provisioning.

The evidence commits write-once to the `reserved` replacement row and is
re-read before the row advances. The schema cannot require evidence, because
Linux and Windows replacement rows carry none, so the order is an obligation
of the macOS commit path: on macOS the replacement row must not advance to
`companion_synced` until its evidence is durable and re-read, and a selection
whose replacement row carries no evidence is refused. Policy enforces both
on macOS before any effect or write: it refuses to advance a replacement row
to `companion_synced` without evidence, even as a replay of a row that
advanced before the evidence column existed, and it refuses such a
selection. Selection copies the row's
evidence into the `restore_selected` provisioning row in the same
transaction, the replacement row's selection update refuses a missing or
different copy, and promotion's phase update keeps the evidence column, so
the `ACTIVE` record carries the replacement's version 1 evidence bound to
the replacement UUID. Store open, backup, unseal and a later restore read
that record. Policy keeps the envelope
opaque throughout; the caller decodes it against the replacement UUID before
persisting it. The provisioning insert guard names only replacement columns
that every released replacement table has, so no trigger refers to the new
column before a migration creates it.

The macOS companion step is the step after `PUBLISHED_DURABLE` that Linux
spends on the replacement companion link; on macOS it binds the replacement
evidence instead. It first
proves the published namespace under the root writer lease and quiescence:
the graph directory holds exactly `facts.duckdb`, this restore's rollback
name and at most `facts.duckdb.lock`, each a one-link 0600 regular file of
the effective owner, and no stage, no provisioning legacy name and nothing
else. The old main is proved at the rollback name by the old `ACTIVE`
record's evidence through the restore witness; the new main is proved by the
journal's device, inode and logical size. Names are matched byte for byte,
so a case variant of the main or the lock on a case-insensitive volume fails
closed as an unlisted name. Then, only while the `reserved` row has no
evidence, the step captures it, persists it write-once and re-reads the row;
on both paths it compares the stored evidence through a fresh descriptor
and advances the row inside the policy transaction, whose effect re-proves
the namespace and requires the row's evidence to be the bytes it compared.
macOS has no companion link and no dual layout: the row's evidence is the
discriminator Linux takes from its companion link. Every locator refusal
after `SYNC_PUBLISH_DIR`, absence and busy included, is a policy refusal:
an operator wedge, never a retry.

A tenant restore has to prove the same published namespace before any
replacement exists: a v5 tenant journal reaches `PUBLISHED` and
`PUBLISHED_DURABLE` with no replacement UUID, which only reservation assigns.
`wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open` (#1303
U6-4a) runs the graph shape's own core, `darwin_post_publish_namespace`,
without one. The replacement UUID was never part of the proof: the graph
shape uses it only to refuse a replacement equal to the old operation, and
the closed inventory admits `facts.duckdb`, the rollback name and the lock
and nothing else, so every `provision-*.sqlite` name is refused whatever its
UUID. The restore witness also refuses every such name before the closed
inventory runs. The graph entry still refuses
a missing replacement UUID, so its callers' argument check is unchanged, and
the guard rule `E_DARWIN_UNRESERVED_SHAPE` keeps both entries on that one
core, so the unreserved entry cannot become a weaker copy of the inventory.
The tenant publication proof calls it since #1303 U6-4b (see "macOS tenant
publication"), and the tenant completion proof since U6-5. The reservation
(#1303 U6-7) proves a tenant graph by the graph shape itself, with the
replacement UUID it is about to reserve, as a graph restore's `reserved`
phase is (see "macOS tenant replacement reservation").

The macOS selection step takes a `companion_synced` replacement row to
`selected_pending_cleanup`. Under the root writer lease and quiescence it
refuses a row without evidence before it reads the old evidence, the
namespace or the main. It then loads the old `ACTIVE` record's evidence,
proves the published namespace as the companion step does, compares the
stored replacement evidence through a fresh descriptor and selects in one
policy transaction. The transaction's effect proves the namespace again,
including the old main at the rollback name by the old evidence, and
requires the row's evidence to be the bytes it compared. The store copies
that evidence into the `restore_selected` record, deletes the old `ACTIVE`
record and advances the row. The old evidence is write-once, by the
provisioning immutable trigger, so the copy the step loads under the lease
is the record's value when the transaction commits. Every locator refusal is
a policy refusal.

Selection deletes the only record that holds the old main's evidence, yet
`FINALIZE` still has to prove that object before it unlinks the rollback
name. The old evidence is a function of values that outlive the record: the
journal's old provisioning operation and old main file ID, and the volume
UUID and graph directory file ID, which the replacement evidence shares
because both were taken from the same held graph directory. Selection checks
that premise while it still can: it rebuilds the old evidence from those
values and refuses unless the result equals the stored bytes of the record
it is about to delete.

The macOS select resume dispatcher
(`wyl_fact_offline_restore_graph_commit_select_resume_run`, #1303 U5-13)
shares its loop with Linux. From `PUBLISHED_DURABLE` it runs the companion
step for a `reserved` row and selection for a `companion_synced` one, each
the public step above, and then replays the selected journal; on a selected
journal it only replays. The replay is read-only under its own root writer
lease and quiescence, and copies the authority checks of the Linux replay:
a journal or row other than the one the loop loaded is stale (`BUSY`). It
refuses a row without evidence before the graph is opened, rebuilds the old
main's evidence from the `restore_selected` record and requires `DUAL`:
`TERMINAL` with a fresh selected journal, which only `FINALIZE` leaves, is an
operator wedge. `DUAL` proves the new main by device, inode and logical size
only, so the replay compares the stored replacement evidence through a fresh
descriptor, and a journal or row changed during that compare gives `BUSY`.
Every locator refusal is a policy refusal. A stale revision is `BUSY`;
`FINALIZE` pending or `FINALIZED` is `POLICY`, as on Linux. A remount or
reboot after selection changes the device number the witness compares, so
the replay then refuses as an operator wedge (`POLICY`). The loop is shared,
so a call from a `reserved` row reads the main four times: the companion
step's capture and compare, selection's compare and the replay's compare,
which right after a selection in the same call proves again what selection
just compared.

The macOS `FINALIZE` step takes a `selected_pending_cleanup` restore to
`FINALIZED`. Under the root writer lease and quiescence, with the journal
predicate of the Linux step, it refuses a row without evidence before it
reads the old evidence, the namespace or the main. It loads the
`restore_selected` record, which must be the graph's only record and carry
the row's evidence, and rebuilds the old evidence from it with the journal's
old provisioning operation and old main file ID. Inside each `FINALIZE`
transaction the store's selection postcondition
(`restore_selection_postcondition_locked` in `wyrelog/policy/store.c`)
requires the `restore_selected` record's evidence to be the row's, and the
row is immutable in `selected_pending_cleanup`, so the bytes loaded under the
lease are the bytes the transaction commits against. The cleanup namespace
has two accepted shapes and no partial one, as there is no companion link.
`DUAL` is the published namespace the companion step proves, the old main at
the rollback name proved by the rebuilt evidence through the same
`RETAINED_ROLLBACK` evidence witness. `TERMINAL` is that namespace without the
rollback name: the new main by the journal's device, inode and logical size,
at most a lock that is not the old main, and nothing else. The capability gate
is the one every step before it passes: the witness compares the rebuilt
evidence through the held descriptor's volume UUID and file ID, and the
replacement compare runs the volume preflight. No step proves the rollback
object by its device and inode alone.

A fresh `FINALIZE` requires `DUAL`. It compares the stored replacement
evidence through a fresh descriptor, the only proof of the new main's bytes
and evidence on either shape, journals the attempt (`FINALIZE` pending) and
then, in one policy transaction, requires the row's evidence to be the bytes
it compared, opens the witness on the old main, revalidates it, unlinks the
rollback name, flushes the directory, proves `TERMINAL` and CASes
`FINALIZED`. The acceptance criterion of `FINALIZE` is one rule on every
call: a `TERMINAL` proof of the graph directory, so the old main has no name
left there. After the unlink the step also refuses if the held,
evidence-proved object still has a link. That check detects interference
during this call only (a same-user actor swapping, linking or removing the
rollback name after the last revalidation); it is not a guarantee that the
old main is gone, and it does not claim that the removed name was that
object. A pending `FINALIZE`, which only a durable begin from `DUAL`
produces, also accepts `TERMINAL`, and so does the transaction of a fresh
call, as on Linux. A failure after the unlink rolls back the CAS but not the
unlink, leaving `TERMINAL` with `FINALIZE` pending, and the next call
finalizes from it if its `TERMINAL` proof holds. So after an interfered call
the retry can finalize with the old main surviving outside the graph
directory; a second name inside the directory fails that proof instead and
is an operator wedge. Every other locator refusal is a policy refusal. A
remount or reboot between selection and `FINALIZE` changes the device number
the witness and the `TERMINAL` inventory compare, so `FINALIZE` then refuses
as an operator wedge, the liveness every step after `RETAIN` already has;
after the unlink and before the CAS it makes the `TERMINAL` retry such a
wedge.

The macOS terminal proof
(`wyl_fact_offline_restore_graph_commit_finalized_prove_terminal`) is
read-only under the root writer lease and quiescence. The caller's
`FINALIZED` journal must equal the stored journal byte for byte; any other
journal is stale and gives `BUSY`. A row that disagrees with the journal
gives `POLICY`, and a row without evidence is refused before the graph is
opened. The proof rebuilds the old main's evidence from the
`restore_selected` record, which must carry the row's evidence; that load's
store errors pass through unmapped and its mismatches are `POLICY`. It requires
`TERMINAL`: `DUAL`, including the old main proved back at the rollback name,
is an operator wedge, and so is the old main at the lock. `TERMINAL` proves
the new main by device, inode and logical size only, so the proof compares
the stored replacement evidence through a fresh descriptor, the only proof
of the new main's bytes. Every locator refusal is a policy refusal. A change
of the journal or the row between the reads
(`check_finalized_persisted`) gives `BUSY`. A remount or reboot after
`FINALIZE` changes the device number the `TERMINAL` inventory compares, so
the proof then refuses as an operator wedge (`POLICY`). For a `HANDOFF` graph
journal with a `COMMIT` decision, from commit admission or a direct call,
the daemon's resume handler on macOS takes the restore through the
remaining commit steps, the companion step and selection, deleting the old
`ACTIVE` record, through the `FINALIZE` resume dispatcher to `FINALIZED`,
unlinking the rollback name, and through the promote resume dispatcher (#1303
U5-15c) to the committed receipt at the selected revision plus four, with the
graph and the tenant active and unsealed in policy and the graph's runtime
open and queryable. The handler then answers 200 with state `committed` at
that revision. `publication_eligible` is `false`: the handler takes it from
the journal it loaded before the resume, so the answer is the same as on
Linux and the same as the receipt answer. Any step's `BUSY` or `IO` can
return first, and the handler reports `BUSY` as a conflict when the revision
moved. The handler's `SELECTED` branch (`wyrelog/daemon/http.c`, for a stored
`selected_pending_cleanup` journal) finalizes a selected journal that is not
yet `FINALIZED` the same way, or runs the terminal proof on a `FINALIZED`
one, and then promotes through the same dispatcher. Once promotion has
committed the journal is gone, so a retry finds no journal and is answered
from the committed receipt (200, state `committed`, the receipt's revision)
before any resume step runs: it does not unseal. If promotion commits and its
tail then fails, for example because the unseal refuses a substituted main,
the handler answers 403 (`POLICY`) with the receipt committed and the runtime
closed, and a retry answers 200 from the receipt. The restore handler never
reopens that runtime, after this tail failure or after a promotion whose
response was lost (`IO`, then 200 from the receipt): it stays closed until
boot opens the graph through the `ACTIVE` evidence or refuses it, unless
another path, such as an operator unseal, opens it first. No test seam
reaches that tail failure through the handler, so this is accepted on
reasoning. Since #1303 U5-16 commit admission produces that journal through
the daemon, and `daemon-macos-commit/*` drives the whole path over HTTP,
including a resume stopped after `FINALIZE` and finished through the
`SELECTED` branch.

The macOS `FINALIZE` resume dispatcher
(`wyl_fact_offline_restore_graph_selected_finalize_resume_run`, #1303 U5-14)
is the Linux dispatcher opened in place, with no platform arm: every platform
difference lives behind the public steps it calls, `FINALIZE` and the terminal
proof. The caller's selected journal, fresh or with `FINALIZE` pending, is the
anchor; any other caller journal, a `FINALIZED` or a not yet selected one
included, is `POLICY` before the store is read. A stored journal that
disagrees with its record is `BUSY`, and a row that disagrees with the journal
or is not `selected_pending_cleanup` is `POLICY`. A stored journal equal to
the anchor runs `FINALIZE` and then the terminal proof on its output. The
anchor with `FINALIZE` begun one revision past it (a lost begin) runs
`FINALIZE` from that revision, from `DUAL` or, once the rollback name is gone,
from `TERMINAL`. A stored `FINALIZED` journal equal to the anchor's completion
(a lost completion) runs only the terminal proof. Any other stored journal is
stale (`BUSY`). The dispatcher reads no namespace and takes no lease or
quiescence itself; each step takes its own and releases it, so one call reads
the main twice, or once when only the proof runs, and the runtime stays
closed. It never unseals. Step refusals pass through unmapped: a call can
return `IO`, `BUSY` or `POLICY` after `FINALIZE` committed, with the store at
`FINALIZED`, and the retry with the same anchor resolves it as a lost
completion.

The macOS promotion (`wyl_fact_offline_restore_graph_commit_promote_run`)
takes a `FINALIZED` restore to its committed receipt. Under its own root
writer lease and quiescence, with the journal predicate of the Linux step,
it refuses any revision but the `FINALIZED` one (`POLICY`), and a quiescence
held elsewhere passes through as `BUSY`. It refuses a row without evidence
before the graph is opened. It rebuilds the old main's evidence from the
`restore_selected` record under its own lease, which must be the graph's
only record and carry the row's evidence. A diverged or missing
`restore_selected` evidence is refused before the namespace is read: by that
load, or, on the missing-closed quiescence path, already by the store's
selection postcondition, which the quiescence's reacquire proof runs. It
then requires `TERMINAL` and fails fast otherwise: `DUAL`, the old main
proved back at the rollback name, is an operator wedge. A recheck
(`check_finalized_persisted`) gives `BUSY` for a journal or row changed
since it was loaded. One fenced policy transaction then requires the stored
journal to be the loaded one byte for byte and the row to be the loaded one,
evidence included (a store `STALE` gives `BUSY`), runs the selection
postcondition and the schema check, and runs the effect. The effect requires
the row's evidence to be the loaded bytes, proves `TERMINAL` again and
compares the stored replacement evidence through a fresh descriptor, the
only read of the main. The compare runs inside the transaction, unlike the
compare of the earlier steps, which run before theirs: promotion makes the
evidence `ACTIVE` and cannot be undone, so no byte of the main may change
between the compare and the commit, and nothing up to the commit is accepted
by device and inode alone. The cost is that the compare holds the graph
authority mutex and the store connection mutex for a full SHA-256 read of
the main, and every store call in the process waits for it. Through the
promote resume dispatcher the daemon's resume handler now runs that compare
(#1303 U5-15c). The daemon's reads that go through the authority already wait
while a restore holds the policy write
(`wyrelog/auth/service-auth-coordination.c`), so the stall adds nothing for
them. It additionally blocks the store calls that take only the store
connection mutex, outside policy-write coordination, for a full SHA-256 of
the main, which grows with the main's size. Measured on an Apple M2 Max with
GLib 2.90.1 (the build's), warm cache, 64 KiB `pread`s into
`g_checksum_update`, the loop of the compare: 3.11 s per GiB (328.5 to
329.0 MiB/s over seven runs of a 1 GiB file), plus the device read on a cold
cache. The connection is opened `SQLITE_OPEN_FULLMUTEX`, so every policy
store statement in the process, authentication included, waits on the
connection mutex (`sqlite3_db_mutex`, `wyrelog/policy/store.c`) for that
long. A fresh resume through the daemon reads the new main in full seven
times (counted at the digest loop over `daemon-macos-commit/fresh`), so its
request takes about 22 s per GiB of hashing; only promotion's read, 3.1 s
per GiB, runs inside the store transaction. The restore handler runs
synchronously on the HTTP server's main loop, so that server answers
nothing else for the whole resume. A client that times out first, as wyctl
does after its default 2000 ms (`default-timeout-ms`, which `--timeout-ms` or
the setting raises), loses the response; the restore still finishes, and
`status` answers it from the journal or the receipt. This is accepted now
that operators reach it: a daemon restore already holds the exclusive policy
write, so the authority readers already wait; the extra blocked set is the
store calls that take only the connection mutex; and the compare cannot
move out of the transaction without accepting the main by identity alone,
which this ADR forbids. A hardware-accelerated SHA-256 (CommonCrypto
`CC_SHA256`, the ARMv8 SHA extensions) would keep the in-transaction proof
and shorten the hold; its factor is not measured, and it is #1571.
The store then promotes the schema, publishes the journal, activates the
graph, moves the `restore_selected` record to `ACTIVE` with its evidence
and the row to `verified`, takes the tenant through `unsealing` to `active`,
and terminalizes: history, receipt and terminal guard, then the replacement
row, the claim and the journal are deleted. Promotion changes no file. The
graph is unsealed afterwards through the `ACTIVE` evidence; the existing
macOS unseal coverage is in `tests/test-fact-graph-seal.c`. Every locator
refusal is a policy refusal. If the commit is durable and its response is
lost, the call returns `IO` and the store goes terminal, so the same call
cannot read the receipt and does not unseal. After a reopen the policy shows
the promotion committed (the receipt at the selected revision plus four, the
journal, row and claim gone, the `ACTIVE` record with the replacement
evidence, the graph active and unsealed in policy), the runtime stays closed
in that process until the published proof or boot opens the graph through
the `ACTIVE` evidence, and a retry gives `NOT_FOUND` and changes nothing.
The macOS published proof
(`wyl_fact_offline_restore_graph_commit_published_prove_terminal`, #1303
U5-12) resolves the lost response in process. A direct caller must pass the
current `FINALIZED` journal: a well-formed journal that is not `FINALIZED` is
`POLICY` before the store is read, and a malformed one is `INVALID`.
The proof reads only the receipt and the graph's authority before
the unseal; the unseal reads the `ACTIVE` evidence and opens the main by
identity. No receipt is `POLICY`, with no lease, quiescence or namespace
read: promotion terminalizes in its own transaction, so no macOS store holds
a published journal without a receipt, and the Linux "published, no receipt"
branch has no macOS counterpart. A receipt that does not name the journal's
operation, tenant, graph and manifest at its revision plus two is `POLICY`.
The receipt is terminal and outlives the graph's later lifecycle, so the
graph must still be active and unsealed in policy, as promotion left it: a
graph sealed since is a stale replay (`POLICY`), and nothing is unsealed.
Otherwise the proof returns the journal marked published and handed off and
unseals the graph, in the same process after a reopen or after a restart; a
ready runtime is accepted, so a replay changes nothing. No `TERMINAL` proof
or byte compare follows the receipt: the graph is live, and a WAL and writes
are legitimate. Store errors pass through, so before a reopen the proof
returns `IO`. An unseal that refuses a substituted main returns `POLICY` and
leaves the runtime entry evicted and closed.
A remount or reboot after `FINALIZE`
changes the device number the `TERMINAL` inventory compares, so promotion
then refuses as an operator wedge (`POLICY`).

The macOS promote resume dispatcher
(`wyl_fact_offline_restore_graph_selected_promote_resume_run`, #1303 U5-15c)
is the Linux dispatcher opened in place, with no platform arm: every platform
difference lives behind the public steps it calls, the published proof and
promotion. The caller's `FINALIZED` journal is the anchor. Missing arguments
are `INVALID`, and an anchor that is not `FINALIZED` is `POLICY` before the
store is read. The dispatcher runs the published proof first. A matching
committed receipt answers `OK` with the receipt's journal, the graph unsealed
or its ready runtime accepted, and nothing else changes, so a replay is
idempotent; any refusal of the proof but `POLICY` (`BUSY`, `IO`) passes
through. On the proof's `POLICY` the dispatcher loads the stored journal. A
stored journal that disagrees with its record, or is not the anchor byte for
byte, is `BUSY`; a row that disagrees with the journal or is not
`selected_pending_cleanup` is `POLICY`. Promotion then runs, and its
refusals pass through unmapped. On success the output is promotion's: the
journal published and handed off at the anchor's revision plus two, with the
receipt committed at the selected revision plus four, the graph and the
tenant active, the `restore_selected` record `ACTIVE` with the replacement
evidence, and the runtime open and queryable. The dispatcher's own shape
check does not read `replay_preflighted`: an anchor without it against a
stored journal with it differs in bytes and is `BUSY`, and promotion's
`POLICY` for it applies only when the stored journal lacks it too. The
proof's `POLICY` has six meanings: no receipt; a receipt that does not name
the journal; a stale replay of a graph sealed since; a substituted main that
the unseal refuses; a journal that is not `FINALIZED`, which the
dispatcher's shape check catches first; and a graph sealed inside the
unseal's publication fence. The daemon reaches the dispatcher only with "no
receipt": the handler's journal load proves the journal exists, promotion
deletes it and writes the receipt in one transaction, and the exclusive
policy write excludes a promotion between the two. For a direct caller every
other `POLICY` meets a deleted journal, or a stored journal that is not the
anchor, so the dispatcher answers `NOT_FOUND` or `BUSY`, and nothing is
unsealed. The proof's own `NOT_FOUND` means the graph is gone, since its
authority read finds nothing, which is not the dispatcher's "journal gone";
it passes through as `NOT_FOUND` all the same, and the daemon's answer is
the same under either meaning. A replay of a restore's
anchor after a later restore of the same graph is answered from the earlier
restore's genuine receipt: `OK` with its journal, which truthfully reports
that it committed. The recovery-only unseal writes no policy and a ready
runtime is accepted, so this is accepted; comparing the `ACTIVE` record with
the journal's replacement would widen the published proof's contract, which
reads only the receipt and the authority, and is left to a follow-up. The
Linux branch for a stored published journal two revisions past the anchor is
dead on macOS, since no macOS store holds a published journal, and stays as
the Linux body. Opening this dispatcher added no new way to reach the
seal residual described in the next paragraph, which #1569 has since
closed for any seal committed before the early accept reads policy: a
direct caller could already call the proof and promotion, and the daemon
serializes restore with seal through the policy write.

The restore unseal is recovery-only, on Linux and macOS (#1303 U5-15a).
Every restore tail, macOS or not, ends in `restore_unseal_graph`, and its
one unseal is `wyl_fact_graph_unseal_recovery_with_root_lease`. A restore
tail never writes graph authority; any non-`ACTIVE` initial lifecycle
(sealed, degraded, provisioning, legacy unclassified) is refused inside the
publication fence with `POLICY`; the unseal leaves the runtime as
`restore_unseal_graph`'s pre-fence eviction left it; that eviction covers
any runtime it does not accept early: one that is not `READY`, `OPEN` and
queryable, or (since #1569) whose graph policy does not hold `ACTIVE` and
unsealed. The fence reads the initial lifecycle under the graph authority
mutex in its own transaction, so a seal cannot commit between the check
and the fence commit. An `ACTIVE` graph whose runtime is not
recovery-eligible keeps the store's answer,
`BUSY`. This changes the Linux behaviour as well (Windows restore entry
points refuse before any tail; the shared code is ungated, so a future
Windows tail inherits the rule): before it, a restore tail unsealed a
sealed graph durably, the operator's unseal without the operator's write
lease, and answered `BUSY` for a degraded, provisioning or unsealed legacy
graph. On Linux the published proof's receipt branch has no
authority check, so a replay of the `FINALIZED` journal after a later seal
unsealed the graph; it is now `POLICY` and the graph stays sealed. The
daemon serializes restore and seal through the exclusive policy write, so
this refusal is what keeps a direct caller that breaks that contract from
unsealing. The serialization covers one request only: a published tenant
journal outlives a request whose response is lost or whose daemon
crashes, and an operator can seal one of its graphs before `resume`
finishes, so the daemon itself reaches the window the next paragraph
describes (#1569). On macOS a seal that lands between the published
proof's authority check and its unseal is refused the same way, so the
proof's `POLICY` also means "sealed inside the fence". A tenant restore
that meets a sealed graph in its unseal loop keeps that seal and
terminalizes over it, as the next paragraph describes. Before any fence,
`restore_unseal_graph` accepts a runtime that is `READY`, `OPEN` and
queryable, so that a retry after a lost response finds the handoff already
published; since #1569 it accepts it only on a graph whose authority is
`ACTIVE` without `sealed_compatibility`, the darwin published proof's
predicate. A graph sealed while its runtime still admits falls through to
the sequencer, which closes, drains and evicts that runtime before the
recovery fence refuses it with `POLICY`; the same holds for any other
non-`ACTIVE` lifecycle, matching the fence's own rule. The best-effort
reopen calls after promotion may therefore evict such a runtime. A tenant
tail that meets a graph sealed in policy alone closes that graph's runtime
and skips it, where it used to accept the runtime and fail only at
terminalize. `tests/test-darwin-restore-bind-wiring.py` pins the call
(E_RESTORE_UNSEAL_RECOVERY) and the policy read before the early accept
(E_RESTORE_UNSEAL_EARLY_ACCEPT); `tests/test-fact-graph-seal.c` pins the
refusal; `tests/test-fact-offline-backup-source.c` pins both tails
(`restore-unseal-recovery/published-receipt-sealed-open` and
`tenant-published-sealed-open`).

A published tenant restore terminalizes over operator lifecycle movement
(#1569). Between the publication and the terminal receipt each restored
graph is `ACTIVE` at D+1 with reconciliation R, where D and R are its
replacement's generations; an operator may seal and unseal it, and a
direct caller may degrade it. Both the v8 proof and the terminalize
accept a graph only while its own `ACTIVE`, attempt-0 replacement
provisioning row still backs it, the predecessor's row is gone, the
tenant is exactly as published, and the graph's state is one some
sequence of legal lifecycle steps reaches from D+1
(`TENANT_PUBLICATION_LIVE_GRAPH_SQL` in `wyrelog/policy/store.c`):

| Graph at terminalize | Accepted | Tail action | History |
|---|---|---|---|
| `ACTIVE` at D+1, R (unmoved) | yes | reopen | `active` |
| `SEALED` (operator seal) | yes | skip; never unsealed | `sealed` |
| `ACTIVE` again after a seal and unseal, or a reconciliation | yes | reopen | `active` |
| `DEGRADED` (direct callers only) | yes | skip | `degraded` |
| `ACTIVE` at D+2, a wrong parity or reconciliation count, a wrong sealed flag, a foreign or extra provisioning row, a successor, or any tenant movement | no | `POLICY`, journal kept | none |

The receipt's terminal history records each graph's lifecycle at commit
in `terminal_lifecycle_state`. The tail's unseal loop reads graph
authority after the recovery fence's `POLICY`; a graph found `SEALED` or
`DEGRADED` is skipped and every other graph is still reached, so one
sealed graph no longer leaves an unsealed sibling closed. A skipped graph
stays `CLOSED` until it is unsealed through the handle or until boot.
`DEGRADED` is reachable only through a direct
`wyl_policy_store_transition_graph_authority` call: no supported path
degrades a promoted graph. Before its TERMINAL re-proof, with the root
writer lease and the graph's quiescence held, the tail absorbs a WAL that
no engine owns: runtime engines hold no DuckDB handle, so eviction never
checkpoints, and a write after a reopen or before a retry leaves the WAL
beside the restored file. It opens an `ACTIVE` or `SEALED` graph without
recovery or quota reconciliation, closes it with the consuming
`wyl_fact_store_close_final` so DuckDB's shutdown checkpoint folds the WAL
in and a close that cannot settle still frees the store and its lock, and
answers `POLICY` if any WAL name survives. A `DEGRADED` graph with a WAL
and a full concurrent-open quota each leave the WAL and answer `POLICY`,
as a leftover WAL did before #1569; a checkpoint write that fails leaves
it too and answers the close's own error, `IO` for a failed write, where
it answered `POLICY` before. Either way `resume` stays blocked until the
operator clears the cause. Fencing the graph
seal while a tenant restore is pending was rejected: it would block an
incident seal behind a resume that cannot finish. Tenant seal and graph
creation in the tenant already answer `BUSY` until `resume` completes.
`tests/test-fact-offline-restore-journal-store.c` pins the predicate on
every platform (`tenant-published/*`), and
`tests/test-fact-offline-backup-source.c` pins the Linux tail
(`restore-unseal-recovery/tenant-published-*`).

The seal no longer produces that state (#1569). The daemon could: a graph
is created with no runtime entry, and its first schema register or mutation
releases the policy write and then refreshes holding only replay admission,
while the seal holds the policy write and the coordinator lock but not
replay admission. A refresh builds from the policy it read and nothing
re-reads the seal when it publishes, so one that read the graph unsealed
and reached the runtime after the seal's close (S2) minted an `OPEN` entry
on a durably sealed graph whenever S2 had found no entry to close; that
could happen even after the seal returned. S2 now closes admission with
`wyl_fact_graph_runtime_manager_close_admission_or_mint`, which mints the
entry `CLOSED` when the runtime holds none, and refresh never overrides an
existing entry's admission, so the late refresh answers `BUSY`. S5 evicts
the minted entry like any other, which leaves it `CLOSED` and `EVICTED` and
out of status listings; an operator unseal rebuilds and reopens it. If the
durable write is known not to have committed, the compensation reopens the
minted entry, `OPEN` and `EMPTY`, which is what a later refresh would have
minted; a graph refused at S4, such as one still provisioning, is left that
way too. If the write's outcome is unknown, the entry stays `CLOSED` until
the next boot. A `BUSY` close after the mint means a restore quiescence or
a publication claimed the fresh entry first; that owner expects it
`CLOSED`, so the seal answers `BUSY` and leaves it. A seal written to
policy alone, without the sequencer, still leaves any runtime it did not
close admitting, and boot replay run concurrently with a seal can still
reopen from its snapshot; the daemon does neither. A tenant seal is a
tenant-level fence that reopens the runtimes it closed by design and sets no
graph seal bit, so it cannot produce this state.

| Durable observation | Required recovery result |
| --- | --- |
| `HANDOFF`, bound, commit refused after the bind (macOS) | The journal stays at the bound revision (4 in the daemon), byte-identical; the handler answers 403 (`POLICY`), 409 `restore_conflict` (`BUSY` with the revision moved) or 500 (`IO`). The forward action is `commit` at the bound revision: the bind replays and admission proceeds. Abort remains available before the COMMIT decision. |
| `HANDOFF`, bound, row `reserved`, no decision | Status exposes the reservation. Retry commit at the bound revision or abort. Once rollback proves the stage is absent, release removes the untouched reservation and records the aborted receipt in the same transaction (#1570). A remount or changed active pair can still prevent proof. |
| `TENANT_BOUND`, no decision (bind-all interrupted or tenant admission refused) | Abort decides ROLLBACK through the bound-rollback writer, retires each stage and releases; the bindings are deleted with the journal and the `ACTIVE` provisioning rows are untouched (#1575). Commit at the bound revision remains the forward action until then. |
| `HANDOFF`, `COMMIT` decided (macOS) | Abort is barred (403 at the handler, `POLICY` at rollback) with the journal byte-identical; resume is the only forward action. |
| Published, replacement `reserved`, evidence absent | At the graph and tenant companion steps, capture only under the journal-pin match above; otherwise fail closed (capture, write-once, re-read, compare, advance). |
| `reserved`, evidence present | At the graph and tenant companion steps, re-read exactly, compare and advance; never recapture. |
| `companion_synced`, evidence absent (macOS) | Fail closed at the graph and tenant companion steps, at mark and at selection; no recapture; operator wedge. |
| `companion_synced`, evidence present, the old evidence rebuilds from it, the namespace and compare hold (macOS) | Select: copy the evidence into `restore_selected`, delete the old `ACTIVE` record and advance the row, in one transaction. |
| `companion_synced`, the old `ACTIVE` evidence does not rebuild from the replacement evidence and the journal (macOS) | Fail closed at selection before the namespace is read; the old record stays; operator wedge. |
| Tenant journal at v7 (`TENANT_SELECTED`), no graph's `FINALIZE` begun (macOS) | The v7 proof, directly or as the replacements dispatcher's last step, is read-only: the selected loader rebuilds each old evidence with no graph I/O, every graph's shape must be `DUAL` and every replacement's bytes compare on a fresh descriptor, and it returns the stored journal; a damaged record, row, namespace or main is `POLICY`, and a stale revision `BUSY`. Promotion and `resume_one` answer `POLICY`. |
| Tenant v7, a graph's `FINALIZE` not begun (macOS) | `FINALIZE` of it loads and rebuilds every graph's evidence, proves every graph's shape, compares its own replacement bytes, journals `BEGIN` and, in the transaction, unlinks its rollback name after proving the old main there by evidence; a refusal before `BEGIN` writes nothing, and `BEGIN` refuses while another graph is `UNKNOWN`. |
| Tenant v7, a graph's `FINALIZE` pending, `DUAL` or `TERMINAL` (macOS) | `FINALIZE` at the begun revision skips `BEGIN`, accepts `DUAL` or, once the unlink stayed after a rolled-back transaction, `TERMINAL`, compares the target's bytes and completes; the selected-cleanup dispatcher runs it before any fresh graph. A call at the earlier revision is `POLICY`. |
| Tenant v7, `FINALIZE` begin response lost (macOS) | The call answered `IO` with `BEGIN` durable: after a reload the target is `UNKNOWN` at the next revision, and the pending row above applies. |
| Tenant v7, `FINALIZE` completion response lost (macOS) | The call answered `IO` with `COMPLETE` durable: after a reload the target is `FINALIZED` and its rollback name gone; `FINALIZE` of it is `POLICY`, with no replay and no tenant per-graph terminal proof. The selected-cleanup dispatcher skips it. |
| Tenant v7, every graph `FINALIZED`, through the selected-cleanup dispatcher (macOS) | The dispatcher answers `POLICY` from promotion, which is not ported to macOS (#1303 U6-11), with its output cleared and the journal at the revision its last `FINALIZE` committed; a rerun answers the same with the journal unchanged. A reload that shows every graph `FINALIZED` tells this from a wedge; nothing needs repair. The v7 proof, `FINALIZE`, promotion and `resume_one` answer `POLICY`. |
| `selected_pending_cleanup`, `FINALIZE` not begun, replayed by the select resume dispatcher (macOS) | Read-only: `DUAL` and the replacement compare, then the stored journal returned byte for byte; `TERMINAL`, a mismatch or a row without evidence is `POLICY`, and a journal or row changed during the proof is `BUSY`. |
| `selected_pending_cleanup`, `FINALIZE` not begun (macOS) | `FINALIZE` requires `DUAL`, the old main proved at the rollback name by the old evidence rebuilt from the `restore_selected` evidence and the journal; a mismatch, an absent rollback name or a changed device is an operator wedge. |
| `selected_pending_cleanup`, `FINALIZE` pending (macOS) | `FINALIZE` accepts `DUAL` or `TERMINAL`, compares the replacement evidence on both and finishes; any other shape is an operator wedge. |
| `selected_pending_cleanup`, resumed by the `FINALIZE` resume dispatcher (macOS) | The anchor equal to the stored journal runs `FINALIZE` and the terminal proof; a lost begin runs `FINALIZE` from the begun revision; a lost completion runs the proof only; any other stored journal is `BUSY` and any other anchor `POLICY`; nothing is unsealed. |
| `FINALIZED` (macOS) | The terminal proof requires `TERMINAL` and the replacement compare, mutates nothing, and returns the journal. Promotion requires `TERMINAL` before and inside its transaction and the replacement compare inside it, then commits; a diverged `restore_selected` or row evidence, a reappeared rollback name or a changed main is an operator wedge, and a journal or row changed since it was loaded is `BUSY`. |
| `FINALIZED`, resumed by the promote resume dispatcher (macOS) | The published proof first: a matching committed receipt answers `OK` with the receipt's journal and changes nothing but the runtime it opens. Otherwise the stored journal must be the anchor byte for byte (`BUSY`) and the row `selected_pending_cleanup` (`POLICY`), and promotion runs, its refusals passed through. Any other proof `POLICY` meets a deleted journal (`NOT_FOUND`) or a present journal that is not the anchor (`BUSY`), and nothing is unsealed. |
| Promoted, response lost (macOS) | The call returns `IO` and does not unseal; after a reopen the receipt shows the promotion committed and a retry of promotion gives `NOT_FOUND`; the published proof, or the promote resume dispatcher retried with the `FINALIZED` journal, matches the receipt to that journal and unseals through the `ACTIVE` evidence, in process after a reopen or after a restart. Before a reopen the dispatcher's retry returns `IO` and unseals nothing. |
| Committed receipt (macOS) | The published proof requires the `FINALIZED` journal, a matching committed receipt and the graph still active and unsealed in policy; it reads only the receipt and the graph's authority before the unseal, and the unseal reads the `ACTIVE` evidence and opens the main by identity. No receipt, a mismatch or a graph sealed since is `POLICY`, and nothing is unsealed. |
| `ACTIVE` after promotion (macOS) | The record carries the replacement's version 1 evidence bound to the replacement UUID; unseal, store open, backup and a later restore read it. |
| Evidence present, reopened main mismatches it | Fail closed without mutation. |
| Rollback after evidence was written | The evidence stays on the replacement row until the terminal delete; nothing is promoted and nothing reads it. |
| `restore_selected` or `ACTIVE`, evidence differs from the replacement row | Unreachable by schema; while the replacement row exists, store open treats it as corruption and refuses. After the terminal delete only the `ACTIVE` row holds the evidence, and nothing compares. |

### Tenant restore replacement evidence

A committed tenant restore selects one replacement per graph, and each
`restore_selected` provisioning row becomes that graph's `ACTIVE` row, so on
macOS it must carry version 1 evidence bound to its replacement UUID, as for a
graph restore. Since #1303 U6-6, `fact_tenant_restore_replacements` has a
`darwin_operation_evidence` column: a 56-byte BLOB or NULL. The reservation
inserts with an explicit column list, so a new row carries none. The tenant
update guard no longer refuses every update. It admits one: the evidence going
from NULL to bytes on a row that is `reserved` before and after, with the other
thirteen columns equal under `IS` and `updated_at` not decreasing. Anything
else, a second write, a reset to NULL, a write on a `companion_synced` row or a
write that also changes the phase, aborts with `tenant restore replacement is
immutable`. The phase changes still drop the guard around their one UPDATE and
set only `phase` and `updated_at`, so they carry the evidence forward; the
write-once rule against them is the code's, not the guard's.

`wyl_policy_store_tenant_restore_replacement_set_darwin_evidence` writes it.
Policy never decodes the envelope; callers must decode it against the
replacement UUID before use. A NULL argument, a graph-scope record or a
length other than 56 bytes is `INVALID`. Under the coordinator fence it then
requires, as the companion step does and through the same helper: the stored
journal equal to the caller's (else `STALE`, or `NOT_FOUND` when absent), the
claim, a v6 (`TENANT_REPLACEMENTS`) `COMMIT` journal that is not
policy-published, every graph `PUBLISHED_DURABLE` with `FINALIZE` next and
the attempt completed, the graph in the journal, the sealed bind authority,
the replacement rows valid and the update guard canonical. Any precondition
that does not hold answers `POLICY`, so a journal at another step answers
`POLICY`, as for the other tenant v6 steps, where the graph twin answers
`INVALID`; a store or decode error on the way passes through as its own code,
such as `IO`. A
`reserved` row without evidence is written by one UPDATE under the live
guard, pinned by every identity column, then re-read in the same
transaction and compared before `APPLIED`. A `reserved` or `companion_synced`
row that already holds the same bytes is `UNCHANGED_REPLAY`; other bytes, or
a `companion_synced` row without evidence, are `CONFLICT`. Only `APPLIED`
commits.

`wyl_policy_store_tenant_restore_replacement_rows_load` returns the v6 rows,
with their evidence, in journal graph order under the phase load's
preconditions; the phase load is now a view of it. The companion and select
effects receive the same rows, read by the same scan inside their own
transactions: the companion callback's `phases` argument became `rows`, and
select has its own typedef, `WylPolicyTenantRestoreSelectEffectFunc`, while
finalize and promotion keep theirs. The macOS companion step requires
(#1303 U6-8), inside the transaction, that the selected row's evidence is
the bytes it compared, as the graph steps do, and that any evidence a row
carries decodes against its own replacement (see "macOS tenant companion
step"). The macOS select step compares every row's stored evidence on a
fresh descriptor, not only one row's, before it deletes the old `ACTIVE`
records, and its effect requires inside the transaction that every row
carries exactly the bytes it compared (#1303 U6-9, see "macOS tenant
select step"). Since #1303 U6-7 tenant reserve runs on
macOS and inserts every row without evidence, which the companion step
captures since U6-8.

Selection fills each `restore_selected` row's evidence by a subquery on its
`companion_synced` replacement row, never from a caller's copy. The graph
twin proves the copy in its replacement update guard, but the tenant guard is
dropped during selection, so the proof sits in the tenant row validator
instead: the selected provisioning row's evidence must be the replacement
row's under `IS`. The validator runs right after selection inside its
transaction, at every store open while the journal is selected (v7), and in
the tenant v7 steps. `IS` makes NULL on both sides equal, which is what a
store selected before this change, or off macOS without evidence, holds.
Once promoted (v8), the published validator does not compare evidence,
because the graph may have moved on since (#1569); the provisioning
immutable trigger is what keeps the `ACTIVE` row's bytes from then on.

On macOS the store refuses with `POLICY`, before the effect, a companion
step, first run or replay, whose replacement row for that graph has no
evidence, and a selection in which any row has none. Nothing is written, the
journal stays byte for byte, and the old `ACTIVE` rows stay. Elsewhere
evidence is optional; selection carries what the replacement row holds, NULL
when it has none.

The migration rebuilds the tenant table from any of the four shipped shapes
(the phase lists of `pre_companion`, `pre_selected`, `pre_verified` and the
pre-evidence shape), each only with the old immutable guard, copying the
fifteen columns by name with NULL evidence; the new table with the old guard,
or an old table with the new guard, stays unowned (`POLICY`). The
provisioning insert guard's first statement now also admits evidence on a
`restore_selected` INSERT for an existing tenant replacement, naming only
columns every shipped tenant shape has, and is upgraded through a chain from
each released predecessor, `pre_tenant_selected`, `pre_darwin_replacement`
and `pre_darwin_tenant_replacement`, which the provisioning preflight also
accepts. The migration is forward-only: an older binary refuses a store this
version has opened.

Known limitations:

- The guard holds against UPDATE only. A raw `INSERT OR REPLACE` bypasses
  the update guard (`REPLACE` is a delete and an insert) and the delete
  guard (the store does not enable `recursive_triggers`); that holds for
  every column and for the graph twin.
  The validator still refuses a selected row whose bytes differ from its
  replacement's.
- The tenant replacement insert guard does not refuse a row inserted with
  evidence already set, in any phase; only a raw writer can do that.
- Open-time validation compares evidence only for a selected journal; it does
  not check that a v6 row's evidence was written by the setter.

`tenant-evidence/*` in `tests/test-fact-offline-restore-journal-store.c` run
on every platform from a v6 restore planted in policy: the setter's results
and refusals, the write-once guard, the insert guard's tenant arm, migration
with rows, the rows the companion and select effects see, the selected
copy, three tampers of it (other bytes, NULL against bytes, bytes against
NULL), and the macOS refusals. `select-carries` also checks that the
provisioning immutable trigger keeps the evidence across a raw
`restore_selected -> active` UPDATE and refuses any change to it; that
probes the trigger only, not promotion. Only the non-Apple branch of
`select-unevidenced` and the Linux tenant flows in
`tests/test-fact-offline-backup-source.c` select a row with NULL evidence,
so only they would catch `=` written for `IS`; macOS never selects one. The
fact-level tenant companion step also runs on macOS since #1303 U6-8, under
`macos/tenant/companion/*`, and the fact-level tenant selection and the
replacements dispatcher since #1303 U6-9, under `macos/tenant/select/*` and
`macos/tenant/replacements/*`, and the tenant v7 proof, `FINALIZE` and the
selected-cleanup dispatcher since #1303 U6-10, under `macos/tenant/v7/*`,
`macos/tenant/finalize/*` and `macos/tenant/selected-cleanup/*`
(`tests/test-fact-offline-backup-source.c`; see "macOS tenant companion
step", "macOS tenant select step", "macOS tenant v7 proof", "macOS tenant
FINALIZE step" and "macOS tenant selected-cleanup dispatcher").
`tests/test-policy-store.c` pins the four shipped shapes, the unowned pairs
and the insert-guard steps from `pre_darwin_replacement` and
`pre_darwin_tenant_replacement`, including a file-backed reopen;
`tenant-selected-guard-migration` in the journal-store test covers the step
from `pre_tenant_selected`.
