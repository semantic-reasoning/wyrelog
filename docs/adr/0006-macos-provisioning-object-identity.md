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

An unprivileged test cannot give a file another owner, so the foreign-owner
refusals are proven by interposing `fstat`, `fstatat`, `stat` and `lstat` from
a linked dylib (`tests/darwin-foreign-owner.c`): the
`/fact/macos-object-identity/foreign-owner/` cases in fact-graph-locator-macos
and `/fact/artifact-transition-posix-lens/ownership-foreign-owner` in
fact-artifact-transition-posix-lens. The owner is read only from `st_uid`; an
owner reported only through `getattrlist` `ATTR_CMN_OWNERID` is not simulated.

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

Tenant-scope commit runs at the daemon on macOS since #1303 U6-12. The commit
handler calls `wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run`
and, only after bind-all succeeds, tenant admission
(`wyl_fact_offline_restore_tenant_commit_admit_run`); both are the Linux
functions opened in place, as graph admission was. Bind-all calls the per-graph
tenant bind (see "macOS tenant bind") for each unbound graph, each call proving
every graph by its `ACTIVE` record's evidence, then runs the bind once more
with nothing to write, re-proving every graph, and requires the journal at
`TENANT_BOUND`; it opens no graph and reads no evidence itself. Admission's
validation session opens each graph's pair through the `ACTIVE` record's
evidence, replays and re-observes every graph, and decides COMMIT, the journal
still `TENANT_BOUND`. `resume_one`, which the daemon's tenant resume calls,
runs on macOS since #1303 U6-12 too, one step per request; the handler runs the
selected-cleanup dispatcher in the same request only after that request's
`resume_one` promotes the journal to v8. A `resume_one` that starts from a v8
journal runs the v8 proof itself, and when that proof finishes the handler
answers as the receipt does, with `publication_eligible` false. A
`WYRELOG_E_POLICY` or `WYRELOG_E_BUSY` refusal at bind-all or admission leaves
the journal short of COMMIT and abortable (see the state table in "Restore
replacement evidence"); an admission lost response answers `WYRELOG_E_IO` with
COMMIT durable (`macos/tenant/admit/lost-response`). A policy generation that
drifts inside admission answers `WYRELOG_E_POLICY` with the journal
byte-identical, and a failing admission callback answers `WYRELOG_E_IO` with no
decision at the bound revision (`macos/tenant/admit/generation-drift` and
`callback-failure`, the same checkpoint modes the Linux admission case runs,
through the shared `tenant_commit_generation_read` and
`tenant_commit_generation_restore`). An `ACTIVE` operation replaced in SQL at
that checkpoint answers `WYRELOG_E_POLICY` as well
(`macos/tenant/admit/active-drift`). `macos/tenant/bind-all/*`,
`macos/tenant/admit/*` and `daemon-macos-tenant-commit/*` in
`tests/test-fact-offline-backup-source.c` cover the path, the last over HTTP.
`tests/test-darwin-restore-bind-wiring.py` pins bind-all's gate,
`#if !defined(__linux__) && !defined(__APPLE__)` with nothing read before it,
its shared arm and its prove-bound run (E_TENANT_BIND_ALL_GATE,
E_TENANT_BIND_ALL_SHARED, E_TENANT_BIND_ALL_PROVE), the handler's tenant resume
order (E_HTTP_TENANT_RESUME_ORDER), and holds tenant admission to graph
admission's rule, one `#ifdef G_OS_WIN32` gate and no mention of `__APPLE__`,
`__MACH__` or `TARGET_OS_*` and no `__linux__` conditional
(E_TENANT_ADMIT_GATE). Windows still refuses commit,
at the handler, at bind-all and at admission (#1304). The `G_OS_WIN32` commit
gates in `wyrelog/daemon/http.c` (`:17669`) and
`wyrelog/fact/offline-restore-prepare-private.c` (`:441` for tenant admission,
`:524` for graph admission) keep comments that are false for macOS, because the
commits that opened macOS left those blocks' bodies and comments
byte-identical; the other `G_OS_WIN32` blocks in `http.c` do not name macOS.
#1304 owns the commit gates. The guard pins the handler's gate, its
bind-before-admit order and the absence of any `__APPLE__` in `http.c`, and
graph admission's gate (E_HTTP_COMMIT_GATE, E_HTTP_COMMIT_ORDER,
E_HTTP_NO_APPLE, E_GRAPH_ADMIT_GATE), which like tenant admission's rejects
`__APPLE__`, `__MACH__` and `TARGET_OS_*`.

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

Bind-all runs on macOS since #1303 U6-12 and calls this bind for each unbound
graph, so the daemon's tenant commit reaches it. A `TENANT_BOUND` journal that
has not reached the COMMIT decision can be aborted on every host (#1575). The
general journal store CAS takes no journal at or past
`WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION`, so rollback writes each of
its steps through a writer scoped to that one shape
(`wyl_policy_store_offline_restore_tenant_bound_rollback_guarded`): a ROLLBACK
successor of the exact stored `TENANT_BOUND` record, with no replacement row
for the operation. The `ACTIVE` provisioning rows the bind proved are never
written; release deletes the bindings with the journal. On macOS a daemon
tenant commit refused after bind-all, or a direct caller of the per-graph bind,
can leave such a journal. The guard pins the gate, the Darwin arm and its
stale-operation `WYRELOG_E_BUSY`, the Apple-only capture helper and evidence
read, and the read's order (E_TENANT_BIND_GATE, E_TENANT_BIND_ARM,
E_TENANT_CAPTURE_HELPER, E_TENANT_PROVENANCE, E_TENANT_RUN_PROVENANCE_ORDER).
`macos/tenant/bind*` in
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

`tenant_commit_step_run` serves all six tenant steps and is open on macOS. At
U6-2 it refused `RETAIN`, `SYNC_ROLLBACK_FILE`, `SYNC_RETAIN_DIR`, `PUBLISH`
and `SYNC_PUBLISH_DIR` there with `WYRELOG_E_POLICY` as the first statement
after argument validation, before the root writer lease or any read; U6-3
narrowed that refusal, as below, and U6-4b removed it, so all six steps run on
macOS since U6-4b. Until then the effects of a refused step compiled on macOS
but were unreachable there, and a direct caller could leave a journal short of
publication; U6-2 to U6-4b ship together for that reason. A decided macOS
tenant journal is reachable through the daemon since #1303 U6-12, when
bind-all and tenant admission opened there. Since #1303 U6-5 the
completion proof and the v5 resume dispatcher run there (see "macOS tenant
completion proof and resume"), since #1303 U6-7 the replacement reservation
(see "macOS tenant replacement reservation") and since #1303 U6-8 the companion
step (see "macOS tenant companion step"), and since #1303 U6-9 selection and
the replacements dispatcher (see "macOS tenant select step"), since #1303 U6-10
the v7 proof, `FINALIZE` and the selected-cleanup dispatcher (see "macOS tenant
v7 proof", "macOS tenant FINALIZE step" and "macOS tenant selected-cleanup
dispatcher"), and since #1303 U6-11 promotion and the v8 terminal proof (see
"macOS tenant promotion" and "macOS tenant terminal proof"). So a direct caller
of the steps or of the dispatchers can bring the journal to v7 with every
graph's replacement selected, its `restore_selected` record carrying the
replacement evidence, then every graph `FINALIZED`, then the journal published
at v8 with every record `ACTIVE`, and then the restore terminalized with its
receipt committed. Since #1303 U6-12 bind-all, tenant admission and
`wyl_fact_offline_restore_tenant_commit_resume_one` run there, the last one
step per call, so the daemon's commit and resume drive the same path.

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
by the same step succeeding once the damage is undone, and run in two meson
suites of their own, which the suite above excludes:
`fact-offline-restore-macos-tenant-retain` for `RETAIN` and
`fact-offline-restore-macos-tenant-retain-sync` for the rollback-side syncs
(#1632).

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
reaches the reservation, the companion sync and selection, is open on macOS
since #1303 U6-9 (see "macOS tenant select step"), and so is the
selected-cleanup dispatcher there since #1303 U6-10, reaching `FINALIZE`, and
since U6-11 promotion and the v8 terminal proof (see "macOS tenant
selected-cleanup dispatcher"). Since #1303 U6-12
`wyl_fact_offline_restore_tenant_commit_resume_one`, which the daemon's tenant
resume calls, runs there too, one step per call. The reservation runs on macOS
since #1303 U6-7, the companion sync since U6-8, selection since U6-9, the v7
proof and `FINALIZE` since U6-10, and promotion and the v8 terminal proof since
U6-11, each also by direct call (see "macOS tenant replacement reservation",
"macOS tenant companion step", "macOS tenant select step", "macOS tenant v7
proof", "macOS tenant FINALIZE step", "macOS tenant promotion" and "macOS
tenant terminal proof"), and bind-all and tenant admission run there since
#1303 U6-12 (see "Commit admission (macOS)").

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

Since #1303 U6-9 the replacements dispatcher reaches the reservation on macOS:
it runs the reservation, then the companion step for one `reserved` row at a
time and then selection, and since #1303 U6-10 ends with the v7 proof's answer,
`WYRELOG_E_OK` with the stored v7 journal (see "macOS tenant select step" and
"macOS tenant v7 proof"). No code outside the tests calls that dispatcher.
Since #1303 U6-12 the daemon's tenant commit brings a macOS tenant journal to
decision COMMIT through bind-all and tenant admission, as a direct library
caller can. Such a journal reaches the reservation through a direct call of the
reservation or of the dispatcher or, since #1303 U6-12, through
`wyl_fact_offline_restore_tenant_commit_resume_one`, called directly or by the
daemon's tenant resume. A direct call of the reservation stops at v6 with every
row `reserved` and no evidence until the companion step binds each row (see
"macOS tenant companion step"); U6-7 shipped with U6-8 for that reason. The
completion proof, the v5 dispatcher and every tenant step refuse a v6 journal
on its version.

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
Since #1303 U6-12 `wyl_fact_offline_restore_tenant_commit_resume_one`
runs it for the first `reserved` row in journal order, one row per call.
With every row `companion_synced`, the tenant `FINALIZE`, which requires a
v7 journal, and promotion each refuse with `WYRELOG_E_POLICY` and leave the
journal byte for byte, while selection, the replacements dispatcher and
`resume_one` select the vector.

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
  contains only the expected files. `FINALIZE` and promotion refuse with
  the journal unchanged.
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

Since #1303 U6-10 the v7 proof runs on macOS (see "macOS tenant v7 proof"), so
a dispatcher run on macOS that reaches v7 returns the v7 proof's result, as on
Linux: `WYRELOG_E_OK` with the stored v7 journal. The proof writes nothing, so
a later run at the v7 revision repeats it and answers the same, until the first
`FINALIZE` of a graph begins. After that a run at the v7 revision answers
`WYRELOG_E_BUSY` from the reload (#1589), and a run at the current revision
reaches the proof, which refuses with `WYRELOG_E_POLICY`. A run at the v7
revision also resolves a lost selection response, until that first `FINALIZE`
begins: the caller reloads the journal and runs the dispatcher at the v7
revision. Every `WYRELOG_E_POLICY` from the dispatcher is now a refusal, of a
step or of the dispatcher's own checks: a journal that is not a decided tenant
`COMMIT` with at least one graph, one whose policy generation is published or
whose lifecycle handoff is complete, a version other than v5, v6 or v7, a graph
count that changed between rounds, a spent step limit, or a step that did not
advance. The comment on the dispatcher's declaration does not list these
refusals. The dispatcher never calls `FINALIZE`. No code outside the tests
calls the replacements dispatcher, and it is the only caller of the v7 proof
outside the tests, so on macOS only a direct library caller reaches either;
the daemon's tenant resume reaches the same steps through `resume_one`.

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
  proof, and promotion answers `WYRELOG_E_POLICY` with the journal
  unchanged. `FINALIZE`, the selected-cleanup dispatcher and `resume_one`
  have their own cases (see "macOS tenant FINALIZE step", "macOS tenant
  selected-cleanup dispatcher" and "macOS tenant resume_one").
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
  `WYRELOG_E_OK` again, and promotion answers `WYRELOG_E_POLICY` with the
  journal unchanged.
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
  the transaction; up to selection each main is read three times: the
  companion step's capture and compare, and selection's compare. Each run
  of the v7 proof, the graph's own `FINALIZE` and, since #1303 U6-11,
  promotion each read it once more (see "macOS tenant promotion").
- A stale revision answers `WYRELOG_E_POLICY` at selection and
  `WYRELOG_E_BUSY` at the dispatcher (#1589; widened at U6-10 and U6-11,
  see the residuals under "macOS tenant selected-cleanup dispatcher").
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
old main's evidence from them with `wyl_fact_graph_darwin_evidence_rebind`,
the replacement, the journal's old operation and old main file ID; bytes
that do not decode against the replacement refuse there. Any of these
refusals answers `WYRELOG_E_POLICY`, and an error from the store's
provisioning list is returned as is; neither does graph I/O. The rebuild is
what selection proved equal to the deleted `ACTIVE` record's evidence (see
"macOS tenant select step"). The loader relies on that evidence being
written once: the provisioning immutable trigger refuses any change to a
record's evidence once set, selection inserts the only `restore_selected`
record and no path before promotion deletes one, and the tenant row admits
only its first evidence write (`tenant_restore_replacement_update_guard_sql`
in `wyrelog/policy/store.c`; the three phase updates that drop that guard
write no evidence). The store's `IS` check in the reacquire and inside each
`FINALIZE` transaction then holds the bytes the loader read.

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
cleared on every path. The v7/v8 quiesce block was split at #1303 U6-10 so
that the v7 quiesce compiled on macOS while the v8 one stayed Linux-only;
since #1303 U6-11 both compile there (see "macOS tenant terminal proof").

The proof answers a stale revision `WYRELOG_E_BUSY`, as the v8 proof does,
where selection, `FINALIZE` and promotion answer `WYRELOG_E_POLICY`
(#1589). The only caller of the proof outside the tests is the
replacements dispatcher, which no code outside the tests calls (see "macOS
tenant select step").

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
  Since #1303 U6-11 one `FINALIZE` case, `evidence/no-runtime-entry`,
  reaches that reacquire (see "macOS tenant FINALIZE step").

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
- the target's bytes naming another file, with record and row equal, or
  its main rewritten in place: `WYRELOG_E_POLICY` at the compare;
- the target's record diverged from its row: `WYRELOG_E_POLICY` at the
  compare when the runtime already holds every graph's entry, as in the
  cases; when an entry is missing, the v7 quiesce's
  `wyl_policy_store_tenant_restore_reacquire_v7_prove` refuses first,
  before the shapes, which `evidence/no-runtime-entry` shows since #1303
  U6-11;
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
(E_TENANT_FINALIZE_POINTS); and that nothing the run reaches names an
unported call outside an `#else`, directly or through a helper
(E_TENANT_FINALIZE_PORTED). At #1303 U6-10 a seventh code,
E_TENANT_FINALIZE_FENCE, pinned that `tenant_promotion_effect` stayed under
`#ifdef __linux__` and that promotion's gate refused off Linux; #1303 U6-11
opened promotion and removed it with its two mutants (see "macOS tenant
promotion"). The run is the eighth entry of the evidence read's order rule
(E_TENANT_RUN_PROVENANCE_ORDER), with the selected loader and, beside the
graph directory open, its own anchor, the store's `FINALIZE` step. The
self-test holds 37 mutants for it: 33 under its six codes and 4 under
E_TENANT_RUN_PROVENANCE_ORDER.

`macos/tenant/finalize/*` in `tests/test-fact-offline-backup-source.c`
cover the step from a v7 journal with both graphs selected. Each call
asserts the provisioning records unchanged and, on a refusal, the output
cleared, and most refusals end with a `FINALIZE` that commits. They run in
four meson suites, which `fact-offline-restore-macos-tenant` excludes, on
one Apple M2 Max, the times measured at #1303 U6-10:
`fact-offline-restore-macos-tenant-finalize` (`finalize/step`, 4 cases,
13.0 seconds alone and 57.8 inside the full run),
`fact-offline-restore-macos-tenant-finalize-recovery`
(`finalize/recovery`, 4 cases, 13.2 and 52.4),
`fact-offline-restore-macos-tenant-finalize-evidence`
(`finalize/evidence`, 6 cases, 19.9 and 70.1) and
`fact-offline-restore-macos-tenant-finalize-namespace`
(`finalize/namespace`, 6 cases, 19.7 and 70.8). #1303 U6-11 adds one case
to each of `finalize/recovery` and `finalize/evidence`; the comments in
`tests/meson.build` record them at 19.4 seconds alone and 68.2 inside the
full run, and 26.0 and 88.8.

- `step/applied`: a stale revision, an unknown graph, a held lease and a
  spent drain refuse; alpha and then zeta finalize; then `FINALIZE` and
  the v7 proof answer `WYRELOG_E_POLICY` with the journal unchanged.
  Promotion and the selected-cleanup dispatcher, which since #1303 U6-11
  promote that journal, and `resume_one`, which does since #1303 U6-12,
  have their own cases (see "macOS tenant promotion", "macOS tenant
  selected-cleanup dispatcher" and "macOS tenant resume_one").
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
- `evidence/no-runtime-entry` (#1303 U6-11): with a fresh runtime manager,
  alpha's record alone changed; the v7 quiesce's store reacquire refuses
  with `WYRELOG_E_POLICY` after the loaded point and before any shape or
  compare, and with the record restored the same call finalizes.
- `recovery/replacements-after-begin` (#1303 U6-11): after alpha's `BEGIN`
  the replacements dispatcher answers `WYRELOG_E_BUSY` at the v7 revision
  and `WYRELOG_E_POLICY` from the v7 proof at the begun one, each with the
  journal unchanged.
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
- A sibling's bytes are not re-proved by `FINALIZE`. Since #1303 U6-11
  promotion compares every graph's replacement evidence inside its
  transaction (see "macOS tenant promotion"), so an earlier graph's bytes
  changed after its `FINALIZE` refuse there.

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

At #1303 U6-10 promotion was not ported, so a macOS run that finalized
every graph answered `WYRELOG_E_POLICY` from promotion with the journal at
v7. Since #1303 U6-11 promotion and the v8 terminal proof run on macOS
(see "macOS tenant promotion" and "macOS tenant terminal proof"), so that
condition is gone: from a v7 journal with both graphs fresh at S, one run
finalizes both (F = S+4), promotes (P = S+5), takes the v8 step, which
returns the v8 proof's answer, and answers `WYRELOG_E_OK` with the
published journal at P in its output and no journal stored any more. A
`FINALIZE`, promotion or v8 refusal is returned as is, leaving the graphs
finalized before it `FINALIZED`, and so is a reload's `WYRELOG_E_BUSY`
after a step has advanced the journal; a step's `WYRELOG_E_IO` can follow
its durable commit. The comment on the dispatcher's declaration in
`wyrelog/fact/offline-restore-resume-private.h` states both since #1303
U6-11: the caller reloads the journal to tell. After the end the journal
load answers `WYRELOG_E_NOT_FOUND`, which the dispatcher returns as is at
any revision (see "macOS tenant terminal proof" for when that means
finished).

The only production caller of the dispatcher is the daemon's tenant resume in
`wyrelog/daemon/http.c`, which calls it only after
`wyl_fact_offline_restore_tenant_commit_resume_one` promotes the journal to v8
in the same request (`http.c:17735-17752`); after a `resume_one` that started
from a v8 journal, and so ran the v8 proof itself, it does not call the
dispatcher. `resume_one` runs on macOS since #1303 U6-12
(`offline-restore-resume-private.c:810`), and so do bind-all and tenant
admission, so on macOS the daemon's commit brings a tenant journal to decision
COMMIT and its resume drives it to the dispatcher.
At #1303 U6-10, E_TENANT_FINALIZE_FENCE pinned promotion's gate and
no rule pinned the v8 gate; #1303 U6-11 opened both, removed that fence and
pins both runs by their own rules (E_TENANT_PROMOTE_* and E_TENANT_V8_*).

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
(E_TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST), whose body since #1303
U6-11 is exactly `{ selected = graph; selected_unknown = unknown; }`; the
refusal flow (E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY); and, since #1303
U6-11, exactly one `steps++`, the round's last statement, right after
`revision = result.revision;` (E_TENANT_SELECTED_CLEANUP_RUN_LIMIT).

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
paste after review. Since #1303 U6-11 a separate clause also requires
`rc = WYRELOG_E_POLICY; break;` exactly twice, so each `break` leaves
with `rc` set. The self-test holds 19 mutants for this dispatcher under
the first six codes at #1303 U6-10, and 26 under seven since U6-11.

The runner's limits, stated in the guard's docstring or found in review,
each checked as a mutant on the source:

- It is a regex guard, not a C parser. A macro defined elsewhere in the
  file and expanded in the body is invisible to it, and so is a helper
  outside the body that is handed `rc`'s value.
- Only `rc`'s own flow is pinned by NO_RETRY. At #1303 U6-10 a guard on
  another variable passed it: `steps++` dropped, `selected_unknown` always
  `TRUE` and the `revision = result.revision` update dropped each passed
  the guard. The C suite kills the second by `unknown-first`, which then
  runs `FINALIZE` of alpha while zeta is `UNKNOWN`, so that alpha's
  `BEGIN` refuses with `WYRELOG_E_POLICY`, and the third by
  `from-selected`, whose next reload answers `WYRELOG_E_BUSY`; no case
  reaches the step limit. Since #1303 U6-11 UNKNOWN_FIRST pins the
  `selected_unknown` write and LIMIT pins `steps++`, its place and its
  count. The bound is defence in depth behind the pinned check that each
  step advances the revision.
- The `rc` assignments, the returns and the jumps are three sequences, so
  their order within one block is not pinned by the sequences. At #1303
  U6-10 swapping `rc = WYRELOG_E_POLICY;` and `break;` in either graph-loop
  refusal passed the guard, and the run would act on a partial scan with
  `rc` still `WYRELOG_E_OK`; since #1303 U6-11 the clause requiring that
  pair exactly twice kills both swaps. No case reaches either refusal.
- What the guard and the tests still miss here, from the message of
  commit `1d8961b6` (#1303 U6-11): removing only one of the two quiesce
  reacquires goes unseen, because the other refuses the same way, and so
  does removing the dispatcher's revision compare, because the v7 proof's
  own stale-revision check answers `WYRELOG_E_BUSY` as well.
- A retry by `setjmp` and `longjmp` around `FINALIZE` passes the guard.

`macos/tenant/selected-cleanup/*` in
`tests/test-fact-offline-backup-source.c` cover the dispatcher from a v7
journal with both graphs selected, and run in their own meson suite,
`fact-offline-restore-macos-tenant-selected-cleanup`, which
`fact-offline-restore-macos-tenant` excludes: 6 cases, 19.7 seconds alone
and 61.5 inside the full run on one Apple M2 Max at #1303 U6-10. Since
#1303 U6-11 each case ends terminal at S+5: the journal gone, the receipt
committed, the tenant and both graphs `ACTIVE`, unsealed and open, both
rollback names gone and each graph's record `ACTIVE` with the evidence it
was selected with. Each dispatcher call through the case helper asserts,
on `WYRELOG_E_OK`, its output the published journal at S+5 and no journal
stored; on a refusal, its output cleared, the journal at the expected
revision and, unless the journal reached v8, the provisioning records
unchanged.

- `from-selected`: both fresh; one call finalizes alpha and then zeta in
  journal order, promotes, comparing both mains, and runs the v8 proof,
  which proves both live graphs, and answers `WYRELOG_E_OK`. Then the
  dispatcher at S+4 and at S+5 and the v8 proof at S+5 answer
  `WYRELOG_E_NOT_FOUND`, and so does `resume_one` (#1303 U6-12).
- `unknown-first`: zeta begun and `UNKNOWN` at S+1; the dispatcher
  finishes zeta before it begins alpha.
- `from-finalized-one`: alpha finalized by a direct call; the dispatcher
  finalizes zeta only.
- `lost-complete`: alpha `UNKNOWN`; the dispatcher's own `COMPLETE` of it
  is durable but answered `WYRELOG_E_IO`, which it returns as is; after a
  store restart alpha is `FINALIZED` at S+2, and the next call finalizes
  zeta only and finishes the restore.
- `wedged-sibling`: zeta's main rewritten in place; alpha finalizes, zeta's
  own compare refuses before its `BEGIN`, and the dispatcher answers
  `WYRELOG_E_POLICY` at S+2 with alpha's rollback name gone and zeta's
  present; once the bytes are back it finishes zeta and the restore.
- `stale-revision`: the revision before selection answers `WYRELOG_E_BUSY`
  from the dispatcher's reload, before any `FINALIZE`; the current one
  then finishes the restore.

Since the dispatcher promotes and proves the restore terminal, the
comment in `tests/meson.build` records this suite at 20.4 seconds alone and
52.7 inside the full run on one Apple M2 Max; a later full run took 95.41
seconds (see "macOS tenant terminal proof").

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
- A stale revision answers `WYRELOG_E_BUSY` at the v7 proof, at both
  dispatchers and, since #1303 U6-11, at the v8 proof, and
  `WYRELOG_E_POLICY` at selection, at `FINALIZE` and at promotion (#1589).
  Changing any of them would change the Linux body.
- No case holds a graph open in the runtime or reaches an `WYRELOG_E_IO`
  or `WYRELOG_E_NOMEM` pass-through from the loader, a shape, the compare
  or the execute.
- The six suites' times on the macos-latest CI runner are not measured
  yet.

### macOS tenant promotion

Tenant promotion, `wyl_fact_offline_restore_tenant_promote_run`, runs on
macOS by evidence since #1303 U6-11, opened in place: its gate now refuses
only off Linux and macOS (`#if !defined(__linux__) &&
!defined(__APPLE__)`). It takes a v7 tenant journal at F, every graph
`FINALIZED` (F = S+4 for two graphs), to the v8 (`TENANT_PUBLISHED`)
journal at F+1 in one policy transaction, and changes no file. The
prologue is the Linux one: it takes the root writer lease, which answers
`WYRELOG_E_BUSY` while another holder has it, loads the journal and the
stored record, and refuses with `WYRELOG_E_POLICY` a stale revision, a
record that does not hold the journal's bytes, a journal that is not a
decided tenant `COMMIT` at v7 with its replacements selected, its policy
generation unpublished and at least one graph, and any graph that is not
`FINALIZED` with its attempt completed.

It then reuses the selected loader of "macOS tenant FINALIZE step",
`tenant_darwin_selected_provenance_load_all`: with no graph I/O it reads
each graph's one `restore_selected` record, holds its evidence as the
replacement evidence and rebuilds the old main's evidence from it, and
refuses a missing, short or foreign record with `WYRELOG_E_POLICY`. The
tenant-promote-darwin-loaded point follows. Graph by graph the run then
takes the v7 quiescence, `tenant_commit_v7_quiesce`, whose own store
reacquire runs when the runtime holds no entry for the graph, and opens the
graph directory.

Before the transaction the Apple arm runs the shapes alone,
`tenant_finalize_shapes (&effect, FALSE)`: the lease, then for each graph
its runtime check and its Darwin selected-cleanup shape by the rebuilt old
evidence, which must be `TERMINAL` since every graph is `FINALIZED`. No main
is read there. The tenant-promote-darwin-before-transaction point follows.
On Linux the same place runs the whole effect, which there is the shapes
alone.

The store call, `wyl_policy_store_tenant_restore_selected_promote_with_effect`
(`wyrelog/policy/store.c:48369`), has no platform arm. Under the
coordinator fence and `BEGIN IMMEDIATE` it reloads the record and requires
it exact, proves the claim and the journal again, validates the
replacement rows and each graph's schema digest
(`tenant_restore_selected_validate_locked`, `:48449`), requires the tenant
sealed, and only then calls the effect (`:48474`); after the effect the
claim and the validation run again (`:48478`). It then marks the journal
published at F+1, makes
each graph `ACTIVE` and unsealed, moves each provisioning record from
`restore_selected` to `active` (`:48522`) without touching its evidence,
verifies each replacement row, moves the tenant from sealed through
`unsealing` to `active`, and deletes the tenant claim (`:48557`). The run
answers a store result other than applied with `WYRELOG_E_BUSY`.

The effect, `tenant_promotion_effect`, holds the Apple arm: the shapes
again; then, for every graph, the tenant-promote-darwin-before-compare
point and the compare of that graph's replacement evidence on a fresh
descriptor, `wyl_fact_graph_directory_compare_darwin_replacement_evidence`
against the journal's staged identity, logical size and checksum, wrapped
in `darwin_post_publish_refusal`; then the lease and every graph's runtime
again. Every graph is compared, not only the last one finalized, so a
sibling's bytes changed after its own `FINALIZE` refuse here. The compares
sit inside the transaction (critique F9 of the #1303 U6-11 plan): promotion
makes each record's evidence `ACTIVE` and cannot be undone, so no other
store statement may run between a compare and the commit. The price is
that the compares hold the store's mutexes for a full read of every main;
see the residuals below.

The store premise (critique F8): the loader and the store's validation
read the `restore_selected` record, the compares use the evidence the
loader read from it, and promotion is correct
only because that record is written once and no path deletes and reinserts
it. The provisioning immutable trigger,
`fact_graph_provisioning_immutable_trigger_sql`
(`wyrelog/policy/store.c:11484-11516`, its Darwin evidence clauses at
`:11510-11515`), refuses any change to evidence once set. The only
provisioning `DELETE`s in `store.c` are
`restore_selection_delete_old_locked` (`:46550`) and
`tenant_restore_select_row_locked` (`:46641`), and both delete
`phase='active'` only. No table references `fact_graph_provisioning`, and
its own foreign key to `fact_graphs` has no `ON DELETE CASCADE`.

Errors: a stale revision, a predicate, a loader refusal and the store's
predicates and validation are `WYRELOG_E_POLICY`; a store result other
than applied, such as a record that changed under it, is
`WYRELOG_E_BUSY`; a held lease and a spent drain are `WYRELOG_E_BUSY`
before the store call; the code of a lease or runtime recheck inside the
effect passes out of it unwrapped and rolls the transaction back. The
shapes and the compares are wrapped in `darwin_post_publish_refusal`,
which answers `WYRELOG_E_INVALID`, `WYRELOG_E_NOT_FOUND` and
`WYRELOG_E_BUSY` with `WYRELOG_E_POLICY` and passes `WYRELOG_E_IO`
through, so a compare's `WYRELOG_E_BUSY`, as a writer
while the main is hashed would cause, is `WYRELOG_E_POLICY` (critique F7).
A stale revision is `WYRELOG_E_POLICY` here and `WYRELOG_E_BUSY` at the
dispatcher's reload and at the v8 proof (#1589).

States and crash windows:

- A crash before the store call writes nothing; F stands and the same call
  promotes.
- A crash inside the effect rolls the transaction back; F stands.
- Committed: the journal is v8 at F+1, each record `ACTIVE` with the
  evidence it was selected with, each replacement row verified, the tenant
  and the graphs `ACTIVE` and unsealed in policy, the tenant claim gone, and
  the runtimes closed; the restore itself does not reopen them before the
  v8 unseal, though a boot can (no request unseals a graph). Promotion at
  F+1 answers `WYRELOG_E_POLICY`, its predicate requiring v7.
- A lost commit response: the call answers `WYRELOG_E_IO` with the
  promotion durable. After a reload the journal is v8 at F+1; promotion at
  F answers `WYRELOG_E_POLICY`, the dispatcher's reload at F
  `WYRELOG_E_BUSY`, and the dispatcher at F+1 hands the journal to the v8
  proof, which finishes. Since #1303 U6-11 the comment on the dispatcher's
  declaration says that a `WYRELOG_E_BUSY` or `WYRELOG_E_IO` can come after
  an advanced step and a step's `WYRELOG_E_IO` after its durable commit
  (review R3-1 and R3-2 of C2); the caller reloads the journal to tell.

The guard (`tests/test-darwin-restore-bind-wiring.py`,
`check_tenant_promote_rules`) pins the refusing gate with nothing read
before it (E_TENANT_PROMOTE_GATE); `tenant_promotion_effect` compiled for
Linux and macOS with its Apple arm exactly the shapes, one loop passing the
before-compare point and one wrapped compare with no other exit, the lease
check and one runtime loop, and its `#else` exactly the shapes
(E_TENANT_PROMOTE_EFFECT); the run's one Apple arm before the store call
exactly the shapes and the before-transaction point, its `#else` the Linux
effect call, and no compare in the run itself (E_TENANT_PROMOTE_PRETXN);
the loaded point directly after the loader (E_TENANT_PROMOTE_POINTS); and
no unported call outside an `#else` (E_TENANT_PROMOTE_PORTED). The run is a
member of the evidence read's order rule with the selected loader and, as
anchors, the directory open and the store call
(E_TENANT_RUN_PROVENANCE_ORDER). The self-test holds 28 mutants for it: 25
under its five codes and 3 under E_TENANT_RUN_PROVENANCE_ORDER.

`macos/tenant/promote/*` in `tests/test-fact-offline-backup-source.c`
bring both graphs to v7 and finalize both before they promote; each
refusal leaves F unchanged and ends with the same promotion succeeding.
They run in three meson suites, which `fact-offline-restore-macos-tenant`
excludes. The comments in `tests/meson.build` record them on one Apple M2
Max: `fact-offline-restore-macos-tenant-promote` (`promote/step`, 4
cases, 13.3 seconds alone and 35.0 inside the full run),
`fact-offline-restore-macos-tenant-promote-evidence`
(`promote/evidence`, 6 cases, 20.2 and 46.0) and
`fact-offline-restore-macos-tenant-promote-namespace`
(`promote/namespace`, 5 cases, 16.6 and 36.9).

- `step/applied`: a stale revision answers `WYRELOG_E_POLICY`, a held lease
  and a spent drain `WYRELOG_E_BUSY`; then promotion reads each main once,
  every graph directory keeps its names and bytes and each main its
  identity, and the records are `ACTIVE` with the rows verified; promotion
  at F+1 answers `WYRELOG_E_POLICY` with the journal unchanged, and the v8
  proof then finishes.
- `step/crash-before-transaction` and `step/crash-in-effect`: the crash
  windows above; `step/lost-response`: the lost commit response.
- `evidence/no-evidence` and `evidence/foreign-evidence`: refused by the
  loader before any graph is quiesced; `evidence/id-offsets`: bytes that
  decode but name another graph directory or volume pass the `TERMINAL`
  shape and refuse at their own graph's compare;
  `evidence/sibling-artifact`: bytes naming another artifact refuse at
  their graph's compare, zeta's after alpha's passed;
  `evidence/selected-diverged` and `evidence/row-diverged`: a record and
  its row no longer equal, refused by the store inside the transaction
  before the effect, so before any compare.
- `namespace/rewrite-before-transaction`: alpha's main rewritten in place
  between the shapes and the store call, seen only by its compare;
  `namespace/wedged-sibling`: zeta's main rewritten in place, alpha's
  compare passes and zeta's refuses; `namespace/runtime-recheck`: the
  runtime manager shut down during the effect, `WYRELOG_E_BUSY` from the
  runtime check after the compares; `namespace/namespace`: a stray put
  beside zeta's main at the before-transaction point refused by the shapes
  inside the effect, then a file at alpha's rollback name, a stray WAL, a
  substituted main and a main grown by one byte each refused by the shapes
  before the transaction; `namespace/compare-busy`: the locator's
  `WYRELOG_E_BUSY` while it hashes a main answered `WYRELOG_E_POLICY`.

### macOS tenant terminal proof

The tenant v8 terminal proof,
`wyl_fact_offline_restore_tenant_commit_v8_prove_terminal`, runs on macOS
since #1303 U6-11, opened in place: its gate refuses only off Linux and
macOS. It keeps the Linux order and changes only the per-graph proof:

1. It takes the root writer lease, loads the journal and the record,
   answers a stale revision or a record that does not hold the journal's
   bytes with `WYRELOG_E_BUSY`, refuses with `WYRELOG_E_POLICY`, among its
   predicates, a journal that is not a published tenant `COMMIT` at v8 and
   a graph that is not `FINALIZED`, and proves the store's v8 claim,
   `wyl_policy_store_tenant_restore_reacquire_v8_prove`.
2. On macOS it loads every graph's `ACTIVE` record,
   `tenant_darwin_active_provenance_load_all`, and passes the
   tenant-v8-darwin-loaded point.
3. Graph by graph it takes the v8 quiescence, `tenant_commit_v8_quiesce`,
   whose own store v8 reacquire runs when the runtime holds no entry for
   the graph, and opens the graph directory.
4. Graph by graph it checks the runtime, absorbs any WAL and proves the
   graph `TERMINAL`: on Linux by the selected-cleanup shape, on macOS by
   the published terminal proof below.
5. It checks the lease, proves the store's v8 claim again and decodes the
   journal into its output.
6. It releases every directory and quiescence (and on macOS each held
   evidence) and the lease.
7. It passes tenant-v8-before-unseal, unseals and replays every graph,
   keeping a graph an operator sealed or degraded
   (`tenant_v8_operator_state`), passes tenant-v8-before-terminalize and
   terminalizes: the journal is deleted and the receipt committed.

The `ACTIVE` loader (`offline-restore-commit-authority-private.c:795-829`)
lists the graph's provisioning with no graph I/O and requires exactly one
record, `ACTIVE`, under the journal's replacement operation and the
graph's store, with evidence of exactly 56 bytes; it decodes that evidence
against the replacement into the held replacement evidence. A list error
passes through as is; any other record, phase, operation, store or
evidence length is `WYRELOG_E_POLICY`, and a decode refusal is
`WYRELOG_E_POLICY` after clearing the held graph. Promotion
changed only the record's phase, and the immutable trigger keeps the
evidence it was selected with, so these are the bytes promotion compared.

The WAL absorb comes before the proof, as on Linux, because the proof
refuses any name beside the main but the lock. `tenant_v8_absorb_wal`
opens the graph without recovery and closes it with
`wyl_fact_store_close_final`, so DuckDB's shutdown checkpoint folds the WAL
in, and refuses with `WYRELOG_E_POLICY` a WAL-family name that survives
(see the tenant tail under "Restore replacement evidence"). The secure
DuckDB bridge is present in `build-1303` and in CI, so a WAL is absorbed;
the no-bridge arm, which answers `WYRELOG_E_POLICY`, cannot be tested,
because the test binary is built only with the bridge
(`tests/meson.build:432-433`). On macOS the opener proves the main by its
`ACTIVE` evidence before the absorb writes:
`wyrelog/fact/store-open-private.c` decodes the record's evidence against
its operation (`:52-65`) and opens the provisioned pair with that evidence
(`:85-89`).

The proof, `wyl_fact_graph_restore_darwin_published_terminal_prove`
(`wyrelog/fact/graph-locator-private.c:3472`, declared at
`graph-locator-private.h:680`), is called wrapped in
`darwin_post_publish_refusal`. It decodes the evidence first, which is
pure, then checks the lease's authority, opens `facts.duckdb` through the
held directory with `wyl_fact_graph_directory_open_file` (a missing main
is `WYRELOG_E_POLICY`), and compares the evidence: the volume UUID and
`ATTR_CMN_FILEID` of the held directory and of the opened main, under the
capability gate (`volume_contract_for_fd`). The darwin-published-terminal
point follows (`:3507`), then the inventory, then the authority again. The
proof pins neither size nor device number (critique F1): a remount changes
`st_dev`, and a live main grows. The inventory,
`darwin_published_inventory` (`:3390`), is separate from the pre-promotion
one: it requires the held directory unchanged, `facts.duckdb` to be the
descriptor the evidence proved, at most the lock beside it, each a regular
file with one link, mode 0600 and the effective UID as owner, the lock not
the old main by file ID, and nothing else.

Crash windows: nothing in policy is written before terminalize, so a
refusal or a crash before it leaves the journal at P, though the absorb may
already have folded a WAL into a main and the unseal may have reopened
graphs. An `WYRELOG_E_IO` during or after the unseal and before terminalize
leaves P with none, some or all graphs open, and a retry proves them again
and finishes. A graph an operator seals before the unseal stays sealed and
is terminalized as such. A lost terminalize response: the call answers
`WYRELOG_E_IO` with the terminalize durable; after a reload the journal is
gone and the receipt committed, and the v8 proof and the dispatcher answer
`WYRELOG_E_NOT_FOUND`, and so does `resume_one` (#1303 U6-12).

A `WYRELOG_E_NOT_FOUND` from the v8 proof means finished only if a reload
of the journal also answers `WYRELOG_E_NOT_FOUND` and the receipt is
committed. The proof's own `WYRELOG_E_NOT_FOUND` is wrapped, but the graph
directory open, the absorb's opener (a WAL with no main) and the runtime
check are not, as on Linux, and each can answer it with the journal still
at P (C4-N2).

After promotion the restore cannot be undone: the tenant and the graphs are
`ACTIVE` in policy, the restore itself does not reopen the runtimes before the
v8 unseal, and a refusal leaves the journal at P. A retry finishes once the
cause is removed for a stray name (`.DS_Store` or a DuckDB `facts.duckdb.tmp`
directory among them), a file at a rollback name, a second link, a changed
effective UID and `WYRELOG_E_BUSY`. A WAL-family name (`facts.duckdb.wal`,
`facts.duckdb.wal.checkpoint`, `facts.duckdb.wal.recovery`) is not a stray by
appearance: the absorb opens the graph if any of the three is present, and the
opener also leaves it in place and answers `WYRELOG_E_POLICY` for a `DEGRADED`
graph or a full concurrent-open quota
(`offline-restore-commit-authority-private.c:5184-5220`), and a
`.wal.checkpoint` left by an interrupted checkpoint carries committed rows, as
`.wal` and `.wal.recovery` can (`docs/duckdb-fixed-wal-lifecycle-evidence.md`).
Deleting one can lose those rows with no error; retry once the quota allows the
absorb, escalate a `DEGRADED` graph (no request clears it; see the limits of
the macOS tenant commit path), and leave in place, neither deleted nor moved, a
WAL-family name that survives a clean absorb (`step/wal-left`). No retry
finishes after a substituted or cloned main, a volume migration or snapshot
rollback, a row diverged from its record, or a graph-scoped operation that
interloped after promotion. Abort is refused after COMMIT; a journal whose
proof refuses for good is finished by the forced clear, which seals its
graphs permanently (#1594, see "macOS tenant forced clear"). The restore
runbook documents the retry path and when to force.

Daemon reachability: since #1303 U6-12 the daemon's tenant commit brings a
macOS tenant journal to decision COMMIT through bind-all
(`offline-restore-commit-authority-private.c:2798`, gate
`#if !defined(__linux__) && !defined(__APPLE__)`) and tenant commit admission
(`offline-restore-prepare-private.c:441`, gate `#ifdef G_OS_WIN32`), and the
daemon's tenant resume drives it with `resume_one`
(`offline-restore-resume-private.c:810`) one step per request, through
promotion, the v8 proof and their states; the handler calls the
selected-cleanup dispatcher only after `resume_one` promotes the journal to v8
in the same request (`wyrelog/daemon/http.c:17735-17752`). A promoting resume
whose v8 proof refuses answers 403 with the journal at P
(`daemon-macos-tenant-commit/promotion-v8-refused`); one whose v8 proof answers
`WYRELOG_E_BUSY` answers 409 `restore_conflict`, because the promotion moved
the journal to P in that request (`promotion-v8-busy`). Either way status then
answers `committed` from the journal, with `publication_eligible` true. The
retry's `resume_one` starts from that v8 journal, runs the v8 proof and
terminalizes; the handler does not call the dispatcher again and answers 200
`committed` with `publication_eligible` false, the body status then replays
from the receipt (both cases). Before #1303 U6-12 C3b (`06967a8d`) the handler
called the dispatcher on the removed journal, so that retry answered 404
`restore_not_found` although the restore finished; the handler order is shared
with Linux, which had the same 404 since af5cbd4c, and
`daemon-tenant-v8/refused-retry` runs the retry on both (#1595).

The guard (`check_tenant_v8_rules`) pins the refusing gate with nothing
read before it (E_TENANT_V8_GATE); for every graph, after its runtime
check, the absorb and then one Apple arm that is exactly the wrapped proof,
its `#else` the Linux shape and its `TERMINAL` test, the proof and the
absorb called once each, the size-pinned replacement compare never, and
the store's v8 reacquire exactly twice, the second after the proof loop
(E_TENANT_V8_ARM); the `ACTIVE` loader's two exact refusals and its decode
(E_TENANT_V8_ACTIVE_PROVENANCE); the loaded point, once, and no other
point passed by the Darwin checkpoint (E_TENANT_V8_POINTS); and no unported
call outside an `#else` (E_TENANT_V8_PORTED). The run is a member of the
evidence read's order rule with the `ACTIVE` loader after its first
reacquire (E_TENANT_RUN_PROVENANCE_ORDER). The self-test holds 41 mutants
for it: 37 under its five codes and 4 under E_TENANT_RUN_PROVENANCE_ORDER,
beside the 10 of E_TENANT_V8_OPERATOR_STATE and the 3 of
E_TENANT_V8_ABSORB_CLOSE that predate #1303 U6-11. `check_published_terminal`
pins the proof itself with 24 mutants (E_DARWIN_PUBLISHED_TERMINAL): its
Apple placement, no call of the pre-promotion inventory, the namespace
core, the witness opener, the shapes or the byte compare, the authority
check, then the evidence compare, then the inventory, then the authority
again, the last argument refusal before any authority check, neither
`st_size` nor `domain` named, and the inventory's names and stat pins.

`/fact/macos-object-identity/restore-darwin-published-terminal/*` in
`tests/test-fact-graph-locator-macos.c` cover the proof alone: `ok`,
`grown`, `device`, `rollback`, `stray`, `extra`, `old-lock`, `links`,
`substituted`, `evidence`, `invalid`, `authority` and `lock-type`.
`macos/tenant/v8/*` in `tests/test-fact-offline-backup-source.c` bring
both graphs to v7, finalize and promote both, and prove the restore
terminal; each refusal leaves P unchanged and ends with the same proof
finishing. They run in two meson suites, which
`fact-offline-restore-macos-tenant` excludes. The comments in
`tests/meson.build` record them on one Apple M2 Max:
`fact-offline-restore-macos-tenant-v8` (`v8/step`, 6 cases, 21.7 seconds
alone and 82.8 inside the full run) and
`fact-offline-restore-macos-tenant-v8-recovery` (`v8/recovery`, 5 cases,
17.2 and 66.3).

- `step/applied`: the v7 journal refused by the predicate before
  promotion; a stale revision, a held lease and a spent drain answer
  `WYRELOG_E_BUSY`; then the proof finishes, and the proof, the dispatcher
  and `resume_one` answer `WYRELOG_E_NOT_FOUND`.
- `step/grown-main`: alpha's main grown in place keeps its file ID and
  finishes; `step/wal`: a WAL left by a write after promotion is absorbed
  and its row survives; `step/wal-left`: a `.wal.checkpoint` the absorb
  cannot clear refuses there, before the proof.
- `step/namespace`: a file at alpha's rollback name and a stray beside
  zeta's main refuse at their inventory, after the evidence compare; zeta's
  main substituted refuses at zeta's compare; a second link to alpha's main
  refuses before alpha's terminal point; a `WYRELOG_E_BUSY` injected at
  the terminal point is `WYRELOG_E_POLICY`. None unseals a graph.
- `step/evidence`: missing evidence and another graph's bytes refused by
  the loader before any graph is quiesced; bytes naming another artifact
  refused at zeta's compare.
- `recovery/terminalize-io`, `recovery/sealed-at-unseal` and
  `recovery/lost-terminalize`: the windows above;
  `recovery/no-runtime-entry`: with a fresh runtime manager the v8
  quiescence's store reacquire runs and the proof finishes;
  `recovery/divergence`: with a fresh runtime manager, zeta's row moved off
  verified at the loaded point is refused by that reacquire before any
  graph is proved.

What the guard and the tests do not cover, for promotion and the v8 proof:

- The in-transaction stall (critique F9): promotion holds
  `graph_authority_mutex` and the store connection mutex (the coordinator
  fence, `wyrelog/policy/store.c:9025`, and `BEGIN IMMEDIATE` from `:9276`)
  for about the sum of the graphs' main sizes times 3.11 s per GiB with a
  warm cache, the rate measured under "Restore replacement evidence", plus
  the device read with a cold cache. Every store call in the process waits.
- Times: on the #1303 U6-11 C4 tree a full local run under load took 67.25
  seconds for `promote` (4 cases), 92.41 for `promote-evidence` (6), 78.81
  for `promote-namespace` (5), 95.41 for `selected-cleanup` (6), 90.96 for
  `v8` (6), 73.27 for `v8-recovery` (5), 59.83 for `finalize` (4), 75.71
  for `finalize-recovery` (5), 93.03 for `finalize-namespace` (6), 110.27
  for `finalize-evidence` (7) and 141.29 for the guard self-test, each
  against a 300-second timeout; 397 tests passed, none failed and 6 were
  skipped. The `tests/meson.build` comments still carry the earlier
  figures quoted above and were not refreshed. The macos-latest CI runner
  has not measured these suites.
- A compare's `WYRELOG_E_BUSY` is `WYRELOG_E_POLICY` (critique F7, F10,
  #1589). On macOS the widenings a caller sees are the dispatcher's
  `WYRELOG_E_BUSY` at F after promotion and the v8 proof's
  `WYRELOG_E_BUSY` on a stale revision; promotion answers a stale revision
  `WYRELOG_E_POLICY`.
- `tenant_finalize_shapes` requires a `FINALIZED` graph `TERMINAL` on both
  platforms, and no case witnesses that refusal: only the locator's `DUAL`
  evidence refusal is exercised, which needs a hard link from outside, and
  the v8 proof refuses after it (C2 R2-1).
- `darwin_tenant_terminal` checks, since C4, the journal `NOT_FOUND`, the
  receipt committed with a graph count of 2, the tenant `ACTIVE` and
  unsealed, the records `ACTIVE` with their evidence, each graph authority
  `ACTIVE`, unsealed and with its runtime open, or, for a graph an
  operator sealed, `SEALED` with its runtime closed, and the rollback
  names gone.
  The graph and tenant lifecycle right after promotion, before the v8
  proof, is not asserted: `darwin_tenant_promoted` checks only the records
  `ACTIVE` and the rows verified, so neither the lifecycle nor the
  tenant-claim delete (`store.c:48557`) is asserted before v8 (C2 R2-2).
- `namespace/runtime-recheck` shuts the runtime manager down, so it
  exercises only the runtime check's lookup error, not an admission other
  than `CLOSED` (critique F5).
- If the seam wiring escaped `#ifdef __APPLE__`, only the scratch views
  script would catch it; the in-effect lease recheck is caught only by the
  guard (C2 C-1, C-2).
- The inventory's directory `stat_matches` (`graph-locator-private.c:3405`)
  and its before-and-after `same_stat` (`:3462`) are untested; the gate-off
  path is untested, since it needs a non-APFS mount; the scan cap `++count
  > 4` (`:3425`) is a safety bound that never decides; the guard does not
  pin that the main is opened through `wyl_fact_graph_directory_open_file`,
  though `substituted` kills a raw open behaviourally (C3 R4, N2, N4).
- The lock is refused as the old main by file ID alone. APFS does not
  reuse file IDs, so a false match refuses rather than admits (C3).
- The guard does not see an `#ifndef __APPLE__` wrapped around a v8
  statement: the absorb, the second reacquire, the runtime check, or the
  seam wiring (C4 F4, C4-N1, M12). `step/wal` and `step/wal-left` catch the
  absorb case.
- The `ACTIVE` loader's phase and store pins have no dedicated case: the
  phase pin dies behaviourally with the production mutant
  `loader-selected`, which calls the selected loader instead and fails
  every case, and only the guard kills the store pin (C4 A2). No case
  unseals one graph and stops; `recovery/terminalize-io` covers the
  superset (C4-N3).
- Between promotion and the v8 receipt the tenant claim is gone (promotion
  deletes it, `wyrelog/policy/store.c:48557`), and the graph-claim insert
  guard (`:1091-1097`) checks only tenant claims, so it does not exclude a
  graph-scoped restore in that window; no other fence was found:
  `fact_graph_create_tenant_restore_fence` (`:21920`) fences only graph
  creation. The window fails closed by reading, untested: the `ACTIVE`
  loader (not one record, or another operation), the v8 reacquire's
  live-graph check or the identity proof refuses. Linux is the same. It is
  a permanent refusal.
- The no-bridge `WYRELOG_E_POLICY` arm of the absorb cannot be tested (C4 F5).
  A main on a shifted device cannot be reached without forging the
  journal; the locator's `device` case covers it.

### macOS tenant forced clear (#1594)

A tenant restore at journal v8 (`TENANT_PUBLISHED`) whose terminal proof
refuses for good cannot finish, and abort is barred after COMMIT. The
causes that do not clear on retry are listed under "macOS tenant terminal
proof": a substituted or cloned main, a volume migration or snapshot
rollback, a row diverged from its record, a graph-scoped operation that
interloped after promotion, and a WAL the absorb leaves for a `DEGRADED`
graph. #1594 adds a forced clear for that journal, on Linux and macOS
behind the v8 proof's own gate (off both it answers `WYRELOG_E_POLICY`):
`wyl_fact_offline_restore_tenant_commit_v8_force_clear` in
`wyrelog/fact/offline-restore-resume-private.c`, its store half
`wyl_policy_store_tenant_restore_v8_force_terminalize` in
`wyrelog/policy/store.c`, `POST /facts/restore/force-clear` and
`wyctl fact restore force-clear`. Its commits ship in one PR, in this
order: C1 (`c984066c`) the receipt column, C2 (`528264dd`) the store
force, C3 (`d668f571`) the fact-layer force, C4 (`8714a74f`) the daemon
route and C5 (`6bcd588a`) the client, `wyctl` and the runbook.

The fact-layer force runs in this order:

1. It loads the journal and the record. A stale revision, or a record that
   does not hold the journal's bytes, is `WYRELOG_E_BUSY`; a journal that
   is not a tenant `COMMIT` at v8 with at least one graph is
   `WYRELOG_E_POLICY`.
2. It runs the v8 terminal proof once. `WYRELOG_E_OK` finishes the restore
   normally, with `*out_forced` FALSE and a receipt whose proof is
   `proved`. Any answer other than `WYRELOG_E_POLICY` (`BUSY`, `IO`,
   `NOT_FOUND`, `CANCELLED`) is returned as is and nothing is forced. Only
   the proof's `WYRELOG_E_POLICY` goes on.
3. The proof has released its root writer lease. The force takes it again
   and binds the fact root, `wyl_policy_store_bind_fact_root_authorized`,
   and holds both until the graphs are settled. A refusal of either is the
   root's, not the graphs', and is returned as is, never forced.
4. Before it closes any graph it reloads the record, which must keep the
   revision and the `journal_blob` of the first load, else
   `WYRELOG_E_BUSY`.
5. It closes every journal graph's admission, minting a `CLOSED` entry
   for a graph the runtime does not hold, and drains each against one
   deadline; a spent deadline is `WYRELOG_E_BUSY`.
6. After the last drain it reloads the record again, with the same
   requirement.
7. It calls the store's force-terminalize once with that record.
8. It settles the graphs: a graph whose authority reads `ACTIVE` (one the
   store left to another operation) has its admission reopened, and every
   other graph's runtime is evicted, as after a seal. `*out_forced` is TRUE
   as soon as the store committed, even if the eviction or the decode of
   the output then fails.

If the force refuses after it closed graphs, it reloads once more. A
journal gone or changed means another caller finished or moved the restore:
its `ACTIVE` graphs are reopened, and with the journal gone the others are
evicted as after a force. A journal still at P, or one that cannot be read,
keeps the closed graphs closed, which is fail-closed. A journal gone after
the store call failed, with a forced receipt, means the force committed and
only its answer was lost, so `*out_forced` is TRUE while the error stands.
A failed reopen is ignored: the next boot sets admission from the durable
state.

The store half is one publication transaction under the coordinator fence.
It answers a record that is not the expected one `WYRELOG_E_BUSY`, and
refuses with `WYRELOG_E_POLICY`:

- a journal that is not a published tenant `COMMIT` at v8, by the same
  predicates as the v8 reacquire (`tenant_published_journal_check`, shared
  with `wyl_policy_store_tenant_restore_reacquire_v8_prove`);
- a tenant claim for the operation or the tenant, so promotion has not
  committed;
- another journal for the tenant (a successor or a graph-scoped restore
  must finish first);
- replacement rows other than exactly one per journal graph;
- a graph whose lifecycle state and sealed flag are not one of
  (`active`, 0), (`sealed`, 1) or (`degraded`, 0).

It does not read the tenant row, and it does not compare the replacement
rows' other columns: their divergence is one of the causes being forced.

Then the pin rule. It seals a graph only if the graph is `ACTIVE` and
unsealed and its sole provisioning row's `op_uuid` is the
`replacement_uuid` of its replacement row, whatever that row's phase or
attempt. The seal is the `UPDATE` of `wyl_policy_store_seal_fact_graph`:
`SEALED`, sealed, and the lifecycle generation advanced by one. Every other
graph is left as it is:

| Graph at the force | Sealed by the force | History |
|---|---|---|
| `ACTIVE`, sole provisioning row is its replacement's | yes | `sealed` |
| `DEGRADED` | no | `degraded` |
| `SEALED` already | no; the generation is unchanged | `sealed` |
| `ACTIVE`, provisioning taken over by another operation | no | `active` |

The coordinator's critique resolution F2 also asked the pin to require the
provisioning row's phase `active` and attempt 0. The code does not: a row
of the replacement that left `active` is still the restore's, so the force
seals it and fails closed (`tenant-published-force/provisioning-phase`).
Such a graph has no production recovery: both restore begins require
exactly one provisioning row per graph (`provisioning->len != 1` is
`WYRELOG_E_POLICY` in `wyrelog/fact/offline-restore-begin-private.c`) in
phase `active` (`provisioning_matches`, the same file), so neither a graph
nor a tenant restore admits it. #1619 adds no operation for it, because no
write the schema triggers admit reaches it
(`tenant-published-force/provisioning-phase-unreachable`): every guarded
`UPDATE` of the replacement's row to another phase aborts, and after the
one unguarded `DELETE` a re-`INSERT` in any other phase aborts. Only SQL
that drops the triggers gets there, and its recovery is restoring a
policy-store backup (see "Recovery after a forced clear (#1619)").
The force does not refuse a successor: a later operation owns the graphs,
so they fail the pin and stay as they are
(`tenant-published-force/successor-style`).

The force writes one terminal history row per replacement row, copied as
the row stands: `replacement_uuid`, the phase and the generations, attempt
0, and `terminal_lifecycle_state` the graph's state after the seal. A
taken-over graph's row therefore reads `active` and still names the
restore's `replacement_uuid`, not the operation that owns the graph now.
It then writes the committed receipt with `terminal_proof` `'forced'` and
removes the replacement rows, the terminal guard and the journal, through
the same tail as terminalize (`offline_restore_terminal_release_locked`,
which writes `'proved'` for terminalize).

The force does no file I/O beyond the normal v8 proof, and it never moves
or deletes a file: the WAL-family name, the substituted main and every
other name stay where they were. The macOS cases and the Linux case
compare a snapshot of every name in both graph directories before and
after.

SEALED is permanent. No daemon request or `wyctl` command unseals a graph,
and `wyctl tenant unseal` clears only the tenant's seal;
`wyl_handle_unseal_fact_graph` has no caller. The way back for a forced
graph's data is a new restore, and both kinds select only sealed graphs:

- A graph restore admits a graph that is `SEALED`, materialized and
  error-free under a sealed tenant, with one provisioning row in phase
  `active` (`target_matches` in
  `wyrelog/fact/offline-restore-begin-private.c`, and the reservation's
  predicate in `wyrelog/policy/store.c`). Its commit makes the tenant
  active again (`wyl_policy_store_graph_restore_selected_promote_with_effect`),
  so the tenant is sealed again before each graph restore begins.
- A tenant restore needs every graph of the tenant in the manifest,
  `SEALED`, materialized and with `last_error_class` `none`, with one
  provisioning row in phase `active`, under a sealed tenant (the same
  begin checks). A graph the pin left `ACTIVE` must be sealed first with
  `wyctl graph seal`, while the tenant is still active: the daemon answers
  a graph seal under a sealed tenant with `400 tenant_sealed`. A graph
  left `DEGRADED` must first be taken to `SEALED` by `POST
  /graphs/reconcile` (#1619).

`tenant-published-force/graph-restore` asserts that, once the tenant is
sealed, a graph restore reservation of a forced-sealed graph is admitted.
#1619 carries two graph restores and a tenant restore after a force to
`committed` (see "Recovery after a forced clear (#1619)"). Forcing past a
cause that would have cleared on retry (a stray name, a second link, a full
concurrent-open quota, a `BUSY` graph) seals graphs a later `resume` would
have finished.
That cost is permanent and stated: the runbook requires ruling out the
retryable causes first, and `wyctl` never suggests `force-clear` in
`next_command`. Since C2 the two graph-scope unseal fallbacks in the commit
authority also refuse a forced receipt, as defence in depth; a forced
receipt is tenant-only today.

A graph the force leaves `DEGRADED` had no production recovery before
#1619. The graph seal refuses a graph that is not `ACTIVE`
(`wyl_policy_store_seal_fact_graph` answers `WYRELOG_E_POLICY`), both
restores select only sealed graphs, and the serving reconciliation,
`wyl_handle_reconcile_fact_graph`, still has no production caller. #1619
adds `POST /graphs/reconcile`, which validates the graph and takes it from
`DEGRADED` to `SEALED` in one store transaction without ever reopening it;
see "Recovery after a forced clear (#1619)".

Authorization and audit. The route is authorized by `wr.sys.admin`,
checked at `__wr_default`, not by `wr.tenant.manage`: the force waives the
terminal proof. It takes tenant scope, `expected_revision`, `confirmed`
`"true"` and no bundle; anything else answers 400 before authorization. It
runs under the same `FACT_RESTORE` policy write as `resume` and `abort`,
with a 30-second drain.

Since #1622 the force records its own audit. In the transaction that writes
the forced receipt, `wyl_policy_store_tenant_restore_v8_force_terminalize`
writes one `restore_force_clear` event per journal graph, with the actor,
the request id, the operation UUID and the outcome `forced`, as a pending
`audit_intentions` row and an `audit_events` row under one id. So a forced
receipt always has its events, whatever the request then answers, and a
refused or rolled-back force, or a replay, adds none. Without an actor or a
canonical request id the clear answers `WYRELOG_E_INVALID` before the proof
runs and before any graph is closed.

- No schema changed, so there is no migration: the rows go into tables
  every store already has, and an older binary opens the store.
- No outbox table was added. #1622 proposed one, but `audit_intentions`
  already is the outbox of every audit event: `wyl_audit_emit` writes the
  same two rows first, and `wyl_handle_load_policy_store_audit_events`
  delivers each `pending` or `failed` row to the engine and the DuckDB sink.
  A second table drained through `wyl_audit_emit` would only have queued
  rows into the first. The physical quota recompute records its event the
  same way.
- Delivery. The policy store holds the authoritative copy, written exactly
  once. Delivery is tried again until it succeeds and is keyed by the event
  id, so a repeated one, as after a crash before the row was marked
  `committed`, adds no event. It runs when the daemon opens its handle,
  before it serves, before every audit query, and wherever else the daemon
  replays its audit rows, such as after an MFA enrollment. This departs
  from #1622, which asked for a drain right after the policy write: until
  the next of these the DuckDB log lacks the events. A delivery that fails
  marks its row `failed` and stops; the rest stay `pending`, and the next
  one takes both. If the failure was in the engine, deliveries are refused
  until the engine pair is reloaded or the daemon restarts. At start a
  failed delivery stops the daemon from starting, as for every audit event.
  Nothing but the single-threaded
  dispatch of the daemon's handlers keeps the delivery from reading a force
  in progress, as for every other policy write.
- A daemon built without audit writes the rows too and delivers nothing;
  they wait for a daemon built with it.
- Cost. Delivery walks the audit history for each pending row, so a force
  of many graphs over a long history slows the next audit query or start.
  It has not been measured at the 1024-graph limit.
- The actor is kept in the two tables as for every other audited action,
  and is not removed after delivery.
- `graph_seal` and `graph_reconcile` stay non-durable: neither waives a
  proof. Their events are still emitted after the change, so a crash or a
  failed emission before the event is stored loses the actor and the
  request id for that graph. The seal's result remains in the graph's
  lifecycle state; a reconcile that only folded a WAL changes no lifecycle
  state, so then nothing records it. The authorization decision is audited
  separately, `wr.graph.manage` in the graph's tenant for the seal and
  `wr.sys.admin` in the default tenant for the reconcile, but does not name
  the graph. This loss is accepted. Should that change, the same
  in-transaction rows are the way.

Receipts. C1 adds the receipts column `terminal_proof`, `'proved'` or
`'forced'`, `NOT NULL DEFAULT 'proved'`, whose `CHECK` and the open-time
content check (`invalid_receipt_sql`) allow `'forced'` only for a committed
tenant receipt. `migrate_offline_restore_receipt_graph_count` returns early
for a table in the `terminal_proof` or the `graph_count` form and carries a
legacy table to the `graph_count` form; then
`migrate_offline_restore_receipt_terminal_proof` runs `ALTER TABLE ... ADD
COLUMN` on a `graph_count`-form table, in the same schema savepoint. Every
older row reads `proved`, which is true of them: each was written by an
abort or a terminalize that proved its outcome. The migration is one-way:
an older binary refuses the migrated table. It is the third such one-way
migration of the offline restore tables, after the receipt `graph_count`
and the terminal history `terminal_lifecycle_state`, and the second of the
receipts table; going back means restoring a policy-store backup taken
before the upgrade.

On the wire the body is unchanged. The daemon reads whether a receipt was
forced from the durable receipt alone (`set_restore_receipt_response` in
`wyrelog/daemon/http.c`), never from the library's `*out_forced`, and adds
`X-Wyrelog-Restore-Terminal-Proof: forced`, so the first answer and every
replay from `force-clear`, `resume` or `status` carry the same body and
header. A receipt replay, as for `resume`, does not compare
`expected_revision`. The client maps a tenant-scope `status`, `resume` or
`force-clear` answer that decodes as `COMMITTED` and carries the header to
`WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED_FORCED`, appended to the enum;
`wyctl` prints `COMMITTED_FORCED` with `next_command=-` and exit `0`. A
graph-scope answer is never mapped. A client older than C5 reads a forced
receipt as `COMMITTED`.

Crash windows and lost answers. The only durable mutation is the store's
one transaction, so the force has no partial durable state.

| Window | State after it | What the next request does |
|---|---|---|
| Proof refused, crash before the store call | Nothing durable; runtimes may be closed (volatile) | The retry runs the proof again; the next boot sets admission from the durable state. |
| Store transaction rolled back (any refusal) | Policy unchanged, journal at P | Retry; `resume` still works. |
| Store committed, answer lost | Journal gone, receipt committed and forced, graphs sealed | A retried `force-clear`, `status` or `resume` answers 200 `committed` from the receipt with the header. The library reload answers `WYRELOG_E_NOT_FOUND`. |
| Store committed, then the eviction or the decode fails | As above; `*out_forced` TRUE with an error | The daemon answers 200 from the receipt (`daemon-tenant-force/force-clear-lost-answer`, through the tenant-v8-force-after-terminalize checkpoint). |
| A concurrent `resume` terminalized first | Receipt committed and proved | The `force-clear` retry answers 200 from the receipt with no header. In the daemon the policy write serializes the two; in the library the force's reload answers `WYRELOG_E_NOT_FOUND` with nothing forced (`force-refusals`). |
| Crash after the store commit, before the audit is delivered | Receipt forced, graphs sealed, one pending audit row per graph | The next start or audit query delivers the events; a replay adds none (#1622). |
| An audit row cannot be written | Policy unchanged, journal at P, no audit row | The force fails as a whole; retry. |

Tests:

- `tests/test-fact-offline-restore-journal-store.c`:
  `receipt-terminal-proof-migration` (a `graph_count`-form store migrates,
  older rows read `proved`, a legacy table is carried through
  `graph_count` and then `terminal_proof` in one `create_schema`, and the
  migrated SQL matches a fresh store's),
  `receipt-terminal-proof-migration-rollback` and
  `receipt-terminal-proof-check`; `tenant-published-force/*`: `unmoved`,
  `degraded`, `sealed`, `foreign-provisioning`, `old-provisioning`,
  `interloped-graph`, `successor-style` and `provisioning-phase` force with
  the history above; `claim`, `graph-state`, `row-graph`, `missing-row`,
  `other-journal` and `not-v8` refuse with `WYRELOG_E_POLICY` and `stale`
  with `WYRELOG_E_BUSY`; `replay` answers `WYRELOG_E_NOT_FOUND` the second
  time; `row-diverged` (the replacement row's phase moved off `verified`)
  forces in the same connection, and the encrypted store reopens after
  the force with the graph sealed and the receipt forced; `graph-restore`
  as above. Every forcing case also checks the force's audit rows, and
  every refusal that none was written (#1622); `audit-identity` refuses a
  missing actor or a non-canonical request id with `WYRELOG_E_INVALID`,
  `audit-rollback` refuses the second graph's audit row and leaves the
  restore at P with no row, and `audit-commit-response-lost/plain` and
  `/encrypted` reopen the store with the receipt and its rows both present
  or both absent.
- `tests/test-fact-offline-backup-source.c`, macOS
  (`macos/tenant/v8/recovery/force-*`, suite
  `fact-offline-restore-macos-tenant-v8-recovery`): `force-substituted`
  (also across a policy store and runtime restart, whose boot pass reports
  both graphs sealed and refuses snapshots), `force-wal-left` (the
  `.wal.checkpoint` keeps its bytes), `force-interloped`, `force-refusals`,
  `force-gone`, `force-lost-answer`, `force-proved` and `force-busy`.
- Linux library: `restore-unseal-recovery/tenant-published-force-substituted`
  (suite `fact-offline-restore-unseal-recovery`) forces a restore whose
  alpha main was replaced by a copy on a new inode. It has never run
  locally; its result is known only from the ubuntu CI runner, where it
  must report `ok`.
- Daemon (`daemon-tenant-force/*`, suite
  `fact-offline-restore-daemon-tenant-force`, Linux and macOS):
  `force-clear` (malformed requests 400, `wr.tenant.manage` alone 403
  `restore_denied`, a stale revision 409, the clear 200 with the header,
  identical replays from `force-clear`, `resume` and `status`, `abort` 404,
  both graphs `SEALED` with history `sealed`, status through the real
  client `COMMITTED_FORCED`, and after a daemon restart status still
  replays and snapshots are refused), `force-clear-proved` and
  `force-clear-lost-answer`; with audit, the last also delivers the
  events to the DuckDB sink after one failed insert, and `force-clear`
  delivers them when the daemon restarts (#1622). The busy-then-raced case
  also checks that the library refuses an unnamed force with
  `WYRELOG_E_INVALID` before it reads the journal.
- `tests/test-wyctl-basic.c`: `/wyctl/fact-restore-force-clear-forced`,
  `-proved`, `-usage` and `-refused`, and
  `/wyctl/fact-restore-status-forced` and `/wyctl/fact-restore-resume-forced`.

The guard (`tests/test-darwin-restore-bind-wiring.py`) lists the force
among the tenant dispatchers (E_TENANT_RESUME_FENCE) and pins its order
(E_TENANT_FORCE_ORDER): one proof as `rc = <proof> (`, then
`if (rc != WYRELOG_E_POLICY)` returning rc, then the lease, the bind, a
reload before the first close, the close and drain loop, a reload after the
last drain, and one store call.

The comments in `tests/meson.build` record the times on one Apple M2 Max.
Inside `fact-offline-restore-daemon-tenant-v8` the five daemon cases took
48.8 seconds alone and 205.3 inside the full run, past the 150-second
split rule, so the three force cases run in their own suite,
`fact-offline-restore-daemon-tenant-force`: 33.7 seconds alone, and 104.8
and 112.1 seconds inside two full runs (the C4 and the C5 trees; the
`tests/meson.build` comment carries 104.8). CI runs it as part of the
named secure-DuckDB step in `.github/workflows/ci-pr.yml` and
`ci-main.yml`, and the main `fact-offline-backup-source` run excludes it;
Linux is unmeasured.
`fact-offline-restore-macos-tenant-v8-recovery`, with the eight force
cases, holds 13 cases: 46.1 seconds alone and 127.4 inside the full run.
The Linux case's addition to `fact-offline-restore-unseal-recovery` is not
measured.

What the guard and the tests did not cover for the forced clear at #1594,
and where #1619 left each:

- The settle step reads each graph's authority
  (`wyl_policy_store_read_graph_authority`) and then reopens or evicts its
  runtime. A library caller that skips the daemon's policy-write
  serialization can seal the graph between the read and the reopen, and
  the force then reopens a sealed graph's admission (E-3). #1619 C5 adds no
  lock: the contract on the declaration in
  `wyrelog/fact/offline-restore-resume-private.h` makes the caller
  serialize the force against every other restore and graph-authority
  writer, and E_TENANT_FORCE_SERIALIZED pins the one caller,
  `facts_route_handler`, inside the policy write. The window stays open to
  a library caller that breaks the contract.
- E_TENANT_FORCE_ORDER did not pin where the root writer lease is released
  (critique N1). Since #1619 C5 it requires exactly one release, at the top
  level of the shared arm, after the store call and the settle loop, with
  no `return`, `goto` or `g_return_*` while the lease is held.
- A library `WYRELOG_E_BUSY` reaching the daemon's `force-clear` reload is
  covered since #1619 C4 (`daemon-tenant-force-busy-raced/busy-then-raced`)
  and answers `409 restore_in_progress` with nothing changed. It is not a
  tested BUSY-to-CONFLICT conversion, and cannot be: the handler compares
  the revision before the clear, and a v8 journal never advances its
  revision (`can_advance_revision` in
  `wyrelog/fact/offline-restore-journal-private.c`), it is only removed.
- The library's lost-answer branch is covered since #1619 C4: the store
  forces the record just before the clear's own store call, which then
  finds it gone, and the clear answers `WYRELOG_E_NOT_FOUND` with
  `*out_forced` TRUE. The `stored` conjunct of the branch is not
  mutation-pinned: weakening `gone && stored` to `gone`
  (`offline-restore-resume-private.c:1209`) is not caught. Its consequence
  would be a `200` forced answer for a force this request did not make,
  after another caller's terminalize; the audit would still name that
  caller, whose transaction recorded it (#1622, `busy-then-raced`). It
  is unreachable in production: the daemon's policy write serializes
  `force-clear` against `resume`, and the root writer lease refuses a
  direct library caller.
- The forced clear's audit is durable and tested to the sink since #1622.
  (a) The actor and request id commit with the receipt
  (`tenant-published-force/*`, with `audit-identity`, `audit-rollback` and
  `audit-commit-response-lost`) and survive a failed delivery
  (`force-clear-lost-answer`). (b) The emission body that had never run for
  this action no longer carries it; the suite's binary is now built with
  the build's audit setting, and the delivery that replaced it is tested to
  the DuckDB sink. (c) `force-clear` restarts the daemon with the events
  undelivered, and its start delivers them.
- When the policy write's finish failed on the receipt replay exit, the
  handler returned without setting a response. Since #1619 C2 it answers
  `500 policy_write_cleanup_failed`, not the `restore_operation_failed`
  #1619 suggested: the daemon answers every policy-write cleanup failure
  with that code, and `set_json_error` rewrites any code to it after a
  failed finalize. The replay changed nothing, but the daemon refuses
  policy writes until it restarts.

### Recovery after a forced clear (#1619)

#1619 asked what happens to the graphs a forced clear leaves, and closed the
items above. Its commits ship in one PR, in this order; the hashes are the
branch's before any rebase, which would change them:

1. C1 (`0f3b90ef`) pins the provisioning row off `active` (D2) and two
   refusals of a graph restore reservation over a forced graph.
2. C2 (`810209a1`) answers a receipt replay whose policy write fails.
3. C3 (`2cb3db1a`) records lifecycle audit emissions in tests (D4).
4. C4 (`3bca2ae1`) covers the BUSY reload and the lost-answer branch.
5. C5 (`29a7048b`) pins the lease release and the serialized caller (D3).
6. C6 (`01bd36ed`) adds `wyl_policy_store_reconcile_fact_graph_sealed`.
7. C7 (`0235c971`) adds `wyl_fact_graph_reconcile_for_restore` and
   `wyl_handle_reconcile_fact_graph_for_restore`.
8. C8 (`1ea6633c`) adds `POST /graphs/reconcile`.
9. C9 (`b5164797`) adds `wyl_client_graph_reconcile` and `wyctl graph
   reconcile`.
10. C10 (`1fe5f52b`), C11 (`3c133a9a`) and C12 (`20b265b1`) carry graph
    restores, a tenant restore and leftovers of real causes through after a
    force.
11. C13 records this section and the runbooks.

What a forced clear leaves, and the way back:

| Leftover | How it arises | Way back | Evidence |
|---|---|---|---|
| `SEALED` by the pin, no WAL-family name | The force | A graph restore per graph, or a tenant restore | C10, C11 |
| `ACTIVE`, taken over by another operation | Another operation | Serves once the tenant is active; `wyctl graph seal` before a tenant restore | #1594 |
| `DEGRADED` | Only a direct `wyl_policy_store_transition_graph_authority` caller at force time in the tests (#1569); no supported path degrades a promoted graph | `POST /graphs/reconcile` under a sealed tenant, then a restore | C11 |
| `SEALED` with a real WAL | A WAL the proof's absorb could not fold, for example under a full concurrent-open quota | `POST /graphs/reconcile` folds it, then a graph restore | C12 `macos-wal-absorbed` |
| `SEALED` with garbage at a WAL-family name | A name DuckDB cannot fold | None: escalation, #1624 | C12 `macos-wal-garbage` |
| Main substituted by a copy on a new inode | Substitution or cloning | None: escalation on Linux and macOS, #1623 | C12 `substituted-restore` |
| `DEGRADED` failing validation, or holding a WAL-family name | A cause the validation sees, or a direct caller | None: escalation | C7 |
| Provisioning row off `active` | Only SQL that drops the triggers | A policy-store backup restore | C1 |

D1, the operation. `POST /graphs/reconcile?tenant=T&graph=G`
(`graph_reconcile_handler` in `wyrelog/daemon/http.c`) recovers one graph
for a restore and always ends `SEALED`; it never reopens admission, so no
graph serves on the way. The serving reconcile keeps no production
caller. The route authorizes `wr.sys.admin` at `__wr_default`, copying
the query with that tenant as the graph-scope restore does, and has no
tenant gate, so it runs under an active or a sealed tenant. It takes the
policy write under a new owner, `GRAPH_RECONCILE`, looks the graph up in
the registry and calls the handle entry, whose lock order ADR 0007
records. `wyl_fact_graph_reconcile_for_restore`
(`wyrelog/fact/graph-seal-private.c:1103`) then runs:

1. It verifies the root writer lease and reads the graph's authority.
2. It runs the store's admission predicate read-only
   (`wyl_policy_store_reconcile_fact_graph_sealed_admit`) before it closes
   anything: a restore journal or claim for the tenant is
   `WYRELOG_E_CONFLICT`, and anything but exactly one provisioning row in
   phase `active` naming the graph's store is `WYRELOG_E_POLICY`, the shape
   a restore begin would refuse (R2-10). A state other than `DEGRADED` or
   `SEALED`, or a graph with no store identity, is `WYRELOG_E_POLICY`
   (`wyrelog/fact/graph-seal-private.c:1142`). A refusal here leaves even
   the runtime as it is.
3. It closes (or mints closed) and drains the graph's admission, takes the
   graph's quiescence token and reads the authority again; a moved graph is
   `WYRELOG_E_BUSY`.
4. A missing `facts.duckdb` is `WYRELOG_E_POLICY` before any open; no
   opener creates one. On Linux the main must also be hard-linked to the
   stage name of the graph's active provisioning row, as provisioning and a
   restore leave it; the lease and the opener below require the same pair.
   macOS keeps no pair, and its main must have a single link.
5. `DEGRADED` with any WAL-family name is `WYRELOG_E_POLICY` before any
   open. Otherwise the graph is validated through
   `wyl_fact_replay_validate_graph_with_artifact_lease`, which is a
   writable open under the graph's artifact lease: the inspection ADR 0002
   leaves to reconciliation, and the reason a WAL is refused first, since
   DuckDB would replay it inside the validation. Once the validation has
   closed, the WAL-family names are read again and any present is
   `WYRELOG_E_POLICY` (R2-3). Then the store takes the graph `DEGRADED` to
   `ACTIVE` to `SEALED` in one transaction (C6).
6. `SEALED` with a WAL-family name is folded the way the v8 absorb
   (`tenant_v8_absorb_wal`) does it, which is the precedent for writing a
   `SEALED` graph's main: a writable open through
   `wyl_fact_store_open_provisioned_graph_no_recovery` and
   `wyl_fact_store_close_final`, whose checkpoint folds the WAL's committed
   rows into the main's bytes (R2-8). The names are read before the open
   and after it; a name that vanished marks the call durable even when a
   surviving name refuses it with `WYRELOG_E_POLICY`, and a failed re-read,
   or a failed `close_final`, marks the outcome unknown.
7. `SEALED` without a WAL-family name changes nothing.
8. It releases the quiescence token and evicts the runtime.

The token is released before the eviction, not after it as R2-2 planned:
`evict_closed` answers `WYRELOG_E_BUSY` while any quiescence token is
held, this call's own included. The admission stays `CLOSED` through the
gap, because the token restores the `CLOSED` it found, and the policy
write and the replay coordinator keep other quiescers out. An eviction
that answers `WYRELOG_E_BUSY` or `WYRELOG_E_NOT_FOUND` after a durable
change leaves the call `WYRELOG_E_OK` with `engine_evicted` FALSE. A
refusal reopens admission only for a graph that was `DEGRADED` and open,
with nothing durable and the outcome known. A `WYRELOG_E_CONFLICT` that
did not come from the store is answered `WYRELOG_E_POLICY`, so `CONFLICT`
always means a restore is pending.

The WAL contract. wyrelog itself never renames, moves or deletes a
WAL-family name or `facts.duckdb`. On a writable open DuckDB may rename
`.wal.checkpoint` or `.wal.recovery` to `.wal`, replay it and, at a clean
`close_final`, fold it into the main and remove it, so no committed row is
discarded. A name DuckDB cannot fold that survives is answered
`WYRELOG_E_POLICY`, with or without a real `.wal` beside it. Only the rest
of that answer, the name byte-identical and nothing durable, needs no real
`.wal` beside it: in the C7 review DuckDB removed a garbage
`.wal.checkpoint` that sat beside a real `.wal`, and a garbage
`.wal.recovery` beside a real `.wal` left the main rewritten while the call
answered `WYRELOG_E_POLICY` with `durable_applied` TRUE
(`fact-graph-restore-reconcile/sealed-wal-partial`). A fold is detected
only by a name vanishing between the two reads; a name that survives
truncated is not seen.

The operation refuses while a restore journal or claim exists for the
tenant (critique 12): allowing it would feed a reconciliation into the
force's predicates (`TENANT_PUBLICATION_LIVE_GRAPH_SQL`) and need their
re-audit. A v8 proof refused because the absorb's opener found a graph
`DEGRADED` therefore stays non-retryable; the forced clear finishes it,
and the reconcile then recovers the graph. After the reconcile the graph
is `SEALED` and the authority triggers still admit `SEALED` to `ACTIVE`,
so an unseal caller could bring it back to service without a restore. No
daemon request does today, and trust in its files rests on the validation
of step 5, or for a `SEALED` graph on the state the force left it in.

The store half (C6). `wyl_policy_store_reconcile_fact_graph_sealed` takes
a `DEGRADED` graph through the two edges the authority trigger already
admits, `DEGRADED` to `ACTIVE` (reconciliation +1, error class `none`)
and `ACTIVE` to `SEALED`, in one transaction, so no reader, crash or boot
pass sees it `ACTIVE`; lifecycle advances by two. ADR 0002 names it as
the second `DEGRADED` to `ACTIVE` edge. No trigger changed. It checks, in
this order: an unknown graph is result `NOT_FOUND`; a graph already
`SEALED` at exactly the generations the call would write is
`UNCHANGED_REPLAY`; a pending journal or claim is rc `WYRELOG_E_CONFLICT`
(not the `WYRELOG_E_POLICY` the plan had); the provisioning shape is rc
`WYRELOG_E_POLICY`; other generations are `STALE`; a graph not `DEGRADED`
is `ILLEGAL_TRANSITION`. Every refusal changes nothing. The fact layer
maps `STALE` to `WYRELOG_E_BUSY`; its own re-read under the token makes
`UNCHANGED_REPLAY` unreachable from it.

The wire (C8). The handler chooses the answer from the outcome first and
never from the store's result:

| Outcome | Answer |
|---|---|
| Unknown, or an error after a durable change | `500 graph_mutation_failed` |
| `WYRELOG_E_BUSY` | `503 graph_mutation_unavailable` |
| `WYRELOG_E_CONFLICT` (a pending restore) | `409 graph_restore_pending` |
| Any other refusal | `409 graph_not_reconcilable` |
| A graph the registry does not know | `404 graph_not_found` |
| Success | `200`, the graph `sealed` |

`409 graph_not_reconcilable` means no lifecycle change, but a `SEALED`
graph's committed WAL rows may already have been folded. A failure before
the handle call answers as the seal's does, so `WYRELOG_E_INVALID` there is
`500` and from the handle `409`. Only a durable change is audited, as
`graph_reconcile` through the real audit body: `sealed` for a `DEGRADED`
graph validated and sealed, `absorbed` for a `SEALED` graph whose WAL was
folded, either with `_failed` when the call failed, so a partial fold is
`absorbed_failed`; an engine left in place puts `engine_not_evicted` in the
batch slot. A replay, a no-op and an unknown outcome are not audited, so a
store transaction that committed with its answer lost, or a main rewritten
before a failed `close_final`, leaves a change with no audit. Without the
fact store the route answers `409 graph_not_reconcilable` before
authenticating (it is listed in `FACT_STORE_DISABLED_STUBS`; a `503` would
make clients retry forever). With the fact store, the handler does not
check that the daemon has a fact root.

The client (C9). `wyl_client_graph_reconcile` maps `404` to
`WYRELOG_E_NOT_FOUND`; `409 graph_restore_pending` to
`WYRELOG_E_CONFLICT` and any other `409` to `WYRELOG_E_POLICY`;
`503 graph_mutation_unavailable` to `WYRELOG_E_BUSY` and any other `503`,
`fact_store_disabled` or one with no body included, to `WYRELOG_E_POLICY`;
`500`, or a `200` that does not name the graph as sealed, to
`WYRELOG_E_IO`. `wyctl graph reconcile` prints the server's error token
and exits `4` on a refusal, `CONFLICT` included, `5` on `NOT_FOUND`, `BUSY`
and `IO`, and `6` on authentication. Only `IO` prints that the outcome is
unknown and a repeat is safe, a readable mismatched `200` included, which
the help text's exit `5` line, written for an unreadable answer, does not
spell out. The reconcile handler passes the handle a drain budget of
`50 * 1000` microseconds, 50 milliseconds (`wyrelog/daemon/http.c:15305`),
as the seal handler does (`:15177`), so a request's time is mostly the
validation or the fold. A client timeout shorter than the request reports
an unknown outcome while the daemon may still finish it; a repeat waits
for the policy write the first call holds and answers from the state it
left.

D2, the provisioning row. No operation: the state takes SQL that drops the
triggers, and a row-rewrite operation would be the same bypass. Its
recovery is a policy-store backup restore.

D3, serialization. A contract and a guard, no lock (see the list above).
The plan put the `graph_seal_handler` arm of E_TENANT_FORCE_SERIALIZED in
C5; it landed in C8 with the `graph_reconcile_handler` arm, each requiring
the policy write's acquire before the handle call, and C8 also counts every
way to finish a policy write (`finish`, `finish_result`, `finalize`,
`clear`). The rules do not judge a conditional return in the receipt
branch, a finish or release behind a helper, a helper that sets the lease
to NULL, or a macro that hides a return. Two mutants survive, both
fail-safe: `write.lease = NULL`, and the handle call moved out of its
`if (rc == WYRELOG_E_OK)`.

D4, audit durability. #1619 deferred it (variant A); #1622 then closed it
for `restore_force_clear` by recording the events in the force's own
transaction (see "Authorization and audit"). `graph_reconcile` runs through
the real emission body in `daemon-http-facts-graph-reconcile`, built with
audit; it and `graph_seal` stay non-durable.

D5, suites. The plan named them `fact-offline-restore-tenant-force-*`;
they are `fact-offline-restore-daemon-tenant-force-busy-raced`,
`-graph-restores` and `-tenant-restore`, after their test prefix
`daemon-tenant-force-*`, beside `fact-offline-restore-force-recovery`.
C12 runs on the daemon fixture, not the library fixture D5 planned, to
reuse the walk and run on both platforms; it still asserts the library's
begin and reconcile answers directly.

D6, a substituted main. The plan predicted that Linux observes by name and
admits a substituted main. It does not: the Linux begin opens the
provisioned pair exactly
(`wyl_fact_graph_directory_open_provisioned_pair_exact`,
`wyrelog/fact/graph-locator-private.c:2287`), needing the main to share
the provisioning stage's device and inode with two links, as
`restore-begin-reject/substituted-main` already pins for a graph never
forced. `force-recovery/substituted-restore` asserts one outcome,
`WYRELOG_E_POLICY`, on both platforms, with a positive control: alpha's
begin in the same state is admitted. Restoring over a substituted main
needs a different admission proof, #1623. A substitution planted after the
force differs from one present before it only in the refused proof's
policy-store side effects.

Restores after a force. A bundle whose `store_uuid` is not the graph's is
refused at begin with `WYRELOG_E_POLICY` (`target_matches`,
`wyrelog/fact/offline-restore-begin-private.c:380`). The store
reservation is a second defence that answers `STALE` and writes no
replacement row, and it answers the same `STALE` for a tenant that was not
sealed again, so the two are indistinguishable at the store API
(`tenant-published-force/graph-restore-store-uuid` and
`-tenant-active`). The begin-level refusal under an active tenant is
asserted over HTTP in C10 and C11 as `403 restore_refused`, and in C12
only in `macos-wal-absorbed`, on macOS, as the library's
`WYRELOG_E_POLICY`. `403 restore_refused` covers both `WYRELOG_E_AUTH` and
`WYRELOG_E_POLICY` (`wyrelog/daemon/http.c:18263`), so a refusal at the
tenant gate and one at the graph gate look the same on the wire. A
committed graph restore makes the tenant active again
(`wyl_policy_store_graph_restore_selected_promote_with_effect`), so the
operator seals the tenant again before each graph restore begins; for a
tenant restore the tenant is sealed once. A `DEGRADED` graph is reconciled
under the sealed tenant before a tenant restore begins. A `SEALED` graph
that holds a real WAL is reconciled before its restore because the begin
refuses (`WYRELOG_E_POLICY`, `403 restore_refused`) while any WAL-family
name exists. The restore then replaces the main with the bundle's copy, so
rows that were only in the WAL are not kept: `macos-wal-absorbed` asserts
the folded row is gone after the restore.

- C10 (`daemon-tenant-force-graph-restores/graph-restores`): after a force,
  a graph begin under the active tenant is refused; alpha restores from
  the original bundle under a new operation to `committed`, which makes
  the tenant active; zeta's begin is refused until the tenant is sealed
  again, then commits. Each graph ends active with a committed graph-scope
  receipt. A divergent batch written into each main beforehand, a
  test-only construction, is gone. The force's `wr.sys.admin` grant is
  revoked first, so the restores do not need it.
- C11 (`daemon-tenant-force-tenant-restore/tenant-restore`): alpha is
  moved to `DEGRADED` by a direct caller before the force, a test-only
  construction (F2); the tenant begin is refused under an active and a
  sealed tenant; `POST /graphs/reconcile` seals alpha under the sealed
  tenant with one `graph_reconcile` audit and the real `wyctl` repeats it
  with exit `0` and no audit, every file of both graphs byte, inode and
  mtime identical across both; the tenant restore then commits.
- C12 (`force-recovery/*`): the WAL is written after the force, a
  simulation of what a real cause would leave (R2-9). `macos-wal-absorbed`
  refuses the begin, reconciles (absorbed, durable, engine evicted, the
  WAL's row in the main) and commits the graph restore;
  `macos-wal-garbage` refuses the reconcile with nothing applied and every
  file identical, and the begin stays refused; `substituted-restore` as in
  D6. Every refused begin leaves no journal, claim or receipt.

C10 and C11 seal and unseal the tenant in the policy store, as the
fixture's `seal_tenant` does, not through `/tenants/seal`, which needs the
tenant's owner with MFA. That route's drain and reopen, its engine scope
publication and its service-credential retirement are not covered here.

Escalations, which the restore runbook routes to the operator:

- Garbage at a WAL-family name that the reconcile cannot fold (#1624). The
  evidence is macOS only and its WAL simulated; Linux has no garbage-name
  case.
- A substituted or cloned main, on Linux and macOS (#1623).
- A `DEGRADED` graph whose files fail validation, or that holds a
  WAL-family name.
- A provisioning row off `active`: restore a policy-store backup.

Authorization. Revoking the direct `wr.sys.admin` grant withdraws the
force and the reconcile (C10, C11: `403 restore_denied` and `403
graph_denied`); setting the permission's state to dormant and reloading
does not. That is by design, not a gap: `wr.sys.admin` is in the guard
catalogue (`wyrelog/wyl-permission-scope.c:105`), the state-driven rule of
`armed/3` excludes catalogued permissions
(`templates/access/fsm/permission_scope.dl:153-155`), and rule 3 arms
them from `has_permission` and the guard alone (`:161-170`), as #1320
records in `wyrelog/wyl-perm.c:861-865`. One quirk stays, with no issue:
the policy store's setter, `wyl_policy_store_set_permission_state`,
still accepts a state for a guarded permission, with no effect, although
the handle-level setter refuses it.

Not covered by #1619, beyond the D1 limits above:

- The reconcile's open-failure rescan (no fixture folds a name and then
  fails the open), a name present followed by one that cannot be read, and
  a scan that stops at its first name.
- The `CONFLICT` to `POLICY` remap of a non-store `CONFLICT`, unreachable
  from the validation and the absorb, and `UNCHANGED_REPLAY`, unreachable
  under the re-read; the root writer lease re-verify before the store
  transaction and the writable open.
- On the wire: both `503` sources, a `200` with `engine_not_evicted`,
  `absorbed_failed` from a clean fold, an unknown outcome after a durable
  change, and `sealed_failed` from a `DEGRADED` eviction error. A handle
  `BUSY` changed to fall through to `409` would not be caught.
- The HTTP reconcile of a real WAL after a force end to end: C12 calls the
  library.
- The Linux results of every case here, known only from the ubuntu CI
  runner, which must report each `ok`, not `SKIP`, before merge:
  `force-recovery/substituted-restore` (if Linux admits the begin, stop
  and investigate, never flip the expectation; if the alpha control fails,
  treat it as a Linux defect), `restore-begin-reject/substituted-main`,
  C10's and C11's walks (if C11 fails only on a snapshot mtime, relax to
  names, inodes, sizes and bytes with the reason recorded), the Linux WAL
  fold cases of `fact-graph-restore-reconcile` (`sealed-wal-partial`,
  `sealed-close-failed`, `sealed-missing-main`) and the daemon's
  `rc-absorb` and `rc-partial` cases. The fact-store-disabled CI job,
  which probes the stub's `409`, has not run locally either.

The comments in `tests/meson.build` record the times on one Apple M2 Max,
each suite alone; Linux is unmeasured:

| Suite | Alone | Timeout |
|---|---|---|
| `fact-offline-restore-daemon-tenant-force-busy-raced` (C4) | 9.5 to 9.7 s | 300 s |
| `fact-graph-restore-reconcile` (C7, 24 cases) | 33.79 and 34.88 s | 150 s |
| `daemon-http-facts-graph-reconcile` (C8) | 5.42 and 6.72 s, 13.88 s loaded | 120 s |
| `fact-offline-restore-daemon-tenant-force-graph-restores` (C10) | 13.5 to 14.2 s | 300 s |
| `fact-offline-restore-daemon-tenant-force-tenant-restore` (C11) | 19.0 to 20.1 s, 37 s in a full run | 300 s |
| `fact-offline-restore-force-recovery` (C12) | 31.0 to 32.2 s | 300 s |

`daemon-http-facts-graph-reconcile` took 22.4 seconds in a reviewer's
direct run of the audit build, so its deadline is 120 seconds, not the 60
first proposed, until CI measures it. CI runs each suite in a named step of
`.github/workflows/ci-pr.yml` and `ci-main.yml`, and the main
`fact-offline-backup-source` run excludes the four restore suites, whose
paths `tests/test-fact-offline-backup-source.paths` lists. The full runs
at C10, C11 and C12 passed 409, 410 and 411 tests with none failed or
timed out. `wyctl-basic`, which gained the reconcile cases, takes about 42
seconds alone against its 60-second timeout, a margin that predates #1619
and that one loaded run exceeded.

### macOS tenant resume_one

`wyl_fact_offline_restore_tenant_commit_resume_one` runs on macOS since #1303
U6-12 (C1, `dae000ff`), opened in place: its gate,
`#if !defined(__linux__) && !defined(__APPLE__)`
(`offline-restore-resume-private.c:810`), refuses only off Linux and macOS, and
its body, shared with Linux, has no platform arm. It is the daemon's tenant
resume and runs one step per call. It loads the journal, passing a load's
`WYRELOG_E_NOT_FOUND` through, as after terminalize, answers a stale revision
with `WYRELOG_E_BUSY` and refuses with `WYRELOG_E_POLICY` a journal that is not
a tenant `COMMIT` with at least one graph. It then picks one step by the
journal's version:

- v5 (`TENANT_BOUND`), the policy generation unpublished and the handoff
  incomplete: every graph must be bound to its old provisioning operation and
  replay-preflighted. A graph `PUBLISHED_DURABLE` with `FINALIZE` next and no
  `UNKNOWN` attempt is done. Among the rest it takes an `UNKNOWN` attempt
  first, which must be pending its next step, and otherwise the lowest step
  rank, the first in journal order on a tie, and runs that graph's stage sync,
  `RETAIN`, rollback-side sync, `PUBLISH` or directory flush. With every graph
  done it runs the replacement reservation.
- v6: it reloads the stored record and answers `WYRELOG_E_BUSY` unless the
  record is at the expected revision and holds the journal's bytes, then runs
  the companion step for the first `reserved` row in journal order, or
  selection once no row is `reserved`.
- v7 (`TENANT_SELECTED`), the replacements selected and the generation
  unpublished: it runs `FINALIZE` of a graph whose attempt is `UNKNOWN`, else
  of the first graph in journal order not yet `FINALIZED`, and once every graph
  is `FINALIZED`, promotion, whose v8 journal it returns without the v8 proof.
- v8 (`TENANT_PUBLISHED`), every graph `FINALIZED`: the v8 terminal proof.
- Any other version or graph shape is `WYRELOG_E_POLICY` before any step.

Each step's answer is returned as is, a lost response's `WYRELOG_E_IO` after a
durable commit included, and nothing is retried in process; the caller reloads
the journal to tell. Every evidence proof is the called step's own (see the
step sections above). `resume_one` is not the v5 dispatcher: it applies no
`step_eligible` filter and runs no completion proof before the reservation, and
unlike the replacements and selected-cleanup dispatchers it runs no v7 proof.
Its `UNKNOWN`-first, lowest-rank pick still completes the #1577 splits. The
guard moves it to the tenant dispatchers open on macOS (E_TENANT_RESUME_FENCE),
requires no policy store or journal store call before its gate
(E_TENANT_RESUME_ONE_GATE) and no conditional in the `#else` of its gate
(E_TENANT_RESUME_ONE_ARMS), with one mutant for each code.

`macos/tenant/resume-one/*` in `tests/test-fact-offline-backup-source.c` start
from a journal decided at D and run in their own meson suite,
`fact-offline-restore-macos-tenant-resume-one`, which
`fact-offline-restore-macos-tenant` excludes: 9 cases, 24.0 seconds alone and
54.0 inside the full run on one Apple M2 Max.

- `walk`: one pinned step per call, twelve v5 steps, the reservation, two
  companion steps, selection, two `FINALIZE`s and promotion to v8; the
  selected-cleanup dispatcher then proves the restore terminal, as the daemon's
  tenant resume does in the promoting request, and `resume_one` then answers
  `WYRELOG_E_NOT_FOUND`. `v8`: the same walk, with `resume_one` itself running
  the v8 proof from the v8 journal.
- `stale`: D-1 and D+1 answer `WYRELOG_E_BUSY`, then D takes alpha's stage
  sync.
- `unknown-first`: zeta's `RETAIN` begun and `UNKNOWN`, alpha's fresh at the
  same rank and first in journal order: zeta completes first, then alpha steps.
- `refusal`: a `facts.duckdb.wal` the test plants in zeta refuses alpha's stage
  sync, which proves every graph; the step's `WYRELOG_E_POLICY` is returned
  with the journal unchanged, and the same call succeeds once the test takes
  its planted file back.
- `lost-response`: alpha's stage-sync `BEGIN` durable but answered
  `WYRELOG_E_IO`; after a store reopen the journal is at D+1 with alpha
  `UNKNOWN`, `resume_one` at D answers `WYRELOG_E_BUSY` and at D+1 completes
  alpha's stage sync. The case stops there, one step after the lost response,
  not at terminal (N3 of the C1 review); the later steps are the walk's.
- `mixed/retain`, `mixed/rollback` and `mixed/retain-dir`: the #1577 splits
  (2,1), (3,2) and (4,3); `resume_one` takes zeta's step, the lower rank, the
  later calls bring both graphs to `PUBLISHED_DURABLE`, and the next call
  reserves.

### macOS tenant commit path

In #1303 U6-12 the last three tenant gates opened on macOS, each on the Linux
function in place, and the daemon's answer to a retried v8 resume was fixed.
Its commits ship in one PR, in this order:

1. C1 (`dae000ff`): `resume_one` (see "macOS tenant resume_one").
2. C2 (`08b63db3`): tenant commit admission, gate `#ifdef G_OS_WIN32`
   (`offline-restore-prepare-private.c:441`), the block's body and comment
   byte-identical (see "Commit admission (macOS)").
3. C3 (`bde74319`): bind-all, gate
   `#if !defined(__linux__) && !defined(__APPLE__)`
   (`offline-restore-commit-authority-private.c:2798`), which opens the
   daemon's tenant commit end to end.
4. C3b (`06967a8d`): the daemon's tenant resume answers a retried v8 resume 200
   from the receipt instead of 404 `restore_not_found` (see "macOS tenant
   terminal proof"). The handler is shared, so this changes Linux too.

The order keeps two invariants at every commit. No journal reaches decision
COMMIT without a forward path, because abort is barred after COMMIT:
`resume_one` opened in C1, before admission could decide COMMIT in C2. And a
refused daemon commit leaves the journal in a state abort can retire: the
handler binds before it admits (E_HTTP_COMMIT_ORDER), so up to C2 bind-all
still refused on macOS before it read anything and a refused daemon commit left
the journal unchanged; opening bind-all first would have left a bound journal
behind every daemon commit while admission still refused. From C3 on a commit
refused after bind-all has bound a graph leaves the journal `TENANT_BOUND` with
no decision, which abort retires (#1575) and a commit at the bound revision
retries (`daemon-macos-tenant-commit/admit-refused-retry`); see the state table
in "Restore replacement evidence".

The guard holds 31 mutants for these rules, each killed on its fixture and on
the real source: 3 for `resume_one` (see "macOS tenant resume_one"), 8 under
E_TENANT_ADMIT_GATE (2 of them `#ifdef __MACH__` and `#if TARGET_OS_OSX` in the
body; E_GRAPH_ADMIT_GATE gained the same 2, which this count omits), 4 under
each of E_TENANT_BIND_ALL_GATE, E_TENANT_BIND_ALL_SHARED and
E_TENANT_BIND_ALL_PROVE, and 8 under E_HTTP_TENANT_RESUME_ORDER. The comments
in `tests/meson.build` record the suites on one Apple M2 Max:
`fact-offline-restore-macos-tenant-admit` (`macos/tenant/admit`, 15 cases, 26.9
seconds alone and 74.0 inside the full run),
`fact-offline-restore-macos-tenant-bind-all` (`macos/tenant/bind-all`, 12
cases, 18.8 and 46.3), `fact-offline-restore-daemon-macos-tenant-commit` (5
HTTP cases, 49.8 alone since #1595 and 206.6 in one full run) and
`fact-offline-restore-daemon-tenant-v8` (2 HTTP cases, on Linux too, 20.4 and
69.2);
`fact-offline-restore-tenant-old-binding` and
`fact-offline-restore-tenant-bound-abort` run on macOS too since U6-12. On the
C3b tree a solo full local run passed 403 tests, failed none and skipped 4;
inside it the HTTP suite took 140.06 seconds (206.6 in a full run on the
#1595 tree) and the guard self-test 132.65, each against a 300-second
timeout, and `fact-offline-restore-tenant-old-binding` 107.28 against 180.
The self-test's 121.5 seconds alone there are not in its `tests/meson.build`
comment, which carries 120.0.

Current limits of the macOS tenant commit path:

- Abort is barred after COMMIT. A v8 journal whose proof keeps refusing is
  finished only by the forced clear, which seals its graphs permanently
  (#1594, see "macOS tenant forced clear"); a journal before v8 that cannot
  finish has no such request. The restore runbook documents the retry path,
  the forced clear and escalation.
- A graph re-provisioned under another operation with valid evidence between
  the bind and admission is refused only by the store decide's pin of the bound
  operation (`p.op_uuid=?8 AND p.phase='active'`, in the tenant admission's
  decide in `wyrelog/policy/store.c`). The cases replace alpha's `ACTIVE`
  provisioning operation in SQL at the admission checkpoint, with triggers off,
  after the validation session has opened every graph; they do not re-provision
  and the macOS evidence is not re-minted for the new operation, which cannot
  be done while the graph is claimed. They refuse with `WYRELOG_E_POLICY`
  through the pin alone and are `macos/tenant/admit/active-drift` and, on
  Linux, the active-drift block of `test_restore_begin_authenticated` (CI log
  message "tenant admission active-drift refused"); a real re-provisioning
  between bind and admission is untested (C2-1).
- E_TENANT_ADMIT_GATE and E_GRAPH_ADMIT_GATE reject any mention of
  `__APPLE__`, `__MACH__` or `TARGET_OS_*` in the body and any `__linux__`
  conditional. A project macro (for example `#ifdef WYL_SOMETHING_DARWIN`),
  `__gnu_linux__` or another compiler-defined Apple macro (`__APPLE_CC__`,
  `MAC_OS_X_VERSION_*`) still passes, and only the macOS admission cases would
  catch it; E_HTTP_NO_APPLE (`http.c`) and the
  bind-all rules still look only at `__APPLE__`.
- C2 removed the admission after a store restart from the `macos/tenant/bind`
  restart and lost-response modes. `macos/tenant/admit/reopen` reopens the
  policy store after each of the two binds and then admits on the reopened
  store; no macOS case admits after a restart in the middle of a bind or after
  a lost bind response.
- `resume-one/lost-response` stops one step after the lost response (N3).
- The C3b change (a retried tenant v8 resume answers 200 `committed` with
  `publication_eligible` false where it answered 404) is covered on Linux and
  macOS by `daemon-tenant-v8/refused-retry` (suite
  `fact-offline-restore-daemon-tenant-v8`), which walks a tenant restore past
  COMMIT over HTTP with no revision taken from the macOS walk table, refuses
  the promoting resume once at `tenant-v8-before-unseal`, and retries at the
  journal's revision after the refusal. It uses only the platform-neutral part
  of the daemon commit fixture and reads no macOS provisioning evidence. The
  Linux result is known only from CI, where the suite must report `ok`, not
  `SKIP`.
- A v8 resume retried while its proof refuses again is covered by
  `daemon-tenant-v8/refused-again`, on Linux and macOS, which scripts the
  checkpoint to answer `WYRELOG_E_POLICY`, `WYRELOG_E_NOT_FOUND` and
  `WYRELOG_E_BUSY` in turn: 403 `restore_refused`, 404 `restore_not_found` and
  409 `restore_in_progress` (the revision is unmoved, so the handler keeps
  BUSY), each with the journal byte-identical at P and status `committed` and
  eligible, then the receipt. A real refusal of the retry is covered on macOS
  by `promotion-v8-refused`, which retries once more while the stray file is
  there. The Linux result is known only from CI.
- For a tenant restore `wyctl` prints `next_command` as `resume --revision N`
  and exits `8` when a `status` or the promoting `resume` answers `COMMITTED`
  with `publication_eligible` true (#1595; `fact_restore_is_live_promoted` in
  `wyrelog/wyctl/wyctl.c`). The terminal receipt and any graph-scope `COMMITTED`
  keep `next_command=-` and exit `0`. Only `wyctl` changed: the client library
  still returns outcome `COMPLETE` for the live state, so other client callers
  must read `publication_eligible` (C3-N1). A resume refused again exits `4`.
- Request cost is measured only for two graphs with 2.8 MiB stages: 1.04
  seconds for the tenant commit, which hashes every stage once per graph plus
  once and replays each graph, and 0.26 seconds for the promoting resume. The
  cost at GiB scale is not measured.
- The macos-latest CI runner has not measured the U6-12 suites.
- The 21 restart-step modes of `tenant-commit-v5-dispatch` pass on macOS (139
  seconds alone) but run on Linux only: on macOS they skip at run time, for the
  main suite's time budget (`test_tenant_commit_v5_dispatch_restart_step` in
  `tests/test-fact-offline-backup-source.c`).
- The commit gates' `G_OS_WIN32` comments that are false for macOS (see "Commit
  admission (macOS)"; C2-6, critique F10) stay byte-identical; #1304 owns them.
- No daemon or `wyctl` request returns a `DEGRADED` graph to `ACTIVE`. The
  serving reconciliation (ADR 0002) is called only by tests and by
  `wyl_handle_reconcile_fact_graph`, which nothing calls; `POST
  /graphs/reconcile` (#1619) takes a `DEGRADED` graph to `SEALED`, never
  serving. No supported path degrades a promoted graph (see "Restore
  replacement evidence"), but a v8 proof refused because the absorb's opener
  found the graph `DEGRADED` would persist (C3-crit-2): the reconcile refuses
  while the v8 journal is pending, so the forced clear finishes the restore
  and the reconcile then recovers the graph (see "Recovery after a forced
  clear (#1619)").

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
journal can change it. Every later step still compares the journal's device
and inode, both the restore witness on each revalidation and this capture.
Each such step first proves the graph directory by its provisioning evidence
and maps the recorded device to the live one (see "Device-number rebase after
a remount"), so the comparison is not weakened, and a directory the evidence
does not prove is refused. Once captured, the volume UUID and
`ATTR_CMN_FILEID` pair is the durable identity, under the same capability gate
as provisioning.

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
reboot after selection can change the device number the witness compares; the
replay anchors the graph directory first and still proves `DUAL` (see
"Device-number rebase after a remount"). The loop is shared,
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
remount or reboot between selection and `FINALIZE` can change the device number
the witness and the `TERMINAL` inventory compare. `FINALIZE` anchors the graph
directory before either proof (see "Device-number rebase after a remount"), so
it goes on, and so does the `TERMINAL` retry after the unlink and before the
CAS.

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
`FINALIZE` can change the device number the `TERMINAL` inventory compares; the
proof anchors the graph directory first (see "Device-number rebase after a
remount"). For a `HANDOFF` graph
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
boot opens the graph through the `ACTIVE` evidence or refuses it; no daemon
request or `wyctl` command unseals a graph (#1594). No test seam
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
can change the device number the `TERMINAL` inventory compares; promotion
anchors the graph directory first (see "Device-number rebase after a
remount").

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
sealed graph durably, the equivalent of a graph unseal without its write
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
replacement's generations; an operator may seal it, and a direct caller
may unseal it (`wyl_handle_unseal_fact_graph`, which no request calls) or
degrade it. Both the v8 proof and the terminalize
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
it answered `POLICY` before. Either way `resume` stays blocked until the cause
is gone. A full quota clears when the tenant's other opens release or its limit
is raised; no daemon or `wyctl` request clears a `DEGRADED` graph, and the
restore runbook escalates it. Fencing the graph
seal while a tenant restore is pending was rejected: it would block an
incident seal behind a resume that cannot finish. Tenant seal and graph
creation in the tenant already answer `BUSY` until `resume` completes.
`tests/test-fact-offline-restore-journal-store.c` pins the predicate on
every platform (`tenant-published/*`), and
`tests/test-fact-offline-backup-source.c` pins the Linux tail
(`restore-unseal-recovery/tenant-published-*`) and, since #1303 U6-11, the
macOS v8 tail, whose re-proof is the published terminal proof by evidence
(`macos/tenant/v8/*`; see "macOS tenant terminal proof").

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
out of status listings; a graph unseal through the handle
(`wyl_handle_unseal_fact_graph`, which no request calls) rebuilds and
reopens it. If the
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
| `HANDOFF`, bound, row `reserved`, no decision | Status exposes the reservation. Retry commit at the bound revision or abort. Once rollback proves the stage is absent, release removes the untouched reservation and records the aborted receipt in the same transaction (#1570). A changed active pair can still prevent proof, and on Linux so can a remount (#1628); on macOS see "Device-number rebase after a remount". |
| `TENANT_BOUND`, no decision (bind-all interrupted or tenant admission refused) | Abort decides ROLLBACK through the bound-rollback writer, retires each stage and releases; the bindings are deleted with the journal and the `ACTIVE` provisioning rows are untouched (#1575). Commit at the bound revision remains the forward action until then, on Linux and, since #1303 U6-12, on macOS through the daemon: bind-all binds any graph still unbound, then proves every graph, writing nothing for a fully bound journal, and admission decides COMMIT (`daemon-macos-tenant-commit/admit-refused-retry`, `macos/tenant/bind-all/bound`); a commit at a stale revision answers 409 `restore_conflict`. |
| `TENANT_BOUND`, tenant admission response lost at B (macOS) | The call answered `IO` with COMMIT durable at B+1, the journal still `TENANT_BOUND`: after a reload admission at B answers `BUSY` and at B+1 `POLICY`, and `resume_one` at B+1 takes the first step (`macos/tenant/admit/lost-response`). The daemon maps that `IO` to 500; status after a reopen reports `committing`. |
| `TENANT_BOUND`, `COMMIT` decided (macOS) | Abort is barred (403 at the handler, `POLICY` at rollback) with the journal byte-identical; `resume_one`, through the daemon's tenant resume, is the only forward action (`macos/tenant/admit/decided`, `daemon-macos-tenant-commit/fresh`). |
| Tenant `COMMIT` journal resumed by `resume_one` (macOS) | One step per call, chosen by version: at v5 an `UNKNOWN` attempt, else the lowest step rank, else the reservation; at v6 the companion step of the first `reserved` row, else selection; at v7 `FINALIZE` of an `UNKNOWN` graph, else of the first graph not `FINALIZED`, else promotion; at v8 the v8 proof (see "macOS tenant resume_one"). A stale revision is `BUSY`; the step's answer, a lost response's `IO` with the step durable included, is returned as is; after terminalize the journal load's `NOT_FOUND`. |
| `HANDOFF`, `COMMIT` decided (macOS) | Abort is barred (403 at the handler, `POLICY` at rollback) with the journal byte-identical; resume is the only forward action. |
| Published, replacement `reserved`, evidence absent | At the graph and tenant companion steps, capture only under the journal-pin match above; otherwise fail closed (capture, write-once, re-read, compare, advance). |
| `reserved`, evidence present | At the graph and tenant companion steps, re-read exactly, compare and advance; never recapture. |
| `companion_synced`, evidence absent (macOS) | Fail closed at the graph and tenant companion steps, at mark and at selection; no recapture; operator wedge. |
| `companion_synced`, evidence present, the old evidence rebuilds from it, the namespace and compare hold (macOS) | Select: copy the evidence into `restore_selected`, delete the old `ACTIVE` record and advance the row, in one transaction. |
| `companion_synced`, the old `ACTIVE` evidence does not rebuild from the replacement evidence and the journal (macOS) | Fail closed at selection before the namespace is read; the old record stays; operator wedge. |
| Tenant journal at v7 (`TENANT_SELECTED`), no graph's `FINALIZE` begun (macOS) | The v7 proof, directly or as the replacements dispatcher's last step, is read-only: the selected loader rebuilds each old evidence with no graph I/O, every graph's shape must be `DUAL` and every replacement's bytes compare on a fresh descriptor, and it returns the stored journal; a damaged record, row, namespace or main is `POLICY`, and a stale revision `BUSY`. Promotion answers `POLICY`; since #1303 U6-12 `resume_one` runs one graph's `FINALIZE`. |
| Tenant v7, a graph's `FINALIZE` not begun (macOS) | `FINALIZE` of it loads and rebuilds every graph's evidence, proves every graph's shape, compares its own replacement bytes, journals `BEGIN` and, in the transaction, unlinks its rollback name after proving the old main there by evidence; a refusal before `BEGIN` writes nothing, and `BEGIN` refuses while another graph is `UNKNOWN`. |
| Tenant v7, a graph's `FINALIZE` pending, `DUAL` or `TERMINAL` (macOS) | `FINALIZE` at the begun revision skips `BEGIN`, accepts `DUAL` or, once the unlink stayed after a rolled-back transaction, `TERMINAL`, compares the target's bytes and completes; the selected-cleanup dispatcher runs it before any fresh graph. A call at the earlier revision is `POLICY`. |
| Tenant v7, `FINALIZE` begin response lost (macOS) | The call answered `IO` with `BEGIN` durable: after a reload the target is `UNKNOWN` at the next revision, and the pending row above applies. |
| Tenant v7, `FINALIZE` completion response lost (macOS) | The call answered `IO` with `COMPLETE` durable: after a reload the target is `FINALIZED` and its rollback name gone; `FINALIZE` of it is `POLICY`, with no replay and no tenant per-graph terminal proof. The selected-cleanup dispatcher skips it. |
| Tenant v7, every graph `FINALIZED` at F (macOS) | Promotion, directly or as the selected-cleanup dispatcher's step, loads every `restore_selected` record with no graph I/O, requires every graph's shape `TERMINAL` before the transaction and again inside it, compares every replacement's bytes on a fresh descriptor inside the transaction, rechecks the lease and every runtime, and publishes the journal at v8 (F+1) with every record `ACTIVE`; a damaged record, row, namespace or main, a compare `BUSY` and a stale revision are `POLICY`, a held lease, a spent drain and a runtime recheck `BUSY`, with F unchanged and no file changed. A crash before or inside the transaction leaves F, which the same call promotes. The v7 proof and `FINALIZE` answer `POLICY`; since #1303 U6-12 `resume_one` promotes, without the v8 proof. |
| Tenant promotion response lost (macOS) | The call answered `IO` with the promotion durable: after a reload the journal is v8 at F+1 with every record `ACTIVE`. Promotion at F answers `POLICY` and the dispatcher's reload at F `BUSY`, each with the journal unchanged; the dispatcher or the v8 proof at F+1 finishes. Reload the journal to tell a lost response from a refusal; an `IO` or `BUSY` can also come after an advanced step (`offline-restore-resume-private.h`). |
| Tenant journal at v8 (`TENANT_PUBLISHED`) at P (macOS) | The v8 proof, directly or as the selected-cleanup dispatcher's step, reacquires the store's v8 claim, loads every `ACTIVE` record with no graph I/O, absorbs any WAL and proves every live main by its `ACTIVE` evidence through the held directory, any size and device number, with only the lock beside it, then reacquires again, unseals and replays every graph and terminalizes. A stray, a file at a rollback name, a second link, a substituted main, damaged evidence and a proof `BUSY` are `POLICY` with P unchanged and no graph unsealed; a stale revision, a held lease and a spent drain `BUSY`. An `IO` during or after the unseal and before terminalize leaves P with none, some or all graphs reopened, which a retry finishes. A WAL-family name the absorb leaves is refused before the proof (`POLICY`, or the opener's own error such as `BUSY` or `IO`); it is not a stray to delete (see "macOS tenant terminal proof"). Promotion answers `POLICY`; since #1303 U6-12 `resume_one` runs the v8 proof. Through the daemon a refused v8 proof answers 403, status answers `committed` from the journal with `publication_eligible` true, and the retry that finishes answers 200 `committed` with `publication_eligible` false, as the receipt does (see "macOS tenant terminal proof"). |
| Tenant terminalize response lost (macOS) | The call answered `IO` with the terminalize durable: after a reload the journal is gone and the receipt committed. The v8 proof and the dispatcher answer `NOT_FOUND`. A `NOT_FOUND` from the v8 proof means finished only if a journal reload also answers `NOT_FOUND` and the receipt is committed, since a missing graph directory, a WAL without a main and the runtime check can answer it with the journal still at P (see "macOS tenant terminal proof"). |
| `selected_pending_cleanup`, `FINALIZE` not begun, replayed by the select resume dispatcher (macOS) | Read-only: `DUAL` and the replacement compare, then the stored journal returned byte for byte; `TERMINAL`, a mismatch or a row without evidence is `POLICY`, and a journal or row changed during the proof is `BUSY`. |
| `selected_pending_cleanup`, `FINALIZE` not begun (macOS) | `FINALIZE` requires `DUAL`, the old main proved at the rollback name by the old evidence rebuilt from the `restore_selected` evidence and the journal; a mismatch, an absent rollback name or a graph directory the anchor refuses is an operator wedge. |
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
probes the trigger only, not promotion, which `macos/tenant/promote/*`
exercise on macOS since #1303 U6-11. Only the non-Apple branch of
`select-unevidenced` and the Linux tenant flows in
`tests/test-fact-offline-backup-source.c` select a row with NULL evidence,
so only they would catch `=` written for `IS`; macOS never selects one. The
fact-level tenant companion step also runs on macOS since #1303 U6-8, under
`macos/tenant/companion/*`, and the fact-level tenant selection and the
replacements dispatcher since #1303 U6-9, under `macos/tenant/select/*` and
`macos/tenant/replacements/*`, the tenant v7 proof, `FINALIZE` and the
selected-cleanup dispatcher since #1303 U6-10, under `macos/tenant/v7/*`,
`macos/tenant/finalize/*` and `macos/tenant/selected-cleanup/*`, and
promotion and the v8 terminal proof since #1303 U6-11, under
`macos/tenant/promote/*` and `macos/tenant/v8/*`
(`tests/test-fact-offline-backup-source.c`; see "macOS tenant companion
step", "macOS tenant select step", "macOS tenant v7 proof", "macOS tenant
FINALIZE step", "macOS tenant selected-cleanup dispatcher", "macOS tenant
promotion" and "macOS tenant terminal proof").
`tests/test-policy-store.c` pins the four shipped shapes, the unowned pairs
and the insert-guard steps from `pre_darwin_replacement` and
`pre_darwin_tenant_replacement`, including a file-backed reopen;
`tenant-selected-guard-migration` in the journal-store test covers the step
from `pre_tenant_selected`.

## Device-number rebase after a remount

A restore journal names each graph's main and stage by `{st_dev, st_ino}`.
macOS can give a volume another `st_dev` when it is mounted again, so a
remount or a reboot could leave an in-progress restore whose recorded device
no longer exists. Every step that compared it with a live `st_dev` then
refused, and no retry could succeed (#1303). The journal keeps its format and
its recorded values. Instead, each step proves that the live graph directory
is the recorded one and, in memory only, maps the one device number to the
other.

### Anchor and lens

`wyl_fact_graph_directory_darwin_anchor`
(`wyrelog/fact/graph-locator-private.c`) is the proof. It decodes the graph's
write-once provisioning evidence against its operation, revalidates the held
directory and observes it through its descriptor. It then requires all of:

- the capability gate of provisioning: local APFS with the volume capabilities
  listed above;
- the volume UUID and the graph directory's `ATTR_CMN_FILEID` of the evidence;
- that file ID equal to the directory's `st_ino`, and the observed device and
  inode equal to the ones the directory was opened with;
- a mount that is neither read-only (`MNT_RDONLY`) nor a snapshot
  (`MNT_SNAPSHOT`), whether or not the device changed;
- a recorded and a live device that are not zero.

Anything else is `WYRELOG_E_POLICY`; a failed system call is `WYRELOG_E_IO`,
and the directory's revalidation passes its own error through.
If the recorded device R is the live device N, the lens stays inactive and
nothing is translated. Otherwise the directory carries an active lens between
R and N. Only the classifier (`wyl_fact_graph_darwin_lens_classify`) produces
a lens, and a second anchor of the same directory must reproduce it or is
refused.

The evidence proves the directory, not the files in it. A stage or main is
still proved by its own recorded inode, and a restore file must have one link.
The inode stands for the file ID because the anchor requires the two to be
equal for the directory on that volume. A substituted file has another inode
and is refused as without a remount.

The mapping is one-to-one. `wyl_fact_graph_darwin_lens_to_live_exact` turns R
into N, and `wyl_fact_graph_darwin_lens_to_recorded` turns N into R. After a
remount another volume can hold the number R. Passing its device through would
make a foreign object look recorded, so the second function refuses a live
device equal to R; it does not map it to some other value. The first is
fallible the other way: with an active lens it refuses with `WYRELOG_E_POLICY`
any value other than R, the live device N included, rather than passing it
through. The loose form that mapped R and passed every other value through is
gone; its mapping lives only inside the exact form.

### One space per comparison

Journal values stay in recorded space, on every write and across any number of
remounts. Each locator entry that takes a recorded identity and compares it
with a live stat translates it once, on entry, and every comparison below
reads that copy: the stage reader, the restore inventory, the restore witness,
the replacement main proof and the post-publish inventory. The negative
comparisons need this as much as the positive ones: "this name is not the old
main" is always true when the two devices come from different mounts. The
import of `prepare` compares the journal's main with a backup source that
knows no journal, so there too the recorded main becomes a live copy
(`import_darwin_live_main`).

Every Darwin consumer translates through the exact form: the restore inventory
and its pre-stage form, the stage reader, the restore witness, the replacement
main proof, the post-publish inventory and the import. Under an active lens a
caller identity in any space but R, live included, is refused with
`WYRELOG_E_POLICY` on entry, and the inventory's result stays zeroed. The
import translates a present main only; an absent one stays all-zero and the
compare refuses it, and a refused one leaves the output zeroed. The import runs
only with no stage bound, so its anchor takes R from that same main and the
refusal cannot fire there today: no runtime test reaches it, and
tests/test-darwin-device-lens-wiring.py pins the exact form there statically.
The same guard fails any production source or header that names the loose form
again, outside a static helper in the lens file.

A second defence covers a journal written without the lens: a `COMMIT` journal
whose identities span two devices, as a binary without the device lens could
leave after a remount, is refused at the journal's recorded-domain check
(`wyl_fact_offline_restore_journal_graph_recorded_domain`) with 403
`restore_refused`, the journal and the graph's namespace unchanged
(`remount/recover/graph-mixed-device-commit`).

Identities that the journal will bind, or that the transition model compares
with journal values, go the other way and are minted in recorded space: the
finalized stage, the provisioned main and every entry the transition provider
and the namespace scanner observe. The directory and lock identities are
minted there too. The plan for #1303 kept those two live, on the ground that
they only meet other live values. That does not hold: the main transition
model refuses, as `CROSS_DEVICE`, any entry whose domain differs from its
directory's (`graph-artifact-main-transition-private.c:381-383`), so recorded
entries beside a live directory would refuse every capture after a remount.
Capture and execute mint both through the same one-to-one lens, so a
substituted directory or lock still cannot match.

If execute finds the authorized inode under another device on an anchored
directory, that is a fault of the lens and not another file. It reports the
effect as `UNKNOWN`, never `NOT_APPLIED`, and the caller answers
`WYRELOG_E_BUSY` without a journal write.

### One device per graph

One lens translates one device, so all identities of a graph in a journal must
share it. `wyl_fact_offline_restore_journal_graph_recorded_domain` reads that
device and refuses a graph with two. On macOS the journal refuses to bind or
admit a stage whose device is zero or differs from the recorded main's. The
journal is the first defence. Those locator entries are a second: an identity
already on N is refused there with `WYRELOG_E_POLICY` and no journal write,
rather than comparing equal. `tests/test-darwin-device-lens-wiring.py` checks
that those refusals stay, that the locator entries above translate through
the exact form, that the sources it reads neither mint nor compare a raw device
outside the lens and that no lens is built by hand.

A graph that records no main is not anchored. Its rollback and its validation
open no provisioned pair and so load no evidence to anchor by. It therefore
also skips the read-only and snapshot refusal, gets no translation and behaves
as it did before the lens. `BEGIN` requires a main in every graph, so the
daemon does not write such a journal.

### Where the anchor runs

Each step that opens a graph directory for a restore anchors it after the open
and the evidence decode, and before a pair, witness, provider or reader is
opened from it, since those copy the lens. This covers `prepare`, commit
admission, every graph and tenant step after `COMMIT`, abort and the release
that ends an abort. A restore inventory refuses a pair opened before the
anchor. A refusal by the anchor comes before the step records its attempt, so
it leaves the journal unchanged.

After `SYNC_PUBLISH_DIR` a graph step passes the anchor's answer through
`darwin_post_publish_refusal`, so a busy, missing or malformed observation is
`WYRELOG_E_POLICY` (403), an operator wedge. A tenant step does not: its
anchor refusal keeps its own class, so a graph directory that its revalidation
finds busy or missing answers `WYRELOG_E_BUSY` (409) or `WYRELOG_E_NOT_FOUND`
(404) where a graph step answers 403. The journal is unchanged in every case.
A 409 that repeats after a remount, with no other request running, is
therefore not a transient conflict, and the runbook says what to check.

`BEGIN` has no journal to anchor to and records the live device. Repeated
under the same operation ID after a remount, it describes the main under the
new device, so it is not the stored record: it answers `WYRELOG_E_BUSY` (409
at the daemon) with the journal unchanged. The operation goes on from its
status.

### Proof before an abort decides

Deciding `ROLLBACK` forbids the commit for good. Before the lens, an abort
after a remount recorded that decision and a begun retire, and only then
refused. On macOS an undecided abort now proves each graph first
(`darwin_prove_undecided`). The proof runs the abort's own code: the anchor,
the inventory capture, and the admission and authorization of `RETIRE_STAGE`;
for a graph without a recorded stage, the check that the stage is absent, or
the content check of an orphan stage (#1407) followed by the same retire
proof. A graph restore without a recorded stage makes these checks on the way
to its only decision. The proof stops short of the first change to the journal
or to a restore file. A tenant abort proves every graph before the first one
decides, because that decision is the whole journal's. A journal already
decided `ROLLBACK` skips the proof, so a graph not yet reached cannot hold
back a retry.

The proof is not strictly read-only. Opening the transition provider probes
the directory: it creates and removes `restore-<operation>.duckdb.probe` and
`restore-<operation>.duckdb.probe.moved` and syncs the directory. A crash can
leave one behind; the next probe for the same operation removes it. Until
then the inventory counts it as an unknown entry and refuses every other
operation on that graph (see the note on the probe cleanup in
`graph-artifact-transition-posix-private.c`).

The proof detects what is already wrong when it runs: another volume or graph
directory, a read-only or snapshot mount, a substituted main or stage, a
missing main, an unlisted name in the directory. It cannot detect a change
made after it, or a failure that only the retire itself meets. Such an abort
can still leave the journal decided `ROLLBACK` with the retire begun and its
attempt `UNKNOWN`. A retried abort continues from there; the commit cannot.

### Journals from before the lens

Restores that a remount had already stopped recover. Their refusals wrote no
device of the new mount, so the journal still holds the recorded one, and the
state it stopped in is one that a crash can also leave. An undecided journal
can be committed or aborted, one decided `COMMIT` resumes, and one decided
`ROLLBACK`, with its retire begun or recorded `NOT_APPLIED`, finishes by
another abort.

One exception wrote two devices. Aborting an orphan stage after a remount
recorded the stage under the new device beside a main recorded under the old
one, and then refused every retire. The rule for a graph with two devices is:

- in any other state, undecided or decided `COMMIT` included: refused, with
  the journal unchanged;
- decided `ROLLBACK`, with a main and a stage that was never preflighted: the
  abort finishes. The main's device is taken as the recorded one, and the
  stage is compared on it (`darwin_anchor_directory` in
  `offline-restore-rollback-private.c`). The journal's identities are not
  rewritten.

The second case rests on an assumption that nothing proves: that the stage's
recorded device was a later mount of this same volume. What is checked is the
stage's operation-derived name and its file ID, in a directory the evidence
proves. The stage can only be retired this way, never committed.

### Accepted and refused volumes

A block-level clone that keeps the volume UUID and the file IDs is accepted.
The evidence cannot tell it from the original, and with both mounted, the one
at the fact root's path is used. A file-level copy has other file IDs, and on
another volume another UUID, and is refused. Read-only and snapshot mounts are
refused because a restore step has to write, and a snapshot is a past state of
the volume.

The remount tests cover a remount, a second remount, a copy on another volume,
a real read-only mount, substituted files and a journal with two devices
decided `COMMIT`, which is refused
(`remount/recover/graph-mixed-device-commit`). A remount presents the same
volume UUID and file IDs under a new `st_dev`, which is what a block-level
clone presents. Clone acceptance follows from the remount tests but is not
tested, since a block-level clone is not reproduced on a hosted runner; nor are
two clones mounted at once.

The snapshot and read-only flags come from the kernel:
`/fact/macos-object-identity/native-snapshot-mount` reads the `fstatfs`
`f_flags` of `/`, a sealed snapshot of the system volume, through the anchor
observer. Its precondition is macOS 11 or later with authenticated root
enabled, and without it the test fails rather than skips. The classifier
accepts that observation only with both `MNT_SNAPSHOT` and `MNT_RDONLY` clear,
and refuses either one alone with `WYRELOG_E_POLICY`. A restore on a native
snapshot mount is not tested, since creating or mounting an APFS snapshot needs
superuser and an Apple entitlement. A real reboot is not tested; it is left to
a manual check.

### Out of scope

- #1628: Linux, where a changed device number still refuses an in-progress
  restore. The lens and the proof before the decision are macOS only.
- #1629: the reconcile journal, which also records a device number
  (`source_posix_device`).
- #1630: tenant-delete manifests, which record device numbers as well.
