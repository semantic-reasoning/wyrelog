# Offline restore macOS test coverage

This page compares every Linux test family in
`tests/test-fact-offline-backup-source.c` that still skips on macOS with the
macOS tests that run instead. The comparison is by assertion, not by name.
It is the record behind the macOS skip messages (#1303).

Verdicts:

- **covered**: every assertion of the Linux body has a macOS equivalent.
- **partial**: some do; the missing assertions are listed.
- **gap**: no macOS test serves the purpose of the Linux body.

A skip message claims no more macOS coverage than this page records. When
a row is ported to macOS, its entry becomes "covered by <path> (<suite>)".

Paths are relative to `/fact-offline-backup-source/`. Suite names are meson
test names from `tests/meson.build`; "main" is `fact-offline-backup-source`.
The `macos/tenant/...` suites are registered on every host and their bodies
skip off macOS; most also need `WYL_TEST_HANDLE_SEAMS`.

## Summary

| Row | Linux path prefix                          | Verdict   | Action  |
| --- | ------------------------------------------ | --------- | ------- |
| 1   | restore-daemon-http-lifecycle              | partial   | message |
| 2   | restore-daemon-http-graph-lifecycle        | partial   | message |
| 3   | tenant-provisioned-binding                 | partial   | message |
| 4   | tenant-commit-v5-dispatch/{full,...}       | partial   | message |
| 5   | tenant-replacements-dispatch               | partial   | message |
| 6a  | tenant-selected-cleanup-dispatch           | partial   | message |
| 6b  | restore-unseal-recovery/tenant-published-* | partial   | message |
| 6c  | restore-unseal-recovery/tenant-published-  | covered   | ported  |
|     | sealed-open                                |           |         |
| 7   | tenant-commit-v5-dispatch/{step}-{point}   | partial   | message |
| 8   | tenant-commit-sync-staged/{fresh,...}      | partial   | message |
| 9a  | tenant-commit-sync-staged/both             | partial   | message |
| 9b  | tenant-commit-retain                       | partial   | message |
| 9c  | tenant-commit-sync-rollback                | partial   | message |
| 9d  | tenant-commit-sync-retain-dir              | partial   | message |
| 9e  | tenant-commit-publish                      | partial   | message |
| 9f  | tenant-commit-sync-publish-dir             | partial   | message |
| 9g  | tenant-replacement-reserve                 | partial   | message |
| 9h  | tenant-companion-sync                      | partial   | message |
| 9i  | tenant-replacement-select                  | partial   | message |
| 10  | restore-unseal-recovery/published-receipt- | covered   | ported  |
|     | sealed-{since,open}                        |           |         |
| 11  | restore-replacement-darwin-evidence-carry  | covered   | ported  |

Action "message": the skip message names the partial macOS coverage.
Action "port": to be ported to macOS (#1303). Action "ported": ported to
macOS; the row's entry names the macOS paths.

## Row 1: restore-daemon-http-lifecycle

- **Linux.** `test_restore_daemon_http_lifecycle`, suite main. The only
  test, with row 2, that drives the `wyctl` CLI and the HTTP fault proxy.
  CLI dry-run is ELIGIBLE and redacts bundle path, digest and token. HTTP
  begin with a wrong digest gives 403 `restore_refused`. A begin parked
  behind a read lease counts as a waiting writer, is cancelled on client
  disconnect and leaves no journal row. Begin then abort gives aborted with
  `graph_count` 2. CLI exit codes: missing confirm 2, wrong digest 4,
  begin 8 (PREPARING); JSON and text status. Through the fault proxy: a lost
  prepare response exits 9 then PREPARED; a stale abort exits 7; a rollback
  decision shows ABORTING; a lost abort response exits 9 then ABORTED; a lost
  begin response needs `--retry-begin`; a lost begin request gives
  `restore_not_found` (exit 4).
- **macOS.** `test_restore_daemon_http_stateful_refusal` (main): HTTP
  dry-run, begin, status, prepare, abort and a stale commit 409.
  `test_restore_daemon_http_graph_commit_macos`
  (`fact-offline-restore-daemon-macos-commit`),
  `test_restore_daemon_http_tenant_commit_macos`
  (`fact-offline-restore-daemon-macos-tenant-commit`), and the
  `test_remount_*` begin and abort cases
  (`fact-offline-restore-darwin-remount`, opt-in). Related HTTP coverage
  on macOS, not counted against the list below:
  `fact-offline-restore-daemon-tenant-v8` and the
  `fact-offline-restore-daemon-tenant-force*` suites.
- **Verdict.** Partial. Missing: every CLI assertion (exit codes 2, 4, 7, 8,
  9, output redaction, text status), the parked-request cancel, the fault
  proxy's lost prepare, abort and begin responses, `--retry-begin`, the
  ABORTING state and the wrong-digest 403.
- **Action.** The skip message names the partial macOS coverage.

## Row 2: restore-daemon-http-graph-lifecycle

- **Linux.** `test_restore_daemon_http_graph_lifecycle`, suite main. CLI and
  HTTP dry-run at graph scope (`graph_count` 1); with the permission revoked,
  403 `restore_denied`. CLI begin exits 8; a concurrent prepare through a
  second server exits 8 or 7, then PREPARED. Commit with an admission fault
  gives 500 and stays prepared; CLI status shows PREPARED_RESERVED; CLI
  abort gives ABORTED. A fresh restore: stale commit 409, commit 200,
  committed with `graph_count` 1; journal row gone, receipt committed,
  status 404, CLI `restore_not_found` (exit 4).
- **macOS.** `test_restore_daemon_http_graph_commit_macos`, all modes
  (`fact-offline-restore-daemon-macos-commit`): `admit-refused-retry` gives
  500 with the row reserved, then prepared; `busy-conflict` gives 409; every
  mode checks the receipt and journal through
  `daemon_commit_assert_completed`.
- **Verdict.** Partial. Missing: every CLI assertion (including
  PREPARED_RESERVED), the graph-scope `restore_denied` 403, the concurrent
  second-server prepare, and abort after the admission fault.
- **Action.** The skip message names the partial macOS coverage.

## Row 3: tenant-provisioned-binding

- **Linux.** `test_tenant_provisioned_binding`, suite
  `fact-offline-restore-tenant-old-binding` (excluded from main). Binding by
  companion: preflight reaches revision 5; alpha at revision 4 gives
  `WYRELOG_E_BUSY`; at 5 gives OK, TENANT_BOUND, revision 6, old UUID set.
  After a store reopen alpha at 6 gives `WYRELOG_E_POLICY`; zeta at 6 gives
  OK, revision 7. Alpha's old UUID is unchanged after zeta's bind.
- **macOS.** `test_tenant_bind_macos`, `macos/tenant/bind` and
  `macos/tenant/bind-restart` (`fact-offline-restore-macos-tenant`): binding
  by evidence; stale gives BUSY with the journal byte-identical; bind gives
  OK, TENANT_BOUND, revision plus one, UUID equal to the ACTIVE record;
  after reopen a rebind gives POLICY; zeta OK, then POLICY.
  `test_tenant_provisioned_binding_all` runs on macOS too.
- **Verdict.** Partial (the binding mechanism differs by design). Missing:
  alpha's old UUID unchanged after the sibling's bind.
- **Action.** The skip message names the partial macOS coverage.

## Row 4: tenant-commit-v5-dispatch/{full,...}

- **Linux.** `test_tenant_commit_v5_dispatch`, modes `full`, `mixed`,
  `restart`, `sync-fsync`, `foreign-terminal`, `missing-rollback`,
  `inode-swap`; suite main. A run at revision minus one gives BUSY. `mixed`
  stage-syncs alpha only before the run. `sync-fsync` injects
  `EXECUTE_SYNC_STAGED_FSYNC` into the dispatcher; `restart` loses a commit
  response (`WYRELOG_E_IO`) and reopens. After OK: TENANT_BOUND,
  `policy_generation_published` false, every graph PUBLISHED_DURABLE. At
  terminal a foreign file gives POLICY and a parked rollback or a replaced
  main is refused, both through the dispatcher. A rerun keeps the revision.
- **macOS.** `test_tenant_commit_v5_dispatch_macos`,
  `macos/tenant/v5/dispatch/*`
  (`fact-offline-restore-macos-tenant-v5-dispatch`);
  `test_tenant_commit_v5_prove_macos`, `macos/tenant/v5/prove/*`
  (`fact-offline-restore-macos-tenant-v5-prove`);
  `test_tenant_resume_one_macos`
  (`fact-offline-restore-macos-tenant-resume-one`).
- **Verdict.** Partial. Missing: the stage-sync fsync fault inside the
  dispatcher; a split with only alpha stage-synced; the missing rollback and
  inode swap at terminal through the dispatcher (macOS checks them only on
  the proof directly); the TENANT_BOUND and
  `policy_generation_published` false checks.
- **Action.** The skip message names the partial macOS coverage.

## Row 5: tenant-replacements-dispatch

- **Linux.** `test_tenant_replacements_dispatch`, modes `normal`,
  `foreign-companion`, `missing-sibling`, `stale-active`,
  `duplicate-reservation`, and with seams `reservation-response`,
  `companion-response`, `selection-response`; suite main. A run at revision
  minus one gives BUSY. A planted sibling companion, a parked sibling
  rollback, or a TEMP trigger blocking the active-row delete (2 active rows,
  0 selected) is refused by the dispatcher; a duplicate reservation gives
  BUSY. A lost commit response at reservation, companion or selection gives
  IO inside the dispatcher, then reopen. Final state: v7 TENANT_SELECTED,
  `policy_generation_published` false, 2 `restore_selected` rows, rollback
  and old companion files present, a rerun keeps the revision.
- **macOS.** `test_tenant_replacements_macos`,
  `macos/tenant/replacements/*`
  (`fact-offline-restore-macos-tenant-replacements`); step-level cases in
  `test_tenant_reserve_macos`, `test_tenant_companion_macos` and
  `test_tenant_select_macos` (suites `fact-offline-restore-macos-tenant-`
  `reserve`, `-companion`, `-select`, `-select-namespace`).
- **Verdict.** Partial. Missing: lost responses at reservation and companion
  through the dispatcher (macOS has them per step; selection resumes through
  the dispatcher); foreign file, missing sibling and stale active row through
  the dispatcher; the `policy_generation_published` false check.
- **Action.** The skip message names the partial macOS coverage.

## Row 6a: tenant-selected-cleanup-dispatch

- **Linux.** `test_tenant_selected_cleanup_dispatch`, modes `normal`,
  `foreign-survivor`, `missing-companion`, `sibling-policy-drift`, and with
  seams `finalize-response`, `finalize-complete-response`,
  `promotion-response`, `unlink-restart`; suite main. A parked sibling
  companion, a rewritten sibling `old_provisioning_uuid`, or a foreign
  survivor is refused by the dispatcher. Lost responses at FINALIZE begin,
  FINALIZE complete and promotion give IO, then reopen (TENANT_SELECTED,
  TENANT_PUBLISHED). `unlink-restart` fails the checkpoint after the
  companion unlink (UNKNOWN, FINALIZE, companion gone). Final state:
  TENANT_PUBLISHED, `policy_generation_published` true, then NOT_FOUND and a
  committed receipt with `graph_count` 2.
- **macOS.** `test_tenant_selected_cleanup_macos`,
  `macos/tenant/selected-cleanup/*`
  (`fact-offline-restore-macos-tenant-selected-cleanup`); step-level cases in
  `test_tenant_finalize_macos` (`-finalize`, `-finalize-recovery`,
  `-finalize-evidence`, `-finalize-namespace`) and
  `test_tenant_promote_macos` (`-promote`).
- **Verdict.** Partial. Missing: the lost FINALIZE begin and the unlink
  restart through the dispatcher with a store reopen (macOS has them per
  step); the foreign survivor and the sibling row drift through the
  dispatcher (macOS has stray and evidence analogs); the
  `policy_generation_published` true check.
- **Action.** The skip message names the partial macOS coverage.

## Row 6b: restore-unseal-recovery/tenant-published-*

- **Linux.** `test_tenant_selected_cleanup_dispatch`, eleven modes from
  `tenant_v8_modes` (`published-sealed`, `-seal-unseal`,
  `-seal-unseal-write`, `-wal-no-engine`, `-sealed-wal`,
  `-terminalize-retry`, `-seal-in-window`, `-seal-before-terminalize`,
  `-degraded`, `-graph-create`, `-force-substituted`), with seams; suite
  `fact-offline-restore-unseal-recovery`. Per graph: history, lifecycle
  state, `lifecycle_generation`, runtime open or closed, no WAL; a third
  graph is refused with BUSY, then created. `terminalize-retry` gives IO at
  the same revision. `force-substituted`: proof POLICY, forced clear,
  journal NOT_FOUND, forced receipt, both graphs SEALED.
- **macOS.** `test_tenant_v8_macos`, `macos/tenant/v8/step/*` and
  `macos/tenant/v8/recovery/*` (`fact-offline-restore-macos-tenant-v8`,
  `-v8-recovery`): equivalents of `wal-no-engine`, `terminalize-retry`,
  `seal-in-window` and `force-substituted`. Related v8 terminal coverage
  over HTTP, not counted against the list below:
  `fact-offline-restore-daemon-tenant-v8` and the
  `fact-offline-restore-daemon-tenant-force*` suites.
- **Verdict.** Partial. Missing: `published-sealed`, `-seal-unseal`,
  `-seal-unseal-write`, `-sealed-wal`, `-seal-before-terminalize`,
  `-degraded`, `-graph-create`; history and `lifecycle_generation` checks.
- **Action.** The skip message names the partial macOS coverage.

## Row 6c: restore-unseal-recovery/tenant-published-sealed-open

- **Linux.** `test_tenant_selected_cleanup_dispatch`, data
  `published-sealed-open`; suite `fact-offline-restore-unseal-recovery`.
  Reopens a graph's runtime READY and OPEN, seals in policy only, and
  asserts the tenant replay closes and evicts the runtime (#1569).
- **macOS.** Covered by
  `restore-unseal-recovery/tenant-published-sealed-open`
  (`fact-offline-restore-unseal-recovery`), which runs the macOS tenant v8
  tail on the same path, with seams. Before the unseal, alpha's runtime is
  reopened READY and OPEN and alpha is sealed in policy only; the tail
  answers OK, alpha stays SEALED with `sealed_compatibility` set and its
  runtime EVICTED, closed and not queryable, zeta reopens, the journal is
  gone, the receipt is committed, and terminal history records alpha
  sealed and zeta active (#1569).
- **Verdict.** Covered.
- **Action.** Ported to macOS (#1303).

## Row 7: tenant-commit-v5-dispatch/{step}-{point}

- **Linux.** `test_tenant_commit_v5_dispatch_restart_step`, 21 modes with
  seams: `sync-complete` and `{begin,effect,cas,complete}` for each of the
  `retain`, `rollback`, `retain-dir`, `publish` and `publish-dir` steps;
  suite main. Drives `resume_one` to the step, makes the dispatcher fail
  inside it (checkpoint IO, a lost first commit response, or a lost
  COMPLETE response), asserts IO with no graphs, reopens the store, and
  asserts the dispatcher finishes: OK, TENANT_BOUND, both graphs
  PUBLISHED_DURABLE.
- **macOS.** `test_tenant_commit_v5_dispatch_macos` modes `restart` (lost
  first begin at the stage sync, reopen, resume) and `unknown` (publish
  begun, no reopen); `test_tenant_resume_one_macos`;
  `test_tenant_commit_resume_v5` (main, runs on macOS); the per-step crash
  and response cases under `macos/tenant/retain`, `publish/rename`,
  `publish/dir` and `commit-sync-staged-*`.
- **Verdict.** Partial. Missing: a dispatcher failure inside each of the
  retain, rollback, retain-dir, publish and publish-dir steps followed by a
  store reopen and a dispatcher resume.
- **Action.** The skip message names the partial macOS coverage.

## Row 8: tenant-commit-sync-staged/{fresh,...}

- **Linux.** `test_tenant_commit_sync_staged_first`, modes `fresh`,
  `pending`, `sibling-unknown`, `begin-response`, `complete-response`,
  `sibling-schema`, `sibling-foreign`; suite main. From revision 8, alpha's
  sync reaches revision 10 (READY, RETAIN next, COMPLETED). `pending`
  checks the store BEGIN as APPLIED with one effect call. With alpha
  UNKNOWN, zeta gives POLICY. Lost begin or complete responses give IO, then
  revision 10 after reopen. A zeta namespace visibility flip or a foreign
  file in zeta's directory gives POLICY at revision 8.
- **macOS.** `test_tenant_commit_sync_staged_macos`,
  `macos/tenant/commit-sync-staged*` (`fact-offline-restore-macos-tenant`).
- **Verdict.** Partial. Missing: `sibling-unknown`, `sibling-schema`,
  `sibling-foreign`, and the store-level APPLIED check of `pending`.
- **Action.** The skip message names the partial macOS coverage.

## Rows 9a-9i: test_tenant_commit_sync_staged_both

One function registered under nine prefixes, all in suite main.

### 9a: tenant-commit-sync-staged/both

- **Linux.** Both graphs reach revision 12, READY, RETAIN next, COMPLETED;
  `pending-second`, `restart-second` (runtime restart before the second
  step), `completed-sibling-foreign` and `completed-sibling-stage-content`
  (POLICY), `stale-second` (BUSY).
- **macOS.** `commit-sync-staged-both-forward`, `-both-reverse`,
  `-restart-pending-second`, `-stale` (`fact-offline-restore-macos-tenant`).
- **Verdict.** Partial. Missing: `restart-second`,
  `completed-sibling-foreign`, `completed-sibling-stage-content`, a stale
  revision on the second graph.

### 9b: tenant-commit-retain

- **Linux.** Revisions 14 and 16, both RETAINED; `after-begin` (IO, reopen,
  runtime restart, retry) and `after-rename` (IO, a foreign rollback file
  refused, retry).
- **macOS.** `test_tenant_commit_retain_macos`,
  `macos/tenant/retain/commit-retain/*`
  (`fact-offline-restore-macos-tenant-retain`).
- **Verdict.** Partial. Missing: the runtime restart before the retry after
  a pending begin.

### 9c: tenant-commit-sync-rollback

- **Linux.** Revisions 18 and 20 in both orders; `after-begin` (IO, foreign
  rollback refused), `after-fsync` (IO, reopen, retry).
- **macOS.** `macos/tenant/retain/commit-sync-rollback/*`
  (`fact-offline-restore-macos-tenant-retain`).
- **Verdict.** Partial. Missing: the reverse two-graph order.

### 9d: tenant-commit-sync-retain-dir

- **Linux.** Revisions 22 and 24 in both orders; `after-begin` (IO, foreign
  rollback refused, then a directory fsync fault on the pending retry),
  `after-fsync`.
- **macOS.** `macos/tenant/retain/commit-sync-retain-dir/*`
  (`fact-offline-restore-macos-tenant-retain`).
- **Verdict.** Partial. Missing: the reverse order, a pending begin, a
  foreign rollback while pending, and the fsync fault on a pending retry.

### 9e: tenant-commit-publish

- **Linux.** Revisions 26 and 28, both PUBLISHED; `after-begin` (plus a
  fault on the pending retry), `after-rename` (foreign main refused),
  `after-fsync`, `sibling-foreign`.
- **macOS.** `test_tenant_commit_publish_macos`,
  `macos/tenant/publish/rename/*`
  (`fact-offline-restore-macos-tenant-publish`).
- **Verdict.** Partial. Missing: the publish step's pending-after-fsync and
  the fault on the pending retry after begin.

### 9f: tenant-commit-sync-publish-dir

- **Linux.** Revisions 30 and 32, PUBLISHED_DURABLE; `after-begin` (plus a
  fault on the pending retry), `after-fsync`, and `interleaved`: five
  premature steps refused with POLICY and the journal unchanged, then the
  retry order.
- **macOS.** `macos/tenant/publish/dir/*`
  (`fact-offline-restore-macos-tenant-publish-dir`); `rollback-closes-retain`
  (`-macos-tenant-retain`).
- **Verdict.** Partial. Missing: the pending begin with the fault on the
  retry; four of the five premature-step refusals; the retry-order check.

### 9g: tenant-replacement-reserve

- **Linux.** Store-level: a TEMP trigger fails the second insert (0 rows,
  revision 32), retry APPLIED with two effect calls, replay STALE, row guard
  triggers, POLICY from the schema check on a missing row; driver: a
  reservation after a runtime restart, then a BUSY rerun after a store
  reopen, intruder POLICY with the journal at v5, lost commit response.
- **macOS.** `test_tenant_reserve_macos`, `macos/tenant/reserve/*`
  (`fact-offline-restore-macos-tenant-reserve`). The BUSY rerun from the old
  revision is asserted by `reserve/applied` and, after a store reopen, by
  `reserve/lost-response`; the intruder by `reserve/intruder` and
  `reserve/second-pass`; the lost commit response by `reserve/lost-response`.
- **Verdict.** Partial. Missing: the partial-insert atomicity, the
  store-level STALE replay (macOS replays only through the run: POLICY at the
  reserved revision, BUSY at the old one), the row guard triggers, POLICY
  from the schema check on a missing row, and a runtime restart before the
  reservation.

### 9h: tenant-companion-sync

- **Linux.** Stale revisions give BUSY with no provision file; rows reach
  `companion_synced` in either order, a revert hits the guard trigger;
  `restart`, `restart-drift`, `selected-schema`, `selected-schema-phase`,
  `foreign`, `sibling-foreign`, `symlink`, `phase-fail`, `after-link`,
  `before-dir-fsync`, `commit-response`.
- **macOS.** `test_tenant_companion_macos`, `macos/tenant/companion/*`
  (`fact-offline-restore-macos-tenant-companion`). Zeta before alpha is
  asserted by `companion/refuse/foreign-evidence`; a provisioning name in the
  synced graph's directory by `companion/refuse/intruder`; a failure after
  the evidence is stored by `companion/step/resume-after-evidence`; lost
  commit responses by `companion/step/lost-setter-response` and
  `-lost-sync-response`.
- **Verdict.** Partial. Missing: the guard trigger refusing a revert,
  `restart`, `restart-drift`, `selected-schema`, `selected-schema-phase`,
  `sibling-foreign`, `symlink`, `phase-fail`, and `before-dir-fsync` (the
  Darwin step writes no provisioning file to flush).

### 9i: tenant-replacement-select

- **Linux.** Selection (`both`, `restart`), promotion (`promote-policy`,
  `promote-driver*`: successor chains, forged, mixed, fork, stale, foreign,
  six injected failures, commit response), the `published-schema*` family,
  TEMP-trigger failures (`delete-fail`, `insert-fail`, `phase-fail`),
  `foreign`, `stale`, `commit-response`, and the `finalize-*` modes.
- **macOS.** `test_tenant_select_macos`, `test_tenant_replacements_macos`,
  `test_tenant_promote_macos`, `test_tenant_finalize_macos`,
  `test_tenant_selected_cleanup_macos`, `test_tenant_v7_macos`,
  `test_tenant_v8_macos` (the `fact-offline-restore-macos-tenant-select*`,
  `-replacements`, `-promote*`, `-finalize*`, `-selected-cleanup`, `-v7`,
  `-v8*` suites). `finalize-terminal` is covered by
  `macos/tenant/finalize/recovery/crash-after-unlink`
  (`fact-offline-restore-macos-tenant-finalize-recovery`) and
  `finalize-stale` by `macos/tenant/finalize/step/applied`
  (`fact-offline-restore-macos-tenant-finalize`).
- **Verdict.** Partial. Missing: the `published-schema*` family; promotion
  successor, chain, forged, mixed, fork and selected; `restart-drift`; the
  six injected promotion failures; the select delete, insert and phase
  triggers; selection after a runtime restart (`restart`); in `finalize-both`
  the store reopen between graphs and the refusal of a published journal by
  the generic journal and policy CAS; `finalize-reverse` step by step
  (`macos/tenant/selected-cleanup/unknown-first` finishes zeta first but
  checks only the end state).

**Action for 9a-9i.** The skip messages name the partial macOS coverage.

## Row 10: restore-unseal-recovery/published-receipt-sealed-{since,open}

- **Linux.** `test_graph_restore_replacement_reservation`; suite
  `fact-offline-restore-unseal-recovery`.
  - `since`: after a full promotion, `wyl_fact_graph_seal` gives SEALED with
    the runtime closed and not queryable; the published-proof replay gives
    `WYRELOG_E_POLICY` with no output; still SEALED,
    `sealed_compatibility` set, lifecycle generation unchanged.
  - `open`: runtime READY, OPEN and queryable; a replay while ACTIVE gives
    OK at the same engine generation; a policy-only seal
    (`wyl_policy_store_seal_fact_graph`) leaves the runtime open; the replay
    gives POLICY and leaves the runtime closed and not queryable (#1569).
- **macOS.** Covered by
  `restore-unseal-recovery/published-receipt-sealed-since` and
  `restore-unseal-recovery/published-receipt-sealed-open`
  (`fact-offline-restore-unseal-recovery`), which run the macOS published
  proof on the same paths, with seams. After a completed promotion leaves
  the graph READY, OPEN and queryable, `since` seals by
  `wyl_fact_graph_seal` (runtime closed, not queryable) and `open` replays
  while ACTIVE (OK at the same engine generation), then seals in policy
  only (runtime still open). The replay gives POLICY with no output; the
  graph stays SEALED with `sealed_compatibility` set at the seal's
  generation, and the runtime is closed and not queryable (#1569). Related:
  `macos/commit-published-stale-replay` and
  `macos/commit-published-seal-race`, suite main.
- **Verdict.** Covered.
- **Action.** Ported to macOS (#1303).

## Row 11: restore-replacement-darwin-evidence-carry

- **Linux.** `test_graph_restore_replacement_reservation`, data
  `darwin-evidence-carry`; suite
  `fact-offline-restore-replacement-evidence-carry`. Sets synthetic,
  never-decoded Darwin evidence bytes on the reserved row (APPLIED); after
  the Linux companion select the RESTORE_SELECTED row and the pending
  replacement carry the exact bytes; after a reopen the promote resume
  gives OK at finalized plus two and the ACTIVE row carries them.
- **macOS.** Covered by `restore-replacement-darwin-evidence-carry`
  (`fact-offline-restore-replacement-evidence-carry`), which runs the macOS
  promotion test on the same path, with seams. Real evidence captured at
  the companion sync is carried through the macOS selection, FINALIZE and
  promotion, and the store is reopened after each: the pending replacement
  and RESTORE_SELECTED rows, and then the ACTIVE row, hold the captured
  bytes. An SQL rewrite of either stored carry is refused by its guard
  (`restore selection is recovery owned`, `invalid restore replacement
  update`). Past the guards, a RESTORE_SELECTED evidence forged before
  FINALIZE and a pending replacement evidence forged before promotion are
  each refused with `WYRELOG_E_POLICY` before the namespace is read,
  leaving the journal and rows as they were; with the bytes restored the
  step passes, and promotion commits at the FINALIZED revision plus two.
  Carrying opaque, never-decoded bytes is a property of the Linux drivers;
  macOS decodes the evidence, so it does not check that. Related, suite
  main: `macos/commit-select*`, `macos/commit-finalize*` and
  `macos/commit-promote*`, which forge one carry each in a single step.
- **Verdict.** Covered.
- **Action.** Ported to macOS (#1303).
