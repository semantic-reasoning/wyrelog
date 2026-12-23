#!/usr/bin/env python3
"""Pin the macOS graph restore to the evidence forms of the provisioned
capture and execute.

On macOS the old provisioned main is a one-link file, so the transition
model admits it with or without a witness (#1303 U3), and the public execute
accepts the same unmarked observation.  The proof that the main is the
provisioned object therefore lives only in the provider calls the restore
makes: wyl_fact_artifact_transition_posix_capture_provisioned_with_evidence
and wyl_fact_artifact_transition_posix_execute_provisioned_with_evidence.
Nothing at runtime distinguishes a step that skipped that proof, because the
journal-pinned identity alone also admits the main, and a capture just before
an unproved execute has already passed.  This guard reads the source instead.

Rules on wyrelog/fact/offline-restore-commit-authority-private.c, except the
resume dispatcher rules at the end, which read
wyrelog/fact/offline-restore-resume-private.c.  The gate helpers gate_arms
and check_refusing_gate judge a body from either file.

Arm rules (ARM_RULES), one per function: graph_bind_prove_effect, the two
commit-step helpers graph_capture_provisioned and graph_execute_provisioned,
and graph_provenance_load.  For each:

- the function has exactly one ``#ifdef __APPLE__`` arm, and that arm calls
  its Darwin form (the evidence capture or execute, or for the provenance
  load the evidence decode) exactly once;
- no plain provider call (capture, name-only capture_provisioned, observe,
  name-only execute_provisioned, public execute), in its POSIX, Windows or
  platform-facade spelling, appears in that arm;
- the matching ``#else`` arm holds exactly one nested ``#ifdef G_OS_WIN32``
  arm, which calls its Windows form exactly once and no plain provider call;
- where the rule names one, the innermost ``#else`` keeps its one name-only
  call, so the Linux body is the one this guard does not otherwise judge.

Route rules (ROUTE_RULES), one per ported commit step: the step names no
provisioned capture or execute form, nor any execute form, directly, and
calls each of its helpers.  A direct call is reported before a missing
helper.  The facade capture a step makes for directory and lease identity is
not a provisioned capture and is allowed.  RETAIN and the rollback-side
syncs are pinned through their runs, their shared capture helper
retain_capture and their transaction effects: a run hands its effect over as
a callback, which count_calls does not see, so each effect has its own row.
PUBLISH and its directory flush are pinned the same way through
publish_run, publish_capture and publish_effect.  The resume dispatcher
calls only the step runs, never a provider form, and needs no row.
The macOS companion step has two rows: its transaction effect
darwin_companion_effect re-proves the root writer lease's authority, the
runtime state and the post-publish shape, and darwin_companion_recover calls
each authority helper of the Linux prologue it copies (the lease
acquisition, the policy bind, commit_snapshot_valid, check_policy, the lease
authorization of the resolver, graph_commit_quiesce, check_persisted,
check_runtime and the raw journal load) besides the provenance load and the
shape.  Every graph step that opens the graph directory on macOS (the bind,
the four v2 step runs and the six Darwin bodies) also calls
wyl_fact_offline_restore_darwin_anchor_graph, without which a volume
remounted under a new st_dev is refused (#1303 remount).  Presence is what a
route rule checks: it does not judge the order or the use of each result.

Companion rules (check_companion_rules), for the macOS companion step
(#1303 U5-7b):

- wyl_fact_offline_restore_graph_commit_companion_recover has exactly one
  ``#ifdef __APPLE__`` arm, which calls darwin_companion_recover exactly once
  and none of the replacement capture, compare, evidence setter, sync or
  mark itself; its ``#else`` arm calls neither darwin_companion_recover, the
  setter nor the capture;
- darwin_companion_recover calls the capture, the setter, the compare and
  the sync exactly once each and the mark never; it reloads the row from
  the setter's committed record exactly once (``row = g_steal_pointer
  (&stored)``); the capture, setter, reload, compare and sync appear in that
  order; a check_persisted lies strictly between the reload and the compare,
  and check_persisted appears exactly twice; and the setter and the sync
  take ``row`` as the expected record.

Select rules (check_select_rules), for the macOS selection step (#1303
U5-8):

- wyl_fact_offline_restore_graph_commit_select_replacement_run has exactly
  one ``#ifdef __APPLE__`` arm, which calls darwin_select_replacement
  exactly once and none of the replacement capture or compare, the store
  selection or open_shape itself; its ``#else`` arm calls neither
  darwin_select_replacement, the compare nor the evidence rebind;
- darwin_select_replacement calls the evidence rebind, the post-publish
  shape, the compare and the store selection exactly once each, and none of
  the capture, the setter, the sync, the mark or open_shape; the provenance
  load, the rebind, the shape, the compare and the selection appear in that
  order; and the selection takes ``row`` as the expected record and
  darwin_companion_effect as its effect.

The selection step also has a route row: it calls each authority helper of
the Linux prologue it copies, the provenance load and the shape.

Finalize rules (check_finalize_rules), for macOS FINALIZE (#1303 U5-9):

- wyl_fact_offline_restore_graph_commit_finalize_run has exactly one
  ``#ifdef __APPLE__`` arm, which calls darwin_finalize_selected exactly
  once and none of the Darwin cleanup shape or execute, the compare, the
  store begin or the store completion itself; its ``#else`` arm calls
  neither darwin_finalize_selected, the Darwin cleanup shape or execute,
  the compare nor the evidence rebind;
- darwin_finalize_selected calls graph_selected_provenance_load, the Darwin
  cleanup shape, the compare, the store begin and the store completion
  exactly once each, in that order, and none of graph_provenance_load, the
  rebind, the Darwin cleanup execute, the Linux cleanup shape or execute,
  the dual witness, the capture, the setter, the sync, the mark or the
  store selection; the completion takes ``row`` as the expected record and
  darwin_finalize_effect as its effect; and a ``row->darwin_operation_evidence
  == NULL`` test precedes its first wyl_fact_graph_resolver_open, so a row
  without evidence is refused before the graph is opened;
- darwin_finalize_effect calls the Darwin cleanup execute exactly once and
  the Linux one never, and compares the row's evidence (evidence_equal);
- graph_selected_provenance_load calls the rebind exactly once and
  evidence_equal at least once, names
  WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED and never
  WYL_POLICY_GRAPH_PROVISIONING_ACTIVE.

FINALIZE has two route rows: darwin_finalize_selected calls each authority
helper of the Linux finalize prologue it copies (the lease acquisition, the
policy bind, the journal and row loads, the lease authorization of the
resolver, graph_commit_quiesce and check_runtime) and the selected
provenance load; darwin_finalize_effect re-proves the lease's authority and
the runtime state and calls the Darwin cleanup execute.

Terminal rules (check_terminal_rules), for the macOS terminal proof of a
FINALIZED restore (#1303 U5-10):

- wyl_fact_offline_restore_graph_commit_finalized_prove_terminal has exactly
  one ``#ifdef __APPLE__`` arm, which calls darwin_finalized_prove_terminal
  exactly once and none of the Darwin cleanup shape, the compare or the
  selected provenance load itself; its ``#else`` arm calls neither
  darwin_finalized_prove_terminal, the Darwin cleanup shape, the compare,
  the evidence rebind nor the selected provenance load;
- darwin_finalized_prove_terminal calls graph_selected_provenance_load, the
  Darwin cleanup shape and the compare exactly once each, in that order,
  and neither graph_provenance_load nor the rebind;
- it mutates nothing: it calls none of the Darwin cleanup execute, the
  Linux cleanup shape or execute, the dual witness, the capture, the
  setter, the sync, the mark, the store selection, the store begin or
  completion, or the journal attempt begin or completion;
- it refuses every shape but TERMINAL (``shape !=
  WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL``) and never names
  WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL;
- its last check_finalized_persisted follows the compare, and a
  ``row->darwin_operation_evidence == NULL`` test precedes its first
  wyl_fact_graph_resolver_open.

The terminal proof also has a route row: it calls each authority helper of
the Linux terminal proof it copies (the lease acquisition, the policy bind,
the journal and row loads, the lease authorization of the resolver, both
quiescence calls, check_finalized_persisted and check_runtime) and the
selected provenance load.

Promote rules (check_promote_rules), for the macOS promotion of a FINALIZED
restore (#1303 U5-11):

- wyl_fact_offline_restore_graph_commit_promote_run has exactly one
  ``#ifdef __APPLE__`` arm, which calls darwin_promote_selected exactly
  once and none of the Darwin cleanup shape, the compare, the selected
  provenance load, the store promotion or the unseal itself; its ``#else``
  arm calls none of darwin_promote_selected, the Darwin cleanup shape, the
  compare, the rebind or the selected provenance load, and never names
  darwin_promote_effect;
- darwin_promote_selected calls the selected provenance load, the Darwin
  cleanup shape and the store promotion exactly once each, in that order,
  before its first restore_unseal_graph; it calls none of the compare,
  graph_provenance_load, the rebind, the Darwin or Linux cleanup execute,
  the Linux cleanup shape, the dual witness, the capture, the setter, the
  sync, the mark, the store selection, the FINALIZE begin or completion,
  the journal attempt begin or completion, or
  promote_selected_terminal_effect;
- its last check_finalized_persisted lies between the shape and the store
  promotion, which is called as ``(policy, row, ...)`` with
  darwin_promote_effect;
- both it and darwin_promote_effect refuse every shape but TERMINAL and
  never name WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL, and a
  ``row->darwin_operation_evidence == NULL`` test precedes its first
  wyl_fact_graph_resolver_open;
- darwin_promote_effect calls evidence_equal before its shape and the
  shape before the compare, calls no wyl_policy_store_* function, no
  selected provenance load and none of check_finalized_persisted,
  check_policy, check_persisted, graph_provenance_load,
  restore_unseal_graph or graph_commit_quiesce, reaches no local helper
  whose body, or whose own local helpers' bodies, call a
  wyl_policy_store_* or wyl_fact_offline_restore_journal_store_* function,
  and mutates nothing: none of the Darwin or Linux cleanup execute, the
  capture, the setter, the sync, the mark, or the journal attempt begin or
  completion.

Both have route rows: darwin_promote_selected calls each authority helper
of the Linux promotion it copies (the lease acquisition, the policy bind,
the journal and row loads, the lease authorization of the resolver,
graph_commit_quiesce and check_runtime), the selected provenance load,
check_finalized_persisted, the receipt lookup and restore_unseal_graph;
darwin_promote_effect calls the lease authorization, check_runtime, the
Darwin cleanup shape and the compare.

Published rules (check_published_rules), for the macOS published proof of
a promoted restore (#1303 U5-12):

- wyl_fact_offline_restore_graph_commit_published_prove_terminal has
  exactly one ``#ifdef __APPLE__`` arm, which calls
  darwin_published_prove_terminal exactly once and none of the receipt
  lookup, the graph authority read, restore_unseal_graph, the store
  published proof, the Darwin cleanup shape or the compare itself; its
  ``#else`` arm calls none of darwin_published_prove_terminal, the Darwin
  cleanup shape, the compare, the rebind or the selected provenance load
  (the Linux receipt lookup, unseal and published proof stay allowed);
- darwin_published_prove_terminal calls the receipt lookup, the graph
  authority read and restore_unseal_graph exactly once each, and none of
  the store published proof, the row load, the journal load, the selected
  provenance load, graph_provenance_load, the Darwin or Linux cleanup
  shape, the compare, the rebind or the dual witness: each reads a state
  promotion deleted, or re-proves a namespace that is now live;
- it mutates nothing: none of the store promotion, the store selection,
  the FINALIZE begin or completion, the setter, the sync, the mark, the
  capture, the Darwin or Linux cleanup execute, the journal attempt begin
  or completion, or the journal store CAS;
- it names replacement_selected_pending_cleanup and
  WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION before its first
  receipt lookup, and tests ``receipt == NULL`` after the lookup and before
  its first mark_policy_published;
- its first receipt lookup, mark_policy_published,
  mark_lifecycle_handoff, graph authority read and restore_unseal_graph
  come in that order.

Its route row: darwin_published_prove_terminal calls each helper of the
Linux receipt fast path it copies (the journal encode, the receipt lookup,
the journal decode, both marks and restore_unseal_graph) and the graph
authority read.

Select resume rules (check_select_resume_rules), for the macOS arm of the
select resume dispatcher (#1303 U5-13), which shares its loop with Linux:

- in wyl_fact_offline_restore_graph_commit_select_resume_run the first
  conditional is exactly ``#if !defined(__linux__) && !defined(__APPLE__)``
  with an ``#else``, no ``#ifndef __linux__`` remains, and that gate's true
  arm is exactly ``(void) drain_timeout_us; return WYRELOG_E_POLICY;`` once
  all whitespace is removed (check_refusing_gate), so an early return or a
  call there fails;
- the gate's ``#else`` holds no conditional but one ``#ifdef __APPLE__``
  arm, which calls darwin_selected_namespace_prove exactly once and
  selected_replacement_namespace_prove never; that arm's ``#else`` calls
  selected_replacement_namespace_prove exactly once and never names the
  Darwin prove, and the body calls the Darwin prove exactly once;
- the body calls the public companion step and selection exactly once
  each, and none of their Darwin bodies, the selected provenance load, the
  Darwin or Linux cleanup shape, the compare, the capture, the setter, the
  sync or the store selection directly;
- darwin_selected_namespace_prove calls the selected provenance load, the
  Darwin cleanup shape and the compare exactly once each, in that order,
  and none of graph_provenance_load, the rebind, the Linux cleanup shape,
  the dual witness, check_policy or check_persisted;
- it mutates nothing: none of the Darwin or Linux cleanup execute, the
  capture, the setter, the sync, the mark, the store selection, the
  FINALIZE begin or completion, the store promotion, the journal attempt
  begin or completion, the replacement selected mark, the journal store
  CAS or restore_unseal_graph;
- it tests ``shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL`` and
  never names the TERMINAL shape;
- each call of wyl_fact_graph_resolver_open_directory, the directory
  anchor, the Darwin cleanup shape and the compare is the immediate argument
  of darwin_post_publish_refusal;
- each graph_commit_quiesce call passes ``row, TRUE,`` (the v3 reacquire
  proof);
- its ``row->darwin_operation_evidence == NULL`` test precedes its first
  wyl_fact_graph_resolver_open, and its last check_finalized_persisted
  follows the compare.

Its route row: darwin_selected_namespace_prove calls each authority helper
of the Linux prove it copies (the lease acquisition, the policy bind, the
journal and row loads, the offline restore record load,
selected_replacement_snapshot_valid, row_equal, the lease authorization of
the resolver, graph_commit_quiesce and check_runtime), the selected
provenance load and check_finalized_persisted.

Restore unseal rule (check_restore_unseal_rules), for the unseal every
restore tail ends with (#1303 U5-15a), on every platform:

- restore_unseal_graph calls wyl_fact_graph_unseal_recovery_with_root_lease
  exactly once, so the unseal refuses a graph that is not ACTIVE inside the
  publication fence and never writes graph authority;
- it calls no other unseal entry point (wyl_fact_graph_unseal and its
  _with_root_lease, _with_root_lease_bounded, _for_test and _core forms)
  and none of wyl_policy_store_unseal_fact_graph, its _with_result form or
  wyl_policy_store_transition_graph_authority
  (E_RESTORE_UNSEAL_RECOVERY).  wyl_fact_graph_unseal_outcome_clear stays
  allowed.  The refusal itself lives in graph-seal-private.c, which this
  guard does not read: the runtime tests in tests/test-fact-graph-seal.c
  pin it.
- its early accept of a READY, OPEN, queryable runtime comes after exactly
  one call to restore_unseal_policy_active, which reads
  wyl_policy_store_read_graph_authority once and requires
  WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE and !authority->sealed_compatibility,
  so a graph sealed while its runtime still admits falls through to the
  recovery fence (#1569, E_RESTORE_UNSEAL_EARLY_ACCEPT).

Tenant v8 operator-state rule (check_tenant_v8_operator_state), on the
published tenant tail wyl_fact_offline_restore_tenant_commit_v8_prove_terminal
(#1569):

- the tail calls tenant_v8_operator_state exactly once, only under
  "if (rc == WYRELOG_E_POLICY)" right after its restore_unseal_graph call,
  so a POLICY refusal becomes OK only through that helper;
- tenant_v8_operator_state reads wyl_policy_store_read_graph_authority once,
  answers POLICY for NOT_FOUND and returns any other failed read as itself,
  decides exactly "lifecycle_state == SEALED || lifecycle_state == DEGRADED",
  never names WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE, and returns OK only through
  "operator_state ? WYRELOG_E_OK : WYRELOG_E_POLICY";
- neither the tail nor the helper calls an unseal or transition entry point
  (the E_RESTORE_UNSEAL_RECOVERY list), so the operator's state stands
  (E_TENANT_V8_OPERATOR_STATE);
- tenant_v8_absorb_wal closes the store it opens with
  wyl_fact_store_close_final exactly once and never with
  wyl_fact_store_close_checked or the void wyl_fact_store_close: a checked
  close that cannot settle the open reservation keeps the store and its
  exclusive lock (E_TENANT_V8_ABSORB_CLOSE).

Resume dispatcher rules (check_resume_source), on
wyrelog/fact/offline-restore-resume-private.c with comments stripped:

- wyl_fact_offline_restore_graph_selected_finalize_resume_run is opened to
  macOS in place (#1303 U5-14): its gate passes check_refusing_gate
  (E_FINALIZE_RESUME_GATE); the gate's ``#else`` holds no conditional at
  all, since every platform difference lives behind the public steps
  (E_FINALIZE_RESUME_ARMS); it calls graph_selected_load_durable and
  FINALIZE exactly once and the terminal proof exactly twice, loading
  before finalizing and finalizing before the last proof
  (E_FINALIZE_RESUME_STEPS); and it calls none of the store FINALIZE begin
  or completion, the journal store CAS, the store promotion,
  restore_unseal_graph, promotion, the published proof, the Darwin cleanup
  shape or execute, the compare or wyl_fact_graph_resolver_open, nor any
  wyl_policy_store_* function: only its steps read the graph or mutate
  (E_FINALIZE_RESUME_DIRECT);
- wyl_fact_offline_restore_graph_selected_promote_resume_run is opened to
  macOS in place (#1303 U5-15c): its gate passes check_refusing_gate
  (E_PROMOTE_RESUME_GATE); the gate's ``#else`` holds no conditional at
  all (E_PROMOTE_RESUME_ARMS); it calls the published proof exactly twice
  and graph_selected_load_durable and promotion exactly once, the first
  proof before the load and the load before promotion
  (E_PROMOTE_RESUME_STEPS); with whitespace removed, its ``#else`` holds
  exactly one ``if (terminal_rc != WYRELOG_E_POLICY) return terminal_rc;``
  and one ``if (terminal_rc == WYRELOG_E_OK) return WYRELOG_E_OK;``, both
  before its wyl_policy_store_offline_restore_load call, so only the
  proof's POLICY falls through to the journal load
  (E_PROMOTE_RESUME_FALLTHROUGH); and it calls none of restore_unseal_graph,
  the store promotion, the journal store CAS, the Darwin cleanup shape or
  execute, the compare, wyl_fact_graph_resolver_open, FINALIZE, the
  terminal proof, or the store FINALIZE begin or completion, and of the
  wyl_policy_store_* and wyl_fact_offline_restore_journal_store_* functions
  it calls only wyl_policy_store_offline_restore_load, exactly once: only
  its steps read the graph or mutate (E_PROMOTE_RESUME_DIRECT).

Tenant resume rules (check_tenant_resume_rules), on the same source
(#1303 U6-5):

- every wyl_fact_offline_restore_tenant_* function defined there is listed
  in TENANT_RESUME_OPEN and passes check_refusing_gate: all of them are
  opened to macOS in place, resume_one at #1303 U6-12 and the v8 forced
  clear at #1594 (E_TENANT_RESUME_FENCE);
- wyl_fact_offline_restore_tenant_commit_v8_force_clear calls the v8
  terminal proof exactly once, as ``rc = <proof> (``, and the statement
  right after it is ``if (rc != WYRELOG_E_POLICY)`` returning rc, so the
  proof's OK and every other refusal reach the caller as is; it calls
  wyl_policy_store_tenant_restore_v8_force_terminalize exactly once, and
  only after that statement, so only the proof's POLICY is forced; the
  block of that statement assigns no rc; and after it, in this order and
  all before the store call, come wyl_fact_root_writer_lease_acquire,
  wyl_policy_store_bind_fact_root_authorized, a
  wyl_policy_store_offline_restore_load before the first
  close_admission_or_mint, the close and drain loop, and another
  wyl_policy_store_offline_restore_load after its last drain, so the
  record is reloaded under the root's authority before any graph is
  closed and again after every graph is drained; and it names
  wyl_fact_root_writer_lease_release exactly once, as the unconditional
  top-level statement ``g_clear_pointer (&lease,
  wyl_fact_root_writer_lease_release);``, after the store call and after
  its last wyl_fact_graph_runtime_manager_open_admission and
  wyl_fact_graph_runtime_manager_evict_closed, with no return, goto or
  g_return_* between the lease acquire and that release, so the lease is
  held across the whole force and the graphs are settled under it
  (E_TENANT_FORCE_ORDER);
- wyl_fact_offline_restore_tenant_commit_resume_one calls no
  wyl_policy_store_* or wyl_fact_offline_restore_journal_store_* function
  before its gate (E_TENANT_RESUME_ONE_GATE), and the #else of its gate
  holds no conditional, so any platform difference, each graph's ADR 0006
  evidence proof on macOS included, must live behind the step drivers it
  calls (E_TENANT_RESUME_ONE_ARMS);
- the #else of the gate of wyl_fact_offline_restore_tenant_commit_v5_run
  holds no conditional (E_TENANT_V5_RUN_ARMS); it switches on
  ``selected->next_op``, calls each of the six tenant commit step runs
  exactly once and calls the completion proof exactly once, as the operand
  of a ``return`` (E_TENANT_V5_RUN_STEPS); of the store entries it calls
  only wyl_fact_offline_restore_journal_store_load and
  wyl_policy_store_offline_restore_load, once each and in that order, and
  no wyl_fact_graph_*, provider, shape, capture, execute or _with_effect
  call (E_TENANT_V5_RUN_DIRECT); and it never compares rc with a refusal,
  nor has a continue or goto after the step switch, and the statement
  right after the switch is ``if (rc != WYRELOG_E_OK) return rc;``, so a
  step's or the proof's POLICY or BUSY reaches the caller as is rather
  than being retried in process (E_TENANT_V5_RUN_NO_RETRY);
- wyl_fact_offline_restore_tenant_replacements_run (#1303 U6-9; tightened
  in U6-10).  The rules read the #else of its gate, comments stripped and
  literals blanked.

  - ARMS: the #else holds no preprocessor directive at all.  No
    conditional, no #define and no #undef
    (E_TENANT_REPLACEMENTS_RUN_ARMS).
  - STEPS: it calls the v5 completion proof, the reservation, the
    companion step, the selection and the v7 proof once each.  The v7
    proof is the operand of a ``return``.  Each other step is called as
    ``rc = <step> (``, so no step's result is dropped (unrouted_steps;
    E_TENANT_REPLACEMENTS_RUN_STEPS).
  - DIRECT: its store entries are wyl_fact_offline_restore_journal_store_load,
    wyl_policy_store_offline_restore_load and twice
    wyl_policy_store_tenant_restore_replacement_phases_load, in that
    order.  It makes none of the calls E_TENANT_V5_RUN_DIRECT bans.  Of
    the wyl_fact_offline_restore_* family it names exactly its five steps
    and the journal helpers _journal_store_load, _encode and _clear, and
    each only to call it (restore_run_calls, uncalled_run_tokens;
    E_TENANT_REPLACEMENTS_RUN_DIRECT).
  - NO_RETRY (E_TENANT_REPLACEMENTS_RUN_NO_RETRY): check_rc_pins with
    the pins named TENANT_REPLACEMENTS_RUN_*, below.
  - It names no Darwin entry itself.  Every macOS difference lives behind
    the runs it calls, each with its own rules, the v7 proof among them
    (check_tenant_v7_rules).
- wyl_fact_offline_restore_tenant_selected_cleanup_run (#1303 U6-10),
  opened to macOS in place.  The rules read the #else of its gate,
  comments stripped and literals blanked.

  - ARMS: the #else holds no preprocessor directive at all
    (E_TENANT_SELECTED_CLEANUP_RUN_ARMS).
  - STEPS: it calls the store's v7 proof, FINALIZE and promotion once
    each, each as ``rc = <step> (``, and the v8 proof once, as the
    operand of a ``return`` (E_TENANT_SELECTED_CLEANUP_RUN_STEPS).
  - DIRECT: its store entries are wyl_fact_offline_restore_journal_store_load,
    wyl_policy_store_offline_restore_load and
    wyl_policy_store_tenant_restore_reacquire_v7_prove, in that order.
    It makes none of the calls E_TENANT_V5_RUN_DIRECT bans, and of the
    wyl_fact_offline_restore_* family it names only its three steps and
    the journal helpers, each only to call it
    (E_TENANT_SELECTED_CLEANUP_RUN_DIRECT).
  - UNKNOWN_FIRST: exactly one
    ``if (selected == NULL || (unknown && !selected_unknown))``, so an
    UNKNOWN graph is finished before any fresh one is begun, and its body
    is exactly ``{ selected = graph; selected_unknown = unknown; }``, so
    a later UNKNOWN graph does not displace the first
    (E_TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST).
  - NO_RETRY (E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY): check_rc_pins with
    the pins named TENANT_SELECTED_CLEANUP_RUN_*.  Its jump pin holds the
    graph loop's one continue, past a FINALIZED graph, and its two
    breaks.  The rc and jump pins are separate sequences, so they do not
    order statements under the same heads; a separate clause requires
    ``rc = WYRELOG_E_POLICY; break;`` exactly twice, so each break
    leaves with rc set.
  - LIMIT: exactly one ``steps++``, the round's last statement, right
    after ``revision = result.revision;``, so a step counts towards the
    N + 1 limit once and only after its result is checked
    (E_TENANT_SELECTED_CLEANUP_RUN_LIMIT).
  - On macOS, after promotion, its v8 step proves the restore terminal as
    on Linux; that step's rules are check_tenant_v8_rules.

- NO_RETRY of both dispatchers (check_rc_pins).  It reads the #else as
  the compiler does, every backslash-newline removed, and each clause has
  its own message.  The bans run before the pins, so a banned construct is
  named before a pin moves:
  - rc is never compared with a refusal;
  - there is no while, so no do-while, and no switch, so no case or
    default label (TENANT_CONTROL_KEYWORD).  controlling_heads reads no
    braceless ``do`` and no ``case`` label as a head, so without this
    rule either could rerun a step or hide a refusal return from the
    pins;
  - there are exactly ``<pin>_LOOPS`` for loops.  A for is a head of
    the statements in its body, but an rc assignment in its condition
    keeps every head, so only the count sees a new for loop there.

  Then the pins.  Each entry pairs the heads that control a statement,
  outermost first, with what it assigns, returns or jumps by; a bare
  block reads ``{``.  So a dropped, weakened or inverted guard, a moved
  statement or an added one fails:
  - every continue, goto and break equals ``<pin>_JUMP_SEQUENCE`` in
    order (jump_sequence);
  - rc is assigned only one call of a store entry, step or journal
    helper, or WYRELOG_E_BUSY or WYRELOG_E_POLICY.  So never 0, a cast,
    a ternary, WYRELOG_E_OK, another variable or another call.  It is
    written no other way: no compound assignment, ++, -- or ``&rc``.
    No parenthesised ``rc`` appears at all, read or write; that is a
    deliberate over-approximation (rc_assignment_outliers);
  - rc has exactly one declarator, so no inner rc shadows it
    (rc_declarations);
  - its rc assignments equal ``<pin>_RC_SEQUENCE`` in order
    (rc_guarded_sequence);
  - its returns equal ``<pin>_RETURN_SEQUENCE`` in order
    (return_sequence), so each refusal is returned before the next pass
    and an added ``return WYRELOG_E_OK;`` fails.

  The error names the pin that moved, the first entry that differs and
  the whole observed sequence, ready to paste.  A meant change updates
  the pin after review.

- Limits of both: this is a regex guard, not a C parser.  Only rc's own
  flow is pinned, its assignments, the returns and the jumps; a guard on
  any other variable, such as which graph is selected or a counter that
  bounds the loop, is not, except where a rule names it.  A macro defined
  elsewhere in the file and expanded in the body is invisible to it, and
  so is a helper outside the body that is handed rc's value.

Tenant bind-all rules (check_tenant_bind_all_rules), on the authority
source, for wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run,
which the daemon's commit handler calls before tenant admission and which
runs on Linux and macOS since #1303 U6-12:

- its first conditional is exactly ``#if !defined(__linux__) &&
  !defined(__APPLE__)`` with an ``#else``, its true arm is exactly
  ``(void) drain_timeout_us; return WYRELOG_E_POLICY;``, and no
  wyl_policy_store_* or wyl_fact_offline_restore_journal_store_* call
  precedes it, so Windows refuses before it reads anything
  (E_TENANT_BIND_ALL_GATE);
- the ``#else`` of that gate holds no conditional and calls none of
  wyl_policy_store_open_fact_graph_directory, the tenant provenance
  loaders, tenant_darwin_capture_provisioned or tenant_bind_prove_graph:
  bind-all opens no graph itself, and every graph's ADR 0006 evidence
  proof on macOS lives in the per-graph run it calls
  (E_TENANT_BIND_ALL_SHARED);
- it calls the per-graph wrapper
  wyl_fact_offline_restore_tenant_bind_provisioned_old_run exactly once
  and then tenant_bind_provisioned_old_run exactly once, with TRUE as its
  last argument, the prove-bound run that re-proves every graph with
  nothing to write; after that call, a version other than
  WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION sets rc to
  WYRELOG_E_POLICY (E_TENANT_BIND_ALL_PROVE).

Tenant bind rules (check_tenant_bind_rules), on the authority source, for
the macOS per-graph tenant bind (#1303 U6-1):

- tenant_bind_provisioned_old_run opens to macOS in place: its gate passes
  check_refusing_gate and no wyl_policy_store_* or
  wyl_fact_offline_restore_journal_store_* call precedes it
  (E_TENANT_BIND_GATE);
- tenant_bind_prove_graph has exactly one ``#ifdef __APPLE__`` arm, which
  holds ``if (rc == WYRELOG_E_OK && g_strcmp0 (active_uuid,
  held->darwin_provisioning_uuid) != 0) rc = WYRELOG_E_BUSY;`` with
  whitespace removed, then calls tenant_darwin_capture_provisioned exactly
  once, and calls no plain provider form and no provisioned capture or
  execute form directly; its ``#else`` keeps the one name-only capture,
  and the body calls each of the two exactly once (E_TENANT_BIND_ARM);
- tenant_darwin_capture_provisioned is defined inside the true arm of an
  ``#ifdef __APPLE__`` that encloses it, calls the evidence capture exactly
  once and no plain provider form (E_TENANT_CAPTURE_HELPER);
- tenant_darwin_provenance_load is defined the same way, calls the
  provisioning list and the evidence decode exactly once each, names
  WYL_POLICY_GRAPH_PROVISIONING_ACTIVE, and decodes against
  ``row->op_uuid``; tenant_darwin_provenance_load_all is defined the same
  way and calls tenant_darwin_provenance_load exactly once
  (E_TENANT_PROVENANCE);
- tenant_darwin_execute_provisioned is defined the same way, calls the
  evidence execute exactly once and no plain provider form
  (E_TENANT_EXECUTE_HELPER);
- for each run of TENANT_APPLE_RUNS (tenant_bind_provisioned_old_run,
  since #1303 U6-2 tenant_commit_step_run, since #1303 U6-5
  wyl_fact_offline_restore_tenant_commit_v5_prove_complete, since
  #1303 U6-7 wyl_fact_offline_restore_tenant_reserve_replacements_run,
  since #1303 U6-8 wyl_fact_offline_restore_tenant_companion_sync_run,
  since #1303 U6-9
  wyl_fact_offline_restore_tenant_select_replacements_run, and since
  #1303 U6-10 wyl_fact_offline_restore_tenant_commit_v7_prove_selected and
  wyl_fact_offline_restore_tenant_finalize_graph_run, and since #1303 U6-11
  wyl_fact_offline_restore_tenant_promote_run and
  wyl_fact_offline_restore_tenant_commit_v8_prove_terminal; each later
  unit that opens a tenant run adds it), the gate's ``#else``
  holds one call of the run's load and one tenant_darwin_graph_clear
  call, both in ``#ifdef __APPLE__`` arms, and the run calls neither the
  other loads nor any per-graph load.  The load is
  tenant_darwin_provenance_load_all, which reads the ACTIVE records, for
  every run before selection, tenant_darwin_selected_provenance_load_all,
  which reads the restore_selected ones, for the v7 proof, where it must
  also follow the first wyl_policy_store_tenant_restore_reacquire_v7_prove
  call, for FINALIZE and for promotion, and
  tenant_darwin_active_provenance_load_all, which reads the ACTIVE records
  of the replacement, for the v8 proof, where it must also follow the
  first wyl_policy_store_tenant_restore_reacquire_v8_prove call.  The
  load precedes every wyl_fact_graph_runtime_manager_quiesce,
  tenant_commit_v5_quiesce, tenant_commit_v6_quiesce,
  tenant_commit_v7_quiesce or tenant_commit_v8_quiesce call (at least one
  of them present) and the
  first call of each of the run's anchors, all present:
  wyl_fact_artifact_transition_posix_open for the bind and the step,
  wyl_policy_store_open_fact_graph_directory for the completion proof, the
  reservation, the companion step, selection, the v7 proof, FINALIZE,
  promotion and the v8 proof,
  and for FINALIZE also
  wyl_policy_store_tenant_restore_selected_finalize_step, its own
  transaction anchor; in a
  transactional run,
  the bind, the step, the reservation, the companion step and selection,
  it also precedes the
  first
  wyl_policy_store_tenant_restore_*_with_effect call,
  which must be present.  So every graph's evidence is read before any
  graph is quiesced or opened and before any transaction.  The clear is a
  statement of its own directly in an unconditional ``for (guint i = 0; i
  < graph_count; i++)`` loop at the top level of the gate's ``#else``, or
  the v8 proof's ``held != NULL && i < graph_count`` form of it, which
  skips no held graph since graph_count is 0 while held is NULL, so
  every refusal after the read releases the held evidence
  (E_TENANT_RUN_PROVENANCE_ORDER).

Tenant step rules (check_tenant_step_rules), on the authority source, for
the shared tenant commit step tenant_commit_step_run (#1303 U6-2):

- its gate passes check_refusing_gate and no wyl_policy_store_* or
  wyl_fact_offline_restore_journal_store_* call precedes it
  (E_TENANT_STEP_GATE);
- tenant_sync_staged_effect has exactly three ``#ifdef __APPLE__`` arms,
  calling tenant_darwin_capture_provisioned, then
  tenant_darwin_execute_provisioned, then tenant_darwin_capture_provisioned
  exactly once each and no provisioned capture or execute form directly,
  each ``#else`` keeping its one name-only capture or execute; the first
  arm holds ``if (rc == WYRELOG_E_OK && g_strcmp0 (uuid,
  held->darwin_provisioning_uuid) != 0) rc = WYRELOG_E_BUSY;`` with
  whitespace removed before its helper call; and the body names the two
  name-only calls and the two helpers no more often than the arms do
  (E_TENANT_SYNC_STAGED_ARM);
- tenant_retain_prove_graph has exactly one ``#ifdef __APPLE__`` arm,
  calling tenant_darwin_capture_provisioned exactly once with ``slot`` as
  its third argument and no provisioned capture or execute form directly,
  after ``if (rc == WYRELOG_E_OK && g_strcmp0 (active_uuid,
  held->darwin_provisioning_uuid) != 0) rc = WYRELOG_E_BUSY;`` with
  whitespace removed; its ``#else`` keeps its one name-only capture, and
  the body names neither call outside the arm (E_TENANT_RETAIN_PROVE_ARM);
- tenant_retain_effect has exactly three ``#ifdef __APPLE__`` arms, each
  calling tenant_darwin_execute_provisioned exactly once, with OP_SYNC_STAGED,
  OP_RETAIN and OP_SYNC_RETAIN_DIR in that order as its fourth argument and
  ``&before``, ``&synced`` and ``&retained`` as its third,
  and no tenant_darwin_capture_provisioned, tenant_retain_prove_graph or
  provisioned capture or execute form directly; each ``#else`` keeps its
  one name-only execute, the body names neither execute outside the arms,
  and a tenant_retain_prove_graph call precedes each arm after the one
  before it, so every execute runs on an observation the transaction has
  just proved by evidence (E_TENANT_RETAIN_ARM);
- tenant_sync_rollback_effect has exactly one ``#ifdef __APPLE__`` arm,
  calling tenant_darwin_execute_provisioned exactly once with
  ``operations[j]`` as its fourth argument and no provisioned capture or
  execute form directly; its ``#else`` keeps its one name-only execute, and
  the body names neither execute outside the arm
  (E_TENANT_SYNC_ROLLBACK_ARM);
- tenant_publish_prove_published has exactly three ``#ifdef __APPLE__``
  arms, none naming a provisioned capture or execute form, a name-only
  call or a Linux-only shape (TENANT_UNPORTED_CALLS) directly.  The first
  and third each call
  wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open exactly
  once, as the one argument of darwin_post_publish_refusal, with
  ``held->darwin_provisioning_uuid``, ``&held->darwin_evidence``,
  ``journal->operation_uuid``, ``&graph->expected_main_identity``,
  ``&graph->staged_main_identity`` and ``graph->logical_bytes`` as its
  fourth to ninth arguments and no tenant_darwin_capture_provisioned; the
  first holds ``if (rc == WYRELOG_E_OK && g_strcmp0 (active_uuid,
  held->darwin_provisioning_uuid) != 0) rc = WYRELOG_E_BUSY;`` with
  whitespace removed before that call, so a stale pre-read answers BUSY
  before any proof; the second calls tenant_darwin_capture_provisioned
  exactly once at WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK and
  no shape.  Their ``#else`` arms keep, in order, one Linux tenant
  post-publish shape, one name-only capture and one Linux tenant shape,
  and the body names those calls no more often than the arms do
  (E_TENANT_PUBLISH_PROVE_ARM);
- tenant_publish_effect has exactly three ``#ifdef __APPLE__`` arms, each
  calling tenant_darwin_execute_provisioned exactly once on ``&observed``,
  with ``prerequisites[j]``, OP_PUBLISH and OP_SYNC_PUBLISH_DIR in that
  order as its fourth argument, and no capture, proof, provisioned capture
  or execute form or TENANT_UNPORTED_CALLS member directly; each ``#else``
  keeps its one name-only execute, the body names neither execute outside
  the arms, and a tenant_retain_prove_graph or
  tenant_publish_prove_published call precedes each arm after the one
  before it (E_TENANT_PUBLISH_ARM);
- the gate's ``#else`` either holds no ``#ifdef __APPLE__`` arm naming
  ``operation``, and then admits every op, or opens, before any other
  line, with exactly one, with no ``#else``, whose arm is exactly ``if
  (operation != OP_A && operation != OP_B ...) { (void) drain_timeout_us;
  return WYRELOG_E_POLICY; }`` with whitespace removed; the ops listed are
  the ones admitted on macOS, without repeats, among the six, always with
  SYNC_STAGED and never all six (E_TENANT_STEP_INTERIM);
- for each of the six ops, the ``#else`` calls its
  wyl_policy_store_tenant_restore_<op>_step_with_effect exactly twice, for
  BEGIN and COMPLETE, naming the same effect callback as the fifth
  argument, which with every function defined in the file that it reaches
  by name, whatever that function is called, is the op's closure; the
  closure must hold the functions TENANT_STEP_OPS lists for the op, its
  callback first (E_TENANT_STEP_EFFECTS);
- a function is ported when none of TENANT_UNPORTED_CALLS (the name-only
  provisioned capture and execute, the Linux tenant post-publish and
  reserved post-publish shapes, the Linux selected cleanup shape and
  execute, the dual witness) appears in it outside the ``#else`` arm of a
  top-level ``#ifdef __APPLE__``; every function of an admitted op's
  closure must be ported (E_TENANT_STEP_PORTED), and a refused op's closure
  must still hold one that is not, so the interim refusal shrank as U6-3
  and U6-4b ported each step, and went at U6-4b once all six were
  (E_TENANT_STEP_INTERIM_STALE).  The real source has no refusal now; the
  two interim rules stay so that one cannot come back malformed or for a
  ported step, and are self-tested on TENANT_INTERIM_FIXTURE, the positive
  fixture with the U6-3 refusal put back.

Tenant completion proof rules (check_tenant_v5_prove_rules), on the
authority source, for
wyl_fact_offline_restore_tenant_commit_v5_prove_complete (#1303 U6-5):

- its gate passes check_refusing_gate and no wyl_policy_store_* or
  wyl_fact_offline_restore_journal_store_* call precedes it
  (E_TENANT_V5_PROVE_GATE);
- the gate's ``#else`` has exactly four ``#ifdef __APPLE__`` arms, the
  evidence read, the directory anchor, the shape and the clear, none
  naming a provisioned capture or execute form, a name-only call or a
  TENANT_UNPORTED_CALLS member directly.  Exactly one calls
  wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open, once,
  as the one argument of darwin_post_publish_refusal, with
  ``held[i].darwin_provisioning_uuid``, ``&held[i].darwin_evidence``,
  ``operation_uuid``, ``&graph->expected_main_identity``,
  ``&graph->staged_main_identity`` and ``graph->logical_bytes`` as its
  fourth to ninth arguments and no tenant_darwin_capture_provisioned; its
  ``#else`` keeps the one Linux tenant post-publish shape, and the body
  names each shape once.  tenant_commit_v5_prove_reacquire is called
  exactly twice; tenant_darwin_provenance_load_all comes after the first,
  and the shape comes after the first, after the last
  wyl_policy_store_open_fact_graph_directory call and before the second.
  There is no stale-operation BUSY compare: with no transaction, both
  reacquires pin each ACTIVE record to the journal's old operation, so
  the held operation equals ``graph->old_provisioning_uuid`` by
  construction (E_TENANT_V5_PROVE_ARM);
- the gate's ``#else``, without the ``#else`` arms of its ``#ifdef
  __APPLE__`` blocks, names no TENANT_UNPORTED_CALLS member, and every
  other function in the proof's closure is ported
  (E_TENANT_V5_PROVE_PORTED).

Tenant reservation rules (check_tenant_reserve_rules), on the authority
source, for wyl_fact_offline_restore_tenant_reserve_replacements_run
(#1303 U6-7):

- its gate passes check_refusing_gate and no wyl_policy_store_* or
  wyl_fact_offline_restore_journal_store_* call precedes it
  (E_TENANT_RESERVE_GATE);
- its effect, tenant_reserve_effect, is defined directly inside the true
  arm of ``#if defined(__linux__) || defined(__APPLE__)`` under no
  Linux-only conditional, and has exactly one ``#ifdef __APPLE__`` arm,
  naming no provisioned capture or execute form, name-only call,
  TENANT_UNPORTED_CALLS member or unreserved shape.  The arm calls
  wyl_fact_graph_restore_darwin_post_publish_shape_open once, as the one
  argument of darwin_post_publish_refusal, with
  ``held->darwin_provisioning_uuid``, ``&held->darwin_evidence``,
  ``journal.operation_uuid``, ``new_uuid``,
  ``&graph->expected_main_identity``, ``&graph->staged_main_identity``
  and ``graph->logical_bytes`` as its fourth to tenth arguments; its
  ``#else`` keeps the one Linux reserved shape, and the effect names each
  shape once.  The two passes over every graph, the shared POLICY refusal
  of an ACTIVE operation other than the journal's and the first
  check_runtime call precede the arm, and the arm answers no
  WYRELOG_E_BUSY: the held operation is the journal's by construction, so
  there is no stale-operation BUSY compare (E_TENANT_RESERVE_ARM);
- the gate's ``#else`` calls
  wyl_policy_store_tenant_restore_reserve_replacements_with_effect exactly
  once, outside the ``#else`` arms of its ``#ifdef __APPLE__`` blocks, so
  macOS makes the call, and with tenant_reserve_effect as its effect,
  named since the closure cannot follow a function pointer
  (E_TENANT_RESERVE_EFFECTS);
- the gate's ``#else``, without those ``#else`` arms, names no
  TENANT_UNPORTED_CALLS member, and every function in
  the closure of the run or of its effect is ported
  (E_TENANT_RESERVE_PORTED).

Tenant companion rules (check_tenant_companion_rules), on the authority
source, for wyl_fact_offline_restore_tenant_companion_sync_run (#1303
U6-8):

- its gate passes check_refusing_gate and no wyl_policy_store_* or
  wyl_fact_offline_restore_journal_store_* call precedes it
  (E_TENANT_COMPANION_GATE);
- its effect, tenant_companion_effect, is defined directly inside the true
  arm of ``#if defined(__linux__) || defined(__APPLE__)`` under no
  Linux-only conditional, and has exactly one ``#ifdef __APPLE__`` arm,
  naming no provisioned capture or execute form, name-only call,
  TENANT_UNPORTED_CALLS or TENANT_COMPANION_UNPORTED member, unreserved
  shape, replacement capture, compare or evidence setter.  The arm first
  refuses with WYRELOG_E_POLICY unless the selected row's evidence equals
  ``effect->darwin_evidence`` (one such test); then, for every row, before
  the passes, it refuses a row without evidence that is not reserved and
  decodes the evidence a row carries, by its one
  wyl_fact_graph_darwin_evidence_decode call, against
  ``graph->replacement_provisioning_uuid``, that graph's own replacement;
  then, in two passes over every graph, it calls
  wyl_fact_graph_restore_darwin_post_publish_shape_open once, as the one
  argument of darwin_post_publish_refusal, with
  ``held->darwin_provisioning_uuid``, ``&held->darwin_evidence``,
  ``effect->journal->operation_uuid``,
  ``graph->replacement_provisioning_uuid``,
  ``&graph->expected_main_identity``, ``&graph->staged_main_identity``
  and ``graph->logical_bytes`` as its fourth to tenth arguments, names no
  other shape, and answers no WYRELOG_E_BUSY, the held operation being the
  journal's by construction.  The arm never names ``darwin_rows``, which
  only selection hands its effect.  Its ``#else`` keeps the Linux body,
  which calls tenant_companion_open_graph (E_TENANT_COMPANION_ARM);
- tenant_darwin_companion_evidence is defined directly inside the true arm
  of an ``#ifdef __APPLE__``.  It refuses a row without evidence that is
  not reserved before any shape, capture or compare.  Inside its one
  ``if (rc == WYRELOG_E_OK && row->darwin_operation_evidence == NULL)``
  branch it calls the replacement capture, the evidence decode, the tenant
  evidence setter and the tenant rows load, once each and in that order,
  maps the setter's INVALID and NOT_FOUND, and every result other than
  APPLIED or UNCHANGED_REPLAY, to WYRELOG_E_POLICY, and requires the
  re-read row's evidence to equal the stored ``bytes``.  The replacement
  compare is called once, after that branch and outside it.  The shape,
  the capture, the decode and the compare are each the one argument of
  darwin_post_publish_refusal, and the shape names
  ``item->darwin_provisioning_uuid``, ``&item->darwin_evidence``,
  ``journal->operation_uuid``, ``graph->replacement_provisioning_uuid``
  and the journal pins as its fourth to tenth arguments.  The run calls
  it exactly once, in an ``#ifdef __APPLE__`` arm, after its first
  wyl_policy_store_open_fact_graph_directory call and before the store
  call (E_TENANT_COMPANION_EVIDENCE);
- the gate's ``#else`` calls
  wyl_policy_store_tenant_restore_companion_sync_with_effect exactly
  once, outside the ``#else`` arms of its ``#ifdef __APPLE__`` blocks, with
  tenant_companion_effect as its effect (E_TENANT_COMPANION_EFFECTS);
- the gate's ``#else``, without those ``#else`` arms, names no
  TENANT_UNPORTED_CALLS or TENANT_COMPANION_UNPORTED member, and no
  function reached from the run or from its effect, each body read without
  the ``#else`` arms of its top-level ``#ifdef __APPLE__`` blocks, names
  one there either (E_TENANT_COMPANION_PORTED).  That closure skips the
  effect's Linux ``#else``, which reaches tenant_companion_open_graph and
  the Linux companion shapes.  outside_apple_else strips only top-level
  ``#ifdef __APPLE__`` blocks: the effect's arm is at the top level of its
  body, and the run's Apple blocks, nested in the gate's ``#else``, have no
  ``#else`` to strip.

Tenant select rules (check_tenant_select_rules), on the authority source,
for wyl_fact_offline_restore_tenant_select_replacements_run (#1303 U6-9):

- its gate passes check_refusing_gate and no wyl_policy_store_* or
  wyl_fact_offline_restore_journal_store_* call precedes it
  (E_TENANT_SELECT_GATE);
- its effect, tenant_select_effect, is defined directly inside the true
  arm of ``#if defined(__linux__) || defined(__APPLE__)`` under no
  Linux-only conditional, and has exactly one ``#ifdef __APPLE__`` arm,
  naming no provisioned capture or execute form, name-only call,
  TENANT_UNPORTED_CALLS or TENANT_COMPANION_UNPORTED member, unreserved
  shape, replacement capture or compare, evidence setter, rebind or rows
  load.  The arm first refuses with WYRELOG_E_POLICY unless the store's
  rows and ``effect->darwin_rows`` both have the graph count; then, in one
  ``for (guint i = 0; i < rows->len; i++)`` loop before the passes, it
  refuses unless each row carries the bytes of the ``effect->darwin_rows``
  row at the same index (one such test), the loop using ``i`` only as an
  index and leaving only by ``return WYRELOG_E_POLICY;``, so no row is
  singled out or skipped; then, in two
  passes over every graph, it calls the lease verify, the resolver
  revalidate, the resolver authorization and check_runtime once each and
  wyl_fact_graph_restore_darwin_post_publish_shape_open once, as the one
  argument of darwin_post_publish_refusal, with the same fourth to tenth
  arguments as the companion effect, names no other shape, answers no
  WYRELOG_E_BUSY and never reads the companion step's
  ``darwin_evidence``.  Its ``#else`` keeps the Linux body, which calls
  tenant_companion_open_graph (E_TENANT_SELECT_ARM);
- tenant_darwin_select_evidence is defined directly inside the true arm
  of an ``#ifdef __APPLE__``.  It clears ``*out_rows`` first, loads the
  rows once and refuses another row count, then walks every graph in
  exactly two ``for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count;
  i++)`` loops.  The first, with no check_runtime, shape or compare,
  requires each row its graph's, companion_synced and carrying evidence of
  the envelope size, the held operation the journal's non-NULL old one,
  and wyl_fact_graph_darwin_evidence_rebind, called once from the row's
  copied bytes with ``graph->replacement_provisioning_uuid``,
  ``graph->old_provisioning_uuid`` and
  ``graph->expected_main_identity.object`` into ``&rebuilt``, equal by
  wyl_fact_graph_darwin_evidence_equal to ``&item->darwin_evidence``.  The
  second holds, each as a statement of its own at the top level of its
  body and in this order, the runtime check, the shape wrapped in
  darwin_post_publish_refusal with the companion helper's fourth to tenth
  arguments, and the replacement compare of the row's copied bytes against
  ``graph->replacement_provisioning_uuid``, wrapped the same way; neither
  the shape nor the compare is called anywhere else in the helper.
  Neither loop leaves early or uses ``i`` other than as an index.  These
  loop rules read the bodies with comments stripped.  The
  rows are handed out once, after the second loop.  The run calls the
  helper exactly once, in an ``#ifdef __APPLE__`` arm, after its first
  wyl_policy_store_open_fact_graph_directory call and before the store
  call (E_TENANT_SELECT_EVIDENCE);
- the gate's ``#else`` calls
  wyl_policy_store_tenant_restore_select_with_effect exactly once, outside
  the ``#else`` arms of its ``#ifdef __APPLE__`` blocks, with
  tenant_select_effect as its effect, and hands the effect
  ``.darwin_rows = darwin_rows`` in an ``#ifdef __APPLE__`` arm
  (E_TENANT_SELECT_EFFECTS);
- the gate's ``#else``, without those ``#else`` arms, names no
  TENANT_UNPORTED_CALLS or TENANT_COMPANION_UNPORTED member, and no
  function reached from the run or from its effect, each body read without
  the ``#else`` arms of its top-level ``#ifdef __APPLE__`` blocks, names
  one there either (E_TENANT_SELECT_PORTED).  As for the companion step,
  the closure skips the effect's Linux ``#else``.

Tenant v7 proof rules (check_tenant_v7_rules), on the authority source,
for wyl_fact_offline_restore_tenant_commit_v7_prove_selected (#1303 U6-10):

- its gate passes check_refusing_gate and no wyl_policy_store_* or
  wyl_fact_offline_restore_journal_store_* call precedes it
  (E_TENANT_V7_PROVE_GATE);
- the gate's ``#else`` walks every graph in exactly two ``for (guint i =
  0; rc == WYRELOG_E_OK && i < graph_count; i++)`` loops, the quiesce and
  then the proof.  The proof loop holds exactly one ``#ifdef __APPLE__``
  arm, which holds, each as a statement of its own at the top level of the
  arm and in this order, ``rc = check_runtime (runtime, &held[i].key);``,
  wyl_fact_graph_restore_darwin_selected_cleanup_shape_open wrapped in
  darwin_post_publish_refusal with ``held[i].darwin_provisioning_uuid``,
  ``&held[i].darwin_evidence``, ``operation_uuid``,
  ``graph->replacement_provisioning_uuid`` and the journal pins as its
  fourth to tenth arguments, the refusal of any shape but DUAL, and
  wyl_fact_graph_directory_compare_darwin_replacement_evidence wrapped the
  same way, against ``graph->replacement_provisioning_uuid`` and with
  ``&held[i].darwin_replacement_evidence`` last; the arm names no other
  shape, capture, rebind, name-only or unported call, and neither the
  Darwin shape nor the compare appears anywhere else in the run.  Its
  ``#else`` keeps the one Linux cleanup shape.  The proof loop neither
  leaves early nor uses ``i`` other than as an index.  The run calls
  wyl_policy_store_tenant_restore_reacquire_v7_prove exactly twice, before
  and after the proof loop, and tenant_darwin_selected_provenance_load_all
  once, each as ``if (rc == WYRELOG_E_OK) rc = ...;``.  The seams-only
  tenant-select-darwin-v7-loaded point is passed once, after the selected
  load and before the first tenant_commit_v7_quiesce call, so a refusal
  without it is the store's or the load's, and the
  tenant-select-darwin-v7-before-compare point once in the arm, between
  the DUAL test and the compare (E_TENANT_V7_PROVE_ARM);
- tenant_darwin_selected_provenance_load is defined directly inside the
  true arm of an ``#ifdef __APPLE__``.  It lists the graph's provisioning
  once and names no WYL_POLICY_GRAPH_PROVISIONING_ACTIVE.  Before it
  copies any byte it refuses a record count other than one, a phase other
  than WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED, an operation other
  than ``graph->replacement_provisioning_uuid``, a store other than
  ``graph->store_uuid``, a NULL ``graph->old_provisioning_uuid``, and
  evidence that is NULL or not of the envelope size, in two exact top-level
  statements: the count refusal with its return, and one ``||`` chain of
  the other six that returns WYRELOG_E_POLICY.  It then copies the
  bytes into ``held->darwin_replacement_evidence`` and calls
  wyl_fact_graph_darwin_evidence_rebind once, from them, with
  ``graph->replacement_provisioning_uuid``,
  ``graph->old_provisioning_uuid`` and
  ``graph->expected_main_identity.object`` into
  ``&held->darwin_evidence``, as the condition of an ``if`` whose body
  clears the held graph and returns WYRELOG_E_POLICY; only after it does
  it keep ``graph->old_provisioning_uuid`` as the held operation.  It
  calls no decode, capture, compare, shape or directory open.
  tenant_darwin_selected_provenance_load_all is defined the same way and
  calls it exactly once, and tenant_darwin_graph_clear zeroes
  ``held->darwin_replacement_evidence`` (E_TENANT_SELECTED_PROVENANCE);
- the gate's ``#else``, without the ``#else`` arms of its ``#ifdef
  __APPLE__`` blocks, names no TENANT_UNPORTED_CALLS member, and no
  function it reaches names one outside such an arm either
  (E_TENANT_V7_PROVE_PORTED).

Tenant FINALIZE rules (check_tenant_finalize_rules), on the authority
source, for wyl_fact_offline_restore_tenant_finalize_graph_run (#1303
U6-10):

- its gate passes check_refusing_gate and no wyl_policy_store_* or
  wyl_fact_offline_restore_journal_store_* call precedes it
  (E_TENANT_FINALIZE_GATE);
- tenant_finalize_shapes is defined directly inside ``#if
  defined(__linux__) || defined(__APPLE__)`` and holds exactly one
  ``#ifdef __APPLE__`` arm.  The arm is the one statement ``if (rc ==
  WYRELOG_E_OK) rc = darwin_post_publish_refusal (...);`` around
  wyl_fact_graph_restore_darwin_selected_cleanup_shape_open with
  ``held->darwin_provisioning_uuid``, ``&held->darwin_evidence``, the
  restore operation, the replacement, the old and new mains and the
  logical size as its fourth to tenth arguments and ``&shape`` last; its
  ``#else`` holds the one Linux cleanup shape.  The runtime check and the
  acceptance predicate, which requires TERMINAL of a finalized graph, DUAL
  of a fresh one and DUAL, PARTIAL or TERMINAL of a pending one, are each
  one exact statement outside the arm (E_TENANT_FINALIZE_SHAPES);
- tenant_finalize_effect holds exactly one ``#ifdef __APPLE__`` arm, the
  one statement wrapping wyl_fact_graph_restore_darwin_selected_cleanup_execute
  in darwin_post_publish_refusal with the target's directory as its second
  argument and the target's held old operation and rebuilt evidence, the
  restore operation, the replacement, the old and new mains and the
  logical size as its fourth to tenth; its ``#else`` holds the one Linux
  cleanup execute.  Outside the arm it calls tenant_finalize_shapes
  exactly twice, ``(effect, FALSE)`` before the arm and ``(effect, TRUE)``
  after it, and it names no compare, no WYRELOG_E_BUSY and no
  wyl_policy_store_* call (E_TENANT_FINALIZE_EFFECT);
- the gate's ``#else`` compares the target's replacement evidence by the
  one exact statement ``if (rc == WYRELOG_E_OK) rc =
  darwin_post_publish_refusal
  (wyl_fact_graph_directory_compare_darwin_replacement_evidence
  (&held[target].directory, selected->replacement_provisioning_uuid,
  &selected->staged_main_identity, selected->logical_bytes,
  selected->checksum, &held[target].darwin_replacement_evidence));`` at
  its top level, in an ``#ifdef __APPLE__`` arm, after the
  ``tenant_finalize_shapes (&effect, FALSE)`` call and before the first
  wyl_policy_store_tenant_restore_selected_finalize_step call; the run
  compares nothing else.  It reads the evidence by ``if (rc ==
  WYRELOG_E_OK) rc = tenant_darwin_selected_provenance_load_all (policy,
  &journal, held, graph_count);`` (E_TENANT_FINALIZE_COMPARE);
- tenant_finalize_darwin_checkpoint is defined directly inside
  ``#ifdef WYL_TEST_HANDLE_SEAMS`` within ``#ifdef __APPLE__``.  The run
  passes tenant-finalize-darwin-loaded once, after the load and before the
  first tenant_commit_v7_quiesce call, so a refusal without it is the
  store's or the load's; tenant-finalize-darwin-before-compare once,
  directly before the compare; and tenant-finalize-darwin-before-complete
  once, after the first and before the second
  wyl_policy_store_tenant_restore_selected_finalize_step call, each only
  inside ``#ifdef __APPLE__`` arms (E_TENANT_FINALIZE_POINTS);
- the gate's ``#else``, tenant_finalize_shapes and tenant_finalize_effect,
  without the ``#else`` arms of their ``#ifdef __APPLE__`` blocks, name no
  TENANT_UNPORTED_CALLS member, and no function the run reaches names one
  outside such an arm either (E_TENANT_FINALIZE_PORTED).

Tenant promotion rules (check_tenant_promote_rules), on the authority
source, for wyl_fact_offline_restore_tenant_promote_run, opened to macOS
in place (#1303 U6-11):
- its first conditional is the refusing REPLAY_GATE and it reads nothing
  before it (E_TENANT_PROMOTE_GATE);
- tenant_promotion_effect is defined directly inside
  ``#if defined(__linux__) || defined(__APPLE__)``, and its first
  ``#ifdef __APPLE__`` arm is exactly: the shapes, one loop over every graph
  passing tenant-promote-darwin-before-compare and then comparing that
  graph's replacement evidence by one statement wrapped in
  darwin_post_publish_refusal, with no other exit, then the lease check
  and one loop checking every graph's runtime, then ``return rc;``; its
  ``#else`` is exactly ``return tenant_finalize_shapes (effect, FALSE);``
  (E_TENANT_PROMOTE_EFFECT);
- before the store call the run's one ``#ifdef __APPLE__`` arm with an
  ``#else`` is exactly ``if (rc == WYRELOG_E_OK) rc =
  tenant_finalize_shapes (&effect, FALSE);`` and the
  tenant-promote-darwin-before-transaction point, its ``#else`` the Linux
  pre-transaction effect call, directly followed by the result and the
  store call, and the run compares nothing itself
  (E_TENANT_PROMOTE_PRETXN);
- tenant-promote-darwin-loaded directly follows the rc-assigning
  tenant_darwin_selected_provenance_load_all call (E_TENANT_PROMOTE_POINTS);
- the gate's ``#else`` and tenant_promotion_effect, without the ``#else``
  arms of their ``#ifdef __APPLE__`` blocks, name no TENANT_UNPORTED_CALLS
  member, and no function the run reaches names one outside such an arm
  (E_TENANT_PROMOTE_PORTED).

Tenant v8 terminal proof rules (check_tenant_v8_rules), on the authority
source, for wyl_fact_offline_restore_tenant_commit_v8_prove_terminal,
opened to macOS in place (#1303 U6-11):
- its first conditional is the refusing REPLAY_GATE and it reads nothing
  before it (E_TENANT_V8_GATE);
- for every graph, after its runtime check, it absorbs the WAL by
  tenant_v8_absorb_wal and then holds one ``#ifdef __APPLE__`` arm that
  is exactly ``if (rc == WYRELOG_E_OK) rc = darwin_post_publish_refusal
  (wyl_fact_graph_restore_darwin_published_terminal_prove (&resolver,
  &held[i].directory, lease, graph->replacement_provisioning_uuid,
  &held[i].darwin_replacement_evidence, &graph->expected_main_identity));``,
  its ``#else`` exactly the Linux selected-cleanup shape and its TERMINAL
  test, contiguous in the run's flat text; it calls the proof and the
  absorb once each and the size-pinned replacement compare never, and it
  calls wyl_policy_store_tenant_restore_reacquire_v8_prove exactly twice,
  the second after the proof loop (E_TENANT_V8_ARM); the first must
  precede the evidence load, which E_TENANT_RUN_PROVENANCE_ORDER checks.
  The proof refuses a WAL beside the main, so the absorb must come first;
  it pins neither size nor device, so a main the absorb grew passes;
- tenant_darwin_active_provenance_load is defined directly inside the true
  arm of an ``#ifdef __APPLE__``, lists the graph's provisioning once and,
  with no graph I/O, refuses unless it is one record, in two exact
  statements: the count refusal, then one ``||`` chain of the ACTIVE
  phase, the replacement operation, the store and evidence of the
  envelope size, returning WYRELOG_E_POLICY; then it decodes the evidence
  by one wyl_fact_graph_darwin_evidence_decode against
  ``graph->replacement_provisioning_uuid`` into
  ``&held->darwin_replacement_evidence``, clearing the held graph and
  returning WYRELOG_E_POLICY when that fails.
  tenant_darwin_active_provenance_load_all is defined the same way and
  calls it exactly once (E_TENANT_V8_ACTIVE_PROVENANCE).  The run is a
  TENANT_APPLE_RUNS member with that load, after its first reacquire;
- tenant-v8-darwin-loaded directly follows the rc-assigning
  tenant_darwin_active_provenance_load_all call, once, in an ``#ifdef
  __APPLE__`` arm, and the run passes no other point by
  tenant_finalize_darwin_checkpoint (E_TENANT_V8_POINTS);
- the gate's ``#else``, without the ``#else`` arms of its ``#ifdef
  __APPLE__`` blocks, names no TENANT_UNPORTED_CALLS member, and no
  function the run reaches names one outside such an arm
  (E_TENANT_V8_PORTED).

Tenant held-allocation rule (check_tenant_held_alloc), on the authority
source: every function defined there that calls ``g_try_new0
(TenantBindGraph`` calls it exactly once, as the statement
``held = g_try_new0 (TenantBindGraph, ...);``, followed directly by ``if
(held == NULL)`` with an ``else``, and its only ``graph_count =``
assignment, not counting the declaration and ``.graph_count =``
initializers, sits in that ``else`` arm.  The directory-init and free
loops of each tenant run walk ``held`` up to ``graph_count``, so a count
set before the allocation, or outside that arm, has them index a NULL
``held`` when the allocation fails.  At least one such function must
exist, and every one that breaks the rule is named (E_TENANT_HELD_ALLOC).

Presence and order are what these rules read; the runtime cases
macos/tenant/commit-* and macos/tenant/retain/* show the ported steps work
and that the refusal comes before the root writer lease.

An Apple-only helper has no inner ``#ifdef __APPLE__`` arm for the arm rules
to judge, so enclosing_conditionals reads the conditionals open where its
definition starts instead.

Commit handler rules (check_http_source), on wyrelog/daemon/http.c with
comments and literals blanked by c_code_only, copied from
tests/test-posix-errno-capability-pair.py: the file holds JSON literals
with ``//`` and unbalanced braces, so strip_comments and function_body are
not used on it.

- exactly one ``if (rc == WYRELOG_E_OK && commit) {`` anchors the commit
  handler (E_HTTP_COMMIT_ANCHOR);
- the next non-blank line is ``#ifdef G_OS_WIN32``, whose true arm is
  exactly ``rc = WYRELOG_E_POLICY;`` with whitespace removed and which has
  an ``#else``; that ``#else`` holds no ``__linux__`` conditional, since it
  runs on Linux and macOS alike (E_HTTP_COMMIT_GATE);
- the ``#else`` calls the graph bind, the tenant bind-all, graph admission
  and tenant admission exactly once each, both binds before both
  admissions, with ``if (rc == WYRELOG_E_OK)`` between the last bind and
  the first admission (E_HTTP_COMMIT_ORDER);
- no ``__APPLE__`` appears anywhere in the file: #1303 U5-16 removed its one
  macOS branch, and a new one needs a guard edit (E_HTTP_NO_APPLE);
- exactly one ``if (rc == WYRELOG_E_OK && resume) {`` anchors the resume
  handler, whose first statement is ``if (!graph_scope) {``; that tenant
  branch first sets ``gboolean published`` to whether the loaded journal's
  version is WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION,
  then clears the journal and calls
  wyl_fact_offline_restore_tenant_commit_resume_one, and the statement
  right after that call is ``if (rc == WYRELOG_E_OK && published)
  response_publication_eligible = FALSE; else if (rc == WYRELOG_E_OK &&
  journal.version ==
  WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION)`` calling
  wyl_fact_offline_restore_tenant_selected_cleanup_run at the returned
  journal's revision, ``journal.revision``; each of the two is called
  exactly once in the file.  So the daemon's tenant resume takes one step;
  the request whose resume_one promoted runs the v8 terminal proof, and
  one whose resume_one ran that proof from a published journal answers
  as the receipt does, not eligible, without a second call
  (E_HTTP_TENANT_RESUME_ORDER).
- wyl_fact_offline_restore_tenant_commit_v8_force_clear is called exactly
  once in the file, inside facts_route_handler, after a
  wyl_daemon_policy_write_acquire and before the
  wyl_daemon_policy_write_finish_result that follows the force, ahead of
  the handler's next acquire.  Between that acquire and the force at most
  one finish appears, the receipt branch's, and its block holds a
  top-level ``return;`` after it and closes before the force.  The force
  relies on the policy write to serialize it against every other restore
  writer, so it is never called outside one; and no other source under
  wyrelog/ calls it (E_TENANT_FORCE_SERIALIZED, #1619).  A finish here is
  a call of any of wyl_daemon_policy_write_finish,
  wyl_daemon_policy_write_finish_result, wyl_daemon_policy_write_finalize
  and wyl_daemon_policy_write_clear.  The same rule holds the graph
  lifecycle routes to the write: graph_seal_handler and
  graph_reconcile_handler each take one wyl_daemon_policy_write_acquire
  and then make the file's only call of their handle function
  (wyl_handle_seal_fact_graph, wyl_handle_reconcile_fact_graph_for_restore)
  with no finish between.  Not judged: a conditional return in that block,
  a finish behind a helper, or a helper that hides a release or sets the
  lease to NULL.

Admission rules (check_prepare_source), on
wyrelog/fact/offline-restore-prepare-private.c with c_code_only:

- the body of wyl_fact_offline_restore_graph_commit_admit_run names none of
  ``__APPLE__``, ``__MACH__`` and ``TARGET_OS_*``, holds no ``__linux__``
  conditional and exactly one
  ``#ifdef G_OS_WIN32``; its first conditional is ``#ifndef
  WYL_HAS_SECURE_DUCKDB_BRIDGE`` with an ``#else``, whose first conditional
  is that ``#ifdef G_OS_WIN32``, with no ``#else`` and the true arm exactly
  ``(void) drain_timeout_us; (void) cancellable; return WYRELOG_E_POLICY;``
  (E_GRAPH_ADMIT_GATE);
- wyl_fact_offline_restore_tenant_commit_admit_run follows the same rules:
  it runs on Linux and macOS since #1303 U6-12 (E_TENANT_ADMIT_GATE).

Unreserved shape rules (check_locator_source), on
wyrelog/fact/graph-locator-private.c with c_code_only (#1303 U6-4a).  The
graph post-publish shape and the tenant's unreserved one are two entries
over one static core, darwin_post_publish_namespace, so the unreserved
entry cannot become a forked, weaker copy of the closed inventory:

- the core and both entries are defined directly inside the true arm of an
  ``#ifdef __APPLE__``;
- each entry calls the core exactly once and none of
  darwin_post_publish_inventory, darwin_post_publish_authority, the
  RETAINED_ROLLBACK witness opener, its revalidate or
  provisioning_stage_name_from_operation itself;
- the graph entry opens with ``if (replacement_uuid == NULL) return
  WYRELOG_E_INVALID;`` and passes ``replacement_uuid`` as the core's
  seventh argument; the unreserved entry passes a literal ``NULL`` there
  and never names replacement_uuid;
- the core calls darwin_post_publish_inventory exactly once, with
  ``names.rollback`` as its second argument and ``TRUE`` (rollback present)
  as its last, darwin_post_publish_authority exactly twice, the witness
  opener exactly once with the RETAINED_ROLLBACK slot and its revalidate
  exactly once; it derives the replacement's
  legacy name only under ``if (rc == WYRELOG_E_OK && replacement_uuid !=
  NULL)``, keeps the ``g_strcmp0 (old_legacy, new_legacy) == 0`` refusal,
  and assigns its last WYRELOG_E_INVALID before its first
  darwin_post_publish_authority call, so every argument refusal precedes
  any filesystem access.

Every rule there fails with E_DARWIN_UNRESERVED_SHAPE.  Which proof refuses
which name is shown at runtime by
/fact/macos-object-identity/restore-darwin-unreserved-post-publish-shape.

Published terminal rules (check_published_terminal, from
check_locator_source), on the same text (#1303 U6-11).  The live graph's
TERMINAL proof proves the main by its replacement evidence and must not
pin anything a live graph or a remount changes:

- wyl_fact_graph_restore_darwin_published_terminal_prove and its inventory,
  darwin_published_inventory, are defined directly inside the true arm of
  an ``#ifdef __APPLE__``;
- the entry calls none of darwin_post_publish_inventory, the namespace
  core, the RETAINED_ROLLBACK witness opener, the three Darwin shape
  entries or the replacement byte compare;
- it calls darwin_post_publish_authority, then
  wyl_fact_graph_darwin_evidence_compare, then the inventory, and
  darwin_post_publish_authority again after the inventory;
- its last WYRELOG_E_INVALID precedes its first authority call;
- neither function names ``st_size`` or ``domain``, so neither a size
  nor a journal device is compared;
- the inventory lists exactly the main and the lock, refuses any other or
  repeated name, and refuses a link count other than one, a mode other
  than 0600, another owner, a main that is not the held descriptor and a
  lock with the old main's file ID.

Every rule there fails with E_DARWIN_PUBLISHED_TERMINAL.  The behaviour is
shown by /fact/macos-object-identity/restore-darwin-published-terminal/*.
The rules do not see a size or device compare moved into a new helper, or
wrong arguments to the evidence compare; the grown, device and evidence
cases cover those.

The five files are read separately, each with E_UNREADABLE on failure, and
the authority rules run first.

function_body finds a definition whose return type is on the line before
its name or on the same line, and skips a declaration: a match whose
parameter list reaches a ``;`` before the next ``{``.  It counts braces
without regard to string or character literals; none of the pinned
functions holds a brace literal today.

Self-test: each mutant is applied to one function of a fixture set and must
fail with its own error code.  The commit handler and admission fixtures are
the real text after #1303 U5-16, trimmed; a literal with ``//``, an
unbalanced brace and ``__APPLE__`` in the handler's shared arm still passes,
and each of those rule sets fails on the other's fixture with
E_HTTP_COMMIT_ANCHOR or E_NO_FUNCTION.  The locator fixture is the real
core and both entries after #1303 U6-4a, and its rules fail with
E_NO_FUNCTION on the admission fixture.  The resume fixtures are the real
bodies, with the two tenant dispatchers still fenced to Linux as
gate-only stubs; each rule set fails with E_NO_FUNCTION on the other file's
fixtures, so neither passes vacuously, and both spellings of the refusing
arm's cast pass in every gated dispatcher.
"""

from __future__ import annotations

import ast
import functools
import re
import sys
from dataclasses import dataclass
from pathlib import Path

SOURCE = "wyrelog/fact/offline-restore-commit-authority-private.c"
EVIDENCE_CALL = (
    "wyl_fact_artifact_transition_posix_capture_provisioned_with_evidence"
)
WINDOWS_EVIDENCE_CALL = (
    "wyl_fact_artifact_transition_windows_capture_provisioned_with_evidence"
)
EXECUTE_EVIDENCE_CALL = (
    "wyl_fact_artifact_transition_posix_execute_provisioned_with_evidence"
)
WINDOWS_EXECUTE_EVIDENCE_CALL = (
    "wyl_fact_artifact_transition_windows_execute_provisioned_with_evidence"
)
DECODE_CALL = "wyl_fact_graph_darwin_evidence_decode"
PROVISIONING_LIST_CALL = "wyl_policy_store_graph_provisioning_list_for_graph"
PLAIN_CALLS = (
    "wyl_fact_artifact_transition_posix_capture_provisioned",
    "wyl_fact_artifact_transition_posix_capture",
    "wyl_fact_artifact_transition_posix_observe",
    # The platform facade's spellings of the same plain calls.
    "wyl_fact_artifact_transition_capture",
    "wyl_fact_artifact_transition_observe",
    # And the Windows backend's own.
    "wyl_fact_artifact_transition_windows_capture",
    "wyl_fact_artifact_transition_windows_observe",
)
EXECUTE_PLAIN_CALLS = (
    "wyl_fact_artifact_transition_posix_execute_provisioned",
    "wyl_fact_artifact_transition_posix_execute",
    "wyl_fact_artifact_transition_execute",
    "wyl_fact_artifact_transition_windows_execute",
)
FORBIDDEN_CALLS = PLAIN_CALLS + EXECUTE_PLAIN_CALLS
COMPANION_RECOVER = "wyl_fact_offline_restore_graph_commit_companion_recover"
DARWIN_COMPANION = "darwin_companion_recover"
CAPTURE_CALL = "wyl_fact_graph_directory_capture_darwin_replacement_evidence"
COMPARE_CALL = "wyl_fact_graph_directory_compare_darwin_replacement_evidence"
SETTER_CALL = "wyl_policy_store_graph_restore_replacement_set_darwin_evidence"
SYNC_CALL = "wyl_policy_store_graph_restore_replacement_sync_with_effect"
MARK_CALL = "wyl_policy_store_graph_restore_replacement_mark_companion_synced"
COMPANION_CALLS = (CAPTURE_CALL, COMPARE_CALL, SETTER_CALL, SYNC_CALL,
                   MARK_CALL)
RELOAD_PATTERN = re.compile(
    r"\brow\s*=\s*g_steal_pointer\s*\(\s*&stored\s*\)"
)
PERSISTED_PATTERN = re.compile(r"(?<![\w])check_persisted\s*\(")
SELECT_RUN = "wyl_fact_offline_restore_graph_commit_select_replacement_run"
DARWIN_SELECT = "darwin_select_replacement"
SELECT_CALL = "wyl_policy_store_graph_restore_select_with_effect"
REBIND_CALL = "wyl_fact_graph_darwin_evidence_rebind"
SHAPE_CALL = "darwin_post_publish_shape"
SELECT_EFFECT = "darwin_companion_effect"
LINUX_SHAPE_CALL = "open_shape"
FINALIZE_RUN = "wyl_fact_offline_restore_graph_commit_finalize_run"
DARWIN_FINALIZE = "darwin_finalize_selected"
FINALIZE_EFFECT = "darwin_finalize_effect"
SELECTED_PROVENANCE = "graph_selected_provenance_load"
CLEANUP_SHAPE_CALL = (
    "wyl_fact_graph_restore_darwin_selected_cleanup_shape_open"
)
CLEANUP_EXECUTE_CALL = "wyl_fact_graph_restore_darwin_selected_cleanup_execute"
LINUX_CLEANUP_SHAPE_CALL = "wyl_fact_graph_restore_selected_cleanup_shape_open"
LINUX_CLEANUP_EXECUTE_CALL = "wyl_fact_graph_restore_selected_cleanup_execute"
DUAL_WITNESS_CALL = "wyl_fact_graph_provisioned_restore_dual_witness_open"
BEGIN_CALL = "wyl_policy_store_graph_restore_selected_finalize_begin"
COMPLETE_CALL = "wyl_policy_store_graph_restore_selected_finalize_with_effect"
TERMINAL_RUN = "wyl_fact_offline_restore_graph_commit_finalized_prove_terminal"
DARWIN_TERMINAL = "darwin_finalized_prove_terminal"
PERSISTED_FINALIZED = "check_finalized_persisted"
JOURNAL_BEGIN_CALL = "wyl_fact_offline_restore_journal_begin_attempt"
JOURNAL_COMPLETE_CALL = "wyl_fact_offline_restore_journal_complete_attempt"
PROMOTE_RUN = "wyl_fact_offline_restore_graph_commit_promote_run"
DARWIN_PROMOTE = "darwin_promote_selected"
PROMOTE_EFFECT = "darwin_promote_effect"
PROMOTE_CALL = "wyl_policy_store_graph_restore_selected_promote_with_effect"
LINUX_PROMOTE_EFFECT = "promote_selected_terminal_effect"
UNSEAL_CALL = "restore_unseal_graph"
PUBLISHED_RUN = (
    "wyl_fact_offline_restore_graph_commit_published_prove_terminal"
)
DARWIN_PUBLISHED = "darwin_published_prove_terminal"
RECEIPT_CALL = "wyl_policy_store_offline_restore_receipt_lookup"
STORE_PUBLISHED_CALL = "wyl_policy_store_graph_restore_published_prove"
ROW_LOAD = "wyl_policy_store_graph_restore_replacement_load"
JOURNAL_LOAD = "wyl_fact_offline_restore_journal_store_load"
MARK_PUBLISHED = "wyl_fact_offline_restore_journal_mark_policy_published"
MARK_HANDOFF = "wyl_fact_offline_restore_journal_mark_lifecycle_handoff"
AUTHORITY_CALL = "wyl_policy_store_read_graph_authority"
RESTORE_UNSEAL = "restore_unseal_graph"
RESTORE_UNSEAL_POLICY = "restore_unseal_policy_active"
RESTORE_UNSEAL_ACCEPT = ("if (policy_rc != WYRELOG_E_OK || active) {"
                         " rc = policy_rc;")
RESTORE_UNSEAL_NOT_FOUND = ("if (rc == WYRELOG_E_NOT_FOUND)"
                            " return WYRELOG_E_OK;")
RESTORE_UNSEAL_PREDICATE = (
    "*out_active = authority != NULL"
    " && authority->lifecycle_state == WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE"
    " && !authority->sealed_compatibility;")
RECOVERY_UNSEAL_CALL = "wyl_fact_graph_unseal_recovery_with_root_lease"
TENANT_V8_TAIL = "wyl_fact_offline_restore_tenant_commit_v8_prove_terminal"
TENANT_V8_OPERATOR = "tenant_v8_operator_state"
TENANT_V8_ABSORB = "tenant_v8_absorb_wal"
TENANT_V8_DECISION = (
    "gboolean operator_state ="
    " authority->lifecycle_state == WYL_POLICY_GRAPH_LIFECYCLE_SEALED"
    " || authority->lifecycle_state == WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED;"
)
TENANT_V8_READ_ERRORS = (
    "if (rc == WYRELOG_E_NOT_FOUND) return WYRELOG_E_POLICY;"
    " if (rc != WYRELOG_E_OK) return rc;"
)
TENANT_V8_RETURNS = [
    "return WYRELOG_E_POLICY;",
    "return rc;",
    "return operator_state ? WYRELOG_E_OK : WYRELOG_E_POLICY;",
]
TENANT_V8_SKIP = re.compile(
    r"rc\s*=\s*restore_unseal_graph\s*\([^;]*\);\s*"
    r"if\s*\(\s*rc\s*==\s*WYRELOG_E_POLICY\s*\)\s*"
    r"rc\s*=\s*tenant_v8_operator_state\s*\("
)
RESTORE_UNSEAL_BANNED = re.compile(
    r"\bwyl_fact_graph_unseal(_with_root_lease(_bounded)?|_for_test|_core)?"
    r"\s*\("
    r"|\bwyl_policy_store_(unseal_fact_graph(_with_result)?"
    r"|transition_graph_authority)\s*\("
)
# Local helpers that read or write the store: the promote effect runs
# inside the store transaction and must call none of them.
REENTRANT_HELPERS = ("check_finalized_persisted", "check_policy",
                     "check_persisted", "graph_provenance_load",
                     "graph_selected_provenance_load", UNSEAL_CALL,
                     "graph_commit_quiesce")
SELECT_RESUME_RUN = "wyl_fact_offline_restore_graph_commit_select_resume_run"
DARWIN_SELECTED_PROVE = "darwin_selected_namespace_prove"
LINUX_SELECTED_PROVE = "selected_replacement_namespace_prove"
REPLAY_GATE = "#if !defined(__linux__) && !defined(__APPLE__)"
REFUSING_ARM = "(void)drain_timeout_us;returnWYRELOG_E_POLICY;"
RESUME_SOURCE = "wyrelog/fact/offline-restore-resume-private.c"
FINALIZE_RESUME_RUN = (
    "wyl_fact_offline_restore_graph_selected_finalize_resume_run"
)
PROMOTE_RESUME_RUN = (
    "wyl_fact_offline_restore_graph_selected_promote_resume_run"
)
LOAD_DURABLE = "graph_selected_load_durable"
JOURNAL_CAS_CALL = "wyl_fact_offline_restore_journal_store_cas"
STORE_CALL = re.compile(r"(?<![\w])wyl_policy_store_\w+\s*\(")
OPEN_DIRECTORY_CALL = "wyl_fact_graph_resolver_open_directory"
STORE_ENTRY = re.compile(
    r"(?<![\w])(?:wyl_policy_store_\w+"
    r"|wyl_fact_offline_restore_journal_store_\w+)\s*\("
)


@dataclass(frozen=True)
class ArmRule:
    function: str
    darwin: str
    windows: str
    linux: str | None


ARM_RULES = (
    ArmRule("graph_bind_prove_effect", EVIDENCE_CALL, WINDOWS_EVIDENCE_CALL,
            PLAIN_CALLS[0]),
    ArmRule("graph_capture_provisioned", EVIDENCE_CALL,
            WINDOWS_EVIDENCE_CALL, PLAIN_CALLS[0]),
    ArmRule("graph_execute_provisioned", EXECUTE_EVIDENCE_CALL,
            WINDOWS_EXECUTE_EVIDENCE_CALL, EXECUTE_PLAIN_CALLS[0]),
    ArmRule("graph_provenance_load", DECODE_CALL, PROVISIONING_LIST_CALL,
            None),
)


@dataclass(frozen=True)
class RouteRule:
    function: str
    helpers: tuple[str, ...]


ROUTE_FORBIDDEN = (
    PLAIN_CALLS[0],
    EVIDENCE_CALL,
    WINDOWS_EVIDENCE_CALL,
    EXECUTE_EVIDENCE_CALL,
    WINDOWS_EXECUTE_EVIDENCE_CALL,
) + EXECUTE_PLAIN_CALLS

DARWIN_ANCHOR_CALL = "wyl_fact_offline_restore_darwin_anchor_graph"
GRAPH_BIND_RUN = "wyl_fact_offline_restore_graph_bind_provisioned_old_run"

ROUTE_RULES = (
    RouteRule(GRAPH_BIND_RUN, (DARWIN_ANCHOR_CALL,)),
    RouteRule("wyl_fact_offline_restore_graph_commit_sync_staged_run",
              ("sync_staged_capture_ready", "graph_execute_provisioned",
               DARWIN_ANCHOR_CALL)),
    RouteRule("sync_staged_capture_ready", ("graph_capture_provisioned",)),
    RouteRule("wyl_fact_offline_restore_graph_commit_retain_run",
              ("graph_provenance_load", DARWIN_ANCHOR_CALL)),
    RouteRule("retain_capture", ("graph_capture_provisioned",)),
    RouteRule("retain_effect", ("retain_capture",
                                "graph_execute_provisioned")),
    RouteRule("wyl_fact_offline_restore_graph_commit_sync_retained_run",
              ("graph_provenance_load", DARWIN_ANCHOR_CALL)),
    RouteRule("sync_retained_effect", ("retain_capture",
                                       "graph_execute_provisioned")),
    RouteRule("wyl_fact_offline_restore_graph_commit_publish_run",
              ("graph_provenance_load", DARWIN_ANCHOR_CALL)),
    RouteRule("publish_capture", ("retain_capture",)),
    RouteRule("publish_effect", ("publish_capture",
                                 "graph_execute_provisioned")),
    RouteRule("darwin_companion_effect",
              ("wyl_fact_root_writer_lease_authorizes_resolver",
               "check_runtime", "darwin_post_publish_shape")),
    RouteRule("darwin_companion_recover",
              ("wyl_fact_root_writer_lease_acquire",
               "wyl_policy_store_bind_fact_root_authorized",
               "commit_snapshot_valid", "check_policy",
               "wyl_fact_root_writer_lease_authorizes_resolver",
               "graph_commit_quiesce", "check_persisted", "check_runtime",
               "wyl_policy_store_offline_restore_load",
               "graph_provenance_load", "darwin_post_publish_shape",
               DARWIN_ANCHOR_CALL)),
    RouteRule("darwin_select_replacement",
              ("wyl_fact_root_writer_lease_acquire",
               "wyl_policy_store_bind_fact_root_authorized",
               "commit_snapshot_valid", "check_policy",
               "wyl_fact_root_writer_lease_authorizes_resolver",
               "graph_commit_quiesce", "check_persisted", "check_runtime",
               "graph_provenance_load", "darwin_post_publish_shape",
               DARWIN_ANCHOR_CALL)),
    RouteRule("darwin_finalize_selected",
              ("wyl_fact_root_writer_lease_acquire",
               "wyl_policy_store_bind_fact_root_authorized",
               "wyl_fact_offline_restore_journal_store_load",
               "wyl_policy_store_graph_restore_replacement_load",
               "wyl_fact_root_writer_lease_authorizes_resolver",
               "graph_commit_quiesce", "check_runtime",
               "graph_selected_provenance_load",
               DARWIN_ANCHOR_CALL)),
    RouteRule("darwin_finalize_effect",
              ("wyl_fact_root_writer_lease_authorizes_resolver",
               "check_runtime",
               "wyl_fact_graph_restore_darwin_selected_cleanup_execute")),
    RouteRule("darwin_finalized_prove_terminal",
              ("wyl_fact_root_writer_lease_acquire",
               "wyl_policy_store_bind_fact_root_authorized",
               "wyl_fact_offline_restore_journal_store_load",
               "wyl_policy_store_graph_restore_replacement_load",
               "wyl_fact_root_writer_lease_authorizes_resolver",
               "wyl_fact_graph_runtime_manager_quiesce",
               "wyl_fact_graph_runtime_manager_quiesce_missing_closed",
               "check_finalized_persisted", "check_runtime",
               "graph_selected_provenance_load",
               DARWIN_ANCHOR_CALL)),
    RouteRule("darwin_promote_selected",
              ("wyl_fact_root_writer_lease_acquire",
               "wyl_policy_store_bind_fact_root_authorized",
               "wyl_fact_offline_restore_journal_store_load",
               "wyl_policy_store_graph_restore_replacement_load",
               "wyl_fact_root_writer_lease_authorizes_resolver",
               "graph_commit_quiesce", "check_runtime",
               "graph_selected_provenance_load", "check_finalized_persisted",
               "wyl_policy_store_offline_restore_receipt_lookup",
               "restore_unseal_graph",
               DARWIN_ANCHOR_CALL)),
    RouteRule("darwin_promote_effect",
              ("wyl_fact_root_writer_lease_authorizes_resolver",
               "check_runtime",
               "wyl_fact_graph_restore_darwin_selected_cleanup_shape_open",
               COMPARE_CALL)),
    RouteRule("darwin_published_prove_terminal",
              ("wyl_fact_offline_restore_journal_encode", RECEIPT_CALL,
               "wyl_fact_offline_restore_journal_decode", MARK_PUBLISHED,
               MARK_HANDOFF, AUTHORITY_CALL, "restore_unseal_graph")),
    RouteRule(DARWIN_SELECTED_PROVE,
              ("wyl_fact_root_writer_lease_acquire",
               "wyl_policy_store_bind_fact_root_authorized", JOURNAL_LOAD,
               ROW_LOAD, "wyl_policy_store_offline_restore_load",
               "selected_replacement_snapshot_valid", "row_equal",
               "wyl_fact_root_writer_lease_authorizes_resolver",
               "graph_commit_quiesce", "check_runtime", SELECTED_PROVENANCE,
               PERSISTED_FINALIZED, DARWIN_ANCHOR_CALL)),
)


class ContractError(Exception):
    """A rule of the guard does not hold."""


COMMENT_OR_LITERAL = re.compile(
    r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/|//[^\n]*',
    re.DOTALL)


def strip_comments(source: str) -> str:
    """Blank C comments, keeping newlines so line structure survives.

    One pass, left to right, over string and character literals and both
    comment forms: a ``//`` or ``/*`` inside a literal opens no comment,
    and a ``/*`` inside a ``//`` comment opens none either.  Literals are
    kept as they are; only comments are blanked."""
    return COMMENT_OR_LITERAL.sub(
        lambda m: (re.sub(r"[^\n]", " ", m.group(0))
                   if m.group(0).startswith(("/*", "//")) else m.group(0)),
        source)


@functools.lru_cache(maxsize=1024)
def function_definition(source: str, name: str) -> tuple[int, int]:
    """Where the definition of ``name`` starts, and its opening brace.

    The return type sits on the line before the name, or on the same line
    as it.  A match whose parameter list reaches a ``;`` before the next
    ``{`` is a declaration and is skipped.

    A match starts at the start of the line naming ``name`` or of the line
    before it, so only those starts are tried, in order and never inside
    a match already taken: the matches ``finditer`` would give, without a
    scan of every line.  The rules look the same names up in the same
    source many times over, so the answer is cached as well."""
    pattern = re.compile(
        r"^(?:[A-Za-z_][\w \t*]*\n|[A-Za-z_][\w \t*]*[ \t*])"
        + re.escape(name) + r"\s*\(",
        re.M,
    )
    starts: set[int] = set()
    index = source.find(name)
    while index >= 0:
        line = source.rfind("\n", 0, index) + 1
        starts.add(line)
        if line > 0:
            starts.add(source.rfind("\n", 0, line - 1) + 1)
        index = source.find(name, index + 1)
    taken = 0
    for start in sorted(starts):
        if start < taken:
            continue
        match = pattern.match(source, start)
        if match is None:
            continue
        taken = match.end()
        brace = source.find("{", match.end())
        semicolon = source.find(";", match.end())
        if brace >= 0 and (semicolon < 0 or brace < semicolon):
            return match.start(), brace
    raise ContractError(f"E_NO_FUNCTION: {name} is not defined")


def function_body(source: str, name: str) -> str:
    """The brace-delimited body of the definition of ``name``."""
    _, start = function_definition(source, name)
    depth = 0
    for index in range(start, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    raise ContractError(f"E_NO_FUNCTION: {name} has no closing brace")


def platform_arms(body: str, macro: str) -> list[tuple[str, str]]:
    """Every (if_arm, else_arm) pair of an ``#ifdef <macro>`` block at the
    top level of ``body``; other conditionals are skipped whole."""
    arms: list[tuple[str, str]] = []
    lines = body.splitlines()
    index = 0
    opener = re.compile(r"^\s*#\s*ifdef\s+" + re.escape(macro) + r"\s*$")
    while index < len(lines):
        if opener.match(lines[index]):
            apple: list[str] = []
            other: list[str] = []
            current = apple
            depth = 0
            index += 1
            while index < len(lines):
                line = lines[index]
                if re.match(r"^\s*#\s*if", line):
                    depth += 1
                elif re.match(r"^\s*#\s*endif", line):
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0 and re.match(r"^\s*#\s*else\s*$", line):
                    current = other
                    index += 1
                    continue
                elif depth == 0 and re.match(r"^\s*#\s*elif", line):
                    raise ContractError(
                        "E_APPLE_ELIF: an #elif chain after #ifdef"
                        f" {macro} is not judged"
                    )
                current.append(line)
                index += 1
            else:
                raise ContractError("E_APPLE_UNTERMINATED: missing #endif")
            arms.append(("\n".join(apple), "\n".join(other)))
        elif re.match(r"^\s*#\s*if", lines[index]):
            depth = 0
            index += 1
            while index < len(lines):
                if re.match(r"^\s*#\s*if", lines[index]):
                    depth += 1
                elif re.match(r"^\s*#\s*endif", lines[index]):
                    if depth == 0:
                        break
                    depth -= 1
                index += 1
        index += 1
    return arms


def apple_arms(body: str) -> list[tuple[str, str]]:
    """Every (apple_arm, else_arm) pair of an ``#ifdef __APPLE__`` block."""
    return platform_arms(body, "__APPLE__")


def call_positions(text: str, name: str) -> list[int]:
    """Where calls of exactly ``name`` start, as count_calls finds them."""
    return [match.start() for match in
            re.finditer(r"(?<![\w])" + re.escape(name) + r"\s*\(", text)]


def count_calls(text: str, name: str) -> int:
    """Calls of exactly ``name``, not of a longer identifier."""
    return len(re.findall(r"(?<![\w])" + re.escape(name) + r"\s*\(", text))


def check_arm_rule(source: str, rule: ArmRule) -> None:
    name = rule.function
    body = function_body(source, name)
    arms = apple_arms(body)
    if len(arms) != 1:
        raise ContractError(
            f"E_APPLE_ARMS: {name} has {len(arms)} #ifdef __APPLE__ arms,"
            " expected 1"
        )
    apple, other = arms[0]
    if count_calls(apple, rule.darwin) != 1:
        raise ContractError(
            f"E_NO_DARWIN_CALL: the Darwin arm of {name} must call"
            f" {rule.darwin} exactly once"
        )
    for plain in FORBIDDEN_CALLS:
        if count_calls(apple, plain) != 0:
            raise ContractError(
                f"E_DARWIN_PLAIN_CALL: the Darwin arm of {name} calls {plain},"
                " which does not prove the provisioned main on macOS"
            )
    windows = platform_arms(other, "G_OS_WIN32")
    if len(windows) != 1:
        raise ContractError(
            f"E_WINDOWS_ARMS: the #else arm of {name} has {len(windows)}"
            " nested #ifdef G_OS_WIN32 arms, expected 1"
        )
    windows_arm, linux = windows[0]
    if count_calls(windows_arm, rule.windows) != 1:
        raise ContractError(
            f"E_NO_WINDOWS_CALL: the Windows arm of {name}"
            f" must call {rule.windows} exactly once"
        )
    for plain in FORBIDDEN_CALLS:
        if count_calls(windows_arm, plain) != 0:
            raise ContractError(
                f"E_WINDOWS_PLAIN_CALL: the Windows arm of {name}"
                f" calls {plain}, which does not prove the provisioned main"
            )
    if rule.linux is not None and count_calls(linux, rule.linux) != 1:
        raise ContractError(
            f"E_LINUX_ARM: the innermost #else arm of {name} must"
            f" keep the name-only {rule.linux} call"
        )


def check_route_rule(source: str, rule: RouteRule) -> None:
    name = rule.function
    body = function_body(source, name)
    for direct in ROUTE_FORBIDDEN:
        if count_calls(body, direct) != 0:
            raise ContractError(
                f"E_ROUTE_DIRECT: {name} calls {direct} directly instead of"
                " through its helper"
            )
    for helper in rule.helpers:
        if count_calls(body, helper) == 0:
            raise ContractError(
                f"E_ROUTE_HELPER: {name} does not call {helper}"
            )


def first_call(text: str, name: str) -> int:
    match = re.search(r"(?<![\w])" + re.escape(name) + r"\s*\(", text)
    return -1 if match is None else match.start()


def check_companion_rules(source: str) -> None:
    body = function_body(source, COMPANION_RECOVER)
    arms = apple_arms(body)
    if len(arms) != 1:
        raise ContractError(
            f"E_COMPANION_ARMS: {COMPANION_RECOVER} has {len(arms)}"
            " #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    if count_calls(apple, DARWIN_COMPANION) != 1:
        raise ContractError(
            f"E_COMPANION_ROUTE: the Darwin arm of {COMPANION_RECOVER} must"
            f" call {DARWIN_COMPANION} exactly once"
        )
    for call in COMPANION_CALLS:
        if count_calls(apple, call) != 0:
            raise ContractError(
                f"E_COMPANION_DIRECT: the Darwin arm of {COMPANION_RECOVER}"
                f" calls {call} instead of {DARWIN_COMPANION}"
            )
    for call in (DARWIN_COMPANION, SETTER_CALL, CAPTURE_CALL):
        if count_calls(other, call) != 0:
            raise ContractError(
                f"E_COMPANION_LEAK: the #else arm of {COMPANION_RECOVER}"
                f" calls {call}"
            )
    body = function_body(source, DARWIN_COMPANION)
    for call in (CAPTURE_CALL, SETTER_CALL, COMPARE_CALL, SYNC_CALL):
        if count_calls(body, call) != 1:
            raise ContractError(
                f"E_COMPANION_CALLS: {DARWIN_COMPANION} must call {call}"
                " exactly once"
            )
    if count_calls(body, MARK_CALL) != 0:
        raise ContractError(
            f"E_COMPANION_CALLS: {DARWIN_COMPANION} calls {MARK_CALL}"
        )
    reloads = list(RELOAD_PATTERN.finditer(body))
    if len(reloads) != 1:
        raise ContractError(
            f"E_COMPANION_RELOAD: {DARWIN_COMPANION} must take the setter's"
            " committed row exactly once"
        )
    reload = reloads[0].start()
    capture = first_call(body, CAPTURE_CALL)
    setter = first_call(body, SETTER_CALL)
    compare = first_call(body, COMPARE_CALL)
    sync = first_call(body, SYNC_CALL)
    if not capture < setter < reload < compare < sync:
        raise ContractError(
            f"E_COMPANION_ORDER: {DARWIN_COMPANION} must capture, persist,"
            " reload, compare and sync in that order"
        )
    persisted = [match.start() for match in PERSISTED_PATTERN.finditer(body)]
    if not any(reload < at < compare for at in persisted):
        raise ContractError(
            f"E_COMPANION_REREAD: {DARWIN_COMPANION} must re-read the"
            " persisted row between the reload and the compare"
        )
    if len(persisted) != 2:
        raise ContractError(
            f"E_COMPANION_PERSISTED: {DARWIN_COMPANION} must call"
            f" check_persisted exactly twice, not {len(persisted)} times"
        )
    if (re.search(r"set_darwin_evidence\s*\(\s*policy\s*,\s*row\s*,", body)
            is None
            or re.search(r"sync_with_effect\s*\(\s*policy\s*,\s*row\s*,",
                         body) is None):
        raise ContractError(
            f"E_COMPANION_ROW: {DARWIN_COMPANION} must pass row as the"
            " expected record to the setter and the sync"
        )


def check_select_rules(source: str) -> None:
    body = function_body(source, SELECT_RUN)
    arms = apple_arms(body)
    if len(arms) != 1:
        raise ContractError(
            f"E_SELECT_ARMS: {SELECT_RUN} has {len(arms)}"
            " #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    if count_calls(apple, DARWIN_SELECT) != 1:
        raise ContractError(
            f"E_SELECT_ROUTE: the Darwin arm of {SELECT_RUN} must call"
            f" {DARWIN_SELECT} exactly once"
        )
    for call in (COMPARE_CALL, CAPTURE_CALL, SELECT_CALL, LINUX_SHAPE_CALL):
        if count_calls(apple, call) != 0:
            raise ContractError(
                f"E_SELECT_DIRECT: the Darwin arm of {SELECT_RUN} calls"
                f" {call} instead of {DARWIN_SELECT}"
            )
    for call in (DARWIN_SELECT, COMPARE_CALL, REBIND_CALL):
        if count_calls(other, call) != 0:
            raise ContractError(
                f"E_SELECT_LEAK: the #else arm of {SELECT_RUN} calls {call}"
            )
    body = function_body(source, DARWIN_SELECT)
    for call in (REBIND_CALL, SHAPE_CALL, COMPARE_CALL, SELECT_CALL):
        if count_calls(body, call) != 1:
            raise ContractError(
                f"E_SELECT_CALLS: {DARWIN_SELECT} must call {call}"
                " exactly once"
            )
    for call in (CAPTURE_CALL, SETTER_CALL, SYNC_CALL, MARK_CALL,
                 LINUX_SHAPE_CALL):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_SELECT_CALLS: {DARWIN_SELECT} calls {call}"
            )
    order = [first_call(body, call) for call in (
        "graph_provenance_load", REBIND_CALL, SHAPE_CALL, COMPARE_CALL,
        SELECT_CALL)]
    if not all(at >= 0 for at in order) or order != sorted(order):
        raise ContractError(
            f"E_SELECT_ORDER: {DARWIN_SELECT} must load the provenance,"
            " rebuild the old evidence, prove the shape, compare and select"
            " in that order"
        )
    match = re.search(
        r"select_with_effect\s*\(\s*policy\s*,\s*row\s*,([^;]*);", body
    )
    if match is None or re.search(
            r"(?<![\w])" + SELECT_EFFECT + r"(?![\w])", match.group(1)
    ) is None:
        raise ContractError(
            f"E_SELECT_EFFECT: {DARWIN_SELECT} must pass row as the expected"
            f" record and {SELECT_EFFECT} as the effect to {SELECT_CALL}"
        )


def check_finalize_rules(source: str) -> None:
    body = function_body(source, FINALIZE_RUN)
    arms = apple_arms(body)
    if len(arms) != 1:
        raise ContractError(
            f"E_FINALIZE_ARMS: {FINALIZE_RUN} has {len(arms)}"
            " #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    if count_calls(apple, DARWIN_FINALIZE) != 1:
        raise ContractError(
            f"E_FINALIZE_ROUTE: the Darwin arm of {FINALIZE_RUN} must call"
            f" {DARWIN_FINALIZE} exactly once"
        )
    for call in (CLEANUP_SHAPE_CALL, CLEANUP_EXECUTE_CALL, COMPARE_CALL,
                 BEGIN_CALL, COMPLETE_CALL):
        if count_calls(apple, call) != 0:
            raise ContractError(
                f"E_FINALIZE_DIRECT: the Darwin arm of {FINALIZE_RUN} calls"
                f" {call} instead of {DARWIN_FINALIZE}"
            )
    for call in (DARWIN_FINALIZE, CLEANUP_SHAPE_CALL, CLEANUP_EXECUTE_CALL,
                 COMPARE_CALL, REBIND_CALL):
        if count_calls(other, call) != 0:
            raise ContractError(
                f"E_FINALIZE_LEAK: the #else arm of {FINALIZE_RUN} calls"
                f" {call}"
            )
    body = function_body(source, DARWIN_FINALIZE)
    ordered = (SELECTED_PROVENANCE, CLEANUP_SHAPE_CALL, COMPARE_CALL,
               BEGIN_CALL, COMPLETE_CALL)
    for call in ordered:
        if count_calls(body, call) != 1:
            raise ContractError(
                f"E_FINALIZE_CALLS: {DARWIN_FINALIZE} must call {call}"
                " exactly once"
            )
    for call in ("graph_provenance_load", REBIND_CALL, CLEANUP_EXECUTE_CALL,
                 LINUX_CLEANUP_SHAPE_CALL, LINUX_CLEANUP_EXECUTE_CALL,
                 DUAL_WITNESS_CALL, CAPTURE_CALL, SETTER_CALL, SYNC_CALL,
                 MARK_CALL, SELECT_CALL):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_FINALIZE_CALLS: {DARWIN_FINALIZE} calls {call}"
            )
    order = [first_call(body, call) for call in ordered]
    if order != sorted(order):
        raise ContractError(
            f"E_FINALIZE_ORDER: {DARWIN_FINALIZE} must load the selected"
            " provenance, prove the cleanup shape, compare, begin and"
            " complete in that order"
        )
    evidence = re.search(
        r"\brow->darwin_operation_evidence\s*==\s*NULL", body
    )
    opened = first_call(body, "wyl_fact_graph_resolver_open")
    if evidence is None or opened < 0 or evidence.start() > opened:
        raise ContractError(
            f"E_FINALIZE_EARLY_EVIDENCE: {DARWIN_FINALIZE} must refuse a row"
            " without evidence before its first wyl_fact_graph_resolver_open"
        )
    match = re.search(
        r"finalize_with_effect\s*\(\s*policy\s*,\s*row\s*,([^;]*);", body
    )
    if match is None or re.search(
            r"(?<![\w])" + FINALIZE_EFFECT + r"(?![\w])", match.group(1)
    ) is None:
        raise ContractError(
            f"E_FINALIZE_EFFECT: {DARWIN_FINALIZE} must pass row as the"
            f" expected record and {FINALIZE_EFFECT} as the effect to"
            f" {COMPLETE_CALL}"
        )
    body = function_body(source, FINALIZE_EFFECT)
    if (count_calls(body, CLEANUP_EXECUTE_CALL) != 1
            or count_calls(body, LINUX_CLEANUP_EXECUTE_CALL) != 0):
        raise ContractError(
            f"E_FINALIZE_EFFECT_EXECUTE: {FINALIZE_EFFECT} must call"
            f" {CLEANUP_EXECUTE_CALL} exactly once and"
            f" {LINUX_CLEANUP_EXECUTE_CALL} never"
        )
    if count_calls(body, "evidence_equal") == 0:
        raise ContractError(
            f"E_FINALIZE_EFFECT_EVIDENCE: {FINALIZE_EFFECT} must compare the"
            " row's evidence with the bytes compared before it"
        )
    body = function_body(source, SELECTED_PROVENANCE)
    if (count_calls(body, REBIND_CALL) != 1
            or count_calls(body, "evidence_equal") == 0
            or re.search(r"\bWYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED\b",
                         body) is None
            or re.search(r"\bWYL_POLICY_GRAPH_PROVISIONING_ACTIVE\b",
                         body) is not None):
        raise ContractError(
            f"E_FINALIZE_PROVENANCE: {SELECTED_PROVENANCE} must rebuild the"
            f" old evidence once with {REBIND_CALL} from the restore_selected"
            " record, whose evidence must equal the row's, and never read"
            " an ACTIVE record"
        )


def check_terminal_rules(source: str) -> None:
    body = function_body(source, TERMINAL_RUN)
    arms = apple_arms(body)
    if len(arms) != 1:
        raise ContractError(
            f"E_TERMINAL_ARMS: {TERMINAL_RUN} has {len(arms)}"
            " #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    if count_calls(apple, DARWIN_TERMINAL) != 1:
        raise ContractError(
            f"E_TERMINAL_ROUTE: the Darwin arm of {TERMINAL_RUN} must call"
            f" {DARWIN_TERMINAL} exactly once"
        )
    for call in (CLEANUP_SHAPE_CALL, COMPARE_CALL, SELECTED_PROVENANCE):
        if count_calls(apple, call) != 0:
            raise ContractError(
                f"E_TERMINAL_DIRECT: the Darwin arm of {TERMINAL_RUN} calls"
                f" {call} instead of {DARWIN_TERMINAL}"
            )
    for call in (DARWIN_TERMINAL, CLEANUP_SHAPE_CALL, COMPARE_CALL,
                 REBIND_CALL, SELECTED_PROVENANCE):
        if count_calls(other, call) != 0:
            raise ContractError(
                f"E_TERMINAL_LEAK: the #else arm of {TERMINAL_RUN} calls"
                f" {call}"
            )
    body = function_body(source, DARWIN_TERMINAL)
    ordered = (SELECTED_PROVENANCE, CLEANUP_SHAPE_CALL, COMPARE_CALL)
    for call in ordered:
        if count_calls(body, call) != 1:
            raise ContractError(
                f"E_TERMINAL_CALLS: {DARWIN_TERMINAL} must call {call}"
                " exactly once"
            )
    for call in ("graph_provenance_load", REBIND_CALL):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_TERMINAL_CALLS: {DARWIN_TERMINAL} calls {call}"
            )
    order = [first_call(body, call) for call in ordered]
    if order != sorted(order):
        raise ContractError(
            f"E_TERMINAL_ORDER: {DARWIN_TERMINAL} must load the selected"
            " provenance, prove the cleanup shape and compare in that order"
        )
    for call in (CLEANUP_EXECUTE_CALL, LINUX_CLEANUP_SHAPE_CALL,
                 LINUX_CLEANUP_EXECUTE_CALL, DUAL_WITNESS_CALL, CAPTURE_CALL,
                 SETTER_CALL, SYNC_CALL, MARK_CALL, SELECT_CALL, BEGIN_CALL,
                 COMPLETE_CALL, JOURNAL_BEGIN_CALL, JOURNAL_COMPLETE_CALL):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_TERMINAL_MUTATES: {DARWIN_TERMINAL} calls {call}, but"
                " the terminal proof is read-only"
            )
    if (re.search(r"\bshape\s*!=\s*"
                  r"WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL\b",
                  body) is None
            or re.search(r"\bWYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL\b",
                         body) is not None):
        raise ContractError(
            f"E_TERMINAL_SHAPE: {DARWIN_TERMINAL} must refuse every shape"
            " but TERMINAL and never accept DUAL"
        )
    persisted = [match.start() for match in re.finditer(
        r"(?<![\w])" + PERSISTED_FINALIZED + r"\s*\(", body)]
    compared = first_call(body, COMPARE_CALL)
    if not persisted or persisted[-1] < compared:
        raise ContractError(
            f"E_TERMINAL_PERSISTED: {DARWIN_TERMINAL} must re-prove the"
            f" persisted state with {PERSISTED_FINALIZED} after the compare"
        )
    evidence = re.search(
        r"\brow->darwin_operation_evidence\s*==\s*NULL", body
    )
    opened = first_call(body, "wyl_fact_graph_resolver_open")
    if evidence is None or opened < 0 or evidence.start() > opened:
        raise ContractError(
            f"E_TERMINAL_EARLY_EVIDENCE: {DARWIN_TERMINAL} must refuse a row"
            " without evidence before its first wyl_fact_graph_resolver_open"
        )


def names(text: str, name: str) -> bool:
    """Whether ``name`` appears as a whole identifier, called or not."""
    return re.search(r"(?<![\w])" + re.escape(name) + r"(?![\w])",
                     text) is not None


C_KEYWORDS = frozenset(("if", "for", "while", "switch", "return", "sizeof",
                        "defined"))


def store_reaching_helper(source: str, body: str,
                          chain: tuple[str, ...],
                          visited: set[str] | None = None,
                          ) -> tuple[str, ...] | None:
    """The call chain from ``chain[-1]`` to the first local helper whose
    body calls the store, or None.  Identifiers not defined in ``source``
    are skipped."""
    visited = set(chain) if visited is None else visited
    for name in re.findall(r"(?<![\w])([A-Za-z_]\w*)\s*\(", body):
        if name in C_KEYWORDS or name in visited:
            continue
        visited.add(name)
        try:
            helper = function_body(source, name)
        except ContractError:
            continue
        if STORE_ENTRY.search(helper) is not None:
            return chain + (name,)
        found = store_reaching_helper(source, helper, chain + (name,),
                                      visited)
        if found is not None:
            return found
    return None


def check_promote_rules(source: str) -> None:
    body = function_body(source, PROMOTE_RUN)
    arms = apple_arms(body)
    if len(arms) != 1:
        raise ContractError(
            f"E_PROMOTE_ARMS: {PROMOTE_RUN} has {len(arms)}"
            " #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    if count_calls(apple, DARWIN_PROMOTE) != 1:
        raise ContractError(
            f"E_PROMOTE_ROUTE: the Darwin arm of {PROMOTE_RUN} must call"
            f" {DARWIN_PROMOTE} exactly once"
        )
    for call in (CLEANUP_SHAPE_CALL, COMPARE_CALL, SELECTED_PROVENANCE,
                 PROMOTE_CALL, UNSEAL_CALL):
        if count_calls(apple, call) != 0:
            raise ContractError(
                f"E_PROMOTE_DIRECT: the Darwin arm of {PROMOTE_RUN} calls"
                f" {call} instead of {DARWIN_PROMOTE}"
            )
    for call in (DARWIN_PROMOTE, CLEANUP_SHAPE_CALL, COMPARE_CALL,
                 REBIND_CALL, SELECTED_PROVENANCE):
        if count_calls(other, call) != 0:
            raise ContractError(
                f"E_PROMOTE_LEAK: the #else arm of {PROMOTE_RUN} calls"
                f" {call}"
            )
    if names(other, PROMOTE_EFFECT):
        raise ContractError(
            f"E_PROMOTE_LEAK: the #else arm of {PROMOTE_RUN} names"
            f" {PROMOTE_EFFECT}"
        )
    body = function_body(source, DARWIN_PROMOTE)
    ordered = (SELECTED_PROVENANCE, CLEANUP_SHAPE_CALL, PROMOTE_CALL)
    for call in ordered:
        if count_calls(body, call) != 1:
            raise ContractError(
                f"E_PROMOTE_CALLS: {DARWIN_PROMOTE} must call {call}"
                " exactly once"
            )
    for call in (COMPARE_CALL, "graph_provenance_load", REBIND_CALL,
                 CLEANUP_EXECUTE_CALL, LINUX_CLEANUP_EXECUTE_CALL,
                 LINUX_CLEANUP_SHAPE_CALL, DUAL_WITNESS_CALL, CAPTURE_CALL,
                 SETTER_CALL, SYNC_CALL, MARK_CALL, SELECT_CALL, BEGIN_CALL,
                 COMPLETE_CALL, JOURNAL_BEGIN_CALL, JOURNAL_COMPLETE_CALL,
                 LINUX_PROMOTE_EFFECT):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_PROMOTE_CALLS: {DARWIN_PROMOTE} calls {call}"
            )
    order = [first_call(body, call) for call in ordered + (UNSEAL_CALL,)]
    if order != sorted(order):
        raise ContractError(
            f"E_PROMOTE_ORDER: {DARWIN_PROMOTE} must load the selected"
            " provenance, prove the cleanup shape, promote and unseal in that"
            " order"
        )
    persisted = [match.start() for match in re.finditer(
        r"(?<![\w])" + PERSISTED_FINALIZED + r"\s*\(", body)]
    shaped = first_call(body, CLEANUP_SHAPE_CALL)
    promoted = first_call(body, PROMOTE_CALL)
    if not persisted or not shaped < persisted[-1] < promoted:
        raise ContractError(
            f"E_PROMOTE_PERSISTED: {DARWIN_PROMOTE} must re-prove the"
            f" persisted state with {PERSISTED_FINALIZED} after the shape and"
            " before the store promotion"
        )
    call = re.search(r"(?<![\w])" + PROMOTE_CALL + r"\s*\([^;]*;", body)
    if (re.search(r"promote_with_effect\s*\(\s*policy\s*,\s*row\s*,",
                  body) is None
            or call is None or not names(call.group(0), PROMOTE_EFFECT)):
        raise ContractError(
            f"E_PROMOTE_EFFECT: {DARWIN_PROMOTE} must promote the loaded row"
            f" with {PROMOTE_EFFECT}"
        )
    effect = function_body(source, PROMOTE_EFFECT)
    for text, name in ((body, DARWIN_PROMOTE), (effect, PROMOTE_EFFECT)):
        if (re.search(r"\bshape\s*!=\s*"
                      r"WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL\b",
                      text) is None
                or re.search(
                    r"\bWYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL\b",
                    text) is not None):
            raise ContractError(
                f"E_PROMOTE_SHAPE: {name} must refuse every shape but"
                " TERMINAL and never accept DUAL"
            )
    evidence = re.search(
        r"\brow->darwin_operation_evidence\s*==\s*NULL", body
    )
    opened = first_call(body, "wyl_fact_graph_resolver_open")
    if evidence is None or opened < 0 or evidence.start() > opened:
        raise ContractError(
            f"E_PROMOTE_EARLY_EVIDENCE: {DARWIN_PROMOTE} must refuse a row"
            " without evidence before its first wyl_fact_graph_resolver_open"
        )
    equal = first_call(effect, "evidence_equal")
    shaped = first_call(effect, CLEANUP_SHAPE_CALL)
    if equal < 0 or equal > shaped:
        raise ContractError(
            f"E_PROMOTE_EFFECT_EVIDENCE: {PROMOTE_EFFECT} must require the"
            " loaded row's evidence with evidence_equal before its shape"
        )
    if shaped > first_call(effect, COMPARE_CALL):
        raise ContractError(
            f"E_PROMOTE_EFFECT_ORDER: {PROMOTE_EFFECT} must prove the shape"
            " before the compare"
        )
    reentry = re.search(r"(?<![\w])wyl_policy_store_\w+\s*\(", effect)
    if reentry is not None or count_calls(effect, SELECTED_PROVENANCE) != 0:
        raise ContractError(
            f"E_PROMOTE_EFFECT_REENTERS: {PROMOTE_EFFECT} runs inside the"
            " store transaction and must not reenter the store"
        )
    for helper in REENTRANT_HELPERS:
        if count_calls(effect, helper) != 0:
            raise ContractError(
                f"E_PROMOTE_EFFECT_REENTERS: {PROMOTE_EFFECT} calls {helper},"
                " which reenters the store"
            )
    chain = store_reaching_helper(source, effect, (PROMOTE_EFFECT,))
    if chain is not None:
        raise ContractError(
            f"E_PROMOTE_EFFECT_REENTERS: {PROMOTE_EFFECT} reaches the store"
            f" through {' -> '.join(chain)}"
        )
    for call in (CLEANUP_EXECUTE_CALL, LINUX_CLEANUP_EXECUTE_CALL,
                 CAPTURE_CALL, SETTER_CALL, SYNC_CALL, MARK_CALL,
                 JOURNAL_BEGIN_CALL, JOURNAL_COMPLETE_CALL):
        if count_calls(effect, call) != 0:
            raise ContractError(
                f"E_PROMOTE_EFFECT_MUTATES: {PROMOTE_EFFECT} calls {call}, but"
                " promotion changes no file"
            )


def check_published_rules(source: str) -> None:
    body = function_body(source, PUBLISHED_RUN)
    arms = apple_arms(body)
    if len(arms) != 1:
        raise ContractError(
            f"E_PUBLISHED_ARMS: {PUBLISHED_RUN} has {len(arms)}"
            " #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    if count_calls(apple, DARWIN_PUBLISHED) != 1:
        raise ContractError(
            f"E_PUBLISHED_ROUTE: the Darwin arm of {PUBLISHED_RUN} must call"
            f" {DARWIN_PUBLISHED} exactly once"
        )
    for call in (RECEIPT_CALL, AUTHORITY_CALL, UNSEAL_CALL,
                 STORE_PUBLISHED_CALL, CLEANUP_SHAPE_CALL, COMPARE_CALL):
        if count_calls(apple, call) != 0:
            raise ContractError(
                f"E_PUBLISHED_DIRECT: the Darwin arm of {PUBLISHED_RUN} calls"
                f" {call} instead of {DARWIN_PUBLISHED}"
            )
    for call in (DARWIN_PUBLISHED, CLEANUP_SHAPE_CALL, COMPARE_CALL,
                 REBIND_CALL, SELECTED_PROVENANCE):
        if names(other, call):
            raise ContractError(
                f"E_PUBLISHED_LEAK: the #else arm of {PUBLISHED_RUN} names"
                f" {call}"
            )
    body = function_body(source, DARWIN_PUBLISHED)
    for call in (RECEIPT_CALL, AUTHORITY_CALL, UNSEAL_CALL):
        if count_calls(body, call) != 1:
            raise ContractError(
                f"E_PUBLISHED_CALLS: {DARWIN_PUBLISHED} must call {call}"
                " exactly once"
            )
    for call in (STORE_PUBLISHED_CALL, ROW_LOAD, JOURNAL_LOAD,
                 SELECTED_PROVENANCE, "graph_provenance_load",
                 CLEANUP_SHAPE_CALL, LINUX_CLEANUP_SHAPE_CALL, COMPARE_CALL,
                 REBIND_CALL, DUAL_WITNESS_CALL):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_PUBLISHED_CALLS: {DARWIN_PUBLISHED} calls {call}, which"
                " reads a state promotion deleted or re-proves a live"
                " namespace"
            )
    for call in (PROMOTE_CALL, SELECT_CALL, BEGIN_CALL, COMPLETE_CALL,
                 SETTER_CALL, SYNC_CALL, MARK_CALL, CAPTURE_CALL,
                 CLEANUP_EXECUTE_CALL, LINUX_CLEANUP_EXECUTE_CALL,
                 JOURNAL_BEGIN_CALL, JOURNAL_COMPLETE_CALL,
                 "wyl_fact_offline_restore_journal_store_cas"):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_PUBLISHED_MUTATES: {DARWIN_PUBLISHED} calls {call}, but"
                " the proof changes nothing before the unseal"
            )
    looked_up = first_call(body, RECEIPT_CALL)
    for name in ("replacement_selected_pending_cleanup",
                 "WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION"):
        named = re.search(r"(?<![\w])" + name + r"(?![\w])", body)
        if named is None or named.start() > looked_up:
            raise ContractError(
                f"E_PUBLISHED_FINALIZED: {DARWIN_PUBLISHED} must require the"
                f" FINALIZED journal ({name}) before its receipt lookup"
            )
    marked = first_call(body, MARK_PUBLISHED)
    missing = re.search(r"\breceipt\s*==\s*NULL", body[looked_up:])
    if (missing is None or marked < 0
            or looked_up + missing.start() > marked):
        raise ContractError(
            f"E_PUBLISHED_NO_RECEIPT: {DARWIN_PUBLISHED} must refuse a"
            " missing receipt after its lookup and before marking the"
            " journal published"
        )
    order = [first_call(body, call) for call in
             (RECEIPT_CALL, MARK_PUBLISHED, MARK_HANDOFF, AUTHORITY_CALL,
              UNSEAL_CALL)]
    if order != sorted(order):
        raise ContractError(
            f"E_PUBLISHED_ORDER: {DARWIN_PUBLISHED} must look up the"
            " receipt, mark the journal published and handed off, read the"
            " graph authority and unseal in that order"
        )


def flatten_c(text: str) -> str:
    return re.sub(r"\(\s+", "(", re.sub(r"\s+", " ", text))


def check_restore_unseal_early_accept(source: str, body: str) -> None:
    calls = count_calls(body, RESTORE_UNSEAL_POLICY)
    accept = body.find("goto done;")
    call = re.search(r"\b" + RESTORE_UNSEAL_POLICY + r"\s*\(", body)
    if calls != 1 or call is None or accept < 0 or call.start() > accept:
        raise ContractError(
            f"E_RESTORE_UNSEAL_EARLY_ACCEPT: {RESTORE_UNSEAL} must call"
            f" {RESTORE_UNSEAL_POLICY} exactly once, before its early"
            " accept, so a ready runtime is accepted only on a graph policy"
            " holds ACTIVE and unsealed"
        )
    if RESTORE_UNSEAL_ACCEPT not in flatten_c(body):
        raise ContractError(
            f"E_RESTORE_UNSEAL_EARLY_ACCEPT: {RESTORE_UNSEAL} must accept"
            " early only on an OK read that answered active, and return a"
            " read error"
        )
    helper = function_body(source, RESTORE_UNSEAL_POLICY)
    flat = flatten_c(helper)
    if (count_calls(helper, AUTHORITY_CALL) != 1
            or flat.count("*out_active = ") != 2
            or "*out_active = FALSE;" not in flat
            or RESTORE_UNSEAL_NOT_FOUND not in flat
            or RESTORE_UNSEAL_PREDICATE not in flat):
        raise ContractError(
            f"E_RESTORE_UNSEAL_EARLY_ACCEPT: {RESTORE_UNSEAL_POLICY} must"
            f" read {AUTHORITY_CALL} once, answer NOT_FOUND as not active,"
            " and require ACTIVE and !sealed_compatibility"
        )


def check_tenant_v8_operator_state(source: str) -> None:
    body = function_body(source, TENANT_V8_TAIL)
    if (count_calls(body, TENANT_V8_OPERATOR) != 1
            or TENANT_V8_SKIP.search(body) is None):
        raise ContractError(
            f"E_TENANT_V8_OPERATOR_STATE: {TENANT_V8_TAIL} must call"
            f" {TENANT_V8_OPERATOR} exactly once, only when"
            f" {RESTORE_UNSEAL} answered POLICY"
        )
    helper = function_body(source, TENANT_V8_OPERATOR)
    flat = re.sub(r"\s+", " ", helper)
    flat = re.sub(r"\(\s+", "(", flat)
    returns = re.findall(r"return [^;]*;", flat)
    if (count_calls(helper, AUTHORITY_CALL) != 1
            or "WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE" in helper
            or TENANT_V8_DECISION not in flat
            or TENANT_V8_READ_ERRORS not in flat
            or returns != TENANT_V8_RETURNS):
        raise ContractError(
            f"E_TENANT_V8_OPERATOR_STATE: {TENANT_V8_OPERATOR} must read"
            f" {AUTHORITY_CALL} once, return a failed read as itself"
            " (NOT_FOUND as POLICY), and answer OK only for SEALED or"
            " DEGRADED"
        )
    for name, text in ((TENANT_V8_TAIL, body), (TENANT_V8_OPERATOR, helper)):
        banned = RESTORE_UNSEAL_BANNED.search(text)
        if banned is not None:
            raise ContractError(
                f"E_TENANT_V8_OPERATOR_STATE: {name} calls"
                f" {banned.group(0).rstrip('( ')}, but the operator's"
                " state must stand"
            )


def check_tenant_v8_absorb_close(source: str) -> None:
    body = function_body(source, TENANT_V8_ABSORB)
    if (count_calls(body, "wyl_fact_store_close_final") != 1
            or count_calls(body, "wyl_fact_store_close_checked") != 0
            or count_calls(body, "wyl_fact_store_close") != 0):
        raise ContractError(
            f"E_TENANT_V8_ABSORB_CLOSE: {TENANT_V8_ABSORB} must close its"
            " store with wyl_fact_store_close_final exactly once, which"
            " consumes it even when the open reservation does not settle"
        )


def check_restore_unseal_rules(source: str) -> None:
    body = function_body(source, RESTORE_UNSEAL)
    check_restore_unseal_early_accept(source, body)
    if count_calls(body, RECOVERY_UNSEAL_CALL) != 1:
        raise ContractError(
            f"E_RESTORE_UNSEAL_RECOVERY: {RESTORE_UNSEAL} must call"
            f" {RECOVERY_UNSEAL_CALL} exactly once"
        )
    banned = RESTORE_UNSEAL_BANNED.search(body)
    if banned is not None:
        raise ContractError(
            f"E_RESTORE_UNSEAL_RECOVERY: {RESTORE_UNSEAL} calls"
            f" {banned.group(0).rstrip('( ')}, but a restore tail never"
            " writes graph authority"
        )


def gate_arms(body: str, name: str,
              code: str) -> tuple[str, str, str | None] | None:
    """The first ``#if``-family line of ``body``, its true arm and its
    ``#else`` arm (None without one), up to the matching ``#endif``.  An
    ``#elif`` chain or a missing ``#endif`` is reported under ``code`` for
    the function ``name``."""
    lines = body.splitlines()
    for index, line in enumerate(lines):
        if re.match(r"^\s*#\s*if", line):
            break
    else:
        return None
    true_arm: list[str] = []
    else_arm: list[str] | None = None
    current = true_arm
    depth = 0
    for line in lines[index + 1:]:
        if re.match(r"^\s*#\s*if", line):
            depth += 1
        elif re.match(r"^\s*#\s*endif", line):
            if depth == 0:
                return (lines[index].strip(), "\n".join(true_arm),
                        None if else_arm is None else "\n".join(else_arm))
            depth -= 1
        elif depth == 0 and re.match(r"^\s*#\s*elif", line):
            raise ContractError(
                f"{code}: an #elif chain in {name} is not judged"
            )
        elif depth == 0 and re.match(r"^\s*#\s*else\s*$", line):
            else_arm = []
            current = else_arm
            continue
        current.append(line)
    raise ContractError(f"{code}: the gate of {name} has no #endif")


def refuses(arm: str) -> bool:
    """Whether a gate arm is exactly the refusal, whitespace aside."""
    return re.sub(r"\s+", "", arm) == REFUSING_ARM


def check_refusing_gate(body: str, name: str, code: str) -> str:
    """The shared ``#else`` arm of a dispatcher opened to macOS in place.

    The first conditional of ``body`` is exactly REPLAY_GATE with an
    ``#else``, no ``#ifndef __linux__`` remains anywhere in it, and the
    gate's true arm is exactly ``(void) drain_timeout_us; return
    WYRELOG_E_POLICY;`` with whitespace removed, so both spellings of the
    cast pass and nothing else does."""
    split = gate_arms(body, name, code)
    if (split is None or split[0] != REPLAY_GATE or split[2] is None
            or re.search(r"^\s*#\s*ifndef\s+__linux__\b", body, re.M)):
        raise ContractError(
            f"{code}: the first conditional of {name} must be"
            f" {REPLAY_GATE!r} with an #else, and no #ifndef __linux__ may"
            " remain"
        )
    _, refused, shared = split
    if not refuses(refused):
        raise ContractError(
            f"{code}: the true arm of the gate of {name} must be exactly"
            " (void) drain_timeout_us; return WYRELOG_E_POLICY;"
        )
    return shared


def check_select_resume_rules(source: str) -> None:
    body = function_body(source, SELECT_RESUME_RUN)
    shared = check_refusing_gate(body, SELECT_RESUME_RUN,
                                 "E_SELECT_RESUME_GATE")
    conditionals = [line.strip() for line in shared.splitlines()
                    if re.match(r"^\s*#\s*if", line)]
    arms = apple_arms(shared)
    if len(arms) != 1 or conditionals != ["#ifdef __APPLE__"]:
        raise ContractError(
            f"E_SELECT_RESUME_ARMS: the #else of the gate of"
            f" {SELECT_RESUME_RUN} must hold one #ifdef __APPLE__ arm and no"
            " other conditional"
        )
    apple, other = arms[0]
    if (count_calls(apple, DARWIN_SELECTED_PROVE) != 1
            or count_calls(apple, LINUX_SELECTED_PROVE) != 0):
        raise ContractError(
            f"E_SELECT_RESUME_ROUTE: the Darwin arm of {SELECT_RESUME_RUN}"
            f" must call {DARWIN_SELECTED_PROVE} exactly once and"
            f" {LINUX_SELECTED_PROVE} never"
        )
    if (count_calls(other, LINUX_SELECTED_PROVE) != 1
            or names(other, DARWIN_SELECTED_PROVE)
            or count_calls(body, DARWIN_SELECTED_PROVE) != 1):
        raise ContractError(
            f"E_SELECT_RESUME_LEAK: the #else arm of the Darwin arm of"
            f" {SELECT_RESUME_RUN} must call {LINUX_SELECTED_PROVE} exactly"
            f" once and never name {DARWIN_SELECTED_PROVE}, which the body"
            " calls exactly once"
        )
    for call in (COMPANION_RECOVER, SELECT_RUN):
        if count_calls(body, call) != 1:
            raise ContractError(
                f"E_SELECT_RESUME_STEPS: {SELECT_RESUME_RUN} must call {call}"
                " exactly once"
            )
    for call in (DARWIN_COMPANION, DARWIN_SELECT, SELECTED_PROVENANCE,
                 CLEANUP_SHAPE_CALL, COMPARE_CALL, SELECT_CALL, SYNC_CALL,
                 SETTER_CALL, CAPTURE_CALL, LINUX_CLEANUP_SHAPE_CALL):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_SELECT_RESUME_DIRECT: {SELECT_RESUME_RUN} calls {call}"
                " instead of a step or a prove"
            )
    body = function_body(source, DARWIN_SELECTED_PROVE)
    ordered = (SELECTED_PROVENANCE, CLEANUP_SHAPE_CALL, COMPARE_CALL)
    for call in ordered:
        if count_calls(body, call) != 1:
            raise ContractError(
                f"E_SELECTED_PROVE_CALLS: {DARWIN_SELECTED_PROVE} must call"
                f" {call} exactly once"
            )
    for call in ("graph_provenance_load", REBIND_CALL,
                 LINUX_CLEANUP_SHAPE_CALL, DUAL_WITNESS_CALL, "check_policy",
                 "check_persisted"):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_SELECTED_PROVE_CALLS: {DARWIN_SELECTED_PROVE} calls {call}"
            )
    order = [first_call(body, call) for call in ordered]
    if order != sorted(order):
        raise ContractError(
            f"E_SELECTED_PROVE_ORDER: {DARWIN_SELECTED_PROVE} must load the"
            " selected provenance, prove the cleanup shape and compare in"
            " that order"
        )
    for call in (CLEANUP_EXECUTE_CALL, LINUX_CLEANUP_EXECUTE_CALL,
                 CAPTURE_CALL, SETTER_CALL, SYNC_CALL, MARK_CALL, SELECT_CALL,
                 BEGIN_CALL, COMPLETE_CALL, PROMOTE_CALL, JOURNAL_BEGIN_CALL,
                 JOURNAL_COMPLETE_CALL,
                 "wyl_fact_offline_restore_journal_mark_replacement_selected",
                 "wyl_fact_offline_restore_journal_store_cas", UNSEAL_CALL):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_SELECTED_PROVE_MUTATES: {DARWIN_SELECTED_PROVE} calls"
                f" {call}, but the replay is read-only"
            )
    if (re.search(r"\bshape\s*!=\s*"
                  r"WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL\b",
                  body) is None
            or re.search(r"\bWYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL"
                         r"\b", body) is not None):
        raise ContractError(
            f"E_SELECTED_PROVE_SHAPE: {DARWIN_SELECTED_PROVE} must refuse"
            " every shape but DUAL and never accept TERMINAL"
        )
    for call in (OPEN_DIRECTORY_CALL, DARWIN_ANCHOR_CALL, CLEANUP_SHAPE_CALL,
                 COMPARE_CALL):
        mapped = re.findall(r"(?<![\w])darwin_post_publish_refusal\s*\(\s*"
                            r"\(?\s*" + re.escape(call) + r"\s*\(", body)
        calls = count_calls(body, call)
        if calls == 0 or len(mapped) != calls:
            raise ContractError(
                f"E_SELECTED_PROVE_REFUSAL: each {call} call in"
                f" {DARWIN_SELECTED_PROVE} must be the immediate argument of"
                " darwin_post_publish_refusal"
            )
    quiesced = [body[match.end():body.find(";", match.end())] for match in
                re.finditer(r"(?<![\w])graph_commit_quiesce\s*\(", body)]
    if not quiesced or any(
            re.search(r"(?<![\w])row\s*,\s*TRUE\s*,", args) is None
            for args in quiesced):
        raise ContractError(
            f"E_SELECTED_PROVE_QUIESCE: {DARWIN_SELECTED_PROVE} must quiesce"
            " with row, TRUE (the v3 reacquire proof)"
        )
    evidence = re.search(
        r"\brow->darwin_operation_evidence\s*==\s*NULL", body
    )
    opened = first_call(body, "wyl_fact_graph_resolver_open")
    if evidence is None or opened < 0 or evidence.start() > opened:
        raise ContractError(
            f"E_SELECTED_PROVE_EARLY_EVIDENCE: {DARWIN_SELECTED_PROVE} must"
            " refuse a row without evidence before its first"
            " wyl_fact_graph_resolver_open"
        )
    persisted = [match.start() for match in re.finditer(
        r"(?<![\w])" + PERSISTED_FINALIZED + r"\s*\(", body)]
    if not persisted or persisted[-1] < first_call(body, COMPARE_CALL):
        raise ContractError(
            f"E_SELECTED_PROVE_PERSISTED: {DARWIN_SELECTED_PROVE} must"
            f" re-prove the persisted state with {PERSISTED_FINALIZED} after"
            " the compare"
        )


def check_source(source: str) -> None:
    source = strip_comments(source)
    for rule in ARM_RULES:
        check_arm_rule(source, rule)
    for route in ROUTE_RULES:
        check_route_rule(source, route)
    check_companion_rules(source)
    check_select_rules(source)
    check_finalize_rules(source)
    check_terminal_rules(source)
    check_promote_rules(source)
    check_published_rules(source)
    check_select_resume_rules(source)
    check_restore_unseal_rules(source)
    check_tenant_v8_operator_state(source)
    check_tenant_v8_absorb_close(source)
    check_tenant_bind_all_rules(source)
    check_tenant_bind_rules(source)
    check_tenant_step_rules(source)
    check_tenant_v5_prove_rules(source)
    check_tenant_reserve_rules(source)
    check_tenant_companion_rules(source)
    check_tenant_select_rules(source)
    check_tenant_v7_rules(source)
    check_tenant_finalize_rules(source)
    check_tenant_promote_rules(source)
    check_tenant_v8_rules(source)
    check_tenant_held_alloc(source)


def check_finalize_resume_rules(source: str) -> None:
    body = function_body(source, FINALIZE_RESUME_RUN)
    shared = check_refusing_gate(body, FINALIZE_RESUME_RUN,
                                 "E_FINALIZE_RESUME_GATE")
    if re.search(r"^\s*#\s*(?:if|elif|else|endif)", shared, re.M):
        raise ContractError(
            f"E_FINALIZE_RESUME_ARMS: the #else of the gate of"
            f" {FINALIZE_RESUME_RUN} must hold no conditional: every platform"
            " difference lives behind the public steps"
        )
    terminal = [match.start() for match in re.finditer(
        r"(?<![\w])" + re.escape(TERMINAL_RUN) + r"\s*\(", shared)]
    if (count_calls(shared, LOAD_DURABLE) != 1
            or count_calls(shared, FINALIZE_RUN) != 1 or len(terminal) != 2
            or not first_call(shared, LOAD_DURABLE)
            < first_call(shared, FINALIZE_RUN) < terminal[-1]):
        raise ContractError(
            f"E_FINALIZE_RESUME_STEPS: {FINALIZE_RESUME_RUN} must call"
            f" {LOAD_DURABLE} and {FINALIZE_RUN} exactly once and"
            f" {TERMINAL_RUN} exactly twice, loading before finalizing and"
            " finalizing before the last proof"
        )
    for call in (BEGIN_CALL, COMPLETE_CALL, JOURNAL_CAS_CALL, PROMOTE_CALL,
                 UNSEAL_CALL, PROMOTE_RUN, PUBLISHED_RUN, CLEANUP_SHAPE_CALL,
                 CLEANUP_EXECUTE_CALL, COMPARE_CALL,
                 "wyl_fact_graph_resolver_open"):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_FINALIZE_RESUME_DIRECT: {FINALIZE_RESUME_RUN} calls"
                f" {call}, but only its steps may read the graph or mutate"
            )
    store = STORE_CALL.search(body)
    if store is not None:
        raise ContractError(
            f"E_FINALIZE_RESUME_DIRECT: {FINALIZE_RESUME_RUN} calls"
            f" {store.group(0).rstrip('( ')}, but only its steps and"
            f" {LOAD_DURABLE} may reach the store"
        )


# The only store entry the promote resume dispatcher calls itself: the
# journal load after the published proof's POLICY.
PROMOTE_RESUME_STORE_CALLS = ["wyl_policy_store_offline_restore_load"]
PROMOTE_RESUME_PASS_THROUGH = (
    "if(terminal_rc!=WYRELOG_E_POLICY)returnterminal_rc;"
)
PROMOTE_RESUME_PROVED = "if(terminal_rc==WYRELOG_E_OK)returnWYRELOG_E_OK;"


def check_promote_resume_rules(source: str) -> None:
    body = function_body(source, PROMOTE_RESUME_RUN)
    shared = check_refusing_gate(body, PROMOTE_RESUME_RUN,
                                 "E_PROMOTE_RESUME_GATE")
    if re.search(r"^\s*#\s*(?:if|elif|else|endif)", shared, re.M):
        raise ContractError(
            f"E_PROMOTE_RESUME_ARMS: the #else of the gate of"
            f" {PROMOTE_RESUME_RUN} must hold no conditional: every platform"
            " difference lives behind the public steps"
        )
    published = [match.start() for match in re.finditer(
        r"(?<![\w])" + re.escape(PUBLISHED_RUN) + r"\s*\(", shared)]
    if (len(published) != 2 or count_calls(shared, LOAD_DURABLE) != 1
            or count_calls(shared, PROMOTE_RUN) != 1
            or not published[0] < first_call(shared, LOAD_DURABLE)
            < first_call(shared, PROMOTE_RUN)):
        raise ContractError(
            f"E_PROMOTE_RESUME_STEPS: {PROMOTE_RESUME_RUN} must call"
            f" {PUBLISHED_RUN} exactly twice and {LOAD_DURABLE} and"
            f" {PROMOTE_RUN} exactly once, proving before loading and"
            " loading before promoting"
        )
    flat = re.sub(r"\s+", "", shared)
    load = flat.find(PROMOTE_RESUME_STORE_CALLS[0] + "(")
    if (flat.count(PROMOTE_RESUME_PASS_THROUGH) != 1
            or flat.count(PROMOTE_RESUME_PROVED) != 1 or load < 0
            or flat.find(PROMOTE_RESUME_PASS_THROUGH) > load
            or flat.find(PROMOTE_RESUME_PROVED) > load):
        raise ContractError(
            f"E_PROMOTE_RESUME_FALLTHROUGH: {PROMOTE_RESUME_RUN} must return"
            " the published proof's OK and every refusal but POLICY before"
            f" {PROMOTE_RESUME_STORE_CALLS[0]}, exactly once each: only the"
            " proof's POLICY may fall through to the journal load"
        )
    for call in (UNSEAL_CALL, PROMOTE_CALL, JOURNAL_CAS_CALL,
                 CLEANUP_SHAPE_CALL, CLEANUP_EXECUTE_CALL, COMPARE_CALL,
                 "wyl_fact_graph_resolver_open", FINALIZE_RUN, TERMINAL_RUN,
                 BEGIN_CALL, COMPLETE_CALL):
        if count_calls(body, call) != 0:
            raise ContractError(
                f"E_PROMOTE_RESUME_DIRECT: {PROMOTE_RESUME_RUN} calls"
                f" {call}, but only its steps may read the graph or mutate"
            )
    store = [re.sub(r"\s*\($", "", match.group(0))
             for match in STORE_ENTRY.finditer(body)]
    if store != PROMOTE_RESUME_STORE_CALLS:
        raise ContractError(
            f"E_PROMOTE_RESUME_DIRECT: {PROMOTE_RESUME_RUN} reaches the store"
            f" through {', '.join(store) or 'nothing'}, but it may call only"
            f" {PROMOTE_RESUME_STORE_CALLS[0]}, exactly once"
        )


TENANT_V5_RUN = "wyl_fact_offline_restore_tenant_commit_v5_run"
TENANT_REPLACEMENTS_RUN = "wyl_fact_offline_restore_tenant_replacements_run"
TENANT_SELECTED_CLEANUP_RUN = (
    "wyl_fact_offline_restore_tenant_selected_cleanup_run")
TENANT_RESUME_ONE = "wyl_fact_offline_restore_tenant_commit_resume_one"
TENANT_FORCE_CLEAR = "wyl_fact_offline_restore_tenant_commit_v8_force_clear"
TENANT_FORCE_TERMINALIZE = (
    "wyl_policy_store_tenant_restore_v8_force_terminalize")
# The proof's result is returned as is unless it is POLICY: braced, the
# block ends in that return.
TENANT_FORCE_POLICY_GATE = re.compile(
    r"\s*if\s*\(\s*rc\s*!=\s*WYRELOG_E_POLICY\s*\)\s*"
    r"(?:\{[^{}]*(?<![\w])return\s+rc\s*;\s*\}|return\s+rc\s*;)")
# The forced clear's steps after the POLICY gate, in order (#1594).
TENANT_FORCE_LEASE = "wyl_fact_root_writer_lease_acquire"
TENANT_FORCE_BIND = "wyl_policy_store_bind_fact_root_authorized"
TENANT_FORCE_RELOAD = "wyl_policy_store_offline_restore_load"
TENANT_FORCE_CLOSE = "wyl_fact_graph_runtime_manager_close_admission_or_mint"
TENANT_FORCE_DRAIN = "wyl_fact_graph_runtime_manager_drain"
# The forced clear's settling of its graphs, and the one release of its
# root writer lease after them (#1619).
TENANT_FORCE_REOPEN = "wyl_fact_graph_runtime_manager_open_admission"
TENANT_FORCE_EVICT = "wyl_fact_graph_runtime_manager_evict_closed"
TENANT_FORCE_RELEASE = "wyl_fact_root_writer_lease_release"
TENANT_FORCE_RELEASE_STATEMENT = re.compile(
    r"(?<![\w])g_clear_pointer\s*\(\s*&\s*lease\s*,\s*"
    + TENANT_FORCE_RELEASE + r"\s*\)\s*;")
# The tenant dispatchers, all opened to macOS in place, resume_one at
# #1303 U6-12 and the v8 forced clear at #1594.  Every tenant dispatcher
# defined in the resume source is one of them.
TENANT_RESUME_OPEN = (TENANT_V5_RUN, TENANT_REPLACEMENTS_RUN,
                      TENANT_SELECTED_CLEANUP_RUN, TENANT_RESUME_ONE,
                      TENANT_FORCE_CLEAR)
TENANT_RESUME_PREFIX = "wyl_fact_offline_restore_tenant_"
TENANT_V5_RUN_STEPS = tuple(
    f"wyl_fact_offline_restore_tenant_commit_{step}_run"
    for step in ("sync_staged", "retain", "sync_rollback", "sync_retain_dir",
                 "publish", "sync_publish_dir"))
# The store entries the v5 dispatcher calls itself, in order: the journal
# and the policy claim it reloads before each step.
TENANT_V5_RUN_STORE_CALLS = ["wyl_fact_offline_restore_journal_store_load",
                             "wyl_policy_store_offline_restore_load"]
TENANT_V5_RUN_BANNED = re.compile(
    r"(?<![\w])(?:wyl_fact_graph_\w+|wyl_fact_artifact_transition_\w+"
    r"|\w*(?:shape|capture|execute|with_effect)\w*)\s*\(")
TENANT_V5_RUN_SWITCH = re.compile(r"(?<![\w])switch\s*\(\s*selected->next_op"
                                  r"\s*\)")
TENANT_V5_RUN_REFUSAL_RETURN = re.compile(
    r"\s*if\s*\(\s*rc\s*!=\s*WYRELOG_E_OK\s*\)\s*return\s+rc\s*;")
TENANT_CONTROL_KEYWORD = re.compile(
    r"(?<![\w])(?:while|switch)(?![\w])")
TENANT_FOR = re.compile(r"(?<![\w])for(?![\w])")
TENANT_JUMP = re.compile(r"(?<![\w])(?:continue|goto|break)(?![\w])")
TENANT_V5_RUN_RETRY_COMPARE = re.compile(
    r"(?<![\w])rc\s*[!=]=\s*WYRELOG_E_(?!OK\b)\w+")
TENANT_V7_PROVE = "wyl_fact_offline_restore_tenant_commit_v7_prove_selected"
# The store entries the replacements dispatcher calls itself, in order: the
# journal and the policy claim it reloads before each step, and the v6
# phases it reads before and after a companion step.
TENANT_REPLACEMENTS_RUN_STORE_CALLS = [
    "wyl_fact_offline_restore_journal_store_load",
    "wyl_policy_store_offline_restore_load",
    "wyl_policy_store_tenant_restore_replacement_phases_load",
    "wyl_policy_store_tenant_restore_replacement_phases_load",
]
# The store entries the selected-cleanup dispatcher calls itself, in
# order: the journal and the policy claim it reloads each round, and the
# store's v7 proof.
TENANT_SELECTED_CLEANUP_RUN_STORE_CALLS = [
    "wyl_fact_offline_restore_journal_store_load",
    "wyl_policy_store_offline_restore_load",
    "wyl_policy_store_tenant_restore_reacquire_v7_prove",
]
# Its steps, each called once and routed to rc or returned.
TENANT_SELECTED_CLEANUP_RUN_STEPS = (
    "wyl_fact_offline_restore_tenant_finalize_graph_run",
    "wyl_fact_offline_restore_tenant_promote_run",
    "wyl_fact_offline_restore_tenant_commit_v8_prove_terminal",
)
# An UNKNOWN graph is selected before any fresh one.
TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST = (
    "if(selected==NULL||(unknown&&!selected_unknown))")
# What that head selects: the graph and whether it is UNKNOWN, so a later
# UNKNOWN graph does not displace the first (#1303 U6-11).
TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_KEPT = (
    "{selected=graph;selected_unknown=unknown;}")
# Each graph-loop refusal sets rc before it leaves the loop.  The rc and
# jump pins read the two apart, so only this pin sees them swapped
# (#1303 U6-10 C4 F6).
TENANT_SELECTED_CLEANUP_RUN_REFUSAL_BREAK = "rc=WYRELOG_E_POLICY;break;"
# The round's last statements: a step counts towards the limit only after
# its result is checked, and exactly once.
TENANT_SELECTED_CLEANUP_RUN_STEP_COUNT = "revision=result.revision;steps++;}"
# Every call of the offline-restore family: a dispatcher may name only its
# own steps and the journal helpers of it (#1303 U6-10 C3).
TENANT_RUN_CALL = re.compile(
    r"(?<![\w])(wyl_fact_offline_restore_\w+)\s*\(")
TENANT_JOURNAL_HELPERS = tuple(
    f"wyl_fact_offline_restore_journal_{helper}"
    for helper in ("store_load", "encode", "clear"))
# A plain assignment to rc, a declaration's initialiser included.
TENANT_RC_ASSIGNMENT = re.compile(r"(?<![\w.>])rc\s*=(?!=)")
# Every other write to rc: a compound assignment, an increment or a
# decrement, any parenthesised rc, which no dispatcher needs, and any
# address of rc.
TENANT_RC_OTHER_WRITE = re.compile(
    r"(?<![\w.>])rc\s*(?:[-+*/%&|^]|<<|>>)=(?!=)"
    r"|(?:\+\+|--)\s*rc(?![\w])|(?<![\w.>])rc\s*(?:\+\+|--)"
    r"|\(\s*rc\s*\)"
    r"|(?<!&)&(?!&)\s*\(?\s*rc(?![\w])")
# The only constants a dispatcher may assign to rc: refusals.
TENANT_RC_REFUSAL = re.compile(r"WYRELOG_E_(?:BUSY|POLICY)")
# A declarator of rc: a type-like token (a capitalised or ``_t`` name or a
# C or GLib scalar) then ``rc`` or ``*rc``, or a later declarator of a comma
# list, ``T a, rc = ...``.  ``n * rc`` is a product, not a declarator.
TENANT_RC_DECLARATION = re.compile(
    r"(?<![\w])(?!(?:return|else|sizeof|case|goto|do)(?![\w]))"
    r"(?:[A-Z]\w*|\w+_t|g?u?int\d*|g?u?long|g?u?short|g?char|gboolean"
    r"|gsize|gssize|gpointer|gconstpointer|unsigned|signed|double|float"
    r"|gdouble|gfloat)\s*\**\s+\**\s*rc\s*[=;,\[)]"
    r"|,\s*\**\s*rc\s*(?:=(?!=)|[;\[])")
# Each wyl_fact_offline_restore_* name, called or not.
TENANT_RUN_TOKEN = re.compile(
    r"(?<![\w])(wyl_fact_offline_restore_\w+)(?![\w])(\s*\()?")
# The tenant dispatchers' rc assignments, returns and jumps, each in
# source order as the heads that control it and its operand or keyword
# (rc_guarded_sequence, return_sequence, jump_sequence), and their for
# loops counted.  An order, so an allowlisted call moved after a step
# shows; the heads, so a dropped, weakened or inverted
# ``if (rc == WYRELOG_E_OK)``, or a refusal return or a jump wrapped in a
# new condition, shows.  Update them with the dispatcher, after review:
# the error prints the whole observed sequence ready to paste.  The heads
# recurring in them are named here, each identifier whole.
TENANT_RELOAD_HEAD = "for(;;)"
TENANT_RC_OK_HEAD = TENANT_RELOAD_HEAD + " > if(rc==WYRELOG_E_OK)"
TENANT_REFUSAL_HEAD = TENANT_RELOAD_HEAD + " > if(rc!=WYRELOG_E_OK)"
TENANT_BOUND_HEAD = (
    TENANT_RELOAD_HEAD + " > if(journal.version=="
    "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION)")
TENANT_REPLACEMENTS_HEAD = (
    TENANT_RELOAD_HEAD + " > else if(journal.version=="
    "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_REPLACEMENTS_VERSION)")
TENANT_COMPANION_HEAD = (
    TENANT_REPLACEMENTS_HEAD + " > if(rc==WYRELOG_E_OK&&selected_graph!=NULL)")
TENANT_SELECT_HEAD = TENANT_REPLACEMENTS_HEAD + " > else if(rc==WYRELOG_E_OK)"
TENANT_GRAPH_LOOP_HEAD = (
    TENANT_RELOAD_HEAD + " > for(guinti=0;i<journal.graphs->len;i++)")
TENANT_GRAPH_UNPROVEN_HEAD = (
    TENANT_GRAPH_LOOP_HEAD + " > if(graph->expected_main_absent||"
    "!graph->replay_preflighted||graph->old_provisioning_uuid==NULL||"
    "graph->replacement_provisioning_uuid==NULL)")
TENANT_GRAPH_UNREADY_HEAD = TENANT_GRAPH_LOOP_HEAD + " > if(!pending&&!retry)"
TENANT_REPLACEMENTS_RUN_RC_SEQUENCE = [
    (TENANT_RELOAD_HEAD, "wyl_fact_offline_restore_journal_store_load(...)"),
    (TENANT_RC_OK_HEAD, "wyl_policy_store_offline_restore_load(...)"),
    (TENANT_RC_OK_HEAD, "wyl_fact_offline_restore_journal_encode(...)"),
    (TENANT_RELOAD_HEAD + " > if(rc==WYRELOG_E_OK&&("
     "journal.revision!=revision||record->revision!=revision||"
     "!g_bytes_equal(canonical,record->journal_blob)))",
     "WYRELOG_E_BUSY"),
    (TENANT_RELOAD_HEAD + " > if(rc==WYRELOG_E_OK&&("
     "journal.scope!=WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT||"
     "journal.decision!=WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT||"
     "journal.graphs==NULL||journal.graphs->len==0||"
     "journal.policy_generation_published||"
     "journal.lifecycle_handoff_complete))",
     "WYRELOG_E_POLICY"),
    (TENANT_RELOAD_HEAD + " > if(rc==WYRELOG_E_OK&&("
     "journal.graphs->len+2!=limit||(steps>=limit&&journal.version!="
     "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION)))",
     "WYRELOG_E_POLICY"),
    (TENANT_RELOAD_HEAD + " > if(rc==WYRELOG_E_OK&&deadline>0) >"
     " if(remaining<=0)",
     "WYRELOG_E_BUSY"),
    (TENANT_BOUND_HEAD,
     "wyl_fact_offline_restore_tenant_commit_v5_prove_complete(...)"),
    (TENANT_BOUND_HEAD + " > if(rc==WYRELOG_E_OK) > if(deadline>0) >"
     " if(remaining<=0)",
     "WYRELOG_E_BUSY"),
    (TENANT_BOUND_HEAD + " > if(rc==WYRELOG_E_OK)",
     "wyl_fact_offline_restore_tenant_reserve_replacements_run(...)"),
    (TENANT_BOUND_HEAD + " > if(rc==WYRELOG_E_OK&&result.revision<=revision)",
     "WYRELOG_E_POLICY"),
    (TENANT_REPLACEMENTS_HEAD,
     "wyl_policy_store_tenant_restore_replacement_phases_load(...)"),
    (TENANT_COMPANION_HEAD,
     "wyl_fact_offline_restore_tenant_companion_sync_run(...)"),
    (TENANT_COMPANION_HEAD + " > if(rc==WYRELOG_E_OK)",
     "wyl_policy_store_tenant_restore_replacement_phases_load(...)"),
    (TENANT_COMPANION_HEAD + " > if(rc==WYRELOG_E_OK) >"
     " if(rc==WYRELOG_E_OK&&(after_synced!=synced+1||"
     "result.revision!=revision))",
     "WYRELOG_E_POLICY"),
    (TENANT_SELECT_HEAD,
     "wyl_fact_offline_restore_tenant_select_replacements_run(...)"),
    (TENANT_SELECT_HEAD + " > if(rc==WYRELOG_E_OK&&("
     "synced!=journal.graphs->len||result.revision<=revision))",
     "WYRELOG_E_POLICY"),
    (TENANT_RELOAD_HEAD + " > else", "WYRELOG_E_POLICY"),
]
TENANT_REPLACEMENTS_RUN_RETURN_SEQUENCE = [
    (TENANT_REFUSAL_HEAD, "rc"),
    (TENANT_RELOAD_HEAD + " > if(journal.version=="
     "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION)",
     "wyl_fact_offline_restore_tenant_commit_v7_prove_selected(...)"),
    (TENANT_REFUSAL_HEAD, "rc"),
]
TENANT_REPLACEMENTS_RUN_JUMP_SEQUENCE = []
# Its for loops: the reload loop and the two phase counts.
TENANT_REPLACEMENTS_RUN_LOOPS = 3
TENANT_SELECTED_CLEANUP_RUN_RC_SEQUENCE = [
    (TENANT_RELOAD_HEAD, "wyl_fact_offline_restore_journal_store_load(...)"),
    (TENANT_RC_OK_HEAD, "wyl_policy_store_offline_restore_load(...)"),
    (TENANT_RC_OK_HEAD, "wyl_fact_offline_restore_journal_encode(...)"),
    (TENANT_RELOAD_HEAD + " > if(rc==WYRELOG_E_OK&&("
     "journal.revision!=revision||record->revision!=revision||"
     "!g_bytes_equal(canonical,record->journal_blob)))",
     "WYRELOG_E_BUSY"),
    (TENANT_RELOAD_HEAD + " > if(rc==WYRELOG_E_OK&&("
     "journal.scope!=WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT||"
     "journal.decision!=WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT||"
     "journal.graphs==NULL||journal.graphs->len==0))",
     "WYRELOG_E_POLICY"),
    (TENANT_RELOAD_HEAD + " > if(rc==WYRELOG_E_OK&&("
     "journal.graphs->len+1!=limit||(steps>=limit&&journal.version!="
     "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION)))",
     "WYRELOG_E_POLICY"),
    (TENANT_RELOAD_HEAD + " > if(rc==WYRELOG_E_OK&&deadline>0) >"
     " if(remaining<=0)",
     "WYRELOG_E_BUSY"),
    (TENANT_RELOAD_HEAD,
     "wyl_policy_store_tenant_restore_reacquire_v7_prove(...)"),
    (TENANT_GRAPH_UNPROVEN_HEAD, "WYRELOG_E_POLICY"),
    (TENANT_GRAPH_UNREADY_HEAD, "WYRELOG_E_POLICY"),
    (TENANT_RELOAD_HEAD + " > if(selected==NULL)",
     "wyl_fact_offline_restore_tenant_promote_run(...)"),
    (TENANT_RELOAD_HEAD + " > else",
     "wyl_fact_offline_restore_tenant_finalize_graph_run(...)"),
]
TENANT_SELECTED_CLEANUP_RUN_RETURN_SEQUENCE = [
    (TENANT_REFUSAL_HEAD, "rc"),
    (TENANT_RELOAD_HEAD + " > if(journal.version=="
     "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION)",
     "wyl_fact_offline_restore_tenant_commit_v8_prove_terminal(...)"),
    (TENANT_RELOAD_HEAD + " > if(journal.version!="
     "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION||"
     "!journal.replacement_selected_pending_cleanup||"
     "journal.policy_generation_published||"
     "journal.lifecycle_handoff_complete)",
     "WYRELOG_E_POLICY"),
    (TENANT_REFUSAL_HEAD, "rc"),
    (TENANT_REFUSAL_HEAD, "rc"),
    (TENANT_REFUSAL_HEAD, "rc"),
    (TENANT_RELOAD_HEAD + " > if(result.version!="
     "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION&&"
     "result.version!="
     "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION)",
     "WYRELOG_E_POLICY"),
    (TENANT_RELOAD_HEAD + " > if(result.revision<=revision)",
     "WYRELOG_E_POLICY"),
]
# Its one continue skips a FINALIZED graph; its two breaks leave the graph
# loop with rc set to POLICY.
TENANT_SELECTED_CLEANUP_RUN_JUMP_SEQUENCE = [
    (TENANT_GRAPH_UNPROVEN_HEAD, "break"),
    (TENANT_GRAPH_LOOP_HEAD + " > if(finalized)", "continue"),
    (TENANT_GRAPH_UNREADY_HEAD, "break"),
]
# Its for loops: the reload loop and the graph loop.
TENANT_SELECTED_CLEANUP_RUN_LOOPS = 2


def restore_run_calls(text: str) -> set[str]:
    """Every wyl_fact_offline_restore_* function ``text`` calls."""
    return set(TENANT_RUN_CALL.findall(text))


def blank_literals(text: str) -> str:
    """``text`` with the inside of every string and character literal
    blanked, comments kept, so no literal is read as code."""
    return COMMENT_OR_LITERAL.sub(
        lambda m: (m.group(0) if m.group(0).startswith(("/*", "//"))
                   else m.group(0)[0] + " " * (len(m.group(0)) - 2)
                   + m.group(0)[-1]), text)


def balanced_end(text: str, start: int) -> int | None:
    """The index of the bracket closing the one at ``start``, if any."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    depth = 0
    for index in range(start, len(text)):
        if text[index] in pairs:
            depth += 1
        elif text[index] in pairs.values():
            depth -= 1
            if depth == 0:
                return index
    return None


def rc_assignment_outliers(text: str, callees) -> list[str]:
    """Every write to rc in ``text`` that is not ``rc = <rhs>;`` with
    ``rhs`` exactly one call of a name in ``callees`` or exactly a BUSY or
    POLICY refusal, flattened.  0, a cast, a ternary, WYRELOG_E_OK, another
    variable, a call of anything else such as MIN (rc, ...), a compound
    assignment, ++ or --, (rc) as an lvalue and any &rc could each
    swallow a refusal.  Literals are blanked first (#1303 U6-10 C3)."""
    text = blank_literals(text)
    outliers = [flat(match.group(0))
                for match in TENANT_RC_OTHER_WRITE.finditer(text)]
    for match in TENANT_RC_ASSIGNMENT.finditer(text):
        # A ``;`` inside brackets cuts the call short, which then reads as
        # unbalanced and so as an outlier: the cut fails safe.
        end = text.find(";", match.end())
        rhs = flat(text[match.end():end if end >= 0 else len(text)])
        call = re.match(r"([A-Za-z_]\w*)\(", rhs)
        if not (TENANT_RC_REFUSAL.fullmatch(rhs)
                or (call is not None and call.group(1) in callees
                    and balanced_end(rhs, call.end() - 1) == len(rhs) - 1)):
            outliers.append(rhs)
    return outliers


def normalised_operand(operand: str) -> str:
    """``operand`` flattened, and a single whole call as ``name(...)``."""
    operand = flat(operand)
    call = re.match(r"([A-Za-z_]\w*)\(", operand)
    if (call is not None
            and balanced_end(operand, call.end() - 1) == len(operand) - 1):
        return call.group(1) + "(...)"
    return operand


def matching_open(text: str, close: int) -> int | None:
    """The index of the bracket opening the one at ``close``, if any."""
    pairs = {")": "(", "]": "[", "}": "{"}
    depth = 0
    for index in range(close, -1, -1):
        if text[index] in pairs:
            depth += 1
        elif text[index] in pairs.values():
            depth -= 1
            if depth == 0:
                return index
    return None


def controller_before(text: str, at: int) -> tuple[str, int] | None:
    """The ``if (...)``, ``else if (...)``, ``else``, ``for (...)``,
    ``while (...)`` or ``switch (...)`` head that ends right before
    ``at``, flattened, and where it starts; None if there is none."""
    end = at
    while end > 0 and text[end - 1].isspace():
        end -= 1
    if end > 0 and text[end - 1] == ")":
        start = matching_open(text, end - 1)
        if start is None:
            return None
        word = re.search(r"(?<![\w])(if|for|while|switch)\s*$",
                         text[:start])
        if word is None:
            return None
        label = word.group(1) + flat(text[start:end])
        head = word.start()
        before = re.search(r"(?<![\w])else\s*$", text[:head])
        if word.group(1) == "if" and before is not None:
            return "else " + label, before.start()
        return label, head
    before = re.search(r"(?<![\w])else\s*$", text[:end])
    if before is not None:
        return "else", before.start()
    return None


def controlling_heads(text: str, at: int) -> str:
    """Every head that controls the statement at ``at``, outermost first
    and joined by `` > ``: each enclosing block's, and each of a braceless
    statement's.  A bare block reads ``{``."""
    heads = []
    while True:
        head = controller_before(text, at)
        if head is not None:
            heads.append(head[0])
            at = head[1]
            continue
        depth = 0
        brace = None
        for index in range(at - 1, -1, -1):
            if text[index] == "}":
                depth += 1
            elif text[index] == "{":
                if depth == 0:
                    brace = index
                    break
                depth -= 1
        if brace is None:
            break
        head = controller_before(text, brace)
        heads.append("{" if head is None else head[0])
        at = brace if head is None else head[1]
    return " > ".join(reversed(heads))


def guarded_operands(text: str, start: re.Pattern) -> list[tuple[str, str]]:
    """Each match of ``start`` in ``text``, in source order, as the heads
    that control it and its normalised operand up to its ``;``.  Literals
    are blanked first."""
    text = blank_literals(text)
    operands = []
    for match in start.finditer(text):
        end = text.find(";", match.end())
        operands.append((controlling_heads(text, match.start()),
                         normalised_operand(
                             text[match.end():end if end >= 0
                                  else len(text)])))
    return operands


def rc_guarded_sequence(text: str) -> list[tuple[str, str]]:
    """Each ``rc =`` in ``text``, as the heads that control it and what it
    assigns, so a dropped, weakened or inverted guard shows as plainly as
    a changed right-hand side."""
    return guarded_operands(text, TENANT_RC_ASSIGNMENT)


def return_sequence(text: str) -> list[tuple[str, str]]:
    """Each ``return`` in ``text``, as the heads that control it and what
    it returns, so a return wrapped in a new condition shows."""
    return guarded_operands(text, re.compile(r"(?<![\w])return(?![\w])"))


def jump_sequence(text: str) -> list[tuple[str, str]]:
    """Each continue, goto or break in ``text``, as the heads that control
    it and its keyword, so a jump added, removed or moved under another
    condition shows.  Literals are blanked first."""
    text = blank_literals(text)
    return [(controlling_heads(text, match.start()), match.group(0))
            for match in TENANT_JUMP.finditer(text)]


def pasteable_entry(entry: tuple[str, ...]) -> str:
    """``entry`` as Python source for a pin list, in lines within 80
    columns: each long string split into adjacent literals whose repr
    fits, after a space or one of ``>(,|&=.`` where it can be, so no
    identifier is split unless it is longer than a line."""
    lines = []
    for string in entry:
        pieces = []
        while len(repr(string)) > 68:
            fits = 1
            while len(repr(string[:fits + 1])) <= 68:
                fits += 1
            cut = max(string.rfind(c, 0, fits) for c in " >(,|&=.") + 1
            cut = cut if cut > 0 else fits
            pieces.append(string[:cut])
            string = string[cut:]
        pieces.append(string)
        lines.extend(repr(piece) for piece in pieces)
        lines[-1] += ","
    lines[-1] = lines[-1][:-1] + "),"
    return "    (" + "\n     ".join(lines) + "\n"


def pin_mismatch(code: str, what: str, name: str, observed, pinned) -> str:
    """The message for ``observed`` differing from the pin ``name``: the
    first differing index, and the whole observed sequence ready to paste
    into the pin after review."""
    index = next((i for i, (got, want) in enumerate(zip(observed, pinned))
                  if got != want), min(len(observed), len(pinned)))
    got = observed[index] if index < len(observed) else None
    want = pinned[index] if index < len(pinned) else None
    entries = "".join(pasteable_entry(entry) for entry in observed)
    return (f"{code} {what} {len(observed)} times against {len(pinned)}"
            f" pinned; entry {index} is {got!r} where {name} has {want!r}."
            " A guard dropped, weakened, inverted or added, or an entry"
            " added, moved or changed.  If the change is meant, update the"
            f" pin after review:\n{name} = [\n{entries}]")


def rc_declarations(text: str) -> int:
    """How many declarators of rc, of any type, ``text`` holds."""
    return len(TENANT_RC_DECLARATION.findall(blank_literals(text)))


def check_rc_pins(code: str, text: str, callees: set[str], pin: str) -> None:
    """The NO_RETRY rules of a tenant dispatcher (#1303 U6-10), on the
    #else of its gate, ``text``, read as the compiler reads it, with every
    backslash-newline removed.  The bans run first, so a banned construct
    is named before any pin moves: no compare of rc with a refusal, no
    while or switch, and exactly the ``<pin>_LOOPS`` for loops.  Then
    ``<pin>_JUMP_SEQUENCE`` pins every continue, goto and break with its
    heads; rc_assignment_outliers and rc_declarations bound how rc is
    written; and ``<pin>_RC_SEQUENCE`` and ``<pin>_RETURN_SEQUENCE`` pin
    every rc assignment and return with its heads, in order."""
    text = text.replace("\\\n", "")
    blank = blank_literals(text)
    if TENANT_V5_RUN_RETRY_COMPARE.search(blank):
        raise ContractError(f"{code} compares rc with a refusal")
    keyword = TENANT_CONTROL_KEYWORD.search(blank)
    if keyword is not None:
        raise ContractError(
            f"{code} has a {keyword.group(0)}: it may loop only in for"
            " loops, and may not switch"
        )
    loops = len(TENANT_FOR.findall(blank))
    if loops != globals()[pin + "_LOOPS"]:
        raise ContractError(
            f"{code} has {loops} for loops, where {pin}_LOOPS has"
            f" {globals()[pin + '_LOOPS']}"
        )
    pins = (("jumps", pin + "_JUMP_SEQUENCE", jump_sequence),)
    for what, name, read in pins:
        if read(text) != globals()[name]:
            raise ContractError(pin_mismatch(code, what, name, read(text),
                                             globals()[name]))
    outliers = rc_assignment_outliers(text, callees)
    if outliers:
        raise ContractError(
            f"{code} writes rc as {', '.join(outliers)}: it may assign rc"
            " only one call of its store entries, steps or journal helpers"
            " or WYRELOG_E_BUSY or WYRELOG_E_POLICY, and no parenthesised"
            " rc at all, read or write"
        )
    if rc_declarations(text) != 1:
        raise ContractError(
            f"{code} declares rc {rc_declarations(text)} times, not once"
        )
    pins = (("assigns rc", pin + "_RC_SEQUENCE", rc_guarded_sequence),
            ("returns", pin + "_RETURN_SEQUENCE", return_sequence))
    for what, name, read in pins:
        if read(text) != globals()[name]:
            raise ContractError(pin_mismatch(code, what, name, read(text),
                                             globals()[name]))


def uncalled_run_tokens(text: str) -> list[str]:
    """Each wyl_fact_offline_restore_* name in ``text`` that is not
    immediately called: its address taken, stored or passed."""
    return [match.group(1)
            for match in TENANT_RUN_TOKEN.finditer(blank_literals(text))
            if match.group(2) is None]


def unrouted_steps(text: str, steps) -> list[str]:
    """Each of ``steps`` whose one call in ``text`` is neither ``rc =
    <step> (`` nor the operand of a ``return``, so its result could be
    dropped: a (void) cast, another variable, or a bare call."""
    text = blank_literals(text)
    return [step for step in steps
            if not re.search(r"(?:(?<![\w.>])rc\s*=|(?<![\w])return)\s*"
                             + step + r"\s*\(", text)]


# What the rc helpers must say of each form on its own, so each of their
# clauses is backed apart from any dispatcher's pins (#1303 U6-10 C3).
RC_HELPER_OUTLIERS = (
    "rc = 0;", "rc = (wyrelog_error_t) 0;", "rc = x ? WYRELOG_E_OK : rc;",
    "rc = WYRELOG_E_OK;", "rc = other;", "rc = MIN (rc, WYRELOG_E_OK);",
    "rc = step (a) * 0;", "rc = WYRELOG_E_POLICY - WYRELOG_E_POLICY;",
    "rc = WYRELOG_E_NOMEM;", "rc &= 0;", "rc -= rc;", "rc <<= 1;", "rc++;",
    "--rc;", "(rc) = 0;", "((rc)) = 0;", "(rc)--;", "*(&rc) = 0;",
    "memset (&rc, 0, sizeof rc);",
)
RC_HELPER_ALLOWED = (
    "rc = step (a, (b));", "rc = WYRELOG_E_BUSY;", "rc = WYRELOG_E_POLICY;",
    "if (rc == WYRELOG_E_OK && x && rc != y)\n  rc = step (y);",
    'g_debug ("rc = 0; rc++; &rc; (rc)");', "out_rc = 0; s.rc = 0;",
)


def check_rc_helpers() -> None:
    """The rc helpers, each clause on a form of its own."""
    for text in RC_HELPER_OUTLIERS:
        if not rc_assignment_outliers(text, {"step"}):
            raise ContractError(f"self-test rc outlier missed: {text}")
    for text in RC_HELPER_ALLOWED:
        if rc_assignment_outliers(text, {"step"}):
            raise ContractError(f"self-test rc form refused: {text}")
    routed = ("rc = step (a);", "return step (a);")
    dropped = ("(void) step (a);", "x = step (a);", "step (a);",
               'g_debug ("rc = step (a)"); step (a);')
    if (any(unrouted_steps(text, ("step",)) for text in routed)
            or not all(unrouted_steps(text, ("step",)) for text in dropped)):
        raise ContractError("self-test unrouted_steps is wrong")
    one = "wyrelog_error_t rc = s (); x = sizeof rc; return rc;"
    if (rc_declarations(one) != 1
            or rc_declarations(one + " gint rc = 0;") != 2
            or rc_declarations(one + " gint *rc = 0;") != 2
            or rc_declarations(one + " T a, rc = 0;") != 2
            or rc_declarations(one + ' g_debug ("gint rc;");') != 1
            or rc_declarations(one + " x = n * rc;") != 1):
        raise ContractError("self-test rc_declarations is wrong")
    if (uncalled_run_tokens("wyl_fact_offline_restore_x (a);")
            or uncalled_run_tokens('g_debug ("wyl_fact_offline_restore_x");')
            or uncalled_run_tokens("f = wyl_fact_offline_restore_x;")
            != ["wyl_fact_offline_restore_x"]):
        raise ContractError("self-test uncalled_run_tokens is wrong")
    if (normalised_operand("step (a, (b))") != "step(...)"
            or normalised_operand("step (a) * 0") != "step(a)*0"
            or rc_guarded_sequence(
                "rc = a (); if (rc == x) {\n  y = 1;\n  rc = WYRELOG_E_BUSY;"
                "\n} else\n  rc = b ();")
            != [("", "a(...)"), ("if(rc==x)", "WYRELOG_E_BUSY"),
                ("else", "b(...)")]
            or return_sequence("return rc; if (x) {\n  return f (x);\n}")
            != [("", "rc"), ("if(x)", "f(...)")]
            or return_sequence("{\n  return rc;\n}") != [("{", "rc")]
            or jump_sequence("if (x)\n  break;\nfor (;;) {\n  continue;\n}")
            != [("if(x)", "break"), ("for(;;)", "continue")]):
        raise ContractError("self-test operand normalising is wrong")
    # The real pin, and an entry whose repr is wider than its text.
    for entries in (TENANT_REPLACEMENTS_RUN_RC_SEQUENCE,
                    [("a'b\\c" * 30, "rc")]):
        pasted = "[\n" + "".join(
            pasteable_entry(entry) for entry in entries) + "]"
        if (ast.literal_eval(pasted) != entries
                or max(len(line) for line in pasted.splitlines()) > 80):
            raise ContractError("self-test pasteable_entry is wrong")


def check_tenant_resume_rules(source: str) -> None:
    """The tenant resume dispatchers (#1303 U6-5)."""
    for name in TENANT_RESUME_OPEN:
        check_refusing_gate(function_body(source, name), name,
                            "E_TENANT_RESUME_FENCE")
    for name in dict.fromkeys(DEFINITION_NAME.findall(source)):
        if (name.startswith(TENANT_RESUME_PREFIX)
                and name not in TENANT_RESUME_OPEN):
            raise ContractError(
                f"E_TENANT_RESUME_FENCE: {name} is a tenant dispatcher that"
                " is not listed as opened to macOS"
            )

    body = function_body(source, TENANT_RESUME_ONE)
    shared = check_refusing_gate(body, TENANT_RESUME_ONE,
                                 "E_TENANT_RESUME_FENCE")
    store = STORE_ENTRY.search(
        body[:re.search(r"^\s*#\s*if", body, re.M).start()])
    if store is not None:
        raise ContractError(
            f"E_TENANT_RESUME_ONE_GATE: {TENANT_RESUME_ONE} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS it must refuse before it calls any store"
        )
    if re.search(r"^\s*#\s*(?:if|elif|else|endif)", shared, re.M):
        raise ContractError(
            f"E_TENANT_RESUME_ONE_ARMS: the #else of the gate of"
            f" {TENANT_RESUME_ONE} must hold no conditional: every platform"
            " difference lives behind the step drivers it calls"
        )

    # The forced clear (#1594): the proof once, its result returned unless
    # POLICY, and the force only after that return.
    shared = check_refusing_gate(function_body(source, TENANT_FORCE_CLEAR),
                                 TENANT_FORCE_CLEAR, "E_TENANT_RESUME_FENCE")
    proof = re.search(r"(?<![\w])rc\s*=\s*" + TENANT_V8_TAIL + r"\s*\(",
                      shared)
    after = None if proof is None else c_statement_end(shared, proof.start())
    gate = (None if after is None
            else TENANT_FORCE_POLICY_GATE.match(shared, after))
    force = call_positions(shared, TENANT_FORCE_TERMINALIZE)
    if (count_calls(shared, TENANT_V8_TAIL) != 1 or gate is None
            or re.search(r"(?<![\w])rc\s*=(?!=)", gate.group(0))
            or len(force) != 1 or force[0] < gate.end()):
        raise ContractError(
            f"E_TENANT_FORCE_ORDER: {TENANT_FORCE_CLEAR} must call"
            f" {TENANT_V8_TAIL} exactly once as rc = ..., follow it with"
            " if (rc != WYRELOG_E_POLICY) returning rc and assigning no rc,"
            f" and call {TENANT_FORCE_TERMINALIZE} exactly once, after that"
        )
    lease = call_positions(shared, TENANT_FORCE_LEASE)
    bind = call_positions(shared, TENANT_FORCE_BIND)
    reload = call_positions(shared, TENANT_FORCE_RELOAD)
    close = call_positions(shared, TENANT_FORCE_CLOSE)
    drain = call_positions(shared, TENANT_FORCE_DRAIN)
    if (len(lease) != 1 or len(bind) != 1 or not close or not drain
            or not gate.end() < lease[0] < bind[0] < close[0]
            or close[-1] > drain[-1] or drain[-1] > force[0]
            or not any(bind[0] < at < close[0] for at in reload)
            or not any(drain[-1] < at < force[0] for at in reload)):
        raise ContractError(
            f"E_TENANT_FORCE_ORDER: after the POLICY gate"
            f" {TENANT_FORCE_CLEAR} must call {TENANT_FORCE_LEASE} and"
            f" {TENANT_FORCE_BIND} once each, then {TENANT_FORCE_RELOAD}"
            f" before the first {TENANT_FORCE_CLOSE}, the close and drain"
            f" loop, and {TENANT_FORCE_RELOAD} again after the last"
            f" {TENANT_FORCE_DRAIN}, all before {TENANT_FORCE_TERMINALIZE}"
        )
    # The lease is held across the whole force and released once, after
    # the graphs are settled; no return, goto or g_return_* between leaves
    # it held (#1619).  The release is a statement of its own at the top
    # level of the arm, so no condition skips it.  Not judged: a call that
    # never returns, a longjmp, or a macro hiding a return.
    named = re.findall(r"(?<![\w])" + TENANT_FORCE_RELEASE + r"(?![\w])",
                       shared)
    release = [match.start() for match in TENANT_FORCE_RELEASE_STATEMENT
               .finditer(shared)]
    settle = (call_positions(shared, TENANT_FORCE_REOPEN)
              + call_positions(shared, TENANT_FORCE_EVICT))
    head = shared[:release[0]] if len(release) == 1 else ""
    if (len(named) != 1 or len(release) != 1
            or not call_positions(shared, TENANT_FORCE_REOPEN)
            or not call_positions(shared, TENANT_FORCE_EVICT)
            or release[0] < force[0] or release[0] < max(settle)
            or head.count("{") != head.count("}")
            or not head.rstrip().endswith((";", "}"))
            or re.search(r"(?<![\w])(?:return|goto|g_return_\w*)(?![\w])",
                         shared[lease[0]:release[0]])):
        raise ContractError(
            f"E_TENANT_FORCE_ORDER: {TENANT_FORCE_CLEAR} must name"
            f" {TENANT_FORCE_RELEASE} exactly once, as an unconditional"
            f" g_clear_pointer (&lease, ...) at the top level, after"
            f" {TENANT_FORCE_TERMINALIZE} and after its last"
            f" {TENANT_FORCE_REOPEN} and {TENANT_FORCE_EVICT}, with no"
            f" return, goto or g_return_* between {TENANT_FORCE_LEASE} and"
            " that release"
        )

    body = function_body(source, TENANT_V5_RUN)
    shared = check_refusing_gate(body, TENANT_V5_RUN, "E_TENANT_RESUME_FENCE")
    if re.search(r"^\s*#\s*(?:if|elif|else|endif)", shared, re.M):
        raise ContractError(
            f"E_TENANT_V5_RUN_ARMS: the #else of the gate of {TENANT_V5_RUN}"
            " must hold no conditional: every platform difference lives"
            " behind the step runs and the completion proof"
        )
    switch = TENANT_V5_RUN_SWITCH.search(shared)
    after = (None if switch is None
             else c_statement_end(shared, switch.end()))
    if (after is None
            or any(count_calls(shared, step) != 1
                   for step in TENANT_V5_RUN_STEPS)
            or count_calls(shared, TENANT_V5_PROVE) != 1
            or not re.search(r"(?<![\w])return\s+" + TENANT_V5_PROVE
                             + r"\s*\(", shared)):
        raise ContractError(
            f"E_TENANT_V5_RUN_STEPS: {TENANT_V5_RUN} must switch on the"
            " selected graph's next op, call each of the six step runs"
            f" exactly once and return {TENANT_V5_PROVE}, called exactly"
            " once"
        )
    store = [re.sub(r"\s*\($", "", match.group(0))
             for match in STORE_ENTRY.finditer(body)]
    banned = TENANT_V5_RUN_BANNED.search(body)
    if store != TENANT_V5_RUN_STORE_CALLS or banned is not None:
        raise ContractError(
            f"E_TENANT_V5_RUN_DIRECT: {TENANT_V5_RUN} may reach the store"
            f" only through {' and '.join(TENANT_V5_RUN_STORE_CALLS)}, in"
            " that order, and may call no shape, locator, provider or"
            " effect: only its steps read the graph or mutate"
        )
    if (TENANT_V5_RUN_RETRY_COMPARE.search(shared)
            or re.search(r"(?<![\w])(?:continue|goto)(?![\w])",
                         shared[after:])
            or not TENANT_V5_RUN_REFUSAL_RETURN.match(shared, after)):
        raise ContractError(
            f"E_TENANT_V5_RUN_NO_RETRY: {TENANT_V5_RUN} must return every"
            " refusal of a step or of the completion proof as is: no"
            " compare of rc against a refusal, no continue or goto after"
            " the step switch, and the statement after the switch returns"
            " rc when it is not OK"
        )

    body = function_body(source, TENANT_REPLACEMENTS_RUN)
    shared = check_refusing_gate(body, TENANT_REPLACEMENTS_RUN,
                                 "E_TENANT_RESUME_FENCE")
    if re.search(r"^\s*#", shared, re.M):
        raise ContractError(
            "E_TENANT_REPLACEMENTS_RUN_ARMS: the #else of the gate of"
            f" {TENANT_REPLACEMENTS_RUN} must hold no conditional and no"
            " other directive, #define and #undef among them: every"
            " platform difference lives behind the runs it calls"
        )
    # The five runs it calls, and nothing else of the tenant family.
    steps = (TENANT_V5_PROVE, TENANT_RESERVE_RUN, TENANT_COMPANION_RUN,
             TENANT_SELECT_RUN, TENANT_V7_PROVE)
    if (any(count_calls(shared, step) != 1 for step in steps)
            or not re.search(r"(?<![\w])return\s+" + TENANT_V7_PROVE
                             + r"\s*\(", shared)
            or unrouted_steps(shared, steps)):
        raise ContractError(
            f"E_TENANT_REPLACEMENTS_RUN_STEPS: {TENANT_REPLACEMENTS_RUN} must"
            f" call {TENANT_V5_PROVE}, {TENANT_RESERVE_RUN},"
            f" {TENANT_COMPANION_RUN} and {TENANT_SELECT_RUN} exactly once"
            f" each and return {TENANT_V7_PROVE}, called exactly once"
        )
    store = [re.sub(r"\s*\($", "", match.group(0))
             for match in STORE_ENTRY.finditer(body)]
    if (store != TENANT_REPLACEMENTS_RUN_STORE_CALLS
            or TENANT_V5_RUN_BANNED.search(body) is not None
            or restore_run_calls(shared)
            != set(steps) | set(TENANT_JOURNAL_HELPERS)
            or uncalled_run_tokens(shared)):
        raise ContractError(
            f"E_TENANT_REPLACEMENTS_RUN_DIRECT: {TENANT_REPLACEMENTS_RUN} may"
            " reach the store only through"
            f" {', '.join(TENANT_REPLACEMENTS_RUN_STORE_CALLS)}, in that"
            " order, may call no shape, locator, provider or effect, and"
            " of the offline-restore family only its five steps and the"
            " journal helpers, each name only ever called: only the runs it"
            " calls read the graph or mutate"
        )
    callees = (set(store) | set(steps) | set(TENANT_JOURNAL_HELPERS))
    check_rc_pins(
        f"E_TENANT_REPLACEMENTS_RUN_NO_RETRY: {TENANT_REPLACEMENTS_RUN}",
        shared, callees, "TENANT_REPLACEMENTS_RUN")

    name = TENANT_SELECTED_CLEANUP_RUN
    body = function_body(source, name)
    shared = check_refusing_gate(body, name, "E_TENANT_RESUME_FENCE")
    if re.search(r"^\s*#", shared, re.M):
        raise ContractError(
            f"E_TENANT_SELECTED_CLEANUP_RUN_ARMS: the #else of the gate of"
            f" {name} must hold no conditional and no other directive:"
            " every platform difference lives behind the runs it calls"
        )
    store = [re.sub(r"\s*\($", "", match.group(0))
             for match in STORE_ENTRY.finditer(body)]
    steps = TENANT_SELECTED_CLEANUP_RUN_STEPS
    routed = steps + (TENANT_SELECTED_CLEANUP_RUN_STORE_CALLS[-1],)
    if (any(count_calls(shared, step) != 1 for step in routed)
            or not re.search(r"(?<![\w])return\s+" + steps[-1] + r"\s*\(",
                             shared)
            or unrouted_steps(shared, routed)):
        raise ContractError(
            f"E_TENANT_SELECTED_CLEANUP_RUN_STEPS: {name} must call the"
            f" store's v7 proof, {steps[0]} and {steps[1]} exactly once"
            f" each, each result assigned to rc, and return {steps[2]},"
            " called exactly once"
        )
    if (store != TENANT_SELECTED_CLEANUP_RUN_STORE_CALLS
            or TENANT_V5_RUN_BANNED.search(body) is not None
            or restore_run_calls(shared) - set(TENANT_JOURNAL_HELPERS)
            != set(steps)
            or uncalled_run_tokens(shared)):
        raise ContractError(
            f"E_TENANT_SELECTED_CLEANUP_RUN_DIRECT: {name} may reach the"
            " store only through"
            f" {', '.join(TENANT_SELECTED_CLEANUP_RUN_STORE_CALLS)}, in that"
            " order, may call no shape, locator, provider or effect, and"
            " of the offline-restore family only its three steps and the"
            " journal helpers, each name only ever called"
        )
    if flat(shared).count(TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST) != 1:
        raise ContractError(
            f"E_TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST: {name} must"
            " select an UNKNOWN graph before any fresh one, by exactly one"
            f" {TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST}"
        )
    if flat(shared).count(TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST
                          + TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_KEPT) != 1:
        raise ContractError(
            f"E_TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST: {name} must"
            " keep what it selects, by exactly one"
            f" {TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST}"
            f" {TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_KEPT}"
        )
    if flat(shared).count(TENANT_SELECTED_CLEANUP_RUN_REFUSAL_BREAK) != 2:
        raise ContractError(
            f"E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY: {name} must set rc to"
            " POLICY before each of the graph loop's two breaks, as"
            f" {TENANT_SELECTED_CLEANUP_RUN_REFUSAL_BREAK} twice"
        )
    if (flat(shared).count("steps++") != 1
            or flat(shared).count(TENANT_SELECTED_CLEANUP_RUN_STEP_COUNT)
            != 1):
        raise ContractError(
            f"E_TENANT_SELECTED_CLEANUP_RUN_LIMIT: {name} must count a step"
            " once, after its result is checked, as exactly one"
            f" {TENANT_SELECTED_CLEANUP_RUN_STEP_COUNT}"
        )
    check_rc_pins(
        f"E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY: {name}", shared,
        set(store) | set(steps) | set(TENANT_JOURNAL_HELPERS),
        "TENANT_SELECTED_CLEANUP_RUN")


def check_resume_source(source: str) -> None:
    source = strip_comments(source)
    check_finalize_resume_rules(source)
    check_promote_resume_rules(source)
    check_tenant_resume_rules(source)


HTTP_SOURCE = "wyrelog/daemon/http.c"
# The forced clear's one production caller and the policy write it runs
# inside (#1619).
HTTP_FORCE_HANDLER = "facts_route_handler"
HTTP_WRITE_ACQUIRE = "wyl_daemon_policy_write_acquire"
HTTP_WRITE_FINISH = "wyl_daemon_policy_write_finish_result"
# Every call that ends a policy write, so a finish spelled another way still
# counts as one.
HTTP_WRITE_FINISHES = (
    "wyl_daemon_policy_write_finish",
    HTTP_WRITE_FINISH,
    "wyl_daemon_policy_write_finalize",
    "wyl_daemon_policy_write_clear",
)
# The graph lifecycle routes that hold the policy write around their handle
# call (#1619 D3): each handler and the handle function only it calls.
HTTP_GRAPH_WRITE_HANDLERS = (
    ("graph_seal_handler", "wyl_handle_seal_fact_graph"),
    ("graph_reconcile_handler",
     "wyl_handle_reconcile_fact_graph_for_restore"),
)
PREPARE_SOURCE = "wyrelog/fact/offline-restore-prepare-private.c"
LOCATOR_SOURCE = "wyrelog/fact/graph-locator-private.c"
SHAPE_CORE = "darwin_post_publish_namespace"
GRAPH_SHAPE = "wyl_fact_graph_restore_darwin_post_publish_shape_open"
UNRESERVED_SHAPE = (
    "wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open"
)
SHAPE_INVENTORY = "darwin_post_publish_inventory"
SHAPE_AUTHORITY = "darwin_post_publish_authority"
SHAPE_WITNESS = "wyl_fact_graph_provisioned_restore_witness_open_with_evidence"
SHAPE_LEGACY = "provisioning_stage_name_from_operation"
SHAPE_REVALIDATE = "wyl_fact_graph_provisioned_restore_witness_revalidate"
PUBLISHED_TERMINAL = "wyl_fact_graph_restore_darwin_published_terminal_prove"
PUBLISHED_INVENTORY = "darwin_published_inventory"
PUBLISHED_EVIDENCE = "wyl_fact_graph_darwin_evidence_compare"
PUBLISHED_FORBIDDEN = (
    SHAPE_INVENTORY, SHAPE_CORE, SHAPE_WITNESS, GRAPH_SHAPE, UNRESERVED_SHAPE,
    "wyl_fact_graph_restore_darwin_selected_cleanup_shape_open",
    "wyl_fact_graph_directory_compare_darwin_replacement_evidence",
)
PUBLISHED_ALLOWED = (
    "constgchar*allowed[]={WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,"
    "WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME};"
)
PUBLISHED_REFUSALS = (
    "if(slot==G_N_ELEMENTS(allowed)||seen[slot]){rc=WYRELOG_E_POLICY;break;}",
    "named.st_nlink!=1",
    "(named.st_mode&07777)!=0600",
    "named.st_uid!=geteuid()",
    "(slot==0&&(named.st_dev!=held_main->st_dev"
    "||named.st_ino!=held_main->st_ino))",
    "(slot==1&&(guint64)named.st_ino==old_identity->object)",
)
TENANT_BIND_ALL_RUN = (
    "wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run"
)
TENANT_BIND_ALL_GATE = "#if !defined(__linux__) && !defined(__APPLE__)"
TENANT_BIND_ALL_PER_GRAPH = (
    "wyl_fact_offline_restore_tenant_bind_provisioned_old_run"
)
TENANT_BIND_ALL_VERSION_CHECK = (
    "if(rc==WYRELOG_E_OK&&current.version!="
    "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION)"
    "rc=WYRELOG_E_POLICY;"
)
# What bind-all must not call itself: graph opens, evidence loads and
# proofs belong to the per-graph run (#1303 U6-12).
TENANT_BIND_ALL_FORBIDDEN = (
    "wyl_policy_store_open_fact_graph_directory",
    "tenant_darwin_provenance_load", "tenant_darwin_provenance_load_all",
    "tenant_darwin_active_provenance_load",
    "tenant_darwin_active_provenance_load_all",
    "tenant_darwin_capture_provisioned", "tenant_bind_prove_graph",
)
GRAPH_ADMIT_RUN = "wyl_fact_offline_restore_graph_commit_admit_run"
TENANT_ADMIT_RUN = "wyl_fact_offline_restore_tenant_commit_admit_run"
HTTP_COMMIT_ANCHOR = re.compile(
    r"^\s*if\s*\(rc == WYRELOG_E_OK && commit\)\s*\{", re.M
)
HTTP_COMMIT_GATE = "#ifdef G_OS_WIN32"
HTTP_RESUME_ANCHOR = re.compile(
    r"^\s*if\s*\(rc == WYRELOG_E_OK && resume\)\s*\{", re.M
)
# The tenant branch of the resume handler, flattened: whether the loaded
# journal is published (v8), then resume_one; from a published journal
# resume_one ran the v8 terminal proof and the answer is not eligible,
# otherwise the selected-cleanup dispatcher runs only on a v8 journal that
# this request promoted (#1303 U6-12).
HTTP_TENANT_RESUME = (
    "if(!graph_scope){gbooleanpublished=journal.version=="
    "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION;"
    "wyl_fact_offline_restore_journal_clear(&journal);"
    "rc=wyl_fact_offline_restore_tenant_commit_resume_one("
)
HTTP_TENANT_CLEANUP = (
    "if(rc==WYRELOG_E_OK&&published)response_publication_eligible=FALSE;"
    "elseif(rc==WYRELOG_E_OK&&journal.version=="
    "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION)"
    "rc=wyl_fact_offline_restore_tenant_selected_cleanup_run("
    "write.store,ctx->fact_root,runtime,values[5],journal.revision,"
)
HTTP_COMMIT_REFUSAL = "rc=WYRELOG_E_POLICY;"
BRIDGE_GATE = "#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE"
GRAPH_ADMIT_GATE = "#ifdef G_OS_WIN32"
TENANT_ADMIT_GATE = "#ifdef G_OS_WIN32"
ADMIT_REFUSING_ARM = (
    "(void)drain_timeout_us;(void)cancellable;returnWYRELOG_E_POLICY;"
)
JOURNAL_STORE_CALL = re.compile(
    r"(?<![\w])wyl_fact_offline_restore_journal_store_\w+\s*\("
)
LINUX_CONDITIONAL = re.compile(
    r"^\s*#\s*(?:if|ifdef|ifndef|elif)\b[^\n]*\b__linux__\b", re.M
)
APPLE_NAME = re.compile(r"\b(?:__APPLE__|__MACH__|TARGET_OS_\w+)\b")
TRIGRAPHS = {
    "??=": "#",
    "??/": "\\",
    "??'": "^",
    "??(": "[",
    "??)": "]",
    "??!": "|",
    "??<": "{",
    "??>": "}",
    "??-": "~",
}


def c_code_only(source: str) -> str:
    """Blank C comments and literals while preserving newlines.

    Copied from c_code_only in tests/test-posix-errno-capability-pair.py,
    which is not importable by module name.  http.c holds JSON literals
    with ``//`` and unbalanced braces, so its rules need a stripper that
    knows literals; strip_comments above does not."""
    # Translation phase 1 replaces trigraphs, then phase 2 removes each
    # backslash-newline.
    for trigraph, replacement in TRIGRAPHS.items():
        source = source.replace(trigraph, replacement)
    source = re.sub(r"\\(?:\r\n|\n|\r)", "", source)
    source = source.replace("%:%:", "##")
    output = list(source)
    index = 0
    state = "code"
    while index < len(source):
        current = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""
        if state == "code":
            if current == "/" and following == "*":
                output[index] = output[index + 1] = " "
                state = "block-comment"
                index += 2
                continue
            if current == "/" and following == "/":
                output[index] = output[index + 1] = " "
                state = "line-comment"
                index += 2
                continue
            if current == '"':
                output[index] = " "
                state = "string"
            elif current == "'":
                output[index] = " "
                state = "character"
        elif state == "block-comment":
            if current == "*" and following == "/":
                output[index] = output[index + 1] = " "
                state = "code"
                index += 2
                continue
            if current != "\n":
                output[index] = " "
        elif state == "line-comment":
            if current == "\n":
                state = "code"
            else:
                output[index] = " "
        elif state in {"string", "character"}:
            delimiter = '"' if state == "string" else "'"
            if current == "\\":
                output[index] = " "
                if index + 1 < len(source):
                    if source[index + 1] != "\n":
                        output[index + 1] = " "
                    index += 2
                    continue
            if current == delimiter:
                output[index] = " "
                state = "code"
            elif current != "\n":
                output[index] = " "
        index += 1
    return "".join(output)


def flat(text: str) -> str:
    return re.sub(r"\s+", "", text)


def check_tenant_bind_all_rules(source: str) -> None:
    body = function_body(source, TENANT_BIND_ALL_RUN)
    split = gate_arms(body, TENANT_BIND_ALL_RUN, "E_TENANT_BIND_ALL_GATE")
    if (split is None or split[0] != TENANT_BIND_ALL_GATE
            or split[2] is None or not refuses(split[1])):
        raise ContractError(
            f"E_TENANT_BIND_ALL_GATE: the first conditional of"
            f" {TENANT_BIND_ALL_RUN} must be {TENANT_BIND_ALL_GATE!r} with an"
            " #else, its true arm exactly (void) drain_timeout_us; return"
            " WYRELOG_E_POLICY;"
        )
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_CALL.search(head) or JOURNAL_STORE_CALL.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_BIND_ALL_GATE: {TENANT_BIND_ALL_RUN} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but a tenant"
            " bind must refuse off Linux and macOS before it reads anything"
        )
    shared = split[2]
    opened = [name for name in TENANT_BIND_ALL_FORBIDDEN
              if count_calls(shared, name) > 0]
    if (re.search(r"^\s*#\s*(?:if|elif|else|endif)", shared, re.M)
            or re.search(r"\b__APPLE__\b", shared) or opened):
        raise ContractError(
            f"E_TENANT_BIND_ALL_SHARED: the #else of the gate of"
            f" {TENANT_BIND_ALL_RUN} must hold no conditional and call none"
            f" of {', '.join(TENANT_BIND_ALL_FORBIDDEN)}: each graph's"
            " evidence proof lives in the per-graph run it calls"
        )
    text = flat(shared)
    prove = first_call(text, TENANT_BIND_RUN)
    version = text.find(TENANT_BIND_ALL_VERSION_CHECK, prove)
    if (count_calls(shared, TENANT_BIND_ALL_PER_GRAPH) != 1
            or count_calls(shared, TENANT_BIND_RUN) != 1
            or not 0 <= text.find(TENANT_BIND_ALL_PER_GRAPH + "(") < prove
            or not text[prove:].split(";", 1)[0].endswith(",TRUE)")
            or version < 0):
        raise ContractError(
            f"E_TENANT_BIND_ALL_PROVE: {TENANT_BIND_ALL_RUN} must call"
            f" {TENANT_BIND_ALL_PER_GRAPH} once, then {TENANT_BIND_RUN} once"
            " with TRUE last, and after it refuse POLICY any version but"
            " TENANT_BOUND"
        )


TENANT_BIND_RUN = "tenant_bind_provisioned_old_run"
TENANT_BIND_PROVE = "tenant_bind_prove_graph"
TENANT_CAPTURE = "tenant_darwin_capture_provisioned"
TENANT_PROVENANCE = "tenant_darwin_provenance_load"
TENANT_CLEAR = "tenant_darwin_graph_clear"
TENANT_STALE_BUSY = (
    "if(rc==WYRELOG_E_OK&&g_strcmp0(active_uuid,"
    "held->darwin_provisioning_uuid)!=0)rc=WYRELOG_E_BUSY;"
)
TENANT_ACTIVE = re.compile(r"\bWYL_POLICY_GRAPH_PROVISIONING_ACTIVE\b")
TENANT_EFFECT_CALL = re.compile(
    r"(?<![\w])wyl_policy_store_tenant_restore_\w+_with_effect\s*\("
)
TENANT_PROVENANCE_ALL = "tenant_darwin_provenance_load_all"
TENANT_EXECUTE = "tenant_darwin_execute_provisioned"
TENANT_STEP_RUN = "tenant_commit_step_run"
TENANT_SYNC_EFFECT = "tenant_sync_staged_effect"
TENANT_RETAIN_PROVE = "tenant_retain_prove_graph"
TENANT_RETAIN_EFFECT = "tenant_retain_effect"
TENANT_ROLLBACK_EFFECT = "tenant_sync_rollback_effect"
TENANT_PUBLISH_PROVE = "tenant_publish_prove_published"
TENANT_PUBLISH_EFFECT = "tenant_publish_effect"
TENANT_LINUX_SHAPE = "wyl_fact_graph_restore_tenant_post_publish_shape_open"
TENANT_SHAPE_REFUSAL = "darwin_post_publish_refusal"
# The fourth to ninth arguments of each unreserved shape call: the held
# ACTIVE operation and its evidence, never the transaction's active_uuid,
# then the restore operation, the old and new mains and the logical size
# the journal pins.
TENANT_SHAPE_HELD = [
    "held->darwin_provisioning_uuid", "&held->darwin_evidence",
    "journal->operation_uuid", "&graph->expected_main_identity",
    "&graph->staged_main_identity", "graph->logical_bytes",
]
# The op of each Darwin execute arm of tenant_publish_effect, in order:
# the prerequisite syncs of a RETAINED graph, PUBLISH and its directory
# flush.  Each executes on the observation just proved, ``&observed``.
TENANT_PUBLISH_ARM_OPS = (
    "prerequisites[j]",
    "WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH",
    "WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR",
)
# The op of each Darwin execute arm of tenant_retain_effect, in order, and
# the observation each executes on: the one tenant_retain_prove_graph has
# just proved before that arm.
TENANT_RETAIN_ARM_OPS = ("SYNC_STAGED", "RETAIN", "SYNC_RETAIN_DIR")
TENANT_RETAIN_ARM_OBSERVED = ("&before", "&synced", "&retained")
TENANT_QUIESCE_CALLS = ("wyl_fact_graph_runtime_manager_quiesce",
                        "tenant_commit_v5_quiesce",
                        "tenant_commit_v6_quiesce",
                        "tenant_commit_v7_quiesce",
                        "tenant_commit_v8_quiesce")
TENANT_OPEN_CALL = "wyl_fact_artifact_transition_posix_open"
TENANT_V5_PROVE = "wyl_fact_offline_restore_tenant_commit_v5_prove_complete"
TENANT_V5_REACQUIRE = "tenant_commit_v5_prove_reacquire"
OPEN_GRAPH_DIRECTORY = "wyl_policy_store_open_fact_graph_directory"
# The fourth to ninth arguments of the completion proof's unreserved shape:
# the held ACTIVE operation and its evidence, the restore operation the
# journal was loaded by, the old and new mains and the logical size.  The
# held operation equals graph->old_provisioning_uuid by construction, since
# both reacquires pin the record to it, but the shape names the held one,
# the operation its evidence was decoded against.
TENANT_V5_SHAPE_HELD = [
    "held[i].darwin_provisioning_uuid", "&held[i].darwin_evidence",
    "operation_uuid", "&graph->expected_main_identity",
    "&graph->staged_main_identity", "graph->logical_bytes",
]
TENANT_RESERVE_RUN = "wyl_fact_offline_restore_tenant_reserve_replacements_run"
TENANT_RESERVE_EFFECT = "tenant_reserve_effect"
TENANT_RESERVE_STORE = ("wyl_policy_store_tenant_restore_"
                        "reserve_replacements_with_effect")
TENANT_RESERVED_LINUX_SHAPE = (
    "wyl_fact_graph_restore_tenant_reserved_post_publish_shape_open")
# The fourth to tenth arguments of the reservation's Darwin shape: the held
# ACTIVE operation and its evidence (never the transaction's old_uuid), the
# restore operation, the replacement being reserved, the old and new mains
# and the logical size.
TENANT_RESERVE_SHAPE_HELD = [
    "held->darwin_provisioning_uuid", "&held->darwin_evidence",
    "journal.operation_uuid", "new_uuid", "&graph->expected_main_identity",
    "&graph->staged_main_identity", "graph->logical_bytes",
]
# The effect's shared refusal of an ACTIVE operation other than the one the
# journal pins, and its two passes over every graph.
TENANT_RESERVE_POLICY_PIN = (
    "g_strcmp0(old_uuid,graph->old_provisioning_uuid)!=0")
TENANT_RESERVE_PASSES = "for(guintpass=0;pass<2;pass++)"
TENANT_RESERVE_SCOPE = "#if defined(__linux__) || defined(__APPLE__)"
TENANT_COMPANION_RUN = "wyl_fact_offline_restore_tenant_companion_sync_run"
TENANT_COMPANION_EFFECT = "tenant_companion_effect"
TENANT_COMPANION_HELPER = "tenant_darwin_companion_evidence"
TENANT_COMPANION_STORE = ("wyl_policy_store_tenant_restore_"
                          "companion_sync_with_effect")
TENANT_COMPANION_OPEN = "tenant_companion_open_graph"
TENANT_SETTER_CALL = ("wyl_policy_store_tenant_restore_replacement_"
                      "set_darwin_evidence")
TENANT_ROWS_LOAD = "wyl_policy_store_tenant_restore_replacement_rows_load"
# The Linux companion step's own shapes and link, which refuse off Linux.
# Local to the companion rules: the shared TENANT_UNPORTED_CALLS feeds the
# older rules, which these would not change.
TENANT_COMPANION_UNPORTED = (
    "wyl_fact_graph_restore_post_publish_reserved_shape_open",
    "wyl_fact_graph_restore_post_publish_shape_open",
    "wyl_fact_graph_restore_companion_link_post_publish_for_layout",
)
# The fourth to tenth arguments of the effect's Darwin shape: the held
# ACTIVE operation and its evidence, the restore operation, the graph's own
# reserved replacement, the old and new mains and the logical size.
TENANT_COMPANION_SHAPE_HELD = [
    "held->darwin_provisioning_uuid", "&held->darwin_evidence",
    "effect->journal->operation_uuid", "graph->replacement_provisioning_uuid",
    "&graph->expected_main_identity", "&graph->staged_main_identity",
    "graph->logical_bytes",
]
# The same arguments of the helper's shape, for the selected graph.
TENANT_COMPANION_HELPER_SHAPE_HELD = [
    "item->darwin_provisioning_uuid", "&item->darwin_evidence",
    "journal->operation_uuid", "graph->replacement_provisioning_uuid",
    "&graph->expected_main_identity", "&graph->staged_main_identity",
    "graph->logical_bytes",
]
TENANT_COMPANION_EQUAL = (
    "!g_bytes_equal(selected_row->darwin_operation_evidence,"
    "effect->darwin_evidence)")
TENANT_COMPANION_SYNCED = (
    'row->darwin_operation_evidence==NULL&&!g_str_equal(row->phase,'
    '"reserved")')
TENANT_COMPANION_BRANCH = re.compile(
    r"if\s*\(\s*rc\s*==\s*WYRELOG_E_OK\s*&&\s*"
    r"row->darwin_operation_evidence\s*==\s*NULL\s*\)\s*\{")
TENANT_COMPANION_SETTER_MAP = (
    "if(rc==WYRELOG_E_INVALID||rc==WYRELOG_E_NOT_FOUND||(rc==WYRELOG_E_OK"
    "&&result!=WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED&&result!="
    "WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY))rc=WYRELOG_E_POLICY;")
TENANT_COMPANION_AUTHORITY = (
    "wyl_fact_root_writer_lease_verify", "wyl_fact_graph_resolver_revalidate",
    "wyl_fact_root_writer_lease_authorizes_resolver", "check_runtime",
)
TENANT_COMPANION_REPLACEMENT = "graph->replacement_provisioning_uuid"
TENANT_COMPANION_OUT = (
    "*out_evidence=g_bytes_ref(row->darwin_operation_evidence);")
TENANT_COMPANION_RESERVED = '!g_str_equal(row->phase,"reserved")'
TENANT_COMPANION_REREAD = (
    "!g_bytes_equal(row->darwin_operation_evidence,bytes)")
TENANT_SELECT_RUN = "wyl_fact_offline_restore_tenant_select_replacements_run"
TENANT_SELECT_EFFECT = "tenant_select_effect"
TENANT_SELECT_HELPER = "tenant_darwin_select_evidence"
TENANT_SELECT_STORE = "wyl_policy_store_tenant_restore_select_with_effect"
EVIDENCE_EQUAL_CALL = "wyl_fact_graph_darwin_evidence_equal"
# The second to fourth arguments of the selection's rebind: the row's bytes
# decode against the graph's replacement and are re-encoded for the old
# ACTIVE operation and the old main, as FINALIZE will rebuild them.
TENANT_SELECT_REBIND_ARGS = [
    "graph->replacement_provisioning_uuid", "graph->old_provisioning_uuid",
    "graph->expected_main_identity.object",
]
TENANT_SELECT_LOOP = "for(guinti=0;rc==WYRELOG_E_OK&&i<graph_count;i++)"
TENANT_SELECT_ROW_LOOP = "for(guinti=0;i<rows->len;i++)"
# What the in-memory loop requires of each row and its held graph.
TENANT_SELECT_ROW_CHECKS = (
    "!g_str_equal(row->graph_id,graph->graph_id)",
    '!g_str_equal(row->phase,"companion_synced")',
    "row->darwin_operation_evidence==NULL",
    "g_bytes_get_size(row->darwin_operation_evidence)!="
    "WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE",
    "graph->old_provisioning_uuid==NULL",
    "g_strcmp0(item->darwin_provisioning_uuid,graph->old_provisioning_uuid)"
    "!=0",
)
TENANT_SELECT_HELPER_LENGTH = (
    "if(rc==WYRELOG_E_OK&&rows->len!=graph_count)rc=WYRELOG_E_POLICY;")
TENANT_SELECT_COPY = (
    "memcpy(compared.bytes,g_bytes_get_data(row->darwin_operation_evidence,"
    "NULL),sizeofcompared.bytes);")
TENANT_SELECT_RUNTIME_STMT = "if(rc==WYRELOG_E_OK)rc=check_runtime("
TENANT_SELECT_SHAPE_STMT = (
    "if(rc==WYRELOG_E_OK)rc=darwin_post_publish_refusal(" + GRAPH_SHAPE + "(")
TENANT_SELECT_COMPARE_STMT = (
    "if(rc==WYRELOG_E_OK)rc=darwin_post_publish_refusal(" + COMPARE_CALL
    + "(")
TENANT_SELECT_OUT = "*out_rows=g_steal_pointer(&rows);"
TENANT_SELECT_OUT_NULL = "*out_rows=NULL;"
TENANT_SELECT_INIT = ".darwin_rows=darwin_rows"
TENANT_SELECT_LENGTHS = (
    "if(rows->len!=effect->binding.graph_count||effect->darwin_rows==NULL"
    "||effect->darwin_rows->len!=rows->len)returnWYRELOG_E_POLICY;")
TENANT_SELECT_COMPARED_ROW = (
    "*compared=g_ptr_array_index((GPtrArray*)effect->darwin_rows,i);")
TENANT_SELECT_EQUAL = (
    "!g_bytes_equal(row->darwin_operation_evidence,"
    "compared->darwin_operation_evidence)")
TENANT_SELECTED_PROVENANCE = "tenant_darwin_selected_provenance_load"
TENANT_SELECTED_PROVENANCE_ALL = "tenant_darwin_selected_provenance_load_all"
TENANT_V7_REACQUIRE = "wyl_policy_store_tenant_restore_reacquire_v7_prove"
TENANT_ACTIVE_PROVENANCE = "tenant_darwin_active_provenance_load"
TENANT_ACTIVE_PROVENANCE_ALL = "tenant_darwin_active_provenance_load_all"
TENANT_V8_REACQUIRE = "wyl_policy_store_tenant_restore_reacquire_v8_prove"
# The tenant runs open on macOS that read every graph's evidence before
# they quiesce or open one, each as (run, anchors, transactional, loader,
# after): the run calls the one load named, never the other or either
# per-graph load, and the load must follow the first call of each of
# ``after``, precede every quiesce, the first call of each anchor and, in
# a transactional run, the first tenant store _with_effect call, and each
# of them must be present.  Before selection the load reads the ACTIVE
# records; from v7 on, when none is left, the restore_selected ones; after
# promotion, at v8, the ACTIVE records of the replacement.  Each later unit
# that opens a run adds it here.
TENANT_APPLE_RUNS = (
    (TENANT_BIND_RUN, (TENANT_OPEN_CALL,), True, TENANT_PROVENANCE_ALL, ()),
    (TENANT_STEP_RUN, (TENANT_OPEN_CALL,), True, TENANT_PROVENANCE_ALL, ()),
    (TENANT_V5_PROVE, (OPEN_GRAPH_DIRECTORY,), False, TENANT_PROVENANCE_ALL,
     ()),
    (TENANT_RESERVE_RUN, (OPEN_GRAPH_DIRECTORY,), True, TENANT_PROVENANCE_ALL,
     ()),
    (TENANT_COMPANION_RUN, (OPEN_GRAPH_DIRECTORY,), True,
     TENANT_PROVENANCE_ALL, ()),
    (TENANT_SELECT_RUN, (OPEN_GRAPH_DIRECTORY,), True, TENANT_PROVENANCE_ALL,
     ()),
    (TENANT_V7_PROVE, (OPEN_GRAPH_DIRECTORY,), False,
     TENANT_SELECTED_PROVENANCE_ALL, (TENANT_V7_REACQUIRE,)),
    ("wyl_fact_offline_restore_tenant_finalize_graph_run",
     (OPEN_GRAPH_DIRECTORY,
      "wyl_policy_store_tenant_restore_selected_finalize_step"), False,
     TENANT_SELECTED_PROVENANCE_ALL, ()),
    ("wyl_fact_offline_restore_tenant_promote_run",
     (OPEN_GRAPH_DIRECTORY,
      "wyl_policy_store_tenant_restore_selected_promote_with_effect"), False,
     TENANT_SELECTED_PROVENANCE_ALL, ()),
    ("wyl_fact_offline_restore_tenant_commit_v8_prove_terminal",
     (OPEN_GRAPH_DIRECTORY,), False, TENANT_ACTIVE_PROVENANCE_ALL,
     (TENANT_V8_REACQUIRE,)),
)
TENANT_HELD_ALLOC = re.compile(
    r"(?<![\w])held\s*=\s*g_try_new0\s*\(\s*TenantBindGraph\b")
TENANT_HELD_ANY_ALLOC = re.compile(
    r"(?<![\w])g_try_new0\s*\(\s*TenantBindGraph\b")
TENANT_HELD_NULL_TEST = re.compile(r"\s*if\s*\(\s*held\s*==\s*NULL\s*\)")
TENANT_COUNT_ASSIGN = re.compile(
    r"(?<![\w.>])(?:([A-Za-z_]\w*)\s+)?(graph_count)\s*=(?!=)")
DEFINITION_NAME = re.compile(
    r"^(?:[A-Za-z_][\w \t*]*\n|[A-Za-z_][\w \t*]*[ \t*])"
    r"([A-Za-z_]\w*)\s*\(", re.M)
TENANT_SYNC_STALE_BUSY = (
    "if(rc==WYRELOG_E_OK&&g_strcmp0(uuid,"
    "held->darwin_provisioning_uuid)!=0)rc=WYRELOG_E_BUSY;"
)
# Each op of tenant_commit_step_run, the infix of its two store calls
# wyl_policy_store_tenant_restore_<infix>_step_with_effect, and the effect
# functions the op must reach (cross-checked against the derived closure).
TENANT_STEP_OPS = (
    ("SYNC_STAGED", "sync_staged",
     ("tenant_sync_staged_effect", "tenant_bind_effect",
      "tenant_bind_prove_graph")),
    ("RETAIN", "retain",
     ("tenant_retain_effect", "tenant_retain_prove_graph")),
    ("SYNC_ROLLBACK_FILE", "sync_rollback",
     ("tenant_sync_rollback_effect", "tenant_retain_prove_graph")),
    ("SYNC_RETAIN_DIR", "sync_retain_dir",
     ("tenant_sync_rollback_effect", "tenant_retain_prove_graph")),
    ("PUBLISH", "publish",
     ("tenant_publish_effect", "tenant_publish_prove_published",
      "tenant_retain_prove_graph")),
    ("SYNC_PUBLISH_DIR", "sync_publish_dir",
     ("tenant_publish_effect", "tenant_publish_prove_published",
      "tenant_retain_prove_graph")),
)
TENANT_OP_PREFIX = "WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_"
# Calls that do not prove a one-link Darwin main: the name-only provisioned
# capture and execute, and the Linux-only tenant and cleanup shapes, which
# refuse off Linux.  A function that names one outside the #else of an
# #ifdef __APPLE__ arm is not ported to macOS.
TENANT_UNPORTED_CALLS = (
    PLAIN_CALLS[0], EXECUTE_PLAIN_CALLS[0],
    "wyl_fact_graph_restore_tenant_post_publish_shape_open",
    TENANT_RESERVED_LINUX_SHAPE,
    LINUX_CLEANUP_SHAPE_CALL, LINUX_CLEANUP_EXECUTE_CALL, DUAL_WITNESS_CALL,
)
TENANT_INTERIM_FORM = re.compile(
    r"if\((?:operation!=" + TENANT_OP_PREFIX + r"[A-Z_]+&&)*operation!="
    + TENANT_OP_PREFIX + r"[A-Z_]+\)\{\(void\)drain_timeout_us;"
    r"returnWYRELOG_E_POLICY;\}"
)


def enclosing_conditionals(source: str, name: str) -> list[tuple[str, bool]]:
    """The conditionals open where the definition of ``name`` starts,
    outermost first, each as its ``#if``-family line and whether an
    ``#else`` or ``#elif`` of it has been passed."""
    start, _ = function_definition(source, name)
    stack: list[tuple[str, bool]] = []
    for line in source[:start].splitlines():
        if "#" not in line:
            continue
        if re.match(r"^\s*#\s*if", line):
            stack.append((line.strip(), False))
        elif re.match(r"^\s*#\s*el", line) and stack:
            stack[-1] = (stack[-1][0], True)
        elif re.match(r"^\s*#\s*endif", line) and stack:
            stack.pop()
    return stack


def check_apple_only(source: str, name: str, code: str) -> str:
    """The body of ``name``, which the true arm of an ``#ifdef __APPLE__``
    must directly enclose."""
    stack = enclosing_conditionals(source, name)
    if not stack or stack[-1] != ("#ifdef __APPLE__", False):
        raise ContractError(
            f"{code}: {name} must be defined directly inside the true arm"
            " of an #ifdef __APPLE__"
        )
    return function_body(source, name)


def call_arguments(text: str, name: str) -> list[str]:
    """The arguments of the first call of ``name``, whitespace removed."""
    start = first_call(text, name)
    if start < 0:
        return []
    index = text.index("(", start) + 1
    depth = 0
    current: list[str] = []
    arguments: list[str] = []
    while index < len(text):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                break
            depth -= 1
        elif char == "," and depth == 0:
            arguments.append(flat("".join(current)))
            current = []
            index += 1
            continue
        current.append(char)
        index += 1
    arguments.append(flat("".join(current)))
    return arguments


def check_tenant_bind_rules(source: str) -> None:
    body = function_body(source, TENANT_BIND_RUN)
    check_refusing_gate(body, TENANT_BIND_RUN, "E_TENANT_BIND_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_BIND_GATE: {TENANT_BIND_RUN} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS a tenant bind must refuse before it reads anything"
        )

    prove = function_body(source, TENANT_BIND_PROVE)
    arms = apple_arms(prove)
    if len(arms) != 1:
        raise ContractError(
            f"E_TENANT_BIND_ARM: {TENANT_BIND_PROVE} has {len(arms)}"
            " #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    for direct in ROUTE_FORBIDDEN + FORBIDDEN_CALLS:
        if count_calls(apple, direct) != 0:
            raise ContractError(
                f"E_TENANT_BIND_ARM: the Darwin arm of {TENANT_BIND_PROVE}"
                f" calls {direct}, not {TENANT_CAPTURE}"
            )
    stale = flat(apple).find(TENANT_STALE_BUSY)
    helper = flat(apple).find(TENANT_CAPTURE + "(")
    if (count_calls(apple, TENANT_CAPTURE) != 1 or stale < 0
            or helper < stale):
        raise ContractError(
            f"E_TENANT_BIND_ARM: the Darwin arm of {TENANT_BIND_PROVE} must"
            " refuse a stale ACTIVE operation with WYRELOG_E_BUSY and then"
            f" call {TENANT_CAPTURE} exactly once"
        )
    if (count_calls(other, PLAIN_CALLS[0]) != 1
            or count_calls(prove, PLAIN_CALLS[0]) != 1
            or count_calls(prove, TENANT_CAPTURE) != 1):
        raise ContractError(
            f"E_TENANT_BIND_ARM: the #else arm of {TENANT_BIND_PROVE} must"
            f" keep its one {PLAIN_CALLS[0]} call, and neither call may"
            " appear outside the arms"
        )

    load = check_apple_only(source, TENANT_PROVENANCE, "E_TENANT_PROVENANCE")
    arguments = call_arguments(load, DECODE_CALL)
    if (count_calls(load, PROVISIONING_LIST_CALL) != 1
            or count_calls(load, DECODE_CALL) != 1
            or not TENANT_ACTIVE.search(load)
            or len(arguments) < 3 or arguments[2] != "row->op_uuid"):
        raise ContractError(
            f"E_TENANT_PROVENANCE: {TENANT_PROVENANCE} must call"
            f" {PROVISIONING_LIST_CALL} and {DECODE_CALL} exactly once each,"
            " name WYL_POLICY_GRAPH_PROVISIONING_ACTIVE, and decode against"
            " row->op_uuid"
        )

    helper_body = check_apple_only(source, TENANT_CAPTURE,
                                   "E_TENANT_CAPTURE_HELPER")
    if count_calls(helper_body, EVIDENCE_CALL) != 1 or any(
            count_calls(helper_body, plain) != 0
            for plain in FORBIDDEN_CALLS):
        raise ContractError(
            f"E_TENANT_CAPTURE_HELPER: {TENANT_CAPTURE} must call"
            f" {EVIDENCE_CALL} exactly once and no plain provider form"
        )

    load_all = check_apple_only(source, TENANT_PROVENANCE_ALL,
                                "E_TENANT_PROVENANCE")
    if count_calls(load_all, TENANT_PROVENANCE) != 1:
        raise ContractError(
            f"E_TENANT_PROVENANCE: {TENANT_PROVENANCE_ALL} must call"
            f" {TENANT_PROVENANCE} exactly once"
        )

    helper_body = check_apple_only(source, TENANT_EXECUTE,
                                   "E_TENANT_EXECUTE_HELPER")
    if count_calls(helper_body, EXECUTE_EVIDENCE_CALL) != 1 or any(
            count_calls(helper_body, plain) != 0
            for plain in FORBIDDEN_CALLS):
        raise ContractError(
            f"E_TENANT_EXECUTE_HELPER: {TENANT_EXECUTE} must call"
            f" {EXECUTE_EVIDENCE_CALL} exactly once and no plain provider"
            " form"
        )

    for run, anchors, transactional, loader, after in TENANT_APPLE_RUNS:
        check_tenant_run_provenance(source, run, anchors, transactional,
                                    loader, after)


def check_tenant_run_provenance(source: str, run: str,
                                anchors: tuple[str, ...],
                                transactional: bool, loader: str,
                                after: tuple[str, ...]) -> None:
    """E_TENANT_RUN_PROVENANCE_ORDER for one run of TENANT_APPLE_RUNS."""
    body = function_body(source, run)
    split = gate_arms(body, run, "E_TENANT_RUN_PROVENANCE_ORDER")
    shared = "" if split is None or split[2] is None else split[2]
    darwin = "\n".join(arm for arm, _ in apple_arms(shared))
    others = [name for name in (TENANT_PROVENANCE_ALL,
                                TENANT_SELECTED_PROVENANCE_ALL,
                                TENANT_ACTIVE_PROVENANCE_ALL,
                                TENANT_PROVENANCE, TENANT_SELECTED_PROVENANCE,
                                TENANT_ACTIVE_PROVENANCE)
              if name != loader]
    if (count_calls(shared, loader) != 1
            or count_calls(darwin, loader) != 1
            or any(count_calls(body, name) != 0 for name in others)
            or count_calls(shared, TENANT_CLEAR) != 1
            or count_calls(darwin, TENANT_CLEAR) != 1):
        raise ContractError(
            f"E_TENANT_RUN_PROVENANCE_ORDER: {run} must call {loader} and"
            f" {TENANT_CLEAR} exactly once each, inside #ifdef __APPLE__"
            f" arms, and {', '.join(others)} never"
        )
    if not tenant_clear_unconditional(shared):
        raise ContractError(
            f"E_TENANT_RUN_PROVENANCE_ORDER: {run} must call {TENANT_CLEAR}"
            " as a statement of its own directly in an unconditional"
            f" ``{TENANT_CLEANUP_FOR}`` loop, so every refusal after the"
            " evidence read releases it"
        )
    loaded = first_call(shared, loader)
    effect = TENANT_EFFECT_CALL.search(shared)
    quiesced = [at for at in (first_call(shared, name)
                              for name in TENANT_QUIESCE_CALLS) if at >= 0]
    anchored = [first_call(shared, name) for name in anchors]
    if transactional:
        anchored.append(-1 if effect is None else effect.start())
    preceding = [first_call(shared, name) for name in after]
    if (not quiesced or any(at < 0 for at in anchored + preceding)
            or any(loaded > at for at in quiesced + anchored)
            or any(loaded < at for at in preceding)):
        raise ContractError(
            f"E_TENANT_RUN_PROVENANCE_ORDER: {run} must call {loader}"
            + "".join(f" after its first {name} call," for name in after)
            + " before it quiesces or opens any graph and, when it has one,"
            " before the tenant store transaction"
        )


TENANT_CLEANUP_FOR = "for (guint i = 0; i < graph_count; i++)"
# The v8 tail's loop reads ``held != NULL && i < graph_count``: graph_count
# is 0 whenever held is NULL, so the extra test skips no held graph.
TENANT_CLEANUP_HEAD = re.compile(
    r"for\s*\(\s*guint\s+i\s*=\s*0\s*;\s*(?:held\s*!=\s*NULL\s*&&\s*)?"
    r"i\s*<\s*graph_count\s*;\s*i\s*\+\+\s*\)\s*$")


def starts_statement(text: str, at: int) -> bool:
    """Whether a statement starts at ``at``: the code before it ends with a
    statement or block boundary, not a condition."""
    before = text[:at].rstrip()
    return not before or before[-1] in ";{}"


def tenant_clear_unconditional(shared: str) -> bool:
    """Whether the one TENANT_CLEAR call of ``shared`` is a bare statement
    directly in the braced body of a top-level TENANT_CLEANUP_FOR loop that
    is itself a bare statement: preprocessor lines aside, no ``if`` or
    other block stands between it and that loop."""
    text = re.sub(r"^\s*#[^\n]*$", "", shared, flags=re.M)
    call = first_call(text, TENANT_CLEAR)
    if call < 0 or not starts_statement(text, call):
        return False
    depth = 0
    for index in range(call - 1, -1, -1):
        if text[index] == "}":
            depth += 1
        elif text[index] == "{":
            if depth == 0:
                break
            depth -= 1
    else:
        return False
    head = TENANT_CLEANUP_HEAD.search(text[:index])
    return (head is not None and starts_statement(text, head.start())
            and text[:head.start()].count("{")
            == text[:head.start()].count("}"))


def outside_apple_else(body: str) -> str:
    """``body`` without the ``#else`` arms of its top-level ``#ifdef
    __APPLE__`` blocks: the text that runs, or would run, on macOS."""
    kept: list[str] = []
    depth = 0
    skipping: int | None = None
    for line in body.splitlines():
        if re.match(r"^\s*#\s*if", line):
            depth += 1
            if depth == 1 and re.match(r"^\s*#\s*ifdef\s+__APPLE__\s*$",
                                       line):
                skipping = 0
            continue
        if re.match(r"^\s*#\s*endif", line):
            if depth == 1:
                skipping = None
            depth -= 1
            continue
        if depth == 1 and skipping is not None and re.match(
                r"^\s*#\s*else\s*$", line):
            skipping = 1
            continue
        if skipping == 1:
            continue
        kept.append(line)
    return "\n".join(kept)


def tenant_ported(source: str, name: str) -> bool:
    text = outside_apple_else(function_body(source, name))
    return all(count_calls(text, call) == 0
               for call in TENANT_UNPORTED_CALLS)


C_KEYWORDS = frozenset((
    "if", "for", "while", "switch", "return", "sizeof", "do", "else",
    "case", "goto", "defined",
))


def tenant_closure(source: str, root: str) -> set[str]:
    """``root`` and every function defined in ``source`` that it reaches by
    name, whatever its name: a helper outside the tenant_* family is
    followed too, so an unported call cannot hide behind it."""
    seen: set[str] = set()
    missing: set[str] = set()
    pending = [root]
    while pending:
        name = pending.pop()
        if name in seen or name in missing:
            continue
        try:
            body = function_body(source, name)
        except ContractError:
            # Not defined here: a library call, a macro, or a function
            # pointer such as tenant_retain_checkpoint.
            if name == root:
                raise
            missing.add(name)
            continue
        seen.add(name)
        pending.extend(name for name in re.findall(
            r"(?<![\w])([A-Za-z_]\w*)\s*\(", body)
            if name not in C_KEYWORDS)
    return seen


def check_tenant_sync_arms(source: str) -> None:
    """E_TENANT_SYNC_STAGED_ARM: the three Darwin arms of the stage sync."""
    effect = function_body(source, TENANT_SYNC_EFFECT)
    arms = apple_arms(effect)
    shapes = ((TENANT_CAPTURE, PLAIN_CALLS[0]),
              (TENANT_EXECUTE, EXECUTE_PLAIN_CALLS[0]),
              (TENANT_CAPTURE, PLAIN_CALLS[0]))
    if len(arms) != len(shapes) or any(
            count_calls(arm, helper) != 1 or count_calls(other, plain) != 1
            or any(count_calls(arm, direct) != 0
                   for direct in ROUTE_FORBIDDEN + FORBIDDEN_CALLS)
            for (arm, other), (helper, plain) in zip(arms, shapes)):
        raise ContractError(
            f"E_TENANT_SYNC_STAGED_ARM: {TENANT_SYNC_EFFECT} must have three"
            f" #ifdef __APPLE__ arms, calling {TENANT_CAPTURE},"
            f" {TENANT_EXECUTE} and {TENANT_CAPTURE} once each and no"
            " provider form directly, each #else keeping its one name-only"
            " call"
        )
    stale = flat(arms[0][0]).find(TENANT_SYNC_STALE_BUSY)
    if stale < 0 or flat(arms[0][0]).find(TENANT_CAPTURE + "(") < stale:
        raise ContractError(
            f"E_TENANT_SYNC_STAGED_ARM: the first Darwin arm of"
            f" {TENANT_SYNC_EFFECT} must refuse a stale ACTIVE operation"
            f" with WYRELOG_E_BUSY before it calls {TENANT_CAPTURE}"
        )
    if (count_calls(effect, PLAIN_CALLS[0]) != 2
            or count_calls(effect, EXECUTE_PLAIN_CALLS[0]) != 1
            or count_calls(effect, TENANT_CAPTURE) != 2
            or count_calls(effect, TENANT_EXECUTE) != 1):
        raise ContractError(
            f"E_TENANT_SYNC_STAGED_ARM: {TENANT_SYNC_EFFECT} names a"
            " provisioned capture or execute outside its arms"
        )


def check_tenant_retain_prove_arm(source: str) -> None:
    """E_TENANT_RETAIN_PROVE_ARM: the Darwin arm of the shared proof of the
    RETAIN and rollback-side steps."""
    prove = function_body(source, TENANT_RETAIN_PROVE)
    arms = apple_arms(prove)
    if len(arms) != 1:
        raise ContractError(
            f"E_TENANT_RETAIN_PROVE_ARM: {TENANT_RETAIN_PROVE} has"
            f" {len(arms)} #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    for direct in ROUTE_FORBIDDEN + FORBIDDEN_CALLS:
        if count_calls(apple, direct) != 0:
            raise ContractError(
                f"E_TENANT_RETAIN_PROVE_ARM: the Darwin arm of"
                f" {TENANT_RETAIN_PROVE} calls {direct}, not {TENANT_CAPTURE}"
            )
    stale = flat(apple).find(TENANT_STALE_BUSY)
    helper = flat(apple).find(TENANT_CAPTURE + "(")
    arguments = call_arguments(apple, TENANT_CAPTURE)
    if (count_calls(apple, TENANT_CAPTURE) != 1 or stale < 0
            or helper < stale or len(arguments) < 3
            or arguments[2] != "slot"):
        raise ContractError(
            f"E_TENANT_RETAIN_PROVE_ARM: the Darwin arm of"
            f" {TENANT_RETAIN_PROVE} must refuse a stale ACTIVE operation"
            f" with WYRELOG_E_BUSY and then call {TENANT_CAPTURE} exactly"
            " once, at the caller's slot"
        )
    if (count_calls(other, PLAIN_CALLS[0]) != 1
            or count_calls(prove, PLAIN_CALLS[0]) != 1
            or count_calls(prove, TENANT_CAPTURE) != 1):
        raise ContractError(
            f"E_TENANT_RETAIN_PROVE_ARM: the #else arm of"
            f" {TENANT_RETAIN_PROVE} must keep its one {PLAIN_CALLS[0]}"
            " call, and neither call may appear outside the arms"
        )


def check_tenant_retain_arms(source: str) -> None:
    """E_TENANT_RETAIN_ARM: the three Darwin executes of the RETAIN
    transaction, each after a proof by evidence."""
    effect = function_body(source, TENANT_RETAIN_EFFECT)
    arms = apple_arms(effect)
    ops = [TENANT_OP_PREFIX + op for op in TENANT_RETAIN_ARM_OPS]
    if len(arms) != len(ops) or any(
            count_calls(arm, TENANT_EXECUTE) != 1
            or call_arguments(arm, TENANT_EXECUTE)[2:4] != [observed, op]
            or count_calls(arm, TENANT_CAPTURE) != 0
            or count_calls(arm, TENANT_RETAIN_PROVE) != 0
            or count_calls(other, EXECUTE_PLAIN_CALLS[0]) != 1
            or any(count_calls(arm, direct) != 0
                   for direct in ROUTE_FORBIDDEN + FORBIDDEN_CALLS)
            for (arm, other), observed, op in zip(
                arms, TENANT_RETAIN_ARM_OBSERVED, ops)):
        raise ContractError(
            f"E_TENANT_RETAIN_ARM: {TENANT_RETAIN_EFFECT} must have three"
            f" #ifdef __APPLE__ arms, each calling {TENANT_EXECUTE} once,"
            f" for {', '.join(TENANT_RETAIN_ARM_OPS)} in that order on"
            f" {', '.join(TENANT_RETAIN_ARM_OBSERVED)}, and no"
            f" capture, {TENANT_RETAIN_PROVE} or provider form directly,"
            " each #else keeping its one name-only execute"
        )
    if (count_calls(effect, EXECUTE_PLAIN_CALLS[0]) != len(ops)
            or count_calls(effect, TENANT_EXECUTE) != len(ops)):
        raise ContractError(
            f"E_TENANT_RETAIN_ARM: {TENANT_RETAIN_EFFECT} names a"
            " provisioned execute outside its arms"
        )
    starts = [match.start() for match in re.finditer(
        r"^\s*#\s*ifdef\s+__APPLE__\s*$", effect, re.M)]
    bounds = [0] + starts
    if len(starts) != len(ops) or any(
            count_calls(effect[bounds[index]:bounds[index + 1]],
                        TENANT_RETAIN_PROVE) == 0
            for index in range(len(ops))):
        raise ContractError(
            f"E_TENANT_RETAIN_ARM: each Darwin arm of {TENANT_RETAIN_EFFECT}"
            f" must follow a {TENANT_RETAIN_PROVE} call made after the arm"
            " before it"
        )


def check_tenant_rollback_arm(source: str) -> None:
    """E_TENANT_SYNC_ROLLBACK_ARM: the Darwin execute of the rollback-side
    syncs."""
    effect = function_body(source, TENANT_ROLLBACK_EFFECT)
    arms = apple_arms(effect)
    if len(arms) != 1 or any(
            count_calls(arm, TENANT_EXECUTE) != 1
            or call_arguments(arm, TENANT_EXECUTE)[3:4] != ["operations[j]"]
            or count_calls(arm, TENANT_CAPTURE) != 0
            or count_calls(other, EXECUTE_PLAIN_CALLS[0]) != 1
            or any(count_calls(arm, direct) != 0
                   for direct in ROUTE_FORBIDDEN + FORBIDDEN_CALLS)
            for arm, other in arms):
        raise ContractError(
            f"E_TENANT_SYNC_ROLLBACK_ARM: {TENANT_ROLLBACK_EFFECT} must have"
            f" one #ifdef __APPLE__ arm calling {TENANT_EXECUTE} once with"
            " operations[j] and no provider form directly, its #else keeping"
            " its one name-only execute"
        )
    if (count_calls(effect, EXECUTE_PLAIN_CALLS[0]) != 1
            or count_calls(effect, TENANT_EXECUTE) != 1):
        raise ContractError(
            f"E_TENANT_SYNC_ROLLBACK_ARM: {TENANT_ROLLBACK_EFFECT} names a"
            " provisioned execute outside its arm"
        )


def check_tenant_publish_prove_arm(source: str) -> None:
    """E_TENANT_PUBLISH_PROVE_ARM: the three Darwin arms of the proof of a
    published tenant graph."""
    prove = function_body(source, TENANT_PUBLISH_PROVE)
    arms = apple_arms(prove)
    if len(arms) != 3:
        raise ContractError(
            f"E_TENANT_PUBLISH_PROVE_ARM: {TENANT_PUBLISH_PROVE} has"
            f" {len(arms)} #ifdef __APPLE__ arms, expected 3"
        )
    banned = ROUTE_FORBIDDEN + FORBIDDEN_CALLS + TENANT_UNPORTED_CALLS
    for apple, _ in arms:
        for direct in banned:
            if count_calls(apple, direct) != 0:
                raise ContractError(
                    f"E_TENANT_PUBLISH_PROVE_ARM: a Darwin arm of"
                    f" {TENANT_PUBLISH_PROVE} calls {direct}"
                )

    def shaped(apple: str) -> bool:
        refusal = call_arguments(apple, TENANT_SHAPE_REFUSAL)
        return (count_calls(apple, UNRESERVED_SHAPE) == 1
                and count_calls(apple, TENANT_SHAPE_REFUSAL) == 1
                and len(refusal) == 1
                and refusal[0].startswith(UNRESERVED_SHAPE + "(")
                and call_arguments(apple, UNRESERVED_SHAPE)[3:9]
                == TENANT_SHAPE_HELD
                and count_calls(apple, TENANT_CAPTURE) == 0)
    (first, first_else), (second, second_else), (third, third_else) = arms
    capture = call_arguments(second, TENANT_CAPTURE)
    if (not shaped(first) or not shaped(third)
            or count_calls(second, TENANT_CAPTURE) != 1
            or capture[2:3] != [
                "WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK"]
            or count_calls(second, UNRESERVED_SHAPE) != 0):
        raise ContractError(
            f"E_TENANT_PUBLISH_PROVE_ARM: {TENANT_PUBLISH_PROVE} must prove"
            f" by {UNRESERVED_SHAPE} wrapped in {TENANT_SHAPE_REFUSAL}, with"
            " the held operation and evidence, the restore operation, the"
            " old and new mains and the logical size, then by"
            f" {TENANT_CAPTURE} at RETAINED_ROLLBACK, then by the shape"
            " again, one call in each Darwin arm"
        )
    stale = flat(first).find(TENANT_STALE_BUSY)
    if stale < 0 or flat(first).find(TENANT_SHAPE_REFUSAL + "(") < stale:
        raise ContractError(
            f"E_TENANT_PUBLISH_PROVE_ARM: the first Darwin arm of"
            f" {TENANT_PUBLISH_PROVE} must refuse a stale ACTIVE operation"
            f" with WYRELOG_E_BUSY before the first shape"
        )
    if (count_calls(first_else, TENANT_LINUX_SHAPE) != 1
            or count_calls(second_else, PLAIN_CALLS[0]) != 1
            or count_calls(third_else, TENANT_LINUX_SHAPE) != 1
            or count_calls(prove, TENANT_LINUX_SHAPE) != 2
            or count_calls(prove, UNRESERVED_SHAPE) != 2
            or count_calls(prove, PLAIN_CALLS[0]) != 1
            or count_calls(prove, TENANT_CAPTURE) != 1):
        raise ContractError(
            f"E_TENANT_PUBLISH_PROVE_ARM: each #else arm of"
            f" {TENANT_PUBLISH_PROVE} must keep its one Linux call, the"
            f" Linux shape, {PLAIN_CALLS[0]} and the Linux shape in that"
            " order, and no shape or capture may appear outside the arms"
        )


def check_tenant_publish_arms(source: str) -> None:
    """E_TENANT_PUBLISH_ARM: the three Darwin executes of the PUBLISH and
    SYNC_PUBLISH_DIR transactions, each after a proof by evidence."""
    effect = function_body(source, TENANT_PUBLISH_EFFECT)
    arms = apple_arms(effect)
    ops = TENANT_PUBLISH_ARM_OPS
    if len(arms) != len(ops) or any(
            count_calls(arm, TENANT_EXECUTE) != 1
            or call_arguments(arm, TENANT_EXECUTE)[2:4] != ["&observed", op]
            or count_calls(arm, TENANT_CAPTURE) != 0
            or count_calls(arm, TENANT_RETAIN_PROVE) != 0
            or count_calls(arm, TENANT_PUBLISH_PROVE) != 0
            or count_calls(other, EXECUTE_PLAIN_CALLS[0]) != 1
            or any(count_calls(arm, direct) != 0
                   for direct in ROUTE_FORBIDDEN + FORBIDDEN_CALLS
                   + TENANT_UNPORTED_CALLS)
            for (arm, other), op in zip(arms, ops)):
        raise ContractError(
            f"E_TENANT_PUBLISH_ARM: {TENANT_PUBLISH_EFFECT} must have three"
            f" #ifdef __APPLE__ arms, each calling {TENANT_EXECUTE} once on"
            f" &observed, with {', '.join(ops)} in that order, and no"
            " capture, proof or provider form directly, each #else keeping"
            " its one name-only execute"
        )
    if (count_calls(effect, EXECUTE_PLAIN_CALLS[0]) != len(ops)
            or count_calls(effect, TENANT_EXECUTE) != len(ops)):
        raise ContractError(
            f"E_TENANT_PUBLISH_ARM: {TENANT_PUBLISH_EFFECT} names a"
            " provisioned execute outside its arms"
        )
    starts = [match.start() for match in re.finditer(
        r"^\s*#\s*ifdef\s+__APPLE__\s*$", effect, re.M)]
    bounds = [0] + starts
    if len(starts) != len(ops) or any(
            count_calls(effect[bounds[index]:bounds[index + 1]],
                        TENANT_RETAIN_PROVE) == 0
            and count_calls(effect[bounds[index]:bounds[index + 1]],
                            TENANT_PUBLISH_PROVE) == 0
            for index in range(len(ops))):
        raise ContractError(
            f"E_TENANT_PUBLISH_ARM: each Darwin arm of"
            f" {TENANT_PUBLISH_EFFECT} must follow a {TENANT_RETAIN_PROVE}"
            f" or {TENANT_PUBLISH_PROVE} call made after the arm before it"
        )


def check_tenant_step_rules(source: str) -> None:
    body = function_body(source, TENANT_STEP_RUN)
    shared = check_refusing_gate(body, TENANT_STEP_RUN, "E_TENANT_STEP_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_STEP_GATE: {TENANT_STEP_RUN} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS a tenant step must refuse before it reads anything"
        )
    check_tenant_sync_arms(source)
    check_tenant_retain_prove_arm(source)
    check_tenant_retain_arms(source)
    check_tenant_rollback_arm(source)
    check_tenant_publish_prove_arm(source)
    check_tenant_publish_arms(source)

    all_ops = [op for op, _, _ in TENANT_STEP_OPS]
    interim = [(arm, other) for arm, other in apple_arms(shared)
               if re.search(r"\boperation\b", arm)]
    admitted = list(all_ops)
    if interim:
        lines = [line.strip() for line in shared.splitlines() if line.strip()]
        arm, other = interim[0]
        listed = re.findall(r"operation!=" + TENANT_OP_PREFIX
                            + r"([A-Z_]+)", flat(arm))
        if (len(interim) != 1 or not lines
                or lines[0] != "#ifdef __APPLE__"
                or apple_arms(shared)[0][0] != arm or flat(other)
                or not TENANT_INTERIM_FORM.fullmatch(flat(arm))
                or len(set(listed)) != len(listed)
                or not set(listed) <= set(all_ops)
                or "SYNC_STAGED" not in listed
                or set(listed) == set(all_ops)):
            raise ContractError(
                f"E_TENANT_STEP_INTERIM: the #else of the gate of"
                f" {TENANT_STEP_RUN} must open with one #ifdef __APPLE__"
                " refusal, if (operation != <admitted> && ...) { (void)"
                " drain_timeout_us; return WYRELOG_E_POLICY; }, before any"
                " other statement, admitting SYNC_STAGED and not every op;"
                " once every op is admitted the refusal must be gone"
            )
        admitted = listed

    for op, infix, expected in TENANT_STEP_OPS:
        store_call = ("wyl_policy_store_tenant_restore_" + infix
                      + "_step_with_effect")
        roots = set()
        calls = [match.start() for match in re.finditer(
            r"(?<![\w])" + store_call + r"\s*\(", shared)]
        for at in calls:
            arguments = call_arguments(shared[at:], store_call)
            roots.add(arguments[4] if len(arguments) > 4 else "")
        closure = (tenant_closure(source, next(iter(roots)))
                   if len(calls) == 2 and len(roots) == 1 else set())
        if not closure or expected[0] not in roots or not set(
                expected) <= closure:
            raise ContractError(
                f"E_TENANT_STEP_EFFECTS: {TENANT_STEP_RUN} must call"
                f" {store_call} twice with {expected[0]}, which must reach"
                f" {', '.join(expected[1:]) or 'nothing else'}"
            )
        unported = sorted(name for name in closure
                          if not tenant_ported(source, name))
        if op in admitted and unported:
            raise ContractError(
                f"E_TENANT_STEP_PORTED: {TENANT_STEP_RUN} admits {op} on"
                f" macOS, but {', '.join(unported)} still names a call that"
                " does not prove a one-link Darwin main"
            )
        if op not in admitted and not unported:
            raise ContractError(
                f"E_TENANT_STEP_INTERIM_STALE: every effect {op} reaches is"
                f" ported, but {TENANT_STEP_RUN} still refuses it on macOS"
            )


def check_tenant_v5_prove_rules(source: str) -> None:
    """The tenant completion proof, opened to macOS in place (#1303 U6-5)."""
    body = function_body(source, TENANT_V5_PROVE)
    shared = check_refusing_gate(body, TENANT_V5_PROVE,
                                 "E_TENANT_V5_PROVE_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_V5_PROVE_GATE: {TENANT_V5_PROVE} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS the proof must refuse before it reads anything"
        )

    arms = apple_arms(shared)
    if len(arms) != 4:
        raise ContractError(
            f"E_TENANT_V5_PROVE_ARM: the #else of the gate of"
            f" {TENANT_V5_PROVE} has {len(arms)} #ifdef __APPLE__ arms,"
            " expected 4: the evidence read, the anchor, the shape and the"
            " clear"
        )
    banned = ROUTE_FORBIDDEN + FORBIDDEN_CALLS + TENANT_UNPORTED_CALLS
    for apple, _ in arms:
        for direct in banned:
            if count_calls(apple, direct) != 0:
                raise ContractError(
                    f"E_TENANT_V5_PROVE_ARM: a Darwin arm of"
                    f" {TENANT_V5_PROVE} calls {direct}"
                )
    shaped = [(apple, other) for apple, other in arms
              if count_calls(apple, UNRESERVED_SHAPE) != 0]
    refusal = ([] if len(shaped) != 1
               else call_arguments(shaped[0][0], TENANT_SHAPE_REFUSAL))
    if (len(shaped) != 1
            or count_calls(shaped[0][0], UNRESERVED_SHAPE) != 1
            or count_calls(shaped[0][0], TENANT_SHAPE_REFUSAL) != 1
            or len(refusal) != 1
            or not refusal[0].startswith(UNRESERVED_SHAPE + "(")
            or call_arguments(shaped[0][0], UNRESERVED_SHAPE)[3:9]
            != TENANT_V5_SHAPE_HELD
            or count_calls(shaped[0][0], TENANT_CAPTURE) != 0
            or count_calls(shaped[0][1], TENANT_LINUX_SHAPE) != 1
            or count_calls(body, TENANT_LINUX_SHAPE) != 1
            or count_calls(body, UNRESERVED_SHAPE) != 1):
        raise ContractError(
            f"E_TENANT_V5_PROVE_ARM: one Darwin arm of {TENANT_V5_PROVE}"
            f" must prove each graph by {UNRESERVED_SHAPE} wrapped in"
            f" {TENANT_SHAPE_REFUSAL}, with the held operation and evidence,"
            " the restore operation, the old and new mains and the logical"
            " size, its #else keeping the one Linux tenant shape, and no"
            " shape may appear outside the arm"
        )
    shape = first_call(shared, UNRESERVED_SHAPE)
    reacquired = [match.start() for match in re.finditer(
        r"(?<![\w])" + TENANT_V5_REACQUIRE + r"\s*\(", shared)]
    opened = [match.start() for match in re.finditer(
        r"(?<![\w])" + OPEN_GRAPH_DIRECTORY + r"\s*\(", shared)]
    if (len(reacquired) != 2 or not opened
            or not reacquired[0] < shape < reacquired[1]
            or shape < opened[-1]
            or first_call(shared, TENANT_PROVENANCE_ALL) < reacquired[0]):
        raise ContractError(
            f"E_TENANT_V5_PROVE_ARM: {TENANT_V5_PROVE} must call"
            f" {TENANT_V5_REACQUIRE} exactly twice, read the held evidence"
            " after the first, and prove the shape after the first, after"
            " every graph directory is opened, and before the second"
        )

    if any(count_calls(outside_apple_else(shared), call) != 0
           for call in TENANT_UNPORTED_CALLS):
        raise ContractError(
            f"E_TENANT_V5_PROVE_PORTED: {TENANT_V5_PROVE} names a call that"
            " does not prove a one-link Darwin main outside the #else of an"
            " #ifdef __APPLE__"
        )
    unported = sorted(name for name in tenant_closure(source, TENANT_V5_PROVE)
                      - {TENANT_V5_PROVE}
                      if not tenant_ported(source, name))
    if unported:
        raise ContractError(
            f"E_TENANT_V5_PROVE_PORTED: {TENANT_V5_PROVE} is open on macOS,"
            f" but {', '.join(unported)} still names a call that does not"
            " prove a one-link Darwin main"
        )


def check_tenant_reserve_rules(source: str) -> None:
    """The tenant replacement reservation, opened to macOS in place (#1303
    U6-7)."""
    body = function_body(source, TENANT_RESERVE_RUN)
    shared = check_refusing_gate(body, TENANT_RESERVE_RUN,
                                 "E_TENANT_RESERVE_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_RESERVE_GATE: {TENANT_RESERVE_RUN} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS the reservation must refuse before it reads anything"
        )

    effect = function_body(source, TENANT_RESERVE_EFFECT)
    scopes = enclosing_conditionals(source, TENANT_RESERVE_EFFECT)
    if (not scopes or scopes[-1] != (TENANT_RESERVE_SCOPE, False)
            or any(LINUX_CONDITIONAL.match(line) and "__APPLE__" not in line
                   for line, _ in scopes)):
        raise ContractError(
            f"E_TENANT_RESERVE_ARM: {TENANT_RESERVE_EFFECT} must be defined"
            f" directly inside the true arm of {TENANT_RESERVE_SCOPE!r},"
            " under no Linux-only conditional"
        )
    arms = apple_arms(effect)
    if len(arms) != 1:
        raise ContractError(
            f"E_TENANT_RESERVE_ARM: {TENANT_RESERVE_EFFECT} has {len(arms)}"
            " #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    banned = (ROUTE_FORBIDDEN + FORBIDDEN_CALLS + TENANT_UNPORTED_CALLS
              + (UNRESERVED_SHAPE, TENANT_CAPTURE, TENANT_EXECUTE))
    for direct in banned:
        if count_calls(apple, direct) != 0:
            raise ContractError(
                f"E_TENANT_RESERVE_ARM: the Darwin arm of"
                f" {TENANT_RESERVE_EFFECT} calls {direct}"
            )
    refusal = call_arguments(apple, TENANT_SHAPE_REFUSAL)
    if (count_calls(apple, GRAPH_SHAPE) != 1
            or count_calls(apple, TENANT_SHAPE_REFUSAL) != 1
            or len(refusal) != 1
            or not refusal[0].startswith(GRAPH_SHAPE + "(")
            or call_arguments(apple, GRAPH_SHAPE)[3:10]
            != TENANT_RESERVE_SHAPE_HELD
            or count_calls(other, TENANT_RESERVED_LINUX_SHAPE) != 1
            or count_calls(effect, TENANT_RESERVED_LINUX_SHAPE) != 1
            or count_calls(effect, GRAPH_SHAPE) != 1):
        raise ContractError(
            f"E_TENANT_RESERVE_ARM: the Darwin arm of"
            f" {TENANT_RESERVE_EFFECT} must prove each graph by"
            f" {GRAPH_SHAPE} wrapped in {TENANT_SHAPE_REFUSAL}, with the held"
            " operation and evidence, the restore operation, the replacement"
            " being reserved, the old and new mains and the logical size,"
            " its #else keeping the one Linux reserved shape, and no shape"
            " may appear outside the arm"
        )
    flat_effect = flat(effect)
    arm_at = flat_effect.find(flat(apple))
    passes = flat_effect.find(TENANT_RESERVE_PASSES)
    pinned = flat_effect.find(TENANT_RESERVE_POLICY_PIN)
    checked = first_call(flat_effect, "check_runtime")
    if (arm_at < 0 or passes < 0 or pinned < 0 or checked < 0
            or not passes < pinned < arm_at or checked > arm_at):
        raise ContractError(
            f"E_TENANT_RESERVE_ARM: {TENANT_RESERVE_EFFECT} must prove every"
            " graph in two passes, refuse an ACTIVE operation other than the"
            " journal's with WYRELOG_E_POLICY and check the runtime, all"
            " before the Darwin arm"
        )
    if re.search(r"\bWYRELOG_E_BUSY\b", apple):
        raise ContractError(
            f"E_TENANT_RESERVE_ARM: the Darwin arm of"
            f" {TENANT_RESERVE_EFFECT} answers WYRELOG_E_BUSY, but the held"
            " operation is the journal's by construction, so a stale ACTIVE"
            " operation is the shared POLICY refusal"
        )

    reached = outside_apple_else(shared)
    arguments = call_arguments(reached, TENANT_RESERVE_STORE)
    if (count_calls(shared, TENANT_RESERVE_STORE) != 1
            or count_calls(reached, TENANT_RESERVE_STORE) != 1
            or len(arguments) < 3 or arguments[2] != TENANT_RESERVE_EFFECT):
        raise ContractError(
            f"E_TENANT_RESERVE_EFFECTS: {TENANT_RESERVE_RUN} must call"
            f" {TENANT_RESERVE_STORE} exactly once, outside the #else of an"
            f" #ifdef __APPLE__, with {TENANT_RESERVE_EFFECT} as its effect"
        )

    if any(count_calls(reached, call) != 0
           for call in TENANT_UNPORTED_CALLS):
        raise ContractError(
            f"E_TENANT_RESERVE_PORTED: {TENANT_RESERVE_RUN} names a call that"
            " does not prove a one-link Darwin main outside the #else of an"
            " #ifdef __APPLE__"
        )
    closure = (tenant_closure(source, TENANT_RESERVE_RUN)
               | tenant_closure(source, TENANT_RESERVE_EFFECT))
    unported = sorted(name for name in closure - {TENANT_RESERVE_RUN}
                      if not tenant_ported(source, name))
    if unported:
        raise ContractError(
            f"E_TENANT_RESERVE_PORTED: {TENANT_RESERVE_RUN} is open on macOS,"
            f" but {', '.join(unported)} still names a call that does not"
            " prove a one-link Darwin main"
        )


def apple_closure(source: str, roots: tuple[str, ...]) -> set[str]:
    """Every function defined in ``source`` that one of ``roots`` reaches by
    name through the text that runs on macOS: each body is read without the
    ``#else`` arms of its top-level ``#ifdef __APPLE__`` blocks."""
    seen: set[str] = set()
    missing: set[str] = set()
    pending = list(roots)
    while pending:
        name = pending.pop()
        if name in seen or name in missing:
            continue
        try:
            body = outside_apple_else(function_body(source, name))
        except ContractError:
            if name in roots:
                raise
            missing.add(name)
            continue
        seen.add(name)
        pending.extend(name for name in re.findall(
            r"(?<![\w])([A-Za-z_]\w*)\s*\(", body)
            if name not in C_KEYWORDS)
    return seen


def check_tenant_companion_rules(source: str) -> None:
    """The tenant companion step, opened to macOS in place (#1303 U6-8)."""
    body = function_body(source, TENANT_COMPANION_RUN)
    shared = check_refusing_gate(body, TENANT_COMPANION_RUN,
                                 "E_TENANT_COMPANION_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_COMPANION_GATE: {TENANT_COMPANION_RUN} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS the companion step must refuse before it reads"
            " anything"
        )

    code = "E_TENANT_COMPANION_ARM"
    effect = function_body(source, TENANT_COMPANION_EFFECT)
    scopes = enclosing_conditionals(source, TENANT_COMPANION_EFFECT)
    if (not scopes or scopes[-1] != (TENANT_RESERVE_SCOPE, False)
            or any(LINUX_CONDITIONAL.match(line) and "__APPLE__" not in line
                   for line, _ in scopes)):
        raise ContractError(
            f"{code}: {TENANT_COMPANION_EFFECT} must be defined directly"
            f" inside the true arm of {TENANT_RESERVE_SCOPE!r}, under no"
            " Linux-only conditional"
        )
    arms = apple_arms(effect)
    if len(arms) != 1:
        raise ContractError(
            f"{code}: {TENANT_COMPANION_EFFECT} has {len(arms)}"
            " #ifdef __APPLE__ arms, expected 1"
        )
    apple, other = arms[0]
    banned = (ROUTE_FORBIDDEN + FORBIDDEN_CALLS + TENANT_UNPORTED_CALLS
              + TENANT_COMPANION_UNPORTED
              + (UNRESERVED_SHAPE, TENANT_CAPTURE, TENANT_EXECUTE,
                 CAPTURE_CALL, COMPARE_CALL, TENANT_SETTER_CALL))
    for direct in banned:
        if count_calls(apple, direct) != 0:
            raise ContractError(
                f"{code}: the Darwin arm of {TENANT_COMPANION_EFFECT} calls"
                f" {direct}"
            )
    refusal = call_arguments(apple, TENANT_SHAPE_REFUSAL)
    if (count_calls(apple, GRAPH_SHAPE) != 1
            or count_calls(apple, TENANT_SHAPE_REFUSAL) != 1
            or len(refusal) != 1
            or not refusal[0].startswith(GRAPH_SHAPE + "(")
            or call_arguments(apple, GRAPH_SHAPE)[3:10]
            != TENANT_COMPANION_SHAPE_HELD
            or count_calls(effect, GRAPH_SHAPE) != 1
            or count_calls(other, TENANT_COMPANION_OPEN) == 0):
        raise ContractError(
            f"{code}: the Darwin arm of {TENANT_COMPANION_EFFECT} must prove"
            f" each graph by {GRAPH_SHAPE} wrapped in {TENANT_SHAPE_REFUSAL},"
            " with the held operation and evidence, the restore operation,"
            " the graph's own replacement, the old and new mains and the"
            " logical size, its #else keeping the Linux body, and no shape"
            " may appear outside the arm"
        )
    flat_apple = flat(apple)
    equal = flat_apple.find(TENANT_COMPANION_EQUAL)
    synced = flat_apple.find(TENANT_COMPANION_SYNCED)
    decoded = first_call(flat_apple, DECODE_CALL)
    passes = flat_apple.find(TENANT_RESERVE_PASSES)
    shape = flat_apple.find(TENANT_SHAPE_REFUSAL + "(")
    decode_arguments = call_arguments(apple, DECODE_CALL)
    if (flat_apple.count(TENANT_COMPANION_EQUAL) != 1
            or count_calls(apple, DECODE_CALL) != 1
            or decode_arguments[2:3]
            != ["graph->replacement_provisioning_uuid"]
            or min(equal, synced, decoded, passes) < 0
            or not equal < synced < passes or not equal < decoded < passes
            or not passes < shape):
        raise ContractError(
            f"{code}: the Darwin arm of {TENANT_COMPANION_EFFECT} must"
            " refuse with WYRELOG_E_POLICY unless the selected row carries"
            " effect->darwin_evidence, then refuse a row without evidence"
            f" that is not reserved and decode, by its one {DECODE_CALL}"
            " call, the evidence of every row against that graph's own"
            " replacement, all before proving every graph in two passes"
        )
    proved = [first_call(flat_apple, name)
              for name in TENANT_COMPANION_AUTHORITY]
    if (any(count_calls(apple, name) != 1
            for name in TENANT_COMPANION_AUTHORITY)
            or any(not passes < at < shape for at in proved)):
        raise ContractError(
            f"{code}: the Darwin arm of {TENANT_COMPANION_EFFECT} must call"
            f" {', '.join(TENANT_COMPANION_AUTHORITY)} once each, inside the"
            " two passes and before each graph's shape"
        )
    if re.search(r"\bWYRELOG_E_BUSY\b", apple):
        raise ContractError(
            f"{code}: the Darwin arm of {TENANT_COMPANION_EFFECT} answers"
            " WYRELOG_E_BUSY, but the held operation is the journal's by"
            " construction"
        )
    if re.search(r"\bdarwin_rows\b", apple):
        raise ContractError(
            f"{code}: the Darwin arm of {TENANT_COMPANION_EFFECT} reads"
            " darwin_rows, which only selection hands its effect"
        )

    code = "E_TENANT_COMPANION_EVIDENCE"
    helper = check_apple_only(source, TENANT_COMPANION_HELPER, code)
    branches = list(TENANT_COMPANION_BRANCH.finditer(helper))
    end = (None if len(branches) != 1
           else c_statement_end(helper, branches[0].end() - 1))
    if end is None:
        raise ContractError(
            f"{code}: {TENANT_COMPANION_HELPER} must have exactly one"
            " if (rc == WYRELOG_E_OK && row->darwin_operation_evidence =="
            " NULL) { ... } branch"
        )
    branch = helper[branches[0].start():end]
    flat_helper = flat(helper)
    flat_branch = flat(branch)
    after = helper[end:]
    order = [first_call(flat_branch, name) for name in
             (CAPTURE_CALL, DECODE_CALL, TENANT_SETTER_CALL,
              TENANT_ROWS_LOAD)]
    mapped = flat_branch.find(TENANT_COMPANION_SETTER_MAP)
    reread = flat_branch.find(TENANT_COMPANION_REREAD)
    wrapped = all(
        count_calls(helper, name) == 1
        and flat_helper.count(TENANT_SHAPE_REFUSAL + "(" + name + "(") == 1
        for name in (GRAPH_SHAPE, CAPTURE_CALL, DECODE_CALL, COMPARE_CALL))
    if (not wrapped or count_calls(helper, TENANT_SETTER_CALL) != 1
            or count_calls(helper, TENANT_ROWS_LOAD) != 2
            or count_calls(branch, TENANT_ROWS_LOAD) != 1
            or any(at < 0 for at in order) or order != sorted(order)
            or not order[2] < mapped < order[3] < reread
            or count_calls(after, COMPARE_CALL) != 1
            or call_arguments(helper, GRAPH_SHAPE)[3:10]
            != TENANT_COMPANION_HELPER_SHAPE_HELD):
        raise ContractError(
            f"{code}: {TENANT_COMPANION_HELPER} must, only while the row has"
            f" no evidence, call {CAPTURE_CALL}, {DECODE_CALL},"
            f" {TENANT_SETTER_CALL} and {TENANT_ROWS_LOAD} once each in that"
            " order, map the setter's INVALID, NOT_FOUND and every result"
            " but APPLIED and UNCHANGED_REPLAY to WYRELOG_E_POLICY, require"
            f" the re-read bytes, then call {COMPARE_CALL} once after the"
            f" branch, the shape, capture, decode and compare each wrapped"
            f" in {TENANT_SHAPE_REFUSAL}"
        )
    compared = first_call(flat_helper, COMPARE_CALL)
    reread_at = flat_branch.find(TENANT_COMPANION_RESERVED)
    if (call_arguments(helper, CAPTURE_CALL)[1:2]
            != [TENANT_COMPANION_REPLACEMENT]
            or call_arguments(helper, COMPARE_CALL)[1:2]
            != [TENANT_COMPANION_REPLACEMENT]
            or call_arguments(branch, DECODE_CALL)[2:3]
            != [TENANT_COMPANION_REPLACEMENT]
            or count_calls(helper, "check_runtime") != 1
            or first_call(flat_helper, "check_runtime")
            > first_call(flat_helper, GRAPH_SHAPE)
            or flat_helper.count(TENANT_COMPANION_OUT) != 1
            or flat_helper.find(TENANT_COMPANION_OUT) < compared
            or len(re.findall(r"\*out_evidence\s*=(?!=)", helper)) != 2
            or reread_at < order[3]):
        raise ContractError(
            f"{code}: {TENANT_COMPANION_HELPER} must capture, decode and"
            f" compare against {TENANT_COMPANION_REPLACEMENT}, check the"
            " runtime before the shape, require the re-read row still"
            " reserved, and hand out, after the compare, only"
            " g_bytes_ref of the store-loaded row's evidence"
        )
    synced = flat_helper.find(TENANT_COMPANION_SYNCED)
    if synced < 0 or any(
            synced > first_call(flat_helper, name)
            for name in (GRAPH_SHAPE, CAPTURE_CALL, COMPARE_CALL)):
        raise ContractError(
            f"{code}: {TENANT_COMPANION_HELPER} must refuse a row without"
            " evidence that is not reserved before any shape, capture or"
            " compare, so its main is never read"
        )
    darwin = "\n".join(arm for arm, _ in apple_arms(shared))
    called = first_call(shared, TENANT_COMPANION_HELPER)
    if (count_calls(shared, TENANT_COMPANION_HELPER) != 1
            or count_calls(darwin, TENANT_COMPANION_HELPER) != 1
            or first_call(shared, OPEN_GRAPH_DIRECTORY) < 0
            or called < first_call(shared, OPEN_GRAPH_DIRECTORY)
            or first_call(shared, TENANT_COMPANION_STORE) < called):
        raise ContractError(
            f"{code}: {TENANT_COMPANION_RUN} must call"
            f" {TENANT_COMPANION_HELPER} exactly once, in an #ifdef __APPLE__"
            f" arm, after it opens the first graph directory and before"
            f" {TENANT_COMPANION_STORE}"
        )

    reached = outside_apple_else(shared)
    arguments = call_arguments(reached, TENANT_COMPANION_STORE)
    if (count_calls(shared, TENANT_COMPANION_STORE) != 1
            or count_calls(reached, TENANT_COMPANION_STORE) != 1
            or arguments[3:4] != [TENANT_COMPANION_EFFECT]):
        raise ContractError(
            f"E_TENANT_COMPANION_EFFECTS: {TENANT_COMPANION_RUN} must call"
            f" {TENANT_COMPANION_STORE} exactly once, outside the #else of an"
            f" #ifdef __APPLE__, with {TENANT_COMPANION_EFFECT} as its effect"
        )

    unported_calls = TENANT_UNPORTED_CALLS + TENANT_COMPANION_UNPORTED
    if any(count_calls(reached, call) != 0 for call in unported_calls):
        raise ContractError(
            f"E_TENANT_COMPANION_PORTED: {TENANT_COMPANION_RUN} names a call"
            " that does not prove a one-link Darwin main outside the #else of"
            " an #ifdef __APPLE__"
        )
    closure = apple_closure(source, (TENANT_COMPANION_RUN,
                                     TENANT_COMPANION_EFFECT))
    unported = sorted(
        name for name in closure - {TENANT_COMPANION_RUN}
        if any(count_calls(outside_apple_else(function_body(source, name)),
                           call) != 0 for call in unported_calls))
    if unported:
        raise ContractError(
            f"E_TENANT_COMPANION_PORTED: {TENANT_COMPANION_RUN} is open on"
            f" macOS, but {', '.join(unported)} still names a call that does"
            " not prove a one-link Darwin main there"
        )


def braced_body(text: str, head: str,
                start: int = 0) -> tuple[int, int] | None:
    """In flat ``text``, the first ``head`` at or after ``start`` directly
    followed by ``{``: where the head starts and where its block ends, the
    braces included."""
    at = text.find(head, start)
    if at < 0 or text[at + len(head):at + len(head) + 1] != "{":
        return None
    depth = 0
    for index in range(at + len(head), len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return at, index + 1
    return None


def top_statements(body: str, statement: str) -> list[int]:
    """Where ``statement`` starts a statement at brace depth 0 of the flat
    block ``body``, its own braces excluded."""
    inner = body[1:-1]
    found = []
    at = inner.find(statement)
    while at >= 0:
        if (starts_statement(inner, at)
                and inner[:at].count("{") == inner[:at].count("}")):
            found.append(at)
        at = inner.find(statement, at + 1)
    return found


def index_only(body: str) -> bool:
    """Whether every use of the loop index ``i`` in the flat block ``body``
    is an index, ``[i]`` or a last argument ``,i)``: no row is singled out
    by a comparison or a test of ``i``."""
    for use in re.finditer(r"(?<![\w.>])i(?![\w])", body):
        around = body[use.start() - 1:use.end() + 1]
        if around not in ("[i]", ",i)"):
            return False
    return True


TENANT_LOOP_EXIT = re.compile(
    r"(?<![\w])(?:continue;|break;|goto(?=[A-Za-z_])"
    r"|return(?=[\w(;!*&-]))")


def check_tenant_select_rules(source: str) -> None:
    """The tenant selection, opened to macOS in place (#1303 U6-9)."""
    body = function_body(source, TENANT_SELECT_RUN)
    shared = check_refusing_gate(body, TENANT_SELECT_RUN,
                                 "E_TENANT_SELECT_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_SELECT_GATE: {TENANT_SELECT_RUN} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS selection must refuse before it reads anything"
        )

    code = "E_TENANT_SELECT_ARM"
    # The loop rules read code only: a comment naming ``i``, ``break;`` or
    # ``returns`` must not trip them.
    effect = strip_comments(function_body(source, TENANT_SELECT_EFFECT))
    scopes = enclosing_conditionals(source, TENANT_SELECT_EFFECT)
    if (not scopes or scopes[-1] != (TENANT_RESERVE_SCOPE, False)
            or any(LINUX_CONDITIONAL.match(line) and "__APPLE__" not in line
                   for line, _ in scopes)):
        raise ContractError(
            f"{code}: {TENANT_SELECT_EFFECT} must be defined directly inside"
            f" the true arm of {TENANT_RESERVE_SCOPE!r}, under no Linux-only"
            " conditional"
        )
    arms = apple_arms(effect)
    if len(arms) != 1:
        raise ContractError(
            f"{code}: {TENANT_SELECT_EFFECT} has {len(arms)} #ifdef __APPLE__"
            " arms, expected 1"
        )
    apple, other = arms[0]
    banned = (ROUTE_FORBIDDEN + FORBIDDEN_CALLS + TENANT_UNPORTED_CALLS
              + TENANT_COMPANION_UNPORTED
              + (UNRESERVED_SHAPE, TENANT_CAPTURE, TENANT_EXECUTE,
                 CAPTURE_CALL, COMPARE_CALL, TENANT_SETTER_CALL,
                 REBIND_CALL, TENANT_ROWS_LOAD))
    for direct in banned:
        if count_calls(apple, direct) != 0:
            raise ContractError(
                f"{code}: the Darwin arm of {TENANT_SELECT_EFFECT} calls"
                f" {direct}"
            )
    refusal = call_arguments(apple, TENANT_SHAPE_REFUSAL)
    if (count_calls(apple, GRAPH_SHAPE) != 1
            or count_calls(apple, TENANT_SHAPE_REFUSAL) != 1
            or len(refusal) != 1
            or not refusal[0].startswith(GRAPH_SHAPE + "(")
            or call_arguments(apple, GRAPH_SHAPE)[3:10]
            != TENANT_COMPANION_SHAPE_HELD
            or count_calls(effect, GRAPH_SHAPE) != 1
            or count_calls(other, TENANT_COMPANION_OPEN) == 0):
        raise ContractError(
            f"{code}: the Darwin arm of {TENANT_SELECT_EFFECT} must prove"
            f" each graph by {GRAPH_SHAPE} wrapped in {TENANT_SHAPE_REFUSAL},"
            " with the held operation and evidence, the restore operation,"
            " the graph's own replacement, the old and new mains and the"
            " logical size, its #else keeping the Linux body, and no shape"
            " may appear outside the arm"
        )
    flat_apple = flat(apple)
    passes = flat_apple.find(TENANT_RESERVE_PASSES)
    rows = braced_body(flat_apple, TENANT_SELECT_ROW_LOOP)
    inner = (None if passes < 0 else
             braced_body(flat_apple, TENANT_SELECT_ROW_LOOP,
                         passes + len(TENANT_RESERVE_PASSES) + 1))
    shape = flat_apple.find(TENANT_SHAPE_REFUSAL + "(")
    if (rows is None or inner is None or not rows[1] <= passes < shape
            or flat_apple.count(TENANT_SELECT_LENGTHS) != 1
            or flat_apple.find(TENANT_SELECT_LENGTHS) > rows[0]
            or flat_apple.count(TENANT_SELECT_EQUAL) != 1
            or flat_apple.count(TENANT_SELECT_COMPARED_ROW) != 1
            or not (rows[0] < flat_apple.find(TENANT_SELECT_COMPARED_ROW)
                    < flat_apple.find(TENANT_SELECT_EQUAL) < rows[1])
            or not index_only(flat_apple[rows[0] + len(
                TENANT_SELECT_ROW_LOOP):rows[1]])
            or not index_only(flat_apple[inner[0] + len(
                TENANT_SELECT_ROW_LOOP):inner[1]])
            or TENANT_LOOP_EXIT.search(flat_apple[rows[0]:rows[1]].replace(
                "returnWYRELOG_E_POLICY;", ""))
            or "darwin_evidence" in flat_apple.replace(
                "&held->darwin_evidence", "")):
        raise ContractError(
            f"{code}: the Darwin arm of {TENANT_SELECT_EFFECT} must refuse"
            " rows or compared rows of another count and then, in one loop"
            " over every row before the two passes, refuse with"
            " WYRELOG_E_POLICY unless the row carries the bytes of"
            " effect->darwin_rows at the same index, singling out no row and"
            " leaving that loop only by that refusal, and must not read the"
            " companion step's darwin_evidence"
        )
    proved = [first_call(flat_apple, name)
              for name in TENANT_COMPANION_AUTHORITY]
    if (any(count_calls(apple, name) != 1
            for name in TENANT_COMPANION_AUTHORITY)
            or any(not passes < at < shape for at in proved)):
        raise ContractError(
            f"{code}: the Darwin arm of {TENANT_SELECT_EFFECT} must call"
            f" {', '.join(TENANT_COMPANION_AUTHORITY)} once each, inside the"
            " two passes and before each graph's shape"
        )
    if re.search(r"\bWYRELOG_E_BUSY\b", apple):
        raise ContractError(
            f"{code}: the Darwin arm of {TENANT_SELECT_EFFECT} answers"
            " WYRELOG_E_BUSY, but the held operation is the journal's by"
            " construction"
        )

    code = "E_TENANT_SELECT_EVIDENCE"
    helper = strip_comments(check_apple_only(source, TENANT_SELECT_HELPER,
                                             code))
    text = flat(re.sub(r"^\s*#[^\n]*$", "", helper, flags=re.M))
    first = braced_body(text, TENANT_SELECT_LOOP)
    second = (None if first is None
              else braced_body(text, TENANT_SELECT_LOOP, first[1]))
    if (first is None or second is None
            or text.count(TENANT_SELECT_LOOP) != 2
            or count_calls(helper, TENANT_ROWS_LOAD) != 1
            or text.count(TENANT_SELECT_HELPER_LENGTH) != 1
            or not first_call(text, TENANT_ROWS_LOAD)
            < text.find(TENANT_SELECT_HELPER_LENGTH) < first[0]):
        raise ContractError(
            f"{code}: {TENANT_SELECT_HELPER} must load the rows once, refuse"
            " a row count other than the graph count, then walk every graph"
            f" in exactly two {TENANT_SELECT_LOOP!r} loops"
        )
    memory = text[first[0] + len(TENANT_SELECT_LOOP):first[1]]
    compare = text[second[0] + len(TENANT_SELECT_LOOP):second[1]]
    rebind = call_arguments(memory, REBIND_CALL)
    equal = call_arguments(memory, EVIDENCE_EQUAL_CALL)
    if (any(check not in memory for check in TENANT_SELECT_ROW_CHECKS)
            or memory.count(TENANT_SELECT_COPY) != 1
            or count_calls(memory, REBIND_CALL) != 1
            or rebind[:1] != ["&compared"]
            or rebind[1:4] != TENANT_SELECT_REBIND_ARGS
            or rebind[4:] != ["&rebuilt"]
            or count_calls(memory, EVIDENCE_EQUAL_CALL) != 1
            or equal != ["&rebuilt", "&item->darwin_evidence"]
            or memory.find(TENANT_SELECT_COPY)
            > first_call(memory, REBIND_CALL)
            or any(count_calls(memory, name) != 0
                   for name in ("check_runtime", GRAPH_SHAPE, COMPARE_CALL))):
        raise ContractError(
            f"{code}: the first loop of {TENANT_SELECT_HELPER} must, with no"
            " I/O, require each row its graph's, companion_synced, with"
            " evidence of the envelope size, the held operation the"
            " journal's old one, and the ACTIVE evidence rebuilt by"
            f" {REBIND_CALL} from the row's bytes, the replacement, the old"
            " operation and the old main equal to the held one"
        )
    order = [top_statements(compare, statement) for statement in
             (TENANT_SELECT_RUNTIME_STMT, TENANT_SELECT_SHAPE_STMT,
              TENANT_SELECT_COMPARE_STMT)]
    if (any(len(found) != 1 for found in order)
            or not order[0][0] < order[1][0] < order[2][0]
            or any(count_calls(compare, name) != 1
                   for name in ("check_runtime", GRAPH_SHAPE, COMPARE_CALL))
            or count_calls(helper, GRAPH_SHAPE) != 1
            or count_calls(helper, COMPARE_CALL) != 1
            or call_arguments(compare, GRAPH_SHAPE)[3:10]
            != TENANT_COMPANION_HELPER_SHAPE_HELD
            or call_arguments(compare, COMPARE_CALL)[1:2]
            != [TENANT_COMPANION_REPLACEMENT]
            or call_arguments(compare, COMPARE_CALL)[5:] != ["&compared"]
            or compare.count(TENANT_SELECT_COPY) != 1
            or compare.find(TENANT_SELECT_COPY) > order[2][0]):
        raise ContractError(
            f"{code}: the second loop of {TENANT_SELECT_HELPER} must, for"
            " every graph, check the runtime, prove the namespace by"
            f" {GRAPH_SHAPE} with the held ACTIVE operation and evidence, and"
            f" compare the row's bytes by {COMPARE_CALL} against"
            f" {TENANT_COMPANION_REPLACEMENT}, each a statement of its own"
            f" in that order, both wrapped in {TENANT_SHAPE_REFUSAL}, and"
            " neither called anywhere else"
        )
    if any(TENANT_LOOP_EXIT.search(loop) or not index_only(loop)
           for loop in (memory, compare)):
        raise ContractError(
            f"{code}: a loop of {TENANT_SELECT_HELPER} leaves early or"
            " singles out a row by its index, but every row must be checked"
            " and compared"
        )
    if (text.count(TENANT_SELECT_OUT) != 1
            or text.find(TENANT_SELECT_OUT) < second[1]
            or not text.startswith("{" + TENANT_SELECT_OUT_NULL)
            or len(re.findall(r"\*out_rows=(?!=)", text)) != 2):
        raise ContractError(
            f"{code}: {TENANT_SELECT_HELPER} must clear *out_rows first and"
            " hand out the rows only after the second loop"
        )
    darwin = "\n".join(arm for arm, _ in apple_arms(shared))
    called = first_call(shared, TENANT_SELECT_HELPER)
    if (count_calls(shared, TENANT_SELECT_HELPER) != 1
            or count_calls(darwin, TENANT_SELECT_HELPER) != 1
            or first_call(shared, OPEN_GRAPH_DIRECTORY) < 0
            or called < first_call(shared, OPEN_GRAPH_DIRECTORY)
            or first_call(shared, TENANT_SELECT_STORE) < called):
        raise ContractError(
            f"{code}: {TENANT_SELECT_RUN} must call {TENANT_SELECT_HELPER}"
            " exactly once, in an #ifdef __APPLE__ arm, after it opens the"
            f" first graph directory and before {TENANT_SELECT_STORE}"
        )

    reached = outside_apple_else(shared)
    arguments = call_arguments(reached, TENANT_SELECT_STORE)
    if (count_calls(shared, TENANT_SELECT_STORE) != 1
            or count_calls(reached, TENANT_SELECT_STORE) != 1
            or arguments[2:3] != [TENANT_SELECT_EFFECT]
            or flat(darwin).count(TENANT_SELECT_INIT) != 1):
        raise ContractError(
            f"E_TENANT_SELECT_EFFECTS: {TENANT_SELECT_RUN} must call"
            f" {TENANT_SELECT_STORE} exactly once, outside the #else of an"
            f" #ifdef __APPLE__, with {TENANT_SELECT_EFFECT} as its effect,"
            " and hand the effect the compared rows in an #ifdef __APPLE__"
            " arm"
        )

    unported_calls = TENANT_UNPORTED_CALLS + TENANT_COMPANION_UNPORTED
    if any(count_calls(reached, call) != 0 for call in unported_calls):
        raise ContractError(
            f"E_TENANT_SELECT_PORTED: {TENANT_SELECT_RUN} names a call that"
            " does not prove a one-link Darwin main outside the #else of an"
            " #ifdef __APPLE__"
        )
    closure = apple_closure(source, (TENANT_SELECT_RUN,
                                     TENANT_SELECT_EFFECT))
    unported = sorted(
        name for name in closure - {TENANT_SELECT_RUN}
        if any(count_calls(outside_apple_else(function_body(source, name)),
                           call) != 0 for call in unported_calls))
    if unported:
        raise ContractError(
            f"E_TENANT_SELECT_PORTED: {TENANT_SELECT_RUN} is open on macOS,"
            f" but {', '.join(unported)} still names a call that does not"
            " prove a one-link Darwin main there"
        )


# The fourth to tenth arguments of the v7 proof's Darwin cleanup shape: the
# journal's old operation and the evidence rebuilt from the restore_selected
# record, both held per graph, then the restore operation, the graph's own
# replacement, the old and new mains and the logical size.
TENANT_V7_SHAPE_HELD = [
    "held[i].darwin_provisioning_uuid", "&held[i].darwin_evidence",
    "operation_uuid", "graph->replacement_provisioning_uuid",
    "&graph->expected_main_identity", "&graph->staged_main_identity",
    "graph->logical_bytes",
]
TENANT_V7_LOOP = re.compile(
    r"for\s*\(\s*guint\s+i\s*=\s*0\s*;\s*rc\s*==\s*WYRELOG_E_OK\s*&&\s*i\s*<"
    r"\s*graph_count\s*;\s*i\s*\+\+\s*\)\s*\{")
TENANT_V7_RUNTIME_STMT = "rc=check_runtime(runtime,&held[i].key);"
TENANT_V7_SHAPE_STMT = (
    "if(rc==WYRELOG_E_OK)rc=darwin_post_publish_refusal(" + CLEANUP_SHAPE_CALL
    + "(")
TENANT_V7_DUAL_STMT = (
    "if(rc==WYRELOG_E_OK&&shape!=WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)"
    "rc=WYRELOG_E_POLICY;")
TENANT_V7_COMPARE_STMT = (
    "if(rc==WYRELOG_E_OK)rc=darwin_post_publish_refusal(" + COMPARE_CALL
    + "(")
TENANT_V7_COMPARE_LAST = "&held[i].darwin_replacement_evidence"
TENANT_V7_LOADED = (
    'tenant_select_darwin_checkpoint("tenant-select-darwin-v7-loaded")')
# Both reacquires and the selected load assign rc, each a statement of its
# own: a result cast away would leave the proof standing on nothing.
TENANT_V7_REACQUIRE_STMT = (
    "if(rc==WYRELOG_E_OK)rc=" + TENANT_V7_REACQUIRE + "(policy,expected);")
TENANT_V7_LOAD_STMT = (
    "if(rc==WYRELOG_E_OK)rc=" + TENANT_SELECTED_PROVENANCE_ALL
    + "(policy,&journal,held,graph_count);")
TENANT_V7_BEFORE_COMPARE = (
    'tenant_select_darwin_checkpoint("tenant-select-darwin-v7-before-'
    'compare")')
# What the selected load requires of the one record, before any byte is
# copied, and what it copies, rebuilds and keeps.  The refusals are whole
# statements, so a pin weakened in place (an || turned &&, a test made
# false, a refusal assigning OK) fails the rule as a pin removed would.
TENANT_SELECTED_COUNT = (
    "if(rc==WYRELOG_E_OK&&provisioning->len!=1)rc=WYRELOG_E_POLICY;"
    "if(rc!=WYRELOG_E_OK)returnrc;")
TENANT_SELECTED_PINS = (
    "if(row->phase!=WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED"
    "||g_strcmp0(row->op_uuid,graph->replacement_provisioning_uuid)!=0"
    "||g_strcmp0(row->store_uuid,graph->store_uuid)!=0"
    "||graph->old_provisioning_uuid==NULL"
    "||row->darwin_operation_evidence==NULL"
    "||g_bytes_get_size(row->darwin_operation_evidence)!="
    "WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)"
    "returnWYRELOG_E_POLICY;")
TENANT_SELECTED_COPY = (
    "memcpy(held->darwin_replacement_evidence.bytes,g_bytes_get_data("
    "row->darwin_operation_evidence,NULL),sizeofheld->"
    "darwin_replacement_evidence.bytes);")
TENANT_SELECTED_REBIND_ARGS = [
    "&held->darwin_replacement_evidence",
    "graph->replacement_provisioning_uuid", "graph->old_provisioning_uuid",
    "graph->expected_main_identity.object", "&held->darwin_evidence",
]
TENANT_SELECTED_REFUSE = (
    "!=WYRELOG_E_OK){tenant_darwin_graph_clear(held);"
    "returnWYRELOG_E_POLICY;}")
TENANT_SELECTED_KEEP = (
    "held->darwin_provisioning_uuid=g_strdup(graph->old_provisioning_uuid);")
TENANT_CLEAR_REPLACEMENT = (
    "memset(&held->darwin_replacement_evidence,0,"
    "sizeofheld->darwin_replacement_evidence);")


def raw_loop_bodies(text: str, head: re.Pattern) -> list[str]:
    """The braced body, braces included, of each loop of ``text`` whose
    head ``head`` matches up to its opening brace."""
    bodies = []
    for match in head.finditer(text):
        depth = 0
        for index in range(match.end() - 1, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    bodies.append(text[match.end() - 1:index + 1])
                    break
    return bodies


def call_end(text: str, start: int) -> int:
    """The index just past the closing parenthesis of the call whose name
    starts at ``start`` in ``text``."""
    depth = 0
    for index in range(text.index("(", start), len(text)):
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
            if depth == 0:
                return index + 1
    return len(text)


def check_tenant_v7_rules(source: str) -> None:
    """The tenant v7 proof, opened to macOS in place (#1303 U6-10)."""
    body = function_body(source, TENANT_V7_PROVE)
    shared = check_refusing_gate(body, TENANT_V7_PROVE,
                                 "E_TENANT_V7_PROVE_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_V7_PROVE_GATE: {TENANT_V7_PROVE} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS the proof must refuse before it reads anything"
        )

    code = "E_TENANT_V7_PROVE_ARM"
    loops = raw_loop_bodies(shared, TENANT_V7_LOOP)
    arms = [] if len(loops) != 2 else apple_arms(loops[1])
    if len(loops) != 2 or len(arms) != 1:
        raise ContractError(
            f"{code}: {TENANT_V7_PROVE} must walk every graph in exactly two"
            " rc-guarded loops, the quiesce and then the proof, the second"
            " holding exactly one #ifdef __APPLE__ arm"
        )
    apple, other = arms[0]
    loop = flat(loops[1])
    text = "{" + flat(re.sub(r"^\s*#[^\n]*$", "", apple, flags=re.M)) + "}"
    order = [top_statements(text, statement) for statement in
             (TENANT_V7_RUNTIME_STMT, TENANT_V7_SHAPE_STMT,
              TENANT_V7_DUAL_STMT, TENANT_V7_COMPARE_STMT)]
    compare = call_arguments(apple, COMPARE_CALL)
    banned = (ROUTE_FORBIDDEN + FORBIDDEN_CALLS + TENANT_UNPORTED_CALLS
              + (GRAPH_SHAPE, UNRESERVED_SHAPE, CAPTURE_CALL, REBIND_CALL))
    if (any(len(found) != 1 for found in order)
            or not order[0][0] < order[1][0] < order[2][0] < order[3][0]
            or call_arguments(apple, CLEANUP_SHAPE_CALL)[3:10]
            != TENANT_V7_SHAPE_HELD
            or compare[1:2] != [TENANT_COMPANION_REPLACEMENT]
            or compare[-1:] != [TENANT_V7_COMPARE_LAST]
            or count_calls(body, CLEANUP_SHAPE_CALL) != 1
            or count_calls(body, COMPARE_CALL) != 1
            or count_calls(body, "check_runtime") != 2
            or any(count_calls(apple, name) != 0 for name in banned)
            or count_calls(other, LINUX_CLEANUP_SHAPE_CALL) != 1
            or count_calls(body, LINUX_CLEANUP_SHAPE_CALL) != 1):
        raise ContractError(
            f"{code}: the Darwin arm of the proof loop of {TENANT_V7_PROVE}"
            " must check the runtime, prove the graph by"
            f" {CLEANUP_SHAPE_CALL} wrapped in {TENANT_SHAPE_REFUSAL} with the"
            " held old operation and rebuilt evidence, the restore"
            " operation, the replacement, the old and new mains and the"
            " logical size, refuse any shape but DUAL, and compare the"
            f" held replacement evidence by {COMPARE_CALL} wrapped the same"
            " way, each a statement of its own in that order and none"
            " anywhere else, its #else keeping the one Linux cleanup shape"
        )
    if TENANT_LOOP_EXIT.search(loop) or not index_only(loop):
        raise ContractError(
            f"{code}: the proof loop of {TENANT_V7_PROVE} leaves early or"
            " singles out a graph by its index, but every graph must be"
            " proved and compared"
        )
    flat_shared = flat(shared)
    reacquired = [match.start() for match in re.finditer(
        r"(?<![\w])" + TENANT_V7_REACQUIRE + r"\s*\(", flat_shared)]
    proved = flat_shared.find(loop)
    loaded = flat_shared.find(TENANT_V7_LOADED)
    if (len(reacquired) != 2 or proved < 0
            or flat_shared.count(TENANT_V7_REACQUIRE_STMT) != 2
            or flat_shared.count(TENANT_V7_LOAD_STMT) != 1
            or not reacquired[0] < proved < reacquired[1]
            or flat_shared.count(TENANT_V7_LOADED) != 1
            or not first_call(flat_shared, TENANT_SELECTED_PROVENANCE_ALL)
            < loaded < first_call(flat_shared, "tenant_commit_v7_quiesce")
            or text.count(TENANT_V7_BEFORE_COMPARE) != 1
            or not order[2][0] < text.find(TENANT_V7_BEFORE_COMPARE)
            < order[3][0]):
        raise ContractError(
            f"{code}: {TENANT_V7_PROVE} must call {TENANT_V7_REACQUIRE}"
            " exactly twice, once before and once after the proof loop,"
            f" and {TENANT_SELECTED_PROVENANCE_ALL} once, each assigning rc,"
            " pass the tenant-select-darwin-v7-loaded point once, after the"
            " selected load and before the first quiesce, and the"
            " tenant-select-darwin-v7-before-compare point once in the arm,"
            " after the DUAL test and before the compare"
        )

    code = "E_TENANT_SELECTED_PROVENANCE"
    helper = check_apple_only(source, TENANT_SELECTED_PROVENANCE, code)
    text = flat(helper)
    rebind = call_arguments(helper, REBIND_CALL)
    rebound = first_call(text, REBIND_CALL)
    checked = [top_statements(text, check) for check in
               (TENANT_SELECTED_COUNT, TENANT_SELECTED_PINS)]
    if (count_calls(helper, PROVISIONING_LIST_CALL) != 1
            or TENANT_ACTIVE.search(helper)
            or any(len(found) != 1 for found in checked)
            or text.count(TENANT_SELECTED_COUNT) != 1
            or text.count(TENANT_SELECTED_PINS) != 1
            or text.count(TENANT_SELECTED_COPY) != 1
            or not text.find(TENANT_SELECTED_COUNT)
            < text.find(TENANT_SELECTED_PINS + TENANT_SELECTED_COPY)
            or count_calls(helper, REBIND_CALL) != 1
            or rebind != TENANT_SELECTED_REBIND_ARGS
            or text.find(TENANT_SELECTED_COPY) > rebound
            or text[rebound - 3:rebound] != "if("
            or not text.startswith(TENANT_SELECTED_REFUSE,
                                   call_end(text, rebound))
            or text.count(TENANT_SELECTED_KEEP) != 1
            or text.find(TENANT_SELECTED_KEEP) < rebound
            or any(count_calls(helper, name) != 0 for name in (
                DECODE_CALL, CAPTURE_CALL, COMPARE_CALL, CLEANUP_SHAPE_CALL,
                LINUX_CLEANUP_SHAPE_CALL, OPEN_GRAPH_DIRECTORY))):
        raise ContractError(
            f"{code}: {TENANT_SELECTED_PROVENANCE} must list the graph's"
            " provisioning once and, with no graph I/O, refuse unless it is"
            " one RESTORE_SELECTED record of the graph's replacement and"
            " store, with a journal old operation and evidence of the"
            " envelope size, in the two exact refusal statements; only then"
            " copy the bytes and rebuild the old"
            f" evidence by {REBIND_CALL} from them, the replacement, the old"
            " operation and the old main, refusing with WYRELOG_E_POLICY"
            " after clearing the held graph when that fails, and keep the"
            " old operation only after it"
        )
    load_all = check_apple_only(source, TENANT_SELECTED_PROVENANCE_ALL, code)
    if (count_calls(load_all, TENANT_SELECTED_PROVENANCE) != 1
            or flat(function_body(source, TENANT_CLEAR)).count(
                TENANT_CLEAR_REPLACEMENT) != 1):
        raise ContractError(
            f"{code}: {TENANT_SELECTED_PROVENANCE_ALL} must call"
            f" {TENANT_SELECTED_PROVENANCE} exactly once, and {TENANT_CLEAR}"
            " must zero the held replacement evidence"
        )

    if any(count_calls(outside_apple_else(shared), call) != 0
           for call in TENANT_UNPORTED_CALLS):
        raise ContractError(
            f"E_TENANT_V7_PROVE_PORTED: {TENANT_V7_PROVE} names a call that"
            " does not prove a one-link Darwin main outside the #else of an"
            " #ifdef __APPLE__"
        )
    unported = sorted(name for name in tenant_closure(source, TENANT_V7_PROVE)
                      - {TENANT_V7_PROVE}
                      if not tenant_ported(source, name))
    if unported:
        raise ContractError(
            f"E_TENANT_V7_PROVE_PORTED: {TENANT_V7_PROVE} is open on macOS,"
            f" but {', '.join(unported)} still names a call that does not"
            " prove a one-link Darwin main"
        )


def c_statement_end(text: str, start: int) -> int | None:
    """The index just past the statement that starts at or after ``start``:
    a braced block, or text up to its ``;``."""
    while start < len(text) and text[start].isspace():
        start += 1
    if start >= len(text):
        return None
    if text[start] != "{":
        end = text.find(";", start)
        return None if end < 0 else end + 1
    depth = 0
    for index in range(start, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return index + 1
    return None


def held_alloc_holds(body: str) -> bool:
    """Whether ``body`` allocates ``held`` once, tests it against NULL
    right after, and assigns ``graph_count`` only in that test's else."""
    if len(TENANT_HELD_ANY_ALLOC.findall(body)) != 1:
        return False
    alloc = TENANT_HELD_ALLOC.search(body)
    if alloc is None:
        return False
    after_alloc = c_statement_end(body, alloc.start())
    if after_alloc is None:
        return False
    test = TENANT_HELD_NULL_TEST.match(body, after_alloc)
    if test is None:
        return False
    then_end = c_statement_end(body, test.end())
    if then_end is None:
        return False
    other = re.compile(r"\s*else\b").match(body, then_end)
    if other is None:
        return False
    else_end = c_statement_end(body, other.end())
    if else_end is None:
        return False
    assigns = [m.start(2) for m in TENANT_COUNT_ASSIGN.finditer(body)
               if m.group(1) in (None, "else")]
    return len(assigns) == 1 and other.end() <= assigns[0] < else_end


TENANT_FINALIZE_RUN = "wyl_fact_offline_restore_tenant_finalize_graph_run"
TENANT_FINALIZE_SHAPES = "tenant_finalize_shapes"
TENANT_FINALIZE_EFFECT = "tenant_finalize_effect"
TENANT_FINALIZE_CHECKPOINT = "tenant_finalize_darwin_checkpoint"
TENANT_FINALIZE_STEP = "wyl_policy_store_tenant_restore_selected_finalize_step"
TENANT_PROMOTION_EFFECT = "tenant_promotion_effect"
TENANT_PROMOTE_RUN = "wyl_fact_offline_restore_tenant_promote_run"
TENANT_BOTH_GATE = "#if defined(__linux__) || defined(__APPLE__)"
# The fourth to tenth arguments of the FINALIZE shapes' Darwin shape and of
# the effect's Darwin execute.
TENANT_FINALIZE_SHAPE_HELD = [
    "held->darwin_provisioning_uuid", "&held->darwin_evidence",
    "effect->journal->operation_uuid", "graph->replacement_provisioning_uuid",
    "&graph->expected_main_identity", "&graph->staged_main_identity",
    "graph->logical_bytes",
]
TENANT_FINALIZE_TARGET = "effect->binding.graphs[effect->target]"
TENANT_FINALIZE_EXECUTE_HELD = [
    TENANT_FINALIZE_TARGET + ".darwin_provisioning_uuid",
    "&" + TENANT_FINALIZE_TARGET + ".darwin_evidence",
] + TENANT_FINALIZE_SHAPE_HELD[2:]
TENANT_FINALIZE_SHAPE_STMT = (
    "if(rc==WYRELOG_E_OK)rc=darwin_post_publish_refusal("
    + CLEANUP_SHAPE_CALL + "(")
TENANT_FINALIZE_EXECUTE_STMT = (
    "if(rc==WYRELOG_E_OK)rc=darwin_post_publish_refusal("
    + CLEANUP_EXECUTE_CALL + "(")
TENANT_FINALIZE_RUNTIME = (
    "rc=check_runtime(effect->binding.runtime,&held->key);")
TENANT_FINALIZE_ACCEPT = (
    "if((finalized&&shape!=WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)"
    "||(!finalized&&!pending&&shape!="
    "WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)"
    "||(!finalized&&pending&&shape!="
    "WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL"
    "&&shape!=WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_PARTIAL"
    "&&shape!=WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL))"
    "rc=WYRELOG_E_POLICY;")
TENANT_FINALIZE_BEFORE = "rc=tenant_finalize_shapes(effect,FALSE);"
TENANT_FINALIZE_AFTER = (
    "if(rc==WYRELOG_E_OK)rc=tenant_finalize_shapes(effect,TRUE);")
TENANT_FINALIZE_RUN_SHAPES = (
    "if(rc==WYRELOG_E_OK)rc=tenant_finalize_shapes(&effect,FALSE);")
TENANT_FINALIZE_COMPARE_STMT = (
    "if(rc==WYRELOG_E_OK)rc=darwin_post_publish_refusal(" + COMPARE_CALL
    + "(&held[target].directory,selected->replacement_provisioning_uuid,"
    "&selected->staged_main_identity,selected->logical_bytes,"
    "selected->checksum,&held[target].darwin_replacement_evidence));")
TENANT_FINALIZE_LOAD_STMT = (
    "if(rc==WYRELOG_E_OK)rc=" + TENANT_SELECTED_PROVENANCE_ALL
    + "(policy,&journal,held,graph_count);")


def tenant_finalize_point(name: str) -> str:
    """The flat statement passing the FINALIZE seam point ``name``."""
    return ("if(rc==WYRELOG_E_OK)rc=" + TENANT_FINALIZE_CHECKPOINT
            + '("tenant-finalize-darwin-' + name + '");')


def flat_code(text: str) -> str:
    """``text`` without its preprocessor lines, whitespace removed."""
    return flat(re.sub(r"^\s*#[^\n]*$", "", text, flags=re.M))


def top_level(text: str, at: int) -> bool:
    """Whether ``at`` starts a statement at brace depth 0 of ``text``."""
    return (at >= 0 and starts_statement(text, at)
            and text[:at].count("{") == text[:at].count("}"))


def check_tenant_finalize_rules(source: str) -> None:
    """The tenant FINALIZE, opened to macOS in place (#1303 U6-10)."""
    body = function_body(source, TENANT_FINALIZE_RUN)
    shared = check_refusing_gate(body, TENANT_FINALIZE_RUN,
                                 "E_TENANT_FINALIZE_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_FINALIZE_GATE: {TENANT_FINALIZE_RUN} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS it must refuse before it reads anything"
        )

    code = "E_TENANT_FINALIZE_SHAPES"
    stack = enclosing_conditionals(source, TENANT_FINALIZE_SHAPES)
    shapes = function_body(source, TENANT_FINALIZE_SHAPES)
    arms = apple_arms(shapes)
    apple, other = arms[0] if len(arms) == 1 else ("", "")
    text = "{" + flat_code(apple) + "}"
    outside = flat_code(outside_apple_else(shapes))
    if (not stack or stack[-1] != (TENANT_BOTH_GATE, False)
            or len(arms) != 1
            or not text.startswith("{" + TENANT_FINALIZE_SHAPE_STMT)
            or not text.endswith("));}")
            or text.count(";") != 1
            or call_arguments(apple, CLEANUP_SHAPE_CALL)[3:]
            != TENANT_FINALIZE_SHAPE_HELD + ["&shape"]
            or count_calls(shapes, CLEANUP_SHAPE_CALL) != 1
            or count_calls(other, LINUX_CLEANUP_SHAPE_CALL) != 1
            or count_calls(shapes, LINUX_CLEANUP_SHAPE_CALL) != 1
            or outside.count(TENANT_FINALIZE_RUNTIME) != 1
            or outside.count(TENANT_FINALIZE_ACCEPT) != 1
            or flat(shapes).count(TENANT_FINALIZE_ACCEPT) != 1):
        raise ContractError(
            f"{code}: {TENANT_FINALIZE_SHAPES} must be defined directly"
            f" inside {TENANT_BOTH_GATE!r} with one #ifdef __APPLE__ arm"
            f" that is exactly the statement wrapping {CLEANUP_SHAPE_CALL}"
            f" in {TENANT_SHAPE_REFUSAL} with the held old operation and"
            " rebuilt evidence, the restore operation, the replacement, the"
            " old and new mains and the logical size, its #else the one"
            " Linux cleanup shape, and the runtime check and the acceptance"
            " predicate each one exact statement outside the arm"
        )

    code = "E_TENANT_FINALIZE_EFFECT"
    effect = function_body(source, TENANT_FINALIZE_EFFECT)
    arms = apple_arms(effect)
    apple, other = arms[0] if len(arms) == 1 else ("", "")
    text = "{" + flat_code(apple) + "}"
    whole = flat_code(effect)
    execute = whole.find(TENANT_FINALIZE_EXECUTE_STMT)
    arguments = call_arguments(apple, CLEANUP_EXECUTE_CALL)
    if (len(arms) != 1
            or len(top_statements(text, TENANT_FINALIZE_EXECUTE_STMT)) != 1
            or text.count(";") != 1
            or arguments[1:2] != ["&" + TENANT_FINALIZE_TARGET + ".directory"]
            or arguments[3:] != TENANT_FINALIZE_EXECUTE_HELD
            or count_calls(effect, CLEANUP_EXECUTE_CALL) != 1
            or count_calls(other, LINUX_CLEANUP_EXECUTE_CALL) != 1
            or count_calls(effect, LINUX_CLEANUP_EXECUTE_CALL) != 1
            or count_calls(effect, TENANT_FINALIZE_SHAPES) != 2
            or count_calls(apple, TENANT_FINALIZE_SHAPES) != 0
            or whole.count(TENANT_FINALIZE_BEFORE) != 1
            or whole.count(TENANT_FINALIZE_AFTER) != 1
            or not whole.find(TENANT_FINALIZE_BEFORE) < execute
            < whole.find(TENANT_FINALIZE_AFTER)
            or count_calls(effect, COMPARE_CALL) != 0
            or "WYRELOG_E_BUSY" in effect
            or "wyl_policy_store_" in effect):
        raise ContractError(
            f"{code}: {TENANT_FINALIZE_EFFECT} must hold one #ifdef"
            f" __APPLE__ arm that is exactly the statement wrapping"
            f" {CLEANUP_EXECUTE_CALL} in {TENANT_SHAPE_REFUSAL} on the"
            " target's directory with its held old operation and rebuilt"
            " evidence, the restore operation, the replacement, the old and"
            " new mains and the logical size, its #else the one Linux"
            f" cleanup execute, between {TENANT_FINALIZE_SHAPES} (effect,"
            " FALSE) and (effect, TRUE), and name no compare, BUSY or store"
            " call"
        )

    code = "E_TENANT_FINALIZE_COMPARE"
    darwin = "\n".join(arm for arm, _ in apple_arms(shared))
    text = flat_code(shared)
    compared = text.find(TENANT_FINALIZE_COMPARE_STMT)
    stepped = first_call(text, TENANT_FINALIZE_STEP)
    if (count_calls(body, COMPARE_CALL) != 1
            or flat_code(darwin).count(TENANT_FINALIZE_COMPARE_STMT) != 1
            or text.count(TENANT_FINALIZE_COMPARE_STMT) != 1
            or not top_level(text, compared)
            or text.count(TENANT_FINALIZE_RUN_SHAPES) != 1
            or not text.find(TENANT_FINALIZE_RUN_SHAPES) < compared
            < stepped
            or text.count(TENANT_FINALIZE_LOAD_STMT) != 1):
        raise ContractError(
            f"{code}: {TENANT_FINALIZE_RUN} must compare the target's"
            " replacement evidence by one exact statement at its top level,"
            " in an #ifdef __APPLE__ arm, after the shapes and before"
            f" {TENANT_FINALIZE_STEP}, compare nothing else, and read the"
            f" evidence by an rc-assigning {TENANT_SELECTED_PROVENANCE_ALL}"
            " call"
        )

    code = "E_TENANT_FINALIZE_POINTS"
    stack = enclosing_conditionals(source, TENANT_FINALIZE_CHECKPOINT)
    points = {name: tenant_finalize_point(name) for name in
              ("loaded", "before-compare", "before-complete")}
    steps = [match.start() for match in re.finditer(
        r"(?<![\w])" + TENANT_FINALIZE_STEP + r"\(", text)]
    flat_darwin = flat_code(darwin)
    if (stack[-2:] != [("#ifdef __APPLE__", False),
                       ("#ifdef WYL_TEST_HANDLE_SEAMS", False)]
            or count_calls(body, TENANT_FINALIZE_CHECKPOINT) != 3
            or any(text.count(point) != 1 or flat_darwin.count(point) != 1
                   for point in points.values())
            or len(steps) != 2
            or not text.find(TENANT_FINALIZE_LOAD_STMT)
            < text.find(points["loaded"])
            < first_call(text, "tenant_commit_v7_quiesce")
            or not text.find(points["before-compare"])
            + len(points["before-compare"]) == compared
            or not steps[0] < text.find(points["before-complete"])
            < steps[1]):
        raise ContractError(
            f"{code}: {TENANT_FINALIZE_CHECKPOINT} must be defined inside"
            " #ifdef WYL_TEST_HANDLE_SEAMS within #ifdef __APPLE__, and"
            f" {TENANT_FINALIZE_RUN} must pass tenant-finalize-darwin-loaded"
            " after the load and before the first quiesce, -before-compare"
            " directly before the compare and -before-complete between"
            f" its two {TENANT_FINALIZE_STEP} calls, each once and only in"
            " #ifdef __APPLE__ arms"
        )

    texts = (shared, shapes, effect)
    if any(count_calls(outside_apple_else(text), call) != 0
           for text in texts for call in TENANT_UNPORTED_CALLS):
        raise ContractError(
            f"E_TENANT_FINALIZE_PORTED: {TENANT_FINALIZE_RUN},"
            f" {TENANT_FINALIZE_SHAPES} or {TENANT_FINALIZE_EFFECT} names a"
            " call that does not prove a one-link Darwin main outside the"
            " #else of an #ifdef __APPLE__"
        )
    unported = sorted(name for name in tenant_closure(source,
                                                      TENANT_FINALIZE_RUN)
                      - {TENANT_FINALIZE_RUN}
                      if not tenant_ported(source, name))
    if unported:
        raise ContractError(
            f"E_TENANT_FINALIZE_PORTED: {TENANT_FINALIZE_RUN} is open on"
            f" macOS, but {', '.join(unported)} still names a call that"
            " does not prove a one-link Darwin main"
        )


TENANT_PROMOTE_STORE = (
    "wyl_policy_store_tenant_restore_selected_promote_with_effect")
TENANT_PROMOTE_LOOP = (
    "for(guinti=0;rc==WYRELOG_E_OK&&i<effect->binding.graph_count;i++)")
TENANT_PROMOTE_HELD = "effect->binding.graphs[i]"


def tenant_promote_point(name: str) -> str:
    """The flat statement passing the promotion seam point ``name``."""
    return ("if(rc==WYRELOG_E_OK)rc=" + TENANT_FINALIZE_CHECKPOINT
            + '("tenant-promote-darwin-' + name + '");')


# The macOS arm of tenant_promotion_effect, flat: the shapes, every
# graph's compare after its seam point, then the lease and every runtime.
TENANT_PROMOTE_EFFECT_ARM = (
    "wyrelog_error_trc=tenant_finalize_shapes(effect,FALSE);"
    + TENANT_PROMOTE_LOOP + "{constWylFactOfflineRestoreJournalGraph*graph="
    "g_ptr_array_index(effect->journal->graphs,i);"
    + tenant_promote_point("before-compare")
    + "if(rc==WYRELOG_E_OK)rc=darwin_post_publish_refusal(" + COMPARE_CALL
    + "(&" + TENANT_PROMOTE_HELD + ".directory,"
    "graph->replacement_provisioning_uuid,&graph->staged_main_identity,"
    "graph->logical_bytes,graph->checksum,&" + TENANT_PROMOTE_HELD
    + ".darwin_replacement_evidence));}"
    "if(rc==WYRELOG_E_OK)rc=wyl_fact_root_writer_lease_authorizes_resolver("
    "effect->binding.lease,effect->binding.resolver);"
    + TENANT_PROMOTE_LOOP + "rc=check_runtime(effect->binding.runtime,&"
    + TENANT_PROMOTE_HELD + ".key);returnrc;")
TENANT_PROMOTE_EFFECT_ELSE = "returntenant_finalize_shapes(effect,FALSE);"
# Before the transaction: the macOS arm, then its #else, then the result
# and the store call, contiguous in the run's flat text.
TENANT_PROMOTE_PRETXN_ARM = (
    TENANT_FINALIZE_RUN_SHAPES + tenant_promote_point("before-transaction"))
TENANT_PROMOTE_PRETXN_ELSE = (
    "if(rc==WYRELOG_E_OK)rc=tenant_promotion_effect(canonical,&effect);")
TENANT_PROMOTE_PRETXN_STORE = (
    "WylPolicyOfflineRestoreStoreResultresult="
    "WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;if(rc==WYRELOG_E_OK)rc="
    + TENANT_PROMOTE_STORE + "(policy,expected,tenant_promotion_effect,"
    "&effect,&result,&committed);")


def check_tenant_promote_rules(source: str) -> None:
    """The tenant promotion, opened to macOS in place (#1303 U6-11)."""
    body = function_body(source, TENANT_PROMOTE_RUN)
    shared = check_refusing_gate(body, TENANT_PROMOTE_RUN,
                                 "E_TENANT_PROMOTE_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_PROMOTE_GATE: {TENANT_PROMOTE_RUN} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS it must refuse before it reads anything"
        )

    code = "E_TENANT_PROMOTE_EFFECT"
    stack = enclosing_conditionals(source, TENANT_PROMOTION_EFFECT)
    effect = function_body(source, TENANT_PROMOTION_EFFECT)
    arms = apple_arms(effect)
    apple, other = arms[0] if arms else ("", "")
    if (not stack or stack[-1] != (TENANT_BOTH_GATE, False)
            or flat_code(apple) != TENANT_PROMOTE_EFFECT_ARM
            or flat_code(other) != TENANT_PROMOTE_EFFECT_ELSE):
        raise ContractError(
            f"{code}: {TENANT_PROMOTION_EFFECT} must be defined directly"
            f" inside {TENANT_BOTH_GATE!r}, its first #ifdef __APPLE__ arm"
            " running the shapes, then for every graph passes"
            " tenant-promote-darwin-before-compare and compares its"
            f" replacement evidence by {COMPARE_CALL} wrapped in"
            " darwin_post_publish_refusal, then checks the lease and every"
            " graph's runtime, exactly, and its #else exactly the shapes"
        )

    code = "E_TENANT_PROMOTE_PRETXN"
    text = flat_code(shared)
    pairs = [(arm, alt) for arm, alt in apple_arms(shared) if alt.strip()]
    if ([(flat_code(arm), flat_code(alt)) for arm, alt in pairs]
            != [(TENANT_PROMOTE_PRETXN_ARM, TENANT_PROMOTE_PRETXN_ELSE)]
            or text.count(TENANT_PROMOTE_PRETXN_ARM
                          + TENANT_PROMOTE_PRETXN_ELSE
                          + TENANT_PROMOTE_PRETXN_STORE) != 1
            or count_calls(body, COMPARE_CALL) != 0):
        raise ContractError(
            f"{code}: before {TENANT_PROMOTE_STORE},"
            f" {TENANT_PROMOTE_RUN} must hold one #ifdef __APPLE__ arm that"
            f" is exactly {TENANT_FINALIZE_SHAPES} (&effect, FALSE) and the"
            " tenant-promote-darwin-before-transaction point, its #else the"
            f" one {TENANT_PROMOTION_EFFECT} call, directly followed by the"
            " store call, and compare nothing itself"
        )

    code = "E_TENANT_PROMOTE_POINTS"
    loaded = TENANT_FINALIZE_LOAD_STMT + tenant_promote_point("loaded")
    if text.count(loaded) != 1:
        raise ContractError(
            f"{code}: {TENANT_PROMOTE_RUN} must pass"
            " tenant-promote-darwin-loaded directly after its"
            f" rc-assigning {TENANT_SELECTED_PROVENANCE_ALL} call"
        )

    if any(count_calls(outside_apple_else(part), call) != 0
           for part in (shared, effect) for call in TENANT_UNPORTED_CALLS):
        raise ContractError(
            f"E_TENANT_PROMOTE_PORTED: {TENANT_PROMOTE_RUN} or"
            f" {TENANT_PROMOTION_EFFECT} names a call that does not prove a"
            " one-link Darwin main outside the #else of an #ifdef __APPLE__"
        )
    unported = sorted(name for name in tenant_closure(source,
                                                      TENANT_PROMOTE_RUN)
                      - {TENANT_PROMOTE_RUN}
                      if not tenant_ported(source, name))
    if unported:
        raise ContractError(
            f"E_TENANT_PROMOTE_PORTED: {TENANT_PROMOTE_RUN} is open on"
            f" macOS, but {', '.join(unported)} still names a call that"
            " does not prove a one-link Darwin main"
        )


TENANT_V8_LOAD_STMT = (
    "if(rc==WYRELOG_E_OK)rc=" + TENANT_ACTIVE_PROVENANCE_ALL
    + "(policy,&journal,held,graph_count);")
TENANT_V8_LOADED = (
    "if(rc==WYRELOG_E_OK)rc=" + TENANT_FINALIZE_CHECKPOINT
    + '("tenant-v8-darwin-loaded");')
# The proof loop's statements from the runtime check on, flat: the WAL
# absorbed, then the macOS arm, the published terminal proof wrapped in
# darwin_post_publish_refusal, then its #else, the Linux shape and its
# TERMINAL test.
TENANT_V8_RUNTIME = "rc=check_runtime(runtime,&held[i].key);"
TENANT_V8_ABSORB_STMT = (
    "if(rc==WYRELOG_E_OK)rc=" + TENANT_V8_ABSORB + "(policy,fact_root,"
    "journal.tenant_id,graph->graph_id,&held[i].directory);")
TENANT_V8_PROOF_ARM = (
    "if(rc==WYRELOG_E_OK)rc=darwin_post_publish_refusal(" + PUBLISHED_TERMINAL
    + "(&resolver,&held[i].directory,lease,"
    "graph->replacement_provisioning_uuid,"
    "&held[i].darwin_replacement_evidence,&graph->expected_main_identity));")
TENANT_V8_SHAPE_ELSE = (
    "if(rc==WYRELOG_E_OK)rc=" + LINUX_CLEANUP_SHAPE_CALL
    + "(&resolver,&held[i].directory,lease,graph->old_provisioning_uuid,"
    "operation_uuid,graph->replacement_provisioning_uuid,"
    "&graph->expected_main_identity,&graph->staged_main_identity,&shape);"
    "if(rc==WYRELOG_E_OK&&shape!="
    "WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)rc=WYRELOG_E_POLICY;")
# The ACTIVE load's one refusal of the record, flat, and its decode.
TENANT_ACTIVE_PINS = (
    "if(row->phase!=WYL_POLICY_GRAPH_PROVISIONING_ACTIVE"
    "||g_strcmp0(row->op_uuid,graph->replacement_provisioning_uuid)!=0"
    "||g_strcmp0(row->store_uuid,graph->store_uuid)!=0"
    "||evidence_bytes==NULL"
    "||evidence_length!=WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)"
    "returnWYRELOG_E_POLICY;")
TENANT_ACTIVE_DECODE = (
    "if(" + DECODE_CALL + "(evidence_bytes,evidence_length,"
    "graph->replacement_provisioning_uuid,"
    "&held->darwin_replacement_evidence)!=WYRELOG_E_OK){"
    + TENANT_CLEAR + "(held);returnWYRELOG_E_POLICY;}")


def check_tenant_v8_rules(source: str) -> None:
    """The tenant v8 terminal proof, opened to macOS in place (#1303
    U6-11)."""
    body = function_body(source, TENANT_V8_TAIL)
    shared = check_refusing_gate(body, TENANT_V8_TAIL, "E_TENANT_V8_GATE")
    head = body[:re.search(r"^\s*#\s*if", body, re.M).start()]
    store = STORE_ENTRY.search(head)
    if store is not None:
        raise ContractError(
            f"E_TENANT_V8_GATE: {TENANT_V8_TAIL} calls"
            f" {store.group(0).rstrip('( ')} before its gate, but off Linux"
            " and macOS it must refuse before it reads anything"
        )

    code = "E_TENANT_V8_ARM"
    text = flat_code(shared)
    pairs = [(flat_code(arm), flat_code(alt))
             for arm, alt in apple_arms(shared) if alt.strip()]
    loop = (TENANT_V8_RUNTIME + TENANT_V8_ABSORB_STMT + TENANT_V8_PROOF_ARM
            + TENANT_V8_SHAPE_ELSE)
    reacquired = [match.start() for match in re.finditer(
        r"(?<![\w])" + TENANT_V8_REACQUIRE + r"\(", text)]
    if (pairs != [(TENANT_V8_PROOF_ARM, TENANT_V8_SHAPE_ELSE)]
            or text.count(loop) != 1
            or count_calls(body, PUBLISHED_TERMINAL) != 1
            or count_calls(body, TENANT_V8_ABSORB) != 1
            or count_calls(body, COMPARE_CALL) != 0
            or len(reacquired) != 2
            or not text.find(loop) < reacquired[1]):
        raise ContractError(
            f"{code}: {TENANT_V8_TAIL} must, for every graph after its"
            f" runtime check, absorb the WAL by {TENANT_V8_ABSORB} and then"
            f" hold one #ifdef __APPLE__ arm that is exactly"
            f" {PUBLISHED_TERMINAL} with the held directory, the lease, the"
            " replacement, the held replacement evidence and the old main,"
            " wrapped in darwin_post_publish_refusal, its #else the Linux"
            f" shape and its TERMINAL test; compare nothing else; and call"
            f" {TENANT_V8_REACQUIRE} twice, the second after the proof"
            " loop"
        )

    code = "E_TENANT_V8_ACTIVE_PROVENANCE"
    helper = check_apple_only(source, TENANT_ACTIVE_PROVENANCE, code)
    flat_helper = flat(helper)
    if (count_calls(helper, PROVISIONING_LIST_CALL) != 1
            or count_calls(helper, DECODE_CALL) != 1
            or not 0 <= flat_helper.find(TENANT_SELECTED_COUNT)
            < flat_helper.find(TENANT_ACTIVE_PINS)
            < flat_helper.find(TENANT_ACTIVE_DECODE)
            or any(count_calls(helper, name) != 0 for name in (
                REBIND_CALL, CAPTURE_CALL, COMPARE_CALL, CLEANUP_SHAPE_CALL,
                LINUX_CLEANUP_SHAPE_CALL, OPEN_GRAPH_DIRECTORY,
                PUBLISHED_TERMINAL))):
        raise ContractError(
            f"{code}: {TENANT_ACTIVE_PROVENANCE} must list the graph's"
            " provisioning once and, with no graph I/O, refuse unless it is"
            " one ACTIVE record of the graph's replacement and store with"
            " evidence of the envelope size, then decode that evidence"
            f" against the replacement by one {DECODE_CALL} into the held"
            " replacement evidence, clearing the held graph and refusing"
            " when that fails"
        )
    load_all = check_apple_only(source, TENANT_ACTIVE_PROVENANCE_ALL, code)
    if count_calls(load_all, TENANT_ACTIVE_PROVENANCE) != 1:
        raise ContractError(
            f"{code}: {TENANT_ACTIVE_PROVENANCE_ALL} must call"
            f" {TENANT_ACTIVE_PROVENANCE} exactly once"
        )

    code = "E_TENANT_V8_POINTS"
    darwin = flat_code("\n".join(arm for arm, _ in apple_arms(shared)))
    if (text.count(TENANT_V8_LOAD_STMT + TENANT_V8_LOADED) != 1
            or darwin.count(TENANT_V8_LOADED) != 1
            or count_calls(body, TENANT_FINALIZE_CHECKPOINT) != 1):
        raise ContractError(
            f"{code}: {TENANT_V8_TAIL} must pass tenant-v8-darwin-loaded"
            f" once, directly after its rc-assigning"
            f" {TENANT_ACTIVE_PROVENANCE_ALL} call, in an #ifdef __APPLE__"
            " arm"
        )

    if any(count_calls(outside_apple_else(shared), call) != 0
           for call in TENANT_UNPORTED_CALLS):
        raise ContractError(
            f"E_TENANT_V8_PORTED: {TENANT_V8_TAIL} names a call that does"
            " not prove a one-link Darwin main outside the #else of an"
            " #ifdef __APPLE__"
        )
    unported = sorted(name for name in tenant_closure(source, TENANT_V8_TAIL)
                      - {TENANT_V8_TAIL}
                      if not tenant_ported(source, name))
    if unported:
        raise ContractError(
            f"E_TENANT_V8_PORTED: {TENANT_V8_TAIL} is open on macOS, but"
            f" {', '.join(unported)} still names a call that does not prove"
            " a one-link Darwin main"
        )


def check_tenant_held_alloc(source: str) -> None:
    found = []
    for name in dict.fromkeys(DEFINITION_NAME.findall(source)):
        if name in C_KEYWORDS:
            continue
        try:
            body = function_body(source, name)
        except ContractError:
            continue
        if TENANT_HELD_ANY_ALLOC.search(body) is not None:
            found.append((name, body))
    if not found:
        raise ContractError(
            "E_TENANT_HELD_ALLOC: no function calls g_try_new0"
            " (TenantBindGraph, so the rule has nothing to judge"
        )
    broken = [name for name, body in found if not held_alloc_holds(body)]
    if broken:
        raise ContractError(
            "E_TENANT_HELD_ALLOC: " + ", ".join(broken) + " must set"
            " graph_count only in the else of if (held == NULL) after"
            " held = g_try_new0 (TenantBindGraph, ...), or an allocation"
            " failure has the directory loops index a NULL held"
        )


def check_http_source(source: str) -> None:
    source = c_code_only(source)
    anchors = list(HTTP_COMMIT_ANCHOR.finditer(source))
    if len(anchors) != 1:
        raise ContractError(
            f"E_HTTP_COMMIT_ANCHOR: {HTTP_SOURCE} must hold exactly one"
            " 'if (rc == WYRELOG_E_OK && commit) {', found"
            f" {len(anchors)}"
        )
    rest = source[anchors[0].end():].lstrip("\n")
    lines = [line for line in rest.splitlines() if line.strip()]
    gate = lines[0].strip() if lines else ""
    split = gate_arms(rest, "the commit handler", "E_HTTP_COMMIT_GATE")
    if (gate != HTTP_COMMIT_GATE or split is None
            or split[0] != HTTP_COMMIT_GATE or split[2] is None
            or flat(split[1]) != HTTP_COMMIT_REFUSAL):
        raise ContractError(
            "E_HTTP_COMMIT_GATE: the commit handler must open with"
            f" {HTTP_COMMIT_GATE!r}, whose true arm is exactly rc ="
            " WYRELOG_E_POLICY; and which has an #else"
        )
    shared = split[2]
    if LINUX_CONDITIONAL.search(shared):
        raise ContractError(
            "E_HTTP_COMMIT_GATE: the #else of the commit handler's gate holds"
            " a __linux__ conditional, but it runs on Linux and macOS alike"
        )
    calls = (GRAPH_BIND_RUN, TENANT_BIND_ALL_RUN, GRAPH_ADMIT_RUN,
             TENANT_ADMIT_RUN)
    if any(count_calls(shared, call) != 1 for call in calls):
        raise ContractError(
            "E_HTTP_COMMIT_ORDER: the commit handler must call each of"
            f" {', '.join(calls)} exactly once"
        )
    text = flat(shared)
    bind = max(text.find(GRAPH_BIND_RUN + "("),
               text.find(TENANT_BIND_ALL_RUN + "("))
    admit = min(text.find(GRAPH_ADMIT_RUN + "("),
                text.find(TENANT_ADMIT_RUN + "("))
    guard = text.find("if(rc==WYRELOG_E_OK)", bind)
    if not bind < guard < admit:
        raise ContractError(
            "E_HTTP_COMMIT_ORDER: the commit handler must bind before it"
            " admits, and admit only under if (rc == WYRELOG_E_OK) after the"
            " bind"
        )
    if re.search(r"\b__APPLE__\b", source):
        raise ContractError(
            f"E_HTTP_NO_APPLE: {HTTP_SOURCE} names __APPLE__, but the restore"
            " handler has no macOS branch since #1303 U5-16"
        )
    resumes = list(HTTP_RESUME_ANCHOR.finditer(source))
    text = flat(source[resumes[0].end():]) if len(resumes) == 1 else ""
    cleanup = text.find(HTTP_TENANT_CLEANUP)
    if (not text.startswith(HTTP_TENANT_RESUME) or cleanup < 0
            or text[len(HTTP_TENANT_RESUME):cleanup].count(";") != 1
            or count_calls(source, TENANT_RESUME_ONE) != 1
            or count_calls(source, TENANT_SELECTED_CLEANUP_RUN) != 1):
        raise ContractError(
            "E_HTTP_TENANT_RESUME_ORDER: the resume handler must open with"
            " the tenant branch noting whether the loaded journal is"
            f" TENANT_PUBLISHED and calling {TENANT_RESUME_ONE}, then, as"
            " the next statement, answer not eligible for a published one"
            f" and otherwise call {TENANT_SELECTED_CLEANUP_RUN} only on a"
            " TENANT_PUBLISHED result, each call once in the file"
        )
    handler = function_body(source, HTTP_FORCE_HANDLER)
    force = call_positions(handler, TENANT_FORCE_CLEAR)
    acquire = call_positions(handler, HTTP_WRITE_ACQUIRE)
    finish = sorted(at for name in HTTP_WRITE_FINISHES
                    for at in call_positions(handler, name))
    # The handler takes a policy write in more than one branch: the force
    # follows one acquire, and a finish follows the force before the next
    # one.  Between that acquire and the force the one finish allowed is
    # the receipt branch's, which returns before its block closes, and the
    # force lies after that block.  Not judged: a finish whose return is
    # itself conditional, one reached through a helper function, or a
    # helper that hides a release or sets the lease to NULL.
    before = [at for at in acquire if len(force) == 1 and at < force[0]]
    after = [at for at in acquire if len(force) == 1 and at > force[0]]
    early = [at for at in finish
             if before and len(force) == 1 and before[-1] < at < force[0]]
    if (count_calls(source, TENANT_FORCE_CLEAR) != 1 or len(force) != 1
            or not before or len(early) > 1
            or any(not http_finish_returns(handler, at, force[0])
                   for at in early)
            or not any(force[0] < at < min(after, default=len(handler))
                       for at in finish)):
        raise ContractError(
            f"E_TENANT_FORCE_SERIALIZED: {TENANT_FORCE_CLEAR} must be called"
            f" exactly once in {HTTP_SOURCE}, inside {HTTP_FORCE_HANDLER},"
            f" after a {HTTP_WRITE_ACQUIRE}, with at most one"
            f" {HTTP_WRITE_FINISH} between, in a block that returns and"
            f" closes before the force, and before the {HTTP_WRITE_FINISH}"
            f" that follows the force, ahead of any later"
            f" {HTTP_WRITE_ACQUIRE}; a finish is any of"
            f" {', '.join(HTTP_WRITE_FINISHES)}"
        )
    for name, call in HTTP_GRAPH_WRITE_HANDLERS:
        body = function_body(source, name)
        calls = call_positions(body, call)
        acquire = call_positions(body, HTTP_WRITE_ACQUIRE)
        between = [at for name_ in HTTP_WRITE_FINISHES
                   for at in call_positions(body, name_)
                   if acquire and calls and acquire[0] < at < calls[0]]
        if (count_calls(source, call) != 1 or len(calls) != 1
                or len(acquire) != 1 or acquire[0] > calls[0] or between):
            raise ContractError(
                f"E_TENANT_FORCE_SERIALIZED: {call} must be called exactly"
                f" once in {HTTP_SOURCE}, inside {name}, after its one"
                f" {HTTP_WRITE_ACQUIRE} and with no policy write finish"
                " between"
            )


def http_finish_returns(text: str, finish: int, force: int) -> bool:
    """Whether the block holding the finish at ``finish`` has a top-level
    ``return;`` after it and closes before ``force``."""
    depth = 0
    for index in range(finish, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            if depth == 0:
                return (index < force and re.search(
                    r"(?<![\w])return\s*;", flat_depth(text[finish:index]))
                        is not None)
            depth -= 1
    return False


def flat_depth(text: str) -> str:
    """``text`` with every brace-enclosed block removed."""
    while True:
        stripped = re.sub(r"\{[^{}]*\}", "", text)
        if stripped == text:
            return text
        text = stripped


def check_force_callers(sources: dict[str, str]) -> None:
    """The forced clear has one production caller, in HTTP_SOURCE: the
    resume source names it only in its definition (#1619)."""
    callers = {
        name: count_calls(c_code_only(text), TENANT_FORCE_CLEAR)
        - (name == RESUME_SOURCE)
        for name, text in sources.items()
    }
    extra = sorted(name for name, count in callers.items()
                   if count > 0 and name != HTTP_SOURCE)
    if extra or callers.get(HTTP_SOURCE) != 1:
        found = ", ".join(f"{name}: {count}"
                          for name, count in sorted(callers.items())
                          if count > 0) or "none"
        raise ContractError(
            f"E_TENANT_FORCE_SERIALIZED: {TENANT_FORCE_CLEAR} must have"
            f" exactly one call under wyrelog/, in {HTTP_SOURCE}; calls"
            f" found: {found}"
        )


def admit_platform_gate(body: str, name: str, code: str) -> tuple[str, str]:
    """The platform gate inside the secure-bridge ``#else`` of an admit
    run: its ``#if`` line and its true arm.  The gate has no ``#else``."""
    split = gate_arms(body, name, code)
    if split is None or split[0] != BRIDGE_GATE or split[2] is None:
        raise ContractError(
            f"{code}: the first conditional of {name} must be"
            f" {BRIDGE_GATE!r} with an #else"
        )
    inner = gate_arms(split[2], name, code)
    if inner is None or inner[2] is not None:
        raise ContractError(
            f"{code}: the #else of {BRIDGE_GATE!r} in {name} must open with a"
            " platform gate that has no #else"
        )
    return inner[0], inner[1]


def check_prepare_source(source: str) -> None:
    source = c_code_only(source)
    body = function_body(source, GRAPH_ADMIT_RUN)
    if (APPLE_NAME.search(body) or LINUX_CONDITIONAL.search(body)
            or len(re.findall(r"^\s*#\s*ifdef\s+G_OS_WIN32\s*$", body,
                              re.M)) != 1):
        raise ContractError(
            f"E_GRAPH_ADMIT_GATE: {GRAPH_ADMIT_RUN} must name"
            " neither __APPLE__, __MACH__ nor TARGET_OS_*, nor a __linux__"
            " conditional, and hold exactly one"
            " #ifdef G_OS_WIN32: graph admission runs on Linux and macOS"
            " (#1303 U5-16)"
        )
    gate, arm = admit_platform_gate(body, GRAPH_ADMIT_RUN,
                                    "E_GRAPH_ADMIT_GATE")
    if gate != GRAPH_ADMIT_GATE or flat(arm) != ADMIT_REFUSING_ARM:
        raise ContractError(
            f"E_GRAPH_ADMIT_GATE: the platform gate of {GRAPH_ADMIT_RUN} must"
            f" be {GRAPH_ADMIT_GATE!r} with the true arm exactly (void)"
            " drain_timeout_us; (void) cancellable; return WYRELOG_E_POLICY;"
        )
    body = function_body(source, TENANT_ADMIT_RUN)
    if (APPLE_NAME.search(body) or LINUX_CONDITIONAL.search(body)
            or len(re.findall(r"^\s*#\s*ifdef\s+G_OS_WIN32\s*$", body,
                              re.M)) != 1):
        raise ContractError(
            f"E_TENANT_ADMIT_GATE: {TENANT_ADMIT_RUN} must name"
            " neither __APPLE__, __MACH__ nor TARGET_OS_*, nor a __linux__"
            " conditional, and hold exactly one"
            " #ifdef G_OS_WIN32: tenant admission runs on Linux and macOS"
            " (#1303 U6-12)"
        )
    gate, arm = admit_platform_gate(body, TENANT_ADMIT_RUN,
                                    "E_TENANT_ADMIT_GATE")
    if gate != TENANT_ADMIT_GATE or flat(arm) != ADMIT_REFUSING_ARM:
        raise ContractError(
            f"E_TENANT_ADMIT_GATE: the platform gate of {TENANT_ADMIT_RUN}"
            f" must be {TENANT_ADMIT_GATE!r} with the true arm exactly (void)"
            " drain_timeout_us; (void) cancellable; return WYRELOG_E_POLICY;"
        )


def check_locator_source(source: str) -> None:
    source = c_code_only(source)
    code = "E_DARWIN_UNRESERVED_SHAPE"
    bodies = {name: check_apple_only(source, name, code)
              for name in (SHAPE_CORE, GRAPH_SHAPE, UNRESERVED_SHAPE)}
    for name in (GRAPH_SHAPE, UNRESERVED_SHAPE):
        body = bodies[name]
        if count_calls(body, SHAPE_CORE) != 1:
            raise ContractError(
                f"{code}: {name} must call {SHAPE_CORE} exactly once"
            )
        for forked in (SHAPE_INVENTORY, SHAPE_WITNESS, SHAPE_LEGACY,
                       SHAPE_AUTHORITY, SHAPE_REVALIDATE):
            if count_calls(body, forked) != 0:
                raise ContractError(
                    f"{code}: {name} calls {forked} itself instead of"
                    f" through {SHAPE_CORE}"
                )
    graph = bodies[GRAPH_SHAPE]
    if (not flat(graph).startswith(
            "{if(replacement_uuid==NULL)returnWYRELOG_E_INVALID;")
            or call_arguments(graph, SHAPE_CORE)[6:7]
            != ["replacement_uuid"]):
        raise ContractError(
            f"{code}: {GRAPH_SHAPE} must refuse a NULL replacement_uuid"
            f" with WYRELOG_E_INVALID first and pass replacement_uuid to"
            f" {SHAPE_CORE}"
        )
    unreserved = bodies[UNRESERVED_SHAPE]
    if (call_arguments(unreserved, SHAPE_CORE)[6:7] != ["NULL"]
            or re.search(r"\breplacement_uuid\b", unreserved)):
        raise ContractError(
            f"{code}: {UNRESERVED_SHAPE} must pass a literal NULL"
            f" replacement to {SHAPE_CORE} and name no replacement_uuid"
        )
    core = bodies[SHAPE_CORE]
    text = flat(core)
    inventory = call_arguments(core, SHAPE_INVENTORY)
    if (count_calls(core, SHAPE_INVENTORY) != 1
            or inventory[1:2] != ["names.rollback"]
            or inventory[-1:] != ["TRUE"]):
        raise ContractError(
            f"{code}: {SHAPE_CORE} must call {SHAPE_INVENTORY} exactly once"
            " with names.rollback and the rollback present (TRUE)"
        )
    if (count_calls(core, SHAPE_AUTHORITY) != 2
            or count_calls(core, SHAPE_REVALIDATE) != 1):
        raise ContractError(
            f"{code}: {SHAPE_CORE} must call {SHAPE_AUTHORITY} exactly twice"
            f" and {SHAPE_REVALIDATE} exactly once"
        )
    if (count_calls(core, SHAPE_WITNESS) != 1
            or call_arguments(core, SHAPE_WITNESS)[5:6]
            != ["WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK"]):
        raise ContractError(
            f"{code}: {SHAPE_CORE} must open the RETAINED_ROLLBACK witness"
            " exactly once"
        )
    if (count_calls(core, SHAPE_LEGACY) != 2
            or "if(rc==WYRELOG_E_OK&&replacement_uuid!=NULL)rc="
            + SHAPE_LEGACY + "(replacement_uuid," not in text
            or "g_strcmp0(old_legacy,new_legacy)==0" not in text):
        raise ContractError(
            f"{code}: {SHAPE_CORE} must derive the replacement's legacy name"
            " only when one is given and refuse it equal to the old one"
        )
    authority = text.find(SHAPE_AUTHORITY + "(")
    if authority < 0 or text.rfind("WYRELOG_E_INVALID") > authority:
        raise ContractError(
            f"{code}: {SHAPE_CORE} must refuse every bad argument with"
            f" WYRELOG_E_INVALID before its first {SHAPE_AUTHORITY}"
        )
    check_published_terminal(source)


def check_published_terminal(source: str) -> None:
    code = "E_DARWIN_PUBLISHED_TERMINAL"
    entry = check_apple_only(source, PUBLISHED_TERMINAL, code)
    inventory = check_apple_only(source, PUBLISHED_INVENTORY, code)
    for forbidden in PUBLISHED_FORBIDDEN:
        if count_calls(entry, forbidden) != 0:
            raise ContractError(
                f"{code}: {PUBLISHED_TERMINAL} must not call {forbidden}"
            )
    text = flat(entry)
    first = text.find(SHAPE_AUTHORITY + "(")
    evidence = text.find(PUBLISHED_EVIDENCE + "(")
    listed = text.find(PUBLISHED_INVENTORY + "(")
    last = text.rfind(SHAPE_AUTHORITY + "(")
    if not 0 <= first < evidence < listed < last:
        raise ContractError(
            f"{code}: {PUBLISHED_TERMINAL} must call {SHAPE_AUTHORITY},"
            f" {PUBLISHED_EVIDENCE}, {PUBLISHED_INVENTORY} and"
            f" {SHAPE_AUTHORITY} again, in that order"
        )
    if text.rfind("WYRELOG_E_INVALID") > first:
        raise ContractError(
            f"{code}: {PUBLISHED_TERMINAL} must refuse every bad argument"
            f" with WYRELOG_E_INVALID before its first {SHAPE_AUTHORITY}"
        )
    if re.search(r"\b(?:st_size|domain)\b", entry + inventory):
        raise ContractError(
            f"{code}: {PUBLISHED_TERMINAL} must pin neither a size nor a"
            " journal device"
        )
    listing = flat(inventory)
    if not listing.startswith("{" + PUBLISHED_ALLOWED) or any(
            listing.count(refusal) != 1 for refusal in PUBLISHED_REFUSALS):
        raise ContractError(
            f"{code}: {PUBLISHED_INVENTORY} must list exactly the main and"
            " the lock and refuse every other name, a second link, another"
            " mode or owner, a main other than the held one and the old main"
            " as the lock"
        )


def read_source(root: Path, name: str) -> str:
    try:
        return (root / name).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ContractError(f"E_UNREADABLE: {name}: {error}") from error


def check_tree(root: Path) -> None:
    authority = read_source(root, SOURCE)
    resume = read_source(root, RESUME_SOURCE)
    http = read_source(root, HTTP_SOURCE)
    prepare = read_source(root, PREPARE_SOURCE)
    locator = read_source(root, LOCATOR_SOURCE)
    check_source(authority)
    check_resume_source(resume)
    check_http_source(http)
    check_prepare_source(prepare)
    check_locator_source(locator)
    check_force_callers({
        path.relative_to(root).as_posix():
        read_source(root, path.relative_to(root).as_posix())
        for path in sorted((root / "wyrelog").rglob("*.c"))
    })


BIND_FIXTURE = """\
static wyrelog_error_t
graph_bind_prove_effect (GBytes *canonical_journal,
    const gchar *old_uuid, gpointer user_data)
{
  /* comment with #ifdef __APPLE__ inside must be ignored */
  wyrelog_error_t rc = WYRELOG_E_OK;
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture_provisioned_with_evidence
          (provider, old_uuid, evidence, &request, slot, &lifecycle, &s, &o);
#else
#ifdef G_OS_WIN32
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_windows_capture_provisioned_with_evidence
          (provider, old_uuid, windows_evidence, &request, slot, &lifecycle,
            &s, &o);
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture_provisioned
          (provider, old_uuid, &request, slot, &lifecycle, &s, &o);
#endif
#endif
  return rc;
}
"""

GRAPH_BIND_RUN_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_bind_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root)
{
  wyl_fact_graph_locator_clear (&locator);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            darwin_provisioning_uuid, &darwin_evidence);
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            lease, operation_uuid, &capability, &provider);
  return rc;
}
"""

CAPTURE_FIXTURE = """\
static wyrelog_error_t
graph_capture_provisioned (WylFactArtifactTransition *provider,
    const GraphProvenance *provenance, const Request *request)
{
#ifdef __APPLE__
  return wyl_fact_artifact_transition_posix_capture_provisioned_with_evidence
           (provider, provenance->uuid, &provenance->evidence, request, slot,
             lifecycle, out_snapshot, out_observation);
#else
#ifdef G_OS_WIN32
  return wyl_fact_artifact_transition_windows_capture_provisioned_with_evidence
           (provider, provenance->uuid, &provenance->evidence, request, slot,
             lifecycle, out_snapshot, out_observation);
#else
  return wyl_fact_artifact_transition_posix_capture_provisioned (provider,
             provenance->uuid, request, slot, lifecycle, out_snapshot,
             out_observation);
#endif
#endif
}
"""

EXECUTE_FIXTURE = """\
static wyrelog_error_t
graph_execute_provisioned (WylFactArtifactTransition *provider,
    const GraphProvenance *provenance, const Request *request)
{
#ifdef __APPLE__
  return wyl_fact_artifact_transition_posix_execute_provisioned_with_evidence
           (provider, provenance->uuid, &provenance->evidence, request,
             authorized, op, out_effect, out_durability);
#else
#ifdef G_OS_WIN32
  return wyl_fact_artifact_transition_windows_execute_provisioned_with_evidence
           (provider, provenance->uuid, &provenance->evidence, request,
             authorized, op, out_effect, out_durability);
#else
  return wyl_fact_artifact_transition_posix_execute_provisioned (provider,
             provenance->uuid, request, authorized, op, out_effect,
             out_durability);
#endif
#endif
}
"""

PROVENANCE_FIXTURE = """\
static wyrelog_error_t
graph_provenance_load (wyl_policy_store_t *policy,
    const Journal *journal, GraphProvenance *out_provenance)
{
  memset (out_provenance, 0, sizeof *out_provenance);
#ifdef __APPLE__
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list_for_graph
        (policy, journal->tenant_id, journal->selected_graph_id, &records);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_decode (evidence_bytes,
            evidence_length, record->op_uuid, &out_provenance->evidence);
  if (rc != WYRELOG_E_OK)
    return rc;
#else
#ifdef G_OS_WIN32
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list_for_graph
        (policy, journal->tenant_id, journal->selected_graph_id, &records);
  if (rc != WYRELOG_E_OK)
    return rc;
#else
  (void) policy;
  (void) journal;
#endif
#endif
  out_provenance->uuid = row->old_provisioning_uuid;
  return WYRELOG_E_OK;
}
"""

SYNC_STAGED_RUN_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_sync_staged_run
  (wyl_policy_store_t *policy, const gchar *fact_root)
{
#if !defined(__linux__) && !defined(__APPLE__) && !defined(G_OS_WIN32)
  return WYRELOG_E_POLICY;
#else
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory,
            g_ptr_array_index (journal.graphs, 0), provenance.uuid,
            &provenance.evidence);
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            &lease, &provider);
  if (rc == WYRELOG_E_OK)
    rc = sync_staged_capture_ready (provider, &journal, &provenance,
            &observation);
  if (rc == WYRELOG_E_OK)
    rc = graph_execute_provisioned (provider, &provenance, &request,
            &observation, op, &effect, &durability);
  wyl_fact_artifact_transition_free (provider);
  return rc;
#endif
}
"""

CAPTURE_READY_FIXTURE = """\
static wyrelog_error_t
sync_staged_capture_ready (WylFactArtifactTransition *provider,
    const Journal *journal, const GraphProvenance *provenance)
{
  wyrelog_error_t rc = wyl_fact_artifact_transition_capture (provider,
          &lifecycle, &snapshot, &observation);
  if (rc == WYRELOG_E_OK)
    rc = graph_capture_provisioned (provider, provenance, &request,
            slot, &lifecycle, &snapshot, out_observation);
  return rc;
}
"""

RETAIN_RUN_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_retain_run
  (wyl_policy_store_t *policy, const gchar *fact_root)
{
#if !defined(__linux__) && !defined(__APPLE__) && !defined(G_OS_WIN32)
  return WYRELOG_E_POLICY;
#else
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory,
            g_ptr_array_index (journal.graphs, 0), provenance.uuid,
            &provenance.evidence);
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            &lease, &provider);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_retain_with_effect (policy,
            row, &pending, &completed, retain_effect, &context, &result);
  wyl_fact_artifact_transition_free (provider);
  return rc;
#endif
}
"""

RETAIN_CAPTURE_FIXTURE = """\
static wyrelog_error_t
retain_capture (WylFactArtifactTransition *provider,
    const Journal *journal, const GraphProvenance *provenance)
{
  wyrelog_error_t rc = wyl_fact_artifact_transition_capture
        (provider, &lifecycle, &preliminary, &observed);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = graph_capture_provisioned (provider, provenance, &request, slot,
          &lifecycle, out_snapshot, out_observation);
  return rc;
}
"""

RETAIN_EFFECT_FIXTURE = """\
static wyrelog_error_t
retain_effect (const Row *row, gpointer user_data)
{
  wyrelog_error_t rc = wyl_fact_artifact_transition_capture
        (provider, &lifecycle, &initial, &first);
  if (rc == WYRELOG_E_OK)
    rc = retain_capture (provider, journal, provenance,
            slot, &request, &snapshot, &before);
  if (rc == WYRELOG_E_OK)
    rc = graph_execute_provisioned (provider, provenance, &request,
            &synced, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN,
            &effect, &durability);
  if (rc == WYRELOG_E_OK)
    rc = retain_capture (provider, journal, provenance,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
            &request, &snapshot, &retained);
  if (rc == WYRELOG_E_OK)
    rc = graph_execute_provisioned (provider, provenance, &request,
            &retained, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
            &sync_effect, &sync_durability);
  return rc;
}
"""

SYNC_RETAINED_RUN_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_sync_retained_run
  (wyl_policy_store_t *policy, const gchar *fact_root)
{
#if !defined(__linux__) && !defined(__APPLE__) && !defined(G_OS_WIN32)
  return WYRELOG_E_POLICY;
#else
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory,
            g_ptr_array_index (journal.graphs, 0), provenance.uuid,
            &provenance.evidence);
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            &lease, &provider);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_sync_retained_with_effect
          (policy, row, &pending, &completed, operation,
            sync_retained_effect, &context, &result);
  wyl_fact_artifact_transition_free (provider);
  return rc;
#endif
}
"""

SYNC_RETAINED_EFFECT_FIXTURE = """\
static wyrelog_error_t
sync_retained_effect (const Row *row, gpointer user_data)
{
  wyrelog_error_t rc = retain_capture (context->provider, context->journal,
          context->provenance,
          WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
          &request, &snapshot, &observation);
  for (guint i = 0; rc == WYRELOG_E_OK && i < count; i++)
    rc = graph_execute_provisioned (context->provider,
            context->provenance, &request, &observation, operation,
            &effect, &durability);
  return rc;
}
"""

PUBLISH_RUN_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_publish_run
  (wyl_policy_store_t *policy, const gchar *fact_root)
{
#if !defined(__linux__) && !defined(__APPLE__) && !defined(G_OS_WIN32)
  return WYRELOG_E_POLICY;
#else
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory,
            g_ptr_array_index (journal.graphs, 0), provenance.uuid,
            &provenance.evidence);
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            lease, operation_uuid, &capability, &provider);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_publish_with_effect
          (policy, row, &pending, &completed, operation,
            publish_effect, &context, &result);
  wyl_fact_artifact_transition_free (provider);
  return rc;
#endif
}
"""

PUBLISH_CAPTURE_FIXTURE = """\
static wyrelog_error_t
publish_capture (PublishEffectContext *context,
    WylFactArtifactMainTransitionRequest *request,
    WylFactArtifactInventorySnapshot **snapshot,
    WylFactArtifactMainTransitionObservation *observation)
{
  return retain_capture (context->provider, context->journal,
             context->provenance,
             WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
             request, snapshot, observation);
}
"""

PUBLISH_EFFECT_FIXTURE = """\
static wyrelog_error_t
publish_effect (const Row *row, gpointer user_data)
{
  wyrelog_error_t rc = publish_capture (context, &request,
          &snapshot, &observation);
  for (guint i = 0; i < G_N_ELEMENTS (prerequisites); i++) {
    if (rc == WYRELOG_E_OK)
      rc = graph_execute_provisioned (context->provider,
              context->provenance, &request, &observation, operation,
              &effect, &durability);
    rc = publish_capture (context, &request, &snapshot, &after);
  }
  if (rc == WYRELOG_E_OK)
    rc = graph_execute_provisioned (context->provider,
            context->provenance, &request, &observation,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,
            &rename_effect, &rename_durability);
  rc = publish_capture (context, &request, &snapshot, &after);
  if (rc == WYRELOG_E_OK)
    rc = graph_execute_provisioned (context->provider,
            context->provenance, &request, &observation,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
            &sync_effect, &sync_durability);
  rc = publish_capture (context, &request, &snapshot, &after_sync);
  rc = publish_capture (context, &request, &snapshot, &observation);
  return rc;
}
"""

COMPANION_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_companion_recover
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylPolicyGraphRestoreReplacementRecord **out_committed)
{
  if (policy == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  return darwin_companion_recover (policy, fact_root, runtime,
             operation_uuid, expected_revision, drain_timeout_us,
             out_committed);
#else
#ifndef __linux__
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  rc = wyl_policy_store_graph_restore_replacement_sync_with_effect
        (policy, row, raw_journal, sync_companion_effect, &effect,
          &result, out_committed);
  return rc;
#endif
#endif
}
"""

DARWIN_RECOVER_FIXTURE = """\
static wyrelog_error_t
darwin_companion_recover (wyl_policy_store_t *policy,
    const gchar *fact_root,
    WylPolicyGraphRestoreReplacementRecord **out_committed)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK && !commit_snapshot_valid
        (&journal, row, expected_revision))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
            &quiescence);
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            provenance.uuid, &provenance.evidence));
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &raw_journal);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_shape (&resolver, &directory, lease, &journal,
            row, &provenance);
  if (rc == WYRELOG_E_OK && row->darwin_operation_evidence == NULL) {
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_capture_darwin_replacement_evidence
            (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &captured));
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_graph_restore_replacement_set_darwin_evidence
            (policy, row, raw_journal, bytes, &stored_result, &stored);
    if (rc == WYRELOG_E_OK) {
      wyl_policy_graph_restore_replacement_record_free (row);
      row = g_steal_pointer (&stored);
    }
    if (rc == WYRELOG_E_OK)
      rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  }
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
            (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &expected));
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_sync_with_effect
          (policy, row, raw_journal, darwin_companion_effect, &effect,
            &result, out_committed);
  return rc;
}
"""

DARWIN_EFFECT_FIXTURE = """\
static wyrelog_error_t
darwin_companion_effect
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (effect->lease, effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_shape (effect->resolver, effect->directory,
            effect->lease, effect->journal, current, effect->provenance);
  return rc;
}
"""

SELECT_RUN_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_select_replacement_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (policy == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  return darwin_select_replacement (policy, fact_root, runtime,
             operation_uuid, expected_revision, drain_timeout_us,
             out_committed);
#else
#ifndef __linux__
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  if (rc == WYRELOG_E_OK)
    rc = open_shape (&resolver, &directory, lease, &journal, row, &layout,
            NULL);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_select_with_effect (policy, row,
            &before, &after, select_replacement_effect, &effect, &result);
  return rc;
#endif
#endif
}
"""

DARWIN_SELECT_FIXTURE = """\
static wyrelog_error_t
darwin_select_replacement (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactOfflineRestoreJournal *out_committed)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK
      && (!commit_snapshot_valid (&journal, row, expected_revision)
      || !g_str_equal (row->phase, "companion_synced")))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
            &quiescence);
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            provenance.uuid, &provenance.evidence));
  if (rc == WYRELOG_E_OK
      && (wyl_fact_graph_darwin_evidence_rebind (&expected,
      row->replacement_uuid, graph->old_provisioning_uuid,
      graph->expected_main_identity.object, &rebuilt) != WYRELOG_E_OK
      || !wyl_fact_graph_darwin_evidence_equal (&rebuilt,
      &provenance.evidence)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_shape (&resolver, &directory, lease, &journal,
            row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &expected));
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_select_with_effect (policy, row,
            &before, &after, darwin_companion_effect, &effect, &result);
  return rc;
}
"""

FINALIZE_RUN_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_finalize_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (policy == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  return darwin_finalize_selected (policy, fact_root, runtime,
             operation_uuid, expected_revision, drain_timeout_us,
             out_committed);
#else
#ifndef __linux__
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open (&resolver,
            &directory, lease, row->old_provisioning_uuid, operation_uuid,
            row->replacement_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity, &shape);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_selected_finalize_with_effect
          (policy, row, &before, &after, finalize_selected_effect,
            &effect, &result);
  return rc;
#endif
#endif
}
"""

DARWIN_FINALIZE_FIXTURE = """\
static wyrelog_error_t
darwin_finalize_selected (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactOfflineRestoreJournal *out_committed)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  if (rc == WYRELOG_E_OK && (row->darwin_operation_evidence == NULL
      || g_bytes_get_size (row->darwin_operation_evidence)
      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, TRUE, &key, drain_timeout_us,
            &quiescence);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  if (rc == WYRELOG_E_OK)
    rc = graph_selected_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            provenance.uuid, &provenance.evidence));
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
            (&resolver, &directory, lease, provenance.uuid,
            &provenance.evidence, operation_uuid, row->replacement_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            graph->logical_bytes, &shape));
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &expected));
  if (rc == WYRELOG_E_OK && fresh)
    rc = wyl_policy_store_graph_restore_selected_finalize_begin (policy,
            row, &before, &after, &result);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_selected_finalize_with_effect
          (policy, row, &before, &after, darwin_finalize_effect, &effect,
            &result);
  return rc;
}
"""

DARWIN_FINALIZE_EFFECT_FIXTURE = """\
static wyrelog_error_t
darwin_finalize_effect
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (effect->lease, effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  if (rc == WYRELOG_E_OK && (current->darwin_operation_evidence == NULL
      || !evidence_equal (current->darwin_operation_evidence,
      effect->evidence)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_selected_cleanup_execute
            (effect->resolver, effect->directory, effect->lease,
            effect->provenance->uuid, &effect->provenance->evidence,
            effect->journal->operation_uuid, current->replacement_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            graph->logical_bytes));
  return rc;
}
"""

SELECTED_PROVENANCE_FIXTURE = """\
static wyrelog_error_t
graph_selected_provenance_load (wyl_policy_store_t *policy,
    const WylFactOfflineRestoreJournal *journal,
    GraphProvenance *out_provenance)
{
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list_for_graph
        (policy, journal->tenant_id, journal->selected_graph_id, &records);
  if (record->phase != WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED
      || !evidence_equal (record->darwin_operation_evidence,
      row->darwin_operation_evidence))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK
      && wyl_fact_graph_darwin_evidence_rebind (&selected,
      row->replacement_uuid, row->old_provisioning_uuid,
      graph->expected_main_identity.object, &out_provenance->evidence)
      != WYRELOG_E_OK)
    rc = WYRELOG_E_POLICY;
  return rc;
}
"""

TERMINAL_RUN_FIXTURE = """\
wyrelog_error_t wyl_fact_offline_restore_graph_commit_finalized_prove_terminal(
  wyl_policy_store_t *policy, const gchar *fact_root,
  WylFactOfflineRestoreJournal *out_committed) {
  if (policy == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  return darwin_finalized_prove_terminal (policy, fact_root, runtime,
             finalized, drain_timeout_us, out_committed);
#else
#ifndef __linux__
  (void)drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open(
      &resolver, &directory, lease, row->old_provisioning_uuid,
      journal.operation_uuid, row->replacement_uuid,
      &graph->expected_main_identity, &graph->staged_main_identity, &shape);
  if (rc == WYRELOG_E_OK &&
      shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  return rc;
#endif
#endif
}
"""

DARWIN_TERMINAL_FIXTURE = """\
static wyrelog_error_t
darwin_finalized_prove_terminal (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactOfflineRestoreJournal *out_committed)
{
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_encode (finalized,
          &expected_bytes);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            finalized->operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            finalized->operation_uuid, &row);
  if (rc == WYRELOG_E_OK && (row->darwin_operation_evidence == NULL
      || g_bytes_get_size (row->darwin_operation_evidence)
      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_quiesce (runtime, &key,
            drain_timeout_us, &quiescence);
  if (rc == WYRELOG_E_NOT_FOUND) {
    rc = wyl_fact_root_writer_lease_verify (lease);
    if (rc == WYRELOG_E_OK)
      rc = check_finalized_persisted (policy, journal.operation_uuid,
              encoded, row, &journal);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed (runtime,
              &key, drain_timeout_us, &quiescence);
    if (rc == WYRELOG_E_OK)
      rc = check_finalized_persisted (policy, journal.operation_uuid,
              encoded, row, &journal);
  }
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  if (rc == WYRELOG_E_OK)
    rc = graph_selected_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            provenance.uuid, &provenance.evidence));
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
              (&resolver, &directory, lease, provenance.uuid,
            &provenance.evidence, journal.operation_uuid,
            row->replacement_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity, graph->logical_bytes, &shape));
  if (rc == WYRELOG_E_OK
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &expected));
  if (rc == WYRELOG_E_OK)
    rc = check_finalized_persisted (policy, journal.operation_uuid, encoded,
            row, &journal);
  return rc;
}
"""

# Forward declarations ahead of the definitions, in the one-line form of
# the real file, which function_body must skip.
TERMINAL_DECLARATIONS = """\
static wyrelog_error_t darwin_finalized_prove_terminal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactOfflineRestoreJournal *out_committed);
wyrelog_error_t wyl_fact_offline_restore_graph_commit_finalized_prove_terminal(
  wyl_policy_store_t *policy, WylFactOfflineRestoreJournal *out_committed);
"""

PROMOTE_RUN_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_promote_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (policy == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  return darwin_promote_selected (policy, fact_root, runtime, operation_uuid,
             expected_revision, drain_timeout_us, out_committed);
#else
#ifndef __linux__
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  PromoteEffectContext effect = { &resolver, &directory, lease,
                                  runtime, &key, graph };
  if (rc == WYRELOG_E_OK)
    rc = promote_selected_terminal_effect (row, &effect);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_selected_promote_with_effect
          (policy, row, &before, promote_selected_terminal_effect,
            &effect, &result);
  if (rc == WYRELOG_E_OK)
    rc = restore_unseal_graph (policy, fact_root, runtime,
            out_committed->tenant_id, out_committed->selected_graph_id,
            drain_timeout_us);
  return rc;
#endif
#endif
}
"""

DARWIN_PROMOTE_FIXTURE = """\
static wyrelog_error_t
darwin_promote_selected (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactOfflineRestoreJournal *out_committed)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  if (rc == WYRELOG_E_OK && (row->darwin_operation_evidence == NULL
      || g_bytes_get_size (row->darwin_operation_evidence)
      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, TRUE, &key, drain_timeout_us,
            &quiescence);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  if (rc == WYRELOG_E_OK)
    rc = graph_selected_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            provenance.uuid, &provenance.evidence));
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
              (&resolver, &directory, lease, provenance.uuid,
            &provenance.evidence, operation_uuid, row->replacement_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            graph->logical_bytes, &shape));
  if (rc == WYRELOG_E_OK
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = check_finalized_persisted (policy, operation_uuid, encoded, row,
            &journal);
  if (rc == WYRELOG_E_OK) {
    rc = wyl_policy_store_graph_restore_selected_promote_with_effect
          (policy, row, &before, darwin_promote_effect, &effect, &result);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
  }
  if (rc == WYRELOG_E_OK)
    rc = restore_unseal_graph (policy, fact_root, runtime,
            out_committed->tenant_id, out_committed->selected_graph_id,
            drain_timeout_us);
  else {
    wyrelog_error_t receipt_rc =
        wyl_policy_store_offline_restore_receipt_lookup (policy,
            operation_uuid, &receipt);
    if (receipt_rc == WYRELOG_E_OK && receipt != NULL)
      (void) restore_unseal_graph (policy, fact_root, runtime,
          journal.tenant_id, journal.selected_graph_id,
          drain_timeout_us);
  }
  return rc;
}
"""

DARWIN_PROMOTE_EFFECT_FIXTURE = """\
static wyrelog_error_t
darwin_promote_effect
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data)
{
  DarwinPromoteEffect *effect = user_data;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (effect->lease, effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  if (rc == WYRELOG_E_OK && (current->darwin_operation_evidence == NULL
      || !evidence_equal (current->darwin_operation_evidence,
      effect->evidence)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
              (effect->resolver, effect->directory, effect->lease,
            effect->provenance->uuid, &effect->provenance->evidence,
            effect->journal->operation_uuid, current->replacement_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            graph->logical_bytes, &shape));
  if (rc == WYRELOG_E_OK
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (effect->directory, current->replacement_uuid,
            &graph->staged_main_identity, graph->logical_bytes,
            graph->checksum, effect->expected));
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (effect->lease,
            effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  return rc;
}
"""

# The real file's one-line forward declarator of the Darwin promotion,
# which function_body must skip.
PROMOTE_DECLARATIONS = """\
static wyrelog_error_t darwin_promote_selected (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactOfflineRestoreJournal *out_committed);
"""

PUBLISHED_RUN_FIXTURE = """\
wyrelog_error_t wyl_fact_offline_restore_graph_commit_published_prove_terminal(
  wyl_policy_store_t *policy, const gchar *fact_root,
  WylFactOfflineRestoreJournal *out_committed) {
  if (policy == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  return darwin_published_prove_terminal (policy, fact_root, runtime,
             finalized, drain_timeout_us, out_committed);
#else
#ifndef __linux__
  (void)drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  wyrelog_error_t receipt_rc = wyl_policy_store_offline_restore_receipt_lookup
        (policy, finalized->operation_uuid, &receipt);
  if (receipt != NULL) {
    rc = restore_unseal_graph (policy, fact_root, runtime,
            finalized->tenant_id, finalized->selected_graph_id,
            drain_timeout_us);
    return rc;
  }
  rc = wyl_policy_store_graph_restore_published_prove(
    policy, &finalized_record, &published);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open(
      &resolver, &directory, lease, graph->old_provisioning_uuid,
      terminal.operation_uuid, row->replacement_uuid,
      &graph->expected_main_identity, &graph->staged_main_identity, &shape);
  if (rc == WYRELOG_E_OK)
    rc = restore_unseal_graph (policy, fact_root, runtime,
            finalized->tenant_id, finalized->selected_graph_id,
            drain_timeout_us);
  return rc;
#endif
#endif
}
"""

# The real body of the Darwin published proof.
DARWIN_PUBLISHED_FIXTURE = """\
static wyrelog_error_t
darwin_published_prove_terminal (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *finalized, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  g_autoptr (GBytes) finalized_blob = NULL;
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_encode (finalized,
          &finalized_blob);
  if (rc != WYRELOG_E_OK)
    return rc;
  const WylFactOfflineRestoreJournalGraph *graph =
      finalized->graphs != NULL && finalized->graphs->len == 1
      ? g_ptr_array_index (finalized->graphs, 0) : NULL;
  if (finalized->version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION
      || finalized->scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
      || finalized->decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || !finalized->replacement_selected_pending_cleanup
      || finalized->policy_generation_published
      || finalized->lifecycle_handoff_complete || graph == NULL
      || graph->transition_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED
      || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
      || !graph->transition_terminal || !graph->replay_preflighted)
    return WYRELOG_E_POLICY;
  WylPolicyOfflineRestoreReceipt *receipt = NULL;
  rc = wyl_policy_store_offline_restore_receipt_lookup (policy,
          finalized->operation_uuid, &receipt);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (receipt == NULL)
    return WYRELOG_E_POLICY;
  guint64 terminal_revision = receipt->final_revision;
  gboolean matches = receipt->scope == WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH
      && g_strcmp0 (receipt->tenant_id, finalized->tenant_id) == 0
      && g_strcmp0 (receipt->selected_graph_id,
          finalized->selected_graph_id) == 0
      && receipt->final_revision == finalized->revision + 2
      && receipt->graph_count == 1
      && g_strcmp0 (receipt->terminal_state, "committed") == 0
      && memcmp (receipt->manifest_sha256, finalized->manifest_sha256,
          sizeof receipt->manifest_sha256) == 0;
  wyl_policy_offline_restore_receipt_free (receipt);
  if (!matches)
    return WYRELOG_E_POLICY;
  g_auto (WylFactOfflineRestoreJournal) terminal = { 0 };
  rc = wyl_fact_offline_restore_journal_decode (finalized_blob, &terminal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_mark_policy_published (&terminal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_mark_lifecycle_handoff (&terminal);
  if (rc == WYRELOG_E_OK && terminal.revision != terminal_revision)
    rc = WYRELOG_E_POLICY;
  WylPolicyGraphAuthorityRecord *authority = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_read_graph_authority (policy, finalized->tenant_id,
            finalized->selected_graph_id, &authority);
  if (rc == WYRELOG_E_OK
      && (authority->lifecycle_state != WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE
      || authority->sealed_compatibility))
    rc = WYRELOG_E_POLICY;
  wyl_policy_graph_authority_record_free (authority);
  if (rc == WYRELOG_E_OK) {
    *out_committed = terminal;
    memset (&terminal, 0, sizeof terminal);
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_finalize_checkpoint ("finalize-darwin-published-before-unseal");
#endif
  if (rc == WYRELOG_E_OK)
    rc = restore_unseal_graph (policy, fact_root, runtime,
            finalized->tenant_id, finalized->selected_graph_id,
            drain_timeout_us);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  return rc;
}
"""

# The real file's forward declaration of the Darwin published proof, which
# function_body must skip.
PUBLISHED_DECLARATIONS = """\
static wyrelog_error_t darwin_published_prove_terminal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *finalized, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);
"""

# The real body of the restore tails' unseal.
RESTORE_UNSEAL_FIXTURE = """\
static wyrelog_error_t
restore_unseal_graph (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *tenant_id,
    const gchar *graph_id, gint64 drain_timeout_us)
{
  WylFactRootWriterLease *root_lease = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root,
          &root_lease);
  RestoreUnsealContext context = {
    .policy = policy,
    .graph_id = graph_id,
    .fact_root = fact_root,
    .runtime = runtime,
    .root_lease = root_lease,
    .drain_timeout_us = drain_timeout_us,
  };
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_foreach_fact_graph (policy, tenant_id,
            restore_unseal_graph_info, &context);
  if (rc == WYRELOG_E_OK && !context.found)
    rc = WYRELOG_E_NOT_FOUND;
  if (rc == WYRELOG_E_OK) {
    WylFactGraphKey key = { 0 };
    rc = wyl_fact_graph_key_init (&key, tenant_id, graph_id);
    WylFactGraphRuntimeStatus current = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_runtime_manager_get_status (runtime, &key,
              &current);
    gboolean had_entry = rc == WYRELOG_E_OK;
    /* A retry after a lost response may find the normal lifecycle handoff
     * already published and open. Accept that ready runtime, but only on a
     * graph that policy still holds ACTIVE and unsealed (#1569); otherwise
     * run the regular sealed-graph unseal sequencer. */
    if (rc == WYRELOG_E_OK && current.state == WYL_FACT_GRAPH_RUNTIME_READY
        && current.admission == WYL_FACT_GRAPH_ADMISSION_OPEN
        && current.queryable) {
      gboolean active = FALSE;
      wyrelog_error_t policy_rc = restore_unseal_policy_active (&context,
              &active);
      if (policy_rc != WYRELOG_E_OK || active) {
        rc = policy_rc;
        wyl_fact_graph_runtime_status_clear (&current);
        wyl_fact_graph_key_clear (&key);
        goto done;
      }
    }
    wyl_fact_graph_runtime_status_clear (&current);
    if (rc == WYRELOG_E_NOT_FOUND)
      rc = WYRELOG_E_OK;
    if (rc == WYRELOG_E_OK && had_entry) {
      WylFactGraphUnsealPreparation preparation = { 0 };
      rc = wyl_fact_graph_runtime_unseal_prepare (runtime, &key,
              &preparation);
      WylFactGraphRuntimeStatus drained = { 0 };
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_graph_runtime_manager_drain (runtime, &key,
                drain_timeout_us, &drained);
      wyl_fact_graph_runtime_status_clear (&drained);
      /* The restored file supersedes any engine retained by the closed
       * runtime. Evict it before the normal unseal sequencer so an ACTIVE
       * policy row is eligible for exact recovery and replay. Even if drain
       * reports a timeout, make the entry unavailable before releasing the
       * preparation. */
      if (preparation.entry != NULL) {
        gboolean evicted = FALSE;
        wyrelog_error_t evict_rc =
            wyl_fact_graph_runtime_manager_evict_closed (runtime, &key,
                &evicted);
        if (evict_rc == WYRELOG_E_NOT_FOUND)
          evict_rc = WYRELOG_E_OK;
        if (rc == WYRELOG_E_OK)
          rc = evict_rc;
      }
      wyl_fact_graph_runtime_unseal_preparation_clear (&preparation);
    }
    WylFactGraphUnsealOutcome outcome = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_unseal_recovery_with_root_lease (policy, fact_root,
              root_lease, &context.info, runtime, drain_timeout_us, &outcome);
    wyl_fact_graph_unseal_outcome_clear (&outcome);
    wyl_fact_graph_key_clear (&key);
  }
done:
  g_clear_pointer (&root_lease, wyl_fact_root_writer_lease_release);
  g_free (context.tenant_id);
  g_free (context.graph_id_copy);
  g_free (context.storage_uri);
  g_free (context.storage_path);
  g_free (context.owner_scope);
  return rc;
}
"""

# The real body of the early-accept policy read (#1569).
RESTORE_UNSEAL_POLICY_FIXTURE = """\
static wyrelog_error_t
restore_unseal_policy_active (RestoreUnsealContext *context,
    gboolean *out_active)
{
  *out_active = FALSE;
  if (context->info.sealed)
    return WYRELOG_E_OK;
  WylPolicyGraphAuthorityRecord *authority = NULL;
  wyrelog_error_t rc = wyl_policy_store_read_graph_authority
        (context->policy, context->tenant_id, context->graph_id_copy,
          &authority);
  if (rc == WYRELOG_E_NOT_FOUND)
    return WYRELOG_E_OK;
  if (rc != WYRELOG_E_OK)
    return rc;
  *out_active = authority != NULL
      && authority->lifecycle_state == WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE
      && !authority->sealed_compatibility;
  wyl_policy_graph_authority_record_free (authority);
  return WYRELOG_E_OK;
}
"""

# The published tenant tail, opened to macOS in place (#1303 U6-11), as it
# stands in the authority source, and the real body of its operator-state
# helper (#1569).
TENANT_V8_TAIL_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_v8_prove_terminal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\\0'
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  WylPolicyOfflineRestoreRecord *expected = NULL;
  g_autoptr (GBytes) canonical = NULL;
  TenantBindGraph *held = NULL;
  guint graph_count = 0;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
  if (rc == WYRELOG_E_OK && (journal.revision != expected_revision
      || expected->revision != expected_revision
      || !g_bytes_equal (canonical, expected->journal_blob)))
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK
      && (journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || !journal.replacement_selected_pending_cleanup
      || !journal.policy_generation_published
      || !journal.lifecycle_handoff_complete || journal.graphs == NULL
      || journal.graphs->len == 0))
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK && i < journal.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    if (graph->expected_main_absent || !graph->replay_preflighted
        || graph->old_provisioning_uuid == NULL
        || graph->replacement_provisioning_uuid == NULL
        || graph->transition_state !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED
        || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
        || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
        || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
        || !graph->transition_terminal)
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v8_prove (policy,
            expected);
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  /* Every graph's ACTIVE record and replacement evidence, read before any
   * graph is quiesced or opened. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_active_provenance_load_all (policy, &journal, held,
            graph_count);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = tenant_finalize_darwin_checkpoint ("tenant-v8-darwin-loaded");
#endif
#endif
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  for (guint i = 0; held != NULL && i < graph_count; i++)
    held[i].directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *item = &held[i];
    rc = wyl_fact_graph_key_init (&item->key, journal.tenant_id,
            graph->graph_id);
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc == WYRELOG_E_OK)
      rc = tenant_commit_v8_quiesce (policy, lease, &resolver, runtime,
              expected, &item->key, remaining, &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
              journal.tenant_id, graph->graph_id, FALSE, &item->directory);
#ifdef __APPLE__
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK) {
      item->directory.checkpoint = finalize_checkpoint;
      item->directory.checkpoint_data = finalize_checkpoint_data;
    }
#endif
#endif
  }
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
#ifndef __APPLE__
    WylFactGraphRestoreSelectedCleanupShape shape =
        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
#endif
    rc = check_runtime (runtime, &held[i].key);
    if (rc == WYRELOG_E_OK)
      rc = tenant_v8_absorb_wal (policy, fact_root, journal.tenant_id,
              graph->graph_id, &held[i].directory);
#ifdef __APPLE__
    /* The graph is live: its main by the ACTIVE evidence through the held
     * directory, any size and any device number, and nothing else beside
     * it but the lock.  The WAL was absorbed above, since the proof
     * refuses it. */
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal
            (wyl_fact_graph_restore_darwin_published_terminal_prove
                (&resolver, &held[i].directory, lease,
              graph->replacement_provisioning_uuid,
              &held[i].darwin_replacement_evidence,
              &graph->expected_main_identity));
#else
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_restore_selected_cleanup_shape_open
            (&resolver, &held[i].directory, lease,
              graph->old_provisioning_uuid, operation_uuid,
              graph->replacement_provisioning_uuid,
              &graph->expected_main_identity, &graph->staged_main_identity,
              &shape);
    if (rc == WYRELOG_E_OK
        && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
      rc = WYRELOG_E_POLICY;
#endif
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v8_prove (policy,
            expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (canonical, out_committed);
  for (guint i = 0; held != NULL && i < graph_count; i++) {
    wyl_fact_graph_directory_clear (&held[i].directory);
    g_clear_pointer (&held[i].quiescence,
        wyl_fact_graph_quiescence_token_release);
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
#ifdef WYL_TEST_HANDLE_SEAMS
  /* After the proof and before any graph is reopened: a test seals a graph
   * here, the window a direct caller that ignores the policy-write
   * serialization can reach (#1569). */
  if (rc == WYRELOG_E_OK && finalize_checkpoint != NULL)
    rc = finalize_checkpoint ("tenant-v8-before-unseal",
            finalize_checkpoint_data);
#endif
  for (guint i = 0; rc == WYRELOG_E_OK && i < journal.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    rc = restore_unseal_graph (policy, fact_root, runtime, journal.tenant_id,
            graph->graph_id, drain_timeout_us);
    if (rc == WYRELOG_E_POLICY)
      rc = tenant_v8_operator_state (policy, journal.tenant_id,
              graph->graph_id);
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  /* After the loop and before terminalize: a test fails the terminalize
   * once, or moves a graph here, to prove the retry and the recorded state
   * (#1569). */
  if (rc == WYRELOG_E_OK && finalize_checkpoint != NULL)
    rc = finalize_checkpoint ("tenant-v8-before-terminalize",
            finalize_checkpoint_data);
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_commit_terminalize (policy,
            expected);
  wyl_policy_offline_restore_record_free (expected);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  return rc;
#endif
}
"""

TENANT_V8_OPERATOR_FIXTURE = """\
static wyrelog_error_t
tenant_v8_operator_state (wyl_policy_store_t *policy, const gchar *tenant_id,
    const gchar *graph_id)
{
  WylPolicyGraphAuthorityRecord *authority = NULL;
  wyrelog_error_t rc = wyl_policy_store_read_graph_authority (policy,
          tenant_id, graph_id, &authority);
  if (rc == WYRELOG_E_NOT_FOUND)
    return WYRELOG_E_POLICY;
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean operator_state =
      authority->lifecycle_state == WYL_POLICY_GRAPH_LIFECYCLE_SEALED
      || authority->lifecycle_state == WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED;
  wyl_policy_graph_authority_record_free (authority);
  return operator_state ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}
"""

TENANT_V8_ABSORB_FIXTURE = """\
static wyrelog_error_t
tenant_v8_absorb_wal (wyl_policy_store_t *policy, const gchar *fact_root,
    const gchar *tenant_id, const gchar *graph_id,
    WylFactGraphDirectory *directory)
{
  gboolean present = FALSE;
  wyrelog_error_t rc = tenant_v8_wal_present (directory, &present);
  if (rc != WYRELOG_E_OK || !present)
    return rc;
  wyl_fact_store_t *store = NULL;
  rc = wyl_fact_store_open_provisioned_graph_no_recovery (policy, fact_root,
          tenant_id, graph_id, TRUE, &store);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_fact_store_close_final (store);
  if (rc == WYRELOG_E_OK)
    rc = tenant_v8_wal_present (directory, &present);
  if (rc == WYRELOG_E_OK && present)
    rc = WYRELOG_E_POLICY;
  return rc;
}
"""

# The real body of the select resume dispatcher.
SELECT_RESUME_RUN_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_select_resume_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\\0'
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  guint64 revision = expected_revision;
  g_autoptr (GBytes) expected_state = NULL;
  for (guint step = 0; step < 3; step++) {
    g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
    WylPolicyGraphRestoreReplacementRecord *row = NULL;
    WylPolicyOfflineRestoreRecord *record = NULL;
    g_autoptr (GBytes) canonical = NULL;
    wyrelog_error_t rc = wyl_fact_offline_restore_journal_store_load
          (policy, operation_uuid, &journal);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_graph_restore_replacement_load (policy,
              operation_uuid, &row);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
              &record);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
    if (rc == WYRELOG_E_OK && (journal.revision != revision
        || record->revision != revision
        || record->scope != WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH
        || !g_bytes_equal (canonical, record->journal_blob)
        || (expected_state != NULL
        && !g_bytes_equal (canonical, expected_state))))
      rc = WYRELOG_E_BUSY;
    wyl_policy_offline_restore_record_free (record);
    if (rc != WYRELOG_E_OK) {
      wyl_policy_graph_restore_replacement_record_free (row);
      return rc;
    }
    if (journal.version == WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION) {
      gboolean valid = selected_replacement_snapshot_valid (&journal, row,
              revision);
      if (!valid) {
        wyl_policy_graph_restore_replacement_record_free (row);
        return WYRELOG_E_POLICY;
      }
      gint64 remaining = drain_timeout_us;
      if (deadline > 0) {
        remaining = deadline - g_get_monotonic_time ();
        if (remaining <= 0) {
          wyl_policy_graph_restore_replacement_record_free (row);
          return WYRELOG_E_BUSY;
        }
      }
#ifdef __APPLE__
      rc = darwin_selected_namespace_prove (policy, fact_root, runtime,
              operation_uuid, revision, remaining, canonical, row);
#else
      rc = selected_replacement_namespace_prove (policy, fact_root, runtime,
              operation_uuid, revision, remaining, canonical, row);
#endif
      wyl_policy_graph_restore_replacement_record_free (row);
      if (rc != WYRELOG_E_OK)
        return rc;
      *out_committed = journal;
      memset (&journal, 0, sizeof journal);
      return WYRELOG_E_OK;
    }
    if (!commit_snapshot_valid (&journal, row, revision)) {
      wyl_policy_graph_restore_replacement_record_free (row);
      return WYRELOG_E_POLICY;
    }
    gint64 remaining = drain_timeout_us;
    if (deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0) {
        wyl_policy_graph_restore_replacement_record_free (row);
        return WYRELOG_E_BUSY;
      }
    }
    if (g_str_equal (row->phase, "reserved")) {
      g_autofree gchar *replacement_uuid = g_strdup (row->replacement_uuid);
      WylPolicyGraphRestoreReplacementRecord *synced = NULL;
      rc = wyl_fact_offline_restore_graph_commit_companion_recover
            (policy, fact_root, runtime, operation_uuid, revision, remaining,
              &synced);
      if (rc == WYRELOG_E_OK
          && (synced == NULL || !g_str_equal (synced->phase,
          "companion_synced")
          || g_strcmp0 (synced->replacement_uuid, replacement_uuid) != 0))
        rc = WYRELOG_E_POLICY;
      wyl_policy_graph_restore_replacement_record_free (synced);
      wyl_policy_graph_restore_replacement_record_free (row);
      if (rc != WYRELOG_E_OK)
        return rc;
      continue;
    }
    wyl_policy_graph_restore_replacement_record_free (row);
    g_auto (WylFactOfflineRestoreJournal) selected = { 0 };
    rc = wyl_fact_offline_restore_graph_commit_select_replacement_run
          (policy, fact_root, runtime, operation_uuid, revision, remaining,
            &selected);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (selected.revision != revision + 1
        || selected.version !=
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION
        || !selected.replacement_selected_pending_cleanup)
      return WYRELOG_E_POLICY;
    g_clear_pointer (&expected_state, g_bytes_unref);
    rc = wyl_fact_offline_restore_journal_encode (&selected,
            &expected_state);
    if (rc != WYRELOG_E_OK)
      return rc;
    revision = selected.revision;
  }
  return WYRELOG_E_POLICY;
#endif
}
"""

# The real body of the Darwin selected namespace prove.
DARWIN_SELECTED_PROVE_FIXTURE = """\
static wyrelog_error_t
darwin_selected_namespace_prove (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const gchar *operation_uuid, guint64 expected_revision,
    gint64 timeout_us, GBytes *expected_journal,
    const WylPolicyGraphRestoreReplacementRecord *expected_row)
{
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy, operation_uuid,
            &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK && (journal.revision != expected_revision
      || !selected_replacement_snapshot_valid (&journal, row,
      expected_revision)
      || !g_bytes_equal (encoded, expected_journal)
      || !row_equal (row, expected_row)))
    rc = WYRELOG_E_BUSY;
  WylPolicyOfflineRestoreRecord *record = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &record);
  if (rc == WYRELOG_E_OK && (record->revision != expected_revision
      || record->scope != WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH
      || !g_bytes_equal (encoded, record->journal_blob)))
    rc = WYRELOG_E_BUSY;
  wyl_policy_offline_restore_record_free (record);
  /* ADR 0006: a row without evidence is refused before the old evidence,
   * the namespace or the main is read. */
  if (rc == WYRELOG_E_OK && (row->darwin_operation_evidence == NULL
      || g_bytes_get_size (row->darwin_operation_evidence)
      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, TRUE, &key, timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal (wyl_fact_graph_resolver_open_directory
              (&resolver, &locator, FALSE, &directory));
  wyl_fact_graph_locator_clear (&locator);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK) {
    directory.checkpoint = select_checkpoint;
    directory.checkpoint_data = select_checkpoint_data;
  }
#endif
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  const WylFactOfflineRestoreJournalGraph *graph = journal.graphs != NULL
      && journal.graphs->len == 1 ? g_ptr_array_index (journal.graphs, 0)
      : NULL;
  if (rc == WYRELOG_E_OK && graph == NULL)
    rc = WYRELOG_E_POLICY;
  GraphProvenance provenance = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = graph_selected_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            provenance.uuid, &provenance.evidence));
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
              (&resolver, &directory, lease, provenance.uuid,
            &provenance.evidence, operation_uuid, row->replacement_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            graph->logical_bytes, &shape));
  if (rc == WYRELOG_E_OK
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)
    rc = WYRELOG_E_POLICY;
  WylFactGraphDarwinOperationEvidence expected = { 0 };
  if (rc == WYRELOG_E_OK)
    memcpy (expected.bytes, g_bytes_get_data (row->darwin_operation_evidence,
        NULL), sizeof expected.bytes);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_select_checkpoint ("select-darwin-replay-before-compare");
#endif
  /* DUAL proves the new main by device, inode and size only: the only
   * proof of its bytes and evidence. */
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &expected));
  /* The compare is a full read under the lease; the journal and row must
   * still be the ones it proved.  The helper checks no transition state,
   * so it fits a SELECTED journal. */
  if (rc == WYRELOG_E_OK)
    rc = check_finalized_persisted (policy, operation_uuid, expected_journal,
            expected_row, &journal);
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
}
"""

# The real file's forward declaration of the Darwin selected namespace
# prove, which function_body must skip.
SELECTED_PROVE_DECLARATIONS = """\
static wyrelog_error_t darwin_selected_namespace_prove
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 timeout_us,
    GBytes *expected_journal,
    const WylPolicyGraphRestoreReplacementRecord *expected_row);
"""

# The real body of the FINALIZE resume dispatcher, from RESUME_SOURCE, in
# that file's one-line declaration style.
FINALIZE_RESUME_RUN_FIXTURE = """\
wyrelog_error_t wyl_fact_offline_restore_graph_selected_finalize_resume_run(
  wyl_policy_store_t *policy, const gchar *fact_root,
  WylFactGraphRuntimeManager *runtime,
  const WylFactOfflineRestoreJournal *expected, gint64 drain_timeout_us,
  WylFactOfflineRestoreJournal *out_committed) {
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear(out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0' ||
      runtime == NULL || expected == NULL || expected->operation_uuid == NULL ||
      expected->revision == 0 || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void)drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  g_autoptr(GBytes) expected_blob = NULL;
  wyrelog_error_t rc =
      wyl_fact_offline_restore_journal_encode(expected, &expected_blob);
  const WylFactOfflineRestoreJournalGraph *expected_graph =
      expected->graphs != NULL && expected->graphs->len == 1
          ? g_ptr_array_index(expected->graphs, 0)
          : NULL;
  gboolean fresh =
      expected_graph != NULL &&
      expected_graph->transition_state ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE &&
      expected_graph->next_op ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE &&
      expected_graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE &&
      expected_graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
  gboolean unknown =
      expected_graph != NULL &&
      expected_graph->next_op ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE &&
      expected_graph->pending_op ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE &&
      expected_graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN;
  if (rc == WYRELOG_E_OK &&
      (expected->version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION ||
      expected->scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH ||
      expected->decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT ||
      !expected->replacement_selected_pending_cleanup ||
      expected->policy_generation_published ||
      expected->lifecycle_handoff_complete || expected_graph == NULL ||
      (!fresh && !unknown)))
    rc = WYRELOG_E_POLICY;
  WylFactOfflineRestoreJournal current = {0};
  WylPolicyOfflineRestoreRecord *record = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_autoptr(GBytes) current_blob = NULL;
  if (rc == WYRELOG_E_OK)
    rc = graph_selected_load_durable(policy, expected->operation_uuid, &current,
            &record, &row, &current_blob);
  if (rc == WYRELOG_E_OK &&
      (!graph_selected_row_matches_journal(row, &current) ||
      !g_str_equal(row->phase, "selected_pending_cleanup")))
    rc = WYRELOG_E_POLICY;

  gboolean exact_input = rc == WYRELOG_E_OK &&
      current.revision == expected->revision &&
      g_bytes_equal(current_blob, expected_blob);

  g_auto(WylFactOfflineRestoreJournal) pending = {0};
  g_auto(WylFactOfflineRestoreJournal) completed = {0};
  g_autoptr(GBytes) pending_blob = NULL;
  g_autoptr(GBytes) completed_blob = NULL;
  if (rc == WYRELOG_E_OK)
    rc = graph_selected_clone_journal(expected, &pending);
  if (rc == WYRELOG_E_OK && fresh)
    rc = wyl_fact_offline_restore_journal_begin_attempt(
      &pending, pending.selected_graph_id,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode(&pending, &pending_blob);
  if (rc == WYRELOG_E_OK)
    rc = graph_selected_clone_journal(&pending, &completed);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_complete_attempt(
      &completed, completed.selected_graph_id,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE, TRUE);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode(&completed, &completed_blob);
  gboolean lost_begin = rc == WYRELOG_E_OK && fresh && !exact_input &&
      current.revision == expected->revision + 1 &&
      g_bytes_equal(current_blob, pending_blob);
  gboolean lost_complete =
      rc == WYRELOG_E_OK && !exact_input &&
      graph_selected_finalized_shape(&current) &&
      current.revision == expected->revision + (fresh ? 2 : 1) &&
      g_bytes_equal(current_blob, completed_blob);
  if (rc == WYRELOG_E_OK && !exact_input && !lost_begin && !lost_complete)
    rc = WYRELOG_E_BUSY;
  wyl_policy_offline_restore_record_free(record);
  record = NULL;
  wyl_policy_graph_restore_replacement_record_free(row);
  row = NULL;
  wyl_fact_offline_restore_journal_clear(&current);
  g_clear_pointer(&current_blob, g_bytes_unref);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (lost_complete)
    return wyl_fact_offline_restore_graph_commit_finalized_prove_terminal(
      policy, fact_root, runtime, &completed, drain_timeout_us,
      out_committed);
  guint64 revision = lost_begin ? pending.revision : expected->revision;
  g_auto(WylFactOfflineRestoreJournal) result = {0};
  rc = wyl_fact_offline_restore_graph_commit_finalize_run(
    policy, fact_root, runtime, expected->operation_uuid, revision,
    drain_timeout_us, &result);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_graph_commit_finalized_prove_terminal(
      policy, fact_root, runtime, &result, drain_timeout_us, out_committed);
  return rc;
#endif
}
"""

# The real body of the promote resume dispatcher, from RESUME_SOURCE.
PROMOTE_RESUME_RUN_FIXTURE = """\
wyrelog_error_t wyl_fact_offline_restore_graph_selected_promote_resume_run(
  wyl_policy_store_t *policy, const gchar *fact_root,
  WylFactGraphRuntimeManager *runtime,
  const WylFactOfflineRestoreJournal *finalized, gint64 drain_timeout_us,
  WylFactOfflineRestoreJournal *out_committed) {
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear(out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0' ||
      runtime == NULL || finalized == NULL ||
      finalized->operation_uuid == NULL || finalized->revision == 0 ||
      out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void)drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  g_autoptr(GBytes) finalized_blob = NULL;
  wyrelog_error_t rc =
      wyl_fact_offline_restore_journal_encode(finalized, &finalized_blob);
  if (rc == WYRELOG_E_OK && !graph_selected_finalized_shape(finalized))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    wyrelog_error_t terminal_rc =
        wyl_fact_offline_restore_graph_commit_published_prove_terminal(
      policy, fact_root, runtime, finalized, drain_timeout_us,
      out_committed);
    if (terminal_rc == WYRELOG_E_OK)
      return WYRELOG_E_OK;
    if (terminal_rc != WYRELOG_E_POLICY)
      return terminal_rc;
  }
  WylPolicyOfflineRestoreRecord *record = NULL;
  WylFactOfflineRestoreJournal current = {0};
  g_autoptr(GBytes) current_blob = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load(policy, finalized->operation_uuid,
            &record);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode(record->journal_blob, &current);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode(&current, &current_blob);
  if (rc == WYRELOG_E_OK &&
      (record->revision != current.revision ||
      record->scope != WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH ||
      record->graph_count != 1 ||
      g_strcmp0(record->operation_uuid, current.operation_uuid) != 0 ||
      g_strcmp0(record->tenant_id, current.tenant_id) != 0 ||
      g_strcmp0(record->selected_graph_id, current.selected_graph_id) != 0 ||
      memcmp(record->manifest_sha256, current.manifest_sha256, 32) != 0 ||
      !g_bytes_equal(current_blob, record->journal_blob)))
    rc = WYRELOG_E_BUSY;
  gboolean candidate_terminal = rc == WYRELOG_E_OK &&
      current.version == WYL_FACT_OFFLINE_RESTORE_JOURNAL_PUBLISHED_VERSION &&
      current.revision == finalized->revision + 2;
  if (candidate_terminal) {
    wyl_policy_offline_restore_record_free(record);
    wyl_fact_offline_restore_journal_clear(&current);
    return wyl_fact_offline_restore_graph_commit_published_prove_terminal(
      policy, fact_root, runtime, finalized, drain_timeout_us, out_committed);
  }
  gboolean exact_input = rc == WYRELOG_E_OK &&
      current.revision == finalized->revision &&
      g_bytes_equal(current_blob, finalized_blob);
  if (rc == WYRELOG_E_OK && !exact_input)
    rc = WYRELOG_E_BUSY;
  wyl_policy_offline_restore_record_free(record);
  record = NULL;
  wyl_fact_offline_restore_journal_clear(&current);
  g_clear_pointer(&current_blob, g_bytes_unref);
  if (rc != WYRELOG_E_OK)
    return rc;

  WylPolicyOfflineRestoreRecord *checked_record = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  WylFactOfflineRestoreJournal selected = {0};
  g_autoptr(GBytes) selected_blob = NULL;
  rc = graph_selected_load_durable(policy, finalized->operation_uuid, &selected,
          &checked_record, &row, &selected_blob);
  if (rc == WYRELOG_E_OK &&
      (!graph_selected_row_matches_journal(row, &selected) ||
      !g_str_equal(row->phase, "selected_pending_cleanup")))
    rc = WYRELOG_E_POLICY;
  wyl_policy_offline_restore_record_free(checked_record);
  wyl_policy_graph_restore_replacement_record_free(row);
  wyl_fact_offline_restore_journal_clear(&selected);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_auto(WylFactOfflineRestoreJournal) promoted = {0};
  rc = wyl_fact_offline_restore_graph_commit_promote_run(
    policy, fact_root, runtime, finalized->operation_uuid,
    finalized->revision, drain_timeout_us, &promoted);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (promoted.revision != finalized->revision + 2
      || promoted.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_PUBLISHED_VERSION
      || promoted.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || !promoted.lifecycle_handoff_complete)
    return WYRELOG_E_POLICY;
  /* Promotion stores a terminal receipt and removes the live journal in the
   * same transaction. Return the journal state proven by that promotion. */
  *out_committed = promoted;
  memset (&promoted, 0, sizeof promoted);
  return WYRELOG_E_OK;
#endif
}
"""

# The real bodies of the tenant v5 dispatcher, from RESUME_SOURCE after
# #1303 U6-5, and of the replacements dispatcher, after #1303 U6-9, and
# the two tenant dispatchers still fenced to Linux as gate-only stubs in
# the spelling of each.
TENANT_RESUME_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_v5_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\\0'
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  guint64 revision = expected_revision;
  for (;;) {
    g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
    WylPolicyOfflineRestoreRecord *record = NULL;
    g_autoptr (GBytes) canonical = NULL;
    wyrelog_error_t rc = wyl_fact_offline_restore_journal_store_load
          (policy, operation_uuid, &journal);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
              &record);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
    if (rc == WYRELOG_E_OK && (journal.revision != revision
        || record->revision != revision
        || !g_bytes_equal (canonical, record->journal_blob)))
      rc = WYRELOG_E_BUSY;
    wyl_policy_offline_restore_record_free (record);
    if (rc == WYRELOG_E_OK
        && (journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION
        || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
        || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
        || journal.graphs == NULL || journal.graphs->len == 0
        || journal.policy_generation_published
        || journal.lifecycle_handoff_complete))
      rc = WYRELOG_E_POLICY;
    if (rc != WYRELOG_E_OK)
      return rc;
    const WylFactOfflineRestoreJournalGraph *selected = NULL;
    gboolean terminal = TRUE;
    for (guint i = 0; i < journal.graphs->len; i++) {
      const WylFactOfflineRestoreJournalGraph *graph =
          g_ptr_array_index (journal.graphs, i);
      if (graph == NULL || graph->old_provisioning_uuid == NULL
          || !graph->replay_preflighted || graph->expected_main_absent)
        return WYRELOG_E_POLICY;
      gboolean done = graph->transition_state ==
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
          && graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
          && graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
          && graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
          && !graph->transition_terminal;
      if (done)
        continue;
      terminal = FALSE;
      gint rank = step_rank (graph->next_op);
      if (rank < 0)
        return WYRELOG_E_POLICY;
      if (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
          && graph->pending_op != graph->next_op)
        return WYRELOG_E_POLICY;
      if (!wyl_fact_offline_restore_tenant_commit_step_eligible
            (&journal, graph->graph_id, graph->next_op))
        continue;
      gboolean unknown = graph->attempt ==
          WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN;
      gboolean selected_unknown = selected != NULL && selected->attempt ==
          WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN;
      if (selected == NULL || (unknown && !selected_unknown)
          || (unknown == selected_unknown
          && rank < step_rank (selected->next_op)))
        selected = graph;
    }
    gint64 remaining = drain_timeout_us;
    if (deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        return WYRELOG_E_BUSY;
    }
    if (terminal)
      return wyl_fact_offline_restore_tenant_commit_v5_prove_complete
               (policy, fact_root, runtime, operation_uuid, revision,
                 remaining, out_committed);
    if (selected == NULL)
      return WYRELOG_E_POLICY;
    g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
    switch (selected->next_op) {
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED:
        rc = wyl_fact_offline_restore_tenant_commit_sync_staged_run
              (policy, fact_root, runtime, operation_uuid,
                selected->graph_id, revision, remaining, &committed);
        break;
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN:
        rc = wyl_fact_offline_restore_tenant_commit_retain_run
              (policy, fact_root, runtime, operation_uuid,
                selected->graph_id, revision, remaining, &committed);
        break;
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE:
        rc = wyl_fact_offline_restore_tenant_commit_sync_rollback_run
              (policy, fact_root, runtime, operation_uuid,
                selected->graph_id, revision, remaining, &committed);
        break;
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR:
        rc = wyl_fact_offline_restore_tenant_commit_sync_retain_dir_run
              (policy, fact_root, runtime, operation_uuid,
                selected->graph_id, revision, remaining, &committed);
        break;
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH:
        rc = wyl_fact_offline_restore_tenant_commit_publish_run
              (policy, fact_root, runtime, operation_uuid,
                selected->graph_id, revision, remaining, &committed);
        break;
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR:
        rc = wyl_fact_offline_restore_tenant_commit_sync_publish_dir_run
              (policy, fact_root, runtime, operation_uuid,
                selected->graph_id, revision, remaining, &committed);
        break;
      default:
        return WYRELOG_E_POLICY;
    }
    if (rc != WYRELOG_E_OK)
      return rc;
    if (committed.revision <= revision)
      return WYRELOG_E_POLICY;
    revision = committed.revision;
  }
#endif
}


wyrelog_error_t
wyl_fact_offline_restore_tenant_replacements_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\\0'
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  guint64 revision = expected_revision;
  guint steps = 0;
  guint limit = 0;
  for (;;) {
    g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
    WylPolicyOfflineRestoreRecord *record = NULL;
    g_autoptr (GBytes) canonical = NULL;
    wyrelog_error_t rc = wyl_fact_offline_restore_journal_store_load
          (policy, operation_uuid, &journal);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
              &record);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
    if (rc == WYRELOG_E_OK && (journal.revision != revision
        || record->revision != revision
        || !g_bytes_equal (canonical, record->journal_blob)))
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK
        && (journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
        || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
        || journal.graphs == NULL || journal.graphs->len == 0
        || journal.policy_generation_published
        || journal.lifecycle_handoff_complete))
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK && limit == 0)
      limit = journal.graphs->len + 2;
    if (rc == WYRELOG_E_OK && (journal.graphs->len + 2 != limit
        || (steps >= limit && journal.version !=
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION)))
      rc = WYRELOG_E_POLICY;
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc != WYRELOG_E_OK) {
      wyl_policy_offline_restore_record_free (record);
      return rc;
    }
    if (journal.version ==
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION) {
      wyl_policy_offline_restore_record_free (record);
      return wyl_fact_offline_restore_tenant_commit_v7_prove_selected
               (policy, fact_root, runtime, operation_uuid, revision,
                 remaining, out_committed);
    }
    g_auto (WylFactOfflineRestoreJournal) result = { 0 };
    if (journal.version ==
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION) {
      rc = wyl_fact_offline_restore_tenant_commit_v5_prove_complete
            (policy, fact_root, runtime, operation_uuid, revision,
              remaining, &result);
      if (rc == WYRELOG_E_OK) {
        wyl_fact_offline_restore_journal_clear (&result);
        if (deadline > 0) {
          remaining = deadline - g_get_monotonic_time ();
          if (remaining <= 0)
            rc = WYRELOG_E_BUSY;
        }
      }
      if (rc == WYRELOG_E_OK) {
        rc = wyl_fact_offline_restore_tenant_reserve_replacements_run
              (policy, fact_root, runtime, operation_uuid, revision,
                remaining, &result);
      }
      if (rc == WYRELOG_E_OK && result.revision <= revision)
        rc = WYRELOG_E_POLICY;
    } else if (journal.version ==
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_REPLACEMENTS_VERSION) {
      GPtrArray *phases = NULL;
      rc = wyl_policy_store_tenant_restore_replacement_phases_load (policy,
              record, &phases);
      const gchar *selected_graph = NULL;
      guint synced = 0;
      for (guint i = 0; rc == WYRELOG_E_OK && i < phases->len; i++) {
        const gchar *phase = g_ptr_array_index (phases, i);
        if (g_str_equal (phase, "companion_synced"))
          synced++;
        else if (selected_graph == NULL && g_str_equal (phase, "reserved")) {
          const WylFactOfflineRestoreJournalGraph *graph =
              g_ptr_array_index (journal.graphs, i);
          selected_graph = graph->graph_id;
        }
      }
      if (rc == WYRELOG_E_OK && selected_graph != NULL) {
        rc = wyl_fact_offline_restore_tenant_companion_sync_run
              (policy, fact_root, runtime, operation_uuid, selected_graph,
                revision, remaining, &result);
        if (rc == WYRELOG_E_OK) {
          GPtrArray *after = NULL;
          rc = wyl_policy_store_tenant_restore_replacement_phases_load
                (policy, record, &after);
          guint after_synced = 0;
          for (guint i = 0; rc == WYRELOG_E_OK && i < after->len; i++)
            if (g_str_equal (g_ptr_array_index (after, i),
                "companion_synced"))
              after_synced++;
          if (rc == WYRELOG_E_OK && (after_synced != synced + 1
              || result.revision != revision))
            rc = WYRELOG_E_POLICY;
          g_clear_pointer (&after, g_ptr_array_unref);
        }
      } else if (rc == WYRELOG_E_OK) {
        rc = wyl_fact_offline_restore_tenant_select_replacements_run
              (policy, fact_root, runtime, operation_uuid, revision,
                remaining, &result);
        if (rc == WYRELOG_E_OK && (synced != journal.graphs->len
            || result.revision <= revision))
          rc = WYRELOG_E_POLICY;
      }
      g_clear_pointer(&phases, g_ptr_array_unref);
    } else
      rc = WYRELOG_E_POLICY;
    wyl_policy_offline_restore_record_free(record);
    if (rc != WYRELOG_E_OK)
      return rc;
    revision = result.revision;
    steps++;
  }
#endif
}

wyrelog_error_t wyl_fact_offline_restore_tenant_selected_cleanup_run(
  wyl_policy_store_t *policy, const gchar *fact_root,
  WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
  guint64 expected_revision, gint64 drain_timeout_us,
  WylFactOfflineRestoreJournal *out_committed) {
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear(out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0' ||
      runtime == NULL || operation_uuid == NULL || *operation_uuid == '\\0' ||
      expected_revision == 0 || expected_revision >= G_MAXINT64 ||
      out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void)drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64
                                                   : now + drain_timeout_us;
  }
  guint64 revision = expected_revision;
  guint steps = 0;
  guint limit = 0;
  for (;;) {
    g_auto(WylFactOfflineRestoreJournal) journal = {0};
    WylPolicyOfflineRestoreRecord *record = NULL;
    g_autoptr(GBytes) canonical = NULL;
    wyrelog_error_t rc = wyl_fact_offline_restore_journal_store_load(
      policy, operation_uuid, &journal);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_offline_restore_load(policy, operation_uuid,
              &record);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_encode(&journal, &canonical);
    if (rc == WYRELOG_E_OK &&
        (journal.revision != revision || record->revision != revision ||
        !g_bytes_equal(canonical, record->journal_blob)))
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK &&
        (journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT ||
        journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT ||
        journal.graphs == NULL || journal.graphs->len == 0))
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK && limit == 0)
      limit = journal.graphs->len + 1;
    if (rc == WYRELOG_E_OK && (journal.graphs->len + 1 != limit
        || (steps >= limit && journal.version !=
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION)))
      rc = WYRELOG_E_POLICY;
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc != WYRELOG_E_OK) {
      wyl_policy_offline_restore_record_free (record);
      return rc;
    }
    if (journal.version ==
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION) {
      wyl_policy_offline_restore_record_free (record);
      return wyl_fact_offline_restore_tenant_commit_v8_prove_terminal
               (policy, fact_root, runtime, operation_uuid, revision,
                 remaining, out_committed);
    }
    if (journal.version !=
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION
        || !journal.replacement_selected_pending_cleanup
        || journal.policy_generation_published
        || journal.lifecycle_handoff_complete) {
      wyl_policy_offline_restore_record_free (record);
      return WYRELOG_E_POLICY;
    }
    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove (policy, record);
    if (rc != WYRELOG_E_OK) {
      wyl_policy_offline_restore_record_free (record);
      return rc;
    }
    const WylFactOfflineRestoreJournalGraph *selected = NULL;
    gboolean selected_unknown = FALSE;
    for (guint i = 0; i < journal.graphs->len; i++) {
      const WylFactOfflineRestoreJournalGraph *graph =
          g_ptr_array_index (journal.graphs, i);
      gboolean finalized = graph->transition_state ==
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED
          && graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
          && graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
          && graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
          && graph->transition_terminal;
      if (graph->expected_main_absent || !graph->replay_preflighted
          || graph->old_provisioning_uuid == NULL
          || graph->replacement_provisioning_uuid == NULL) {
        rc = WYRELOG_E_POLICY;
        break;
      }
      if (finalized)
        continue;
      gboolean unknown = graph->attempt ==
          WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN;
      gboolean pending = graph->transition_state ==
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
          && graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
          && graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
          && graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
      gboolean retry = graph->next_op ==
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
          && graph->pending_op ==
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE && unknown;
      if (!pending && !retry) {
        rc = WYRELOG_E_POLICY;
        break;
      }
      if (selected == NULL || (unknown && !selected_unknown)) {
        selected = graph;
        selected_unknown = unknown;
      }
    }
    if (rc != WYRELOG_E_OK) {
      wyl_policy_offline_restore_record_free (record);
      return rc;
    }
    g_auto (WylFactOfflineRestoreJournal) result = { 0 };
    if (selected == NULL)
      rc = wyl_fact_offline_restore_tenant_promote_run (policy, fact_root,
              runtime, operation_uuid, revision, remaining, &result);
    else
      rc = wyl_fact_offline_restore_tenant_finalize_graph_run
            (policy, fact_root, runtime, operation_uuid, selected->graph_id,
              revision, remaining, &result);
    wyl_policy_offline_restore_record_free (record);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (result.version !=
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION
        && result.version !=
        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION)
      return WYRELOG_E_POLICY;
    if (result.revision <= revision)
      return WYRELOG_E_POLICY;
    revision = result.revision;
    steps++;
  }
#endif
}

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_resume_one
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (policy == NULL || expected_revision == 0 || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  return wyl_fact_offline_restore_tenant_commit_sync_staged_run (policy,
      fact_root, runtime, operation_uuid, "alpha", expected_revision,
      drain_timeout_us, out_committed);
#endif
}

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_v8_force_clear
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    const WylPolicyTenantForceAudit *audit,
    gboolean *out_forced, WylFactOfflineRestoreJournal *out_committed)
{
  if (policy == NULL || out_forced == NULL || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylPolicyOfflineRestoreRecord *expected = NULL;
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphKey key = { 0 };
  gboolean live = FALSE;
  wyrelog_error_t rc;
  rc = wyl_fact_offline_restore_tenant_commit_v8_prove_terminal (policy,
          fact_root, runtime, operation_uuid, expected_revision,
          drain_timeout_us, out_committed);
  if (rc != WYRELOG_E_POLICY) {
    wyl_policy_offline_restore_record_free (expected);
    return rc;
  }
  rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &expected);
  g_clear_pointer (&expected, wyl_policy_offline_restore_record_free);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_close_admission_or_mint (runtime,
            &key, NULL);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_drain (runtime, &key,
            drain_timeout_us, NULL);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_v8_force_terminalize (policy,
            expected, audit);
  if (live)
    (void) wyl_fact_graph_runtime_manager_open_admission (runtime, &key);
  else
    (void) wyl_fact_graph_runtime_manager_evict_closed (runtime, &key,
        NULL);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_offline_restore_record_free (expected);
  *out_forced = rc == WYRELOG_E_OK;
  return rc;
#endif
}
"""

# The real http.c commit handler region after #1303 U5-16, inside a trimmed
# handler whose receipt branch keeps a JSON literal with an unbalanced
# brace.
HTTP_COMMIT_FIXTURE = """\
static void
facts_route_handler (SoupServer *server, SoupServerMessage *msg)
{
    wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
            WYL_DAEMON_POLICY_WRITE_OWNER_FACT_RESTORE, &write);
    if (rc == WYRELOG_E_OK && exact_scope && terminal_matches_operation) {
      if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
        rc = wyl_daemon_policy_write_finish_result (&write, WYRELOG_E_OK);
      g_autoptr (GString) response = g_string_new ("{\\"scope\\":");
      g_string_append (response, ",\\"failure_code\\":null}");
      return;
    }
    if (rc == WYRELOG_E_OK && commit) {
#ifdef G_OS_WIN32
      /* A refused commit must leave the journal unchanged (403).  The
       * library can bind a prepared macOS or Windows graph restore, but
       * admission refuses until the commit steps are ported (#1303 U5,
       * #1304), so refuse before binding rather than return 403 with a
       * bound journal. */
      rc = WYRELOG_E_POLICY;
#else
      wyl_fact_offline_restore_journal_clear (&journal);
      rc = graph_scope
          ? wyl_fact_offline_restore_graph_bind_provisioned_old_run
            (write.store, ctx->fact_root, runtime, values[5], values[2],
              expected_revision, 30 * G_USEC_PER_SEC, &journal)
          : wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run
            (write.store, ctx->fact_root, runtime, values[5],
              expected_revision, 30 * G_USEC_PER_SEC, &journal);
      if (rc == WYRELOG_E_OK) {
        guint64 bound_revision = journal.revision;
        wyl_fact_offline_restore_journal_clear (&journal);
        rc = graph_scope
            ? wyl_fact_offline_restore_graph_commit_admit_run (write.store,
                ctx->fact_root, runtime, scheduler, bundle, values[5],
                bound_revision, 30 * G_USEC_PER_SEC, write.cancellable,
                &journal)
            : wyl_fact_offline_restore_tenant_commit_admit_run (write.store,
                ctx->fact_root, runtime, scheduler, bundle, values[5],
                bound_revision, 30 * G_USEC_PER_SEC, write.cancellable,
                &journal);
      }
#endif
    }
    if (rc == WYRELOG_E_OK && resume) {
      if (!graph_scope) {
        /* From a published (v8) journal resume_one itself runs the v8
         * terminal proof and terminalizes, and the request answers as its
         * receipt does.  Only the request whose resume_one promoted runs
         * that proof here. */
        gboolean published = journal.version ==
            WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION;
        wyl_fact_offline_restore_journal_clear (&journal);
        rc = wyl_fact_offline_restore_tenant_commit_resume_one (write.store,
                ctx->fact_root, runtime, values[5], expected_revision,
                30 * G_USEC_PER_SEC, &journal);
        if (rc == WYRELOG_E_OK && published)
          response_publication_eligible = FALSE;
        else if (rc == WYRELOG_E_OK && journal.version ==
            WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION)
          rc = wyl_fact_offline_restore_tenant_selected_cleanup_run
                (write.store, ctx->fact_root, runtime, values[5],
                  journal.revision, 30 * G_USEC_PER_SEC, &journal);
      } else {
        rc = WYRELOG_E_OK;
      }
    }
    if (rc == WYRELOG_E_OK && force_clear) {
      WylFactOfflineRestoreJournal finished = { 0 };
      rc = wyl_fact_offline_restore_tenant_commit_v8_force_clear (write.store,
              ctx->fact_root, runtime, values[5], expected_revision,
              30 * G_USEC_PER_SEC, &audit, &forced, &finished);
      wyl_fact_offline_restore_journal_clear (&finished);
    }
    if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
      rc = wyl_daemon_policy_write_finish_result (&write, rc);
}

static void
graph_seal_handler (SoupServer *server, SoupServerMessage *msg)
{
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_GRAPH_SEAL, &write);
  if (rc == WYRELOG_E_OK) {
    rc = wyl_handle_seal_fact_graph (ctx->handle, write.lease,
            &lookup.info, 50 * 1000, &outcome);
  }
}

static void
graph_reconcile_handler (SoupServer *server, SoupServerMessage *msg)
{
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_GRAPH_RECONCILE, &write);
  if (rc == WYRELOG_E_OK) {
    handled = TRUE;
    rc = wyl_handle_reconcile_fact_graph_for_restore (ctx->handle,
            write.lease, &lookup.info, 50 * 1000, &outcome);
  }
}
"""

# The real tenant and graph admit runs after #1303 U6-12, trimmed after
# their gates.
PREPARE_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_admit_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, WylFactReplayScheduler *scheduler,
    WylFactOfflineBackupBundle *bundle, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    GCancellable *cancellable,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || scheduler == NULL || bundle == NULL
      || operation_uuid == NULL || *operation_uuid == '\\0'
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
  if (cancellable != NULL && g_cancellable_is_cancelled (cancellable))
    return WYRELOG_E_CANCELLED;
#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
  (void) drain_timeout_us;
  (void) cancellable;
  return WYRELOG_E_POLICY;
#else
#ifdef G_OS_WIN32
  /* The commit steps after admission are Linux-only on macOS (#1303 U5)
   * and stop at PUBLISHED_DURABLE on Windows (#1304).  Refuse here so a
   * bound journal never reaches decision COMMIT, where abort would be
   * barred and resume would have no step to finish.  The body below is
   * intentionally unreachable on both until then. */
  (void) drain_timeout_us;
  (void) cancellable;
  return WYRELOG_E_POLICY;
#endif
  wyrelog_error_t rc = wyl_fact_offline_backup_bundle_revalidate (bundle);
  return rc;
#endif
}

wyrelog_error_t
wyl_fact_offline_restore_graph_commit_admit_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, WylFactReplayScheduler *scheduler,
    WylFactOfflineBackupBundle *bundle, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    GCancellable *cancellable,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || scheduler == NULL || bundle == NULL
      || operation_uuid == NULL || *operation_uuid == '\\0'
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
  if (cancellable != NULL && g_cancellable_is_cancelled (cancellable))
    return WYRELOG_E_CANCELLED;
#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
  (void) drain_timeout_us;
  (void) cancellable;
  return WYRELOG_E_POLICY;
#else
#ifdef G_OS_WIN32
  /* The graph commit steps after admission stop at PUBLISHED_DURABLE on
   * macOS (#1303 U5) and on Windows (#1304).  Refuse here so a
   * bound journal never reaches decision COMMIT, where abort would be
   * barred and resume would have no step to finish.  The body below is
   * intentionally unreachable on both until then. */
  (void) drain_timeout_us;
  (void) cancellable;
  return WYRELOG_E_POLICY;
#endif
  wyrelog_error_t rc = wyl_fact_offline_backup_bundle_revalidate (bundle);
  return rc;
#endif
}
"""


# The real core and both entries after #1303 U6-4a, inside their Apple arm,
# and the published terminal proof and its inventory after #1303 U6-11.
LOCATOR_FIXTURE = """\
#ifndef G_OS_WIN32
#ifdef __APPLE__
/* The post-publication namespace proof both public shapes share.  A NULL
 * replacement_uuid means none is reserved yet: new_legacy stays NULL, so
 * the legacy-name comparison cannot match, and the closed inventory still
 * refuses every `provision-*.sqlite` name.  Every INVALID check precedes
 * the first filesystem access. */
static wyrelog_error_t
darwin_post_publish_namespace (WylFactGraphResolver *resolver,
    WylFactGraphDirectory *directory, WylFactRootWriterLease *lease,
    const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes)
{
  if (resolver == NULL || directory == NULL || lease == NULL
      || old_evidence == NULL || expected_old_main == NULL
      || expected_new_main == NULL)
    return WYRELOG_E_INVALID;
  g_autofree gchar *old_legacy = NULL;
  g_autofree gchar *new_legacy = NULL;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (old_provisioning_uuid, &old_legacy);
  if (rc == WYRELOG_E_OK && replacement_uuid != NULL)
    rc = provisioning_stage_name_from_operation (replacement_uuid,
            &new_legacy);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc == WYRELOG_E_OK
      && (g_strcmp0 (old_legacy, new_legacy) == 0
      || !restore_inventory_identity_valid (expected_old_main)
      || !restore_inventory_identity_valid (expected_new_main)
      || expected_old_main->domain == 0 || expected_old_main->object == 0
      || expected_new_main->domain == 0 || expected_new_main->object == 0
      || wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_new_main)))
    rc = WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  /* The witness refuses a present old legacy name and accepts an absent
   * `facts.duckdb`; the inventory requires the new main. */
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_open_with_evidence
          (directory, old_provisioning_uuid, old_evidence, restore_uuid,
            expected_old_main,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_inventory (directory, names.rollback,
            expected_old_main, expected_new_main, logical_bytes, TRUE);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            directory);
  wyl_fact_artifact_transition_names_clear (&names);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_restore_darwin_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes)
{
  if (replacement_uuid == NULL)
    return WYRELOG_E_INVALID;
  return darwin_post_publish_namespace (resolver, directory, lease,
             old_provisioning_uuid, old_evidence, restore_uuid,
             replacement_uuid, expected_old_main, expected_new_main,
             logical_bytes);
}

wyrelog_error_t
wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes)
{
  return darwin_post_publish_namespace (resolver, directory, lease,
             old_provisioning_uuid, old_evidence, restore_uuid, NULL,
             expected_old_main, expected_new_main, logical_bytes);
}

/* The live namespace after promotion: `facts.duckdb`, which must still
 * name the evidence-proved descriptor held_main, and at most the lock, each
 * one-link 0600 and owned; every other name is refused.  Unlike
 * darwin_post_publish_inventory it pins no size, as a live main grows, and
 * no journal device, which a remount may change.  The lock is refused as
 * the old main by file ID alone: on a volume that passed the capability
 * gate in the caller's evidence compare, file IDs are not recycled. */
static wyrelog_error_t
darwin_published_inventory (WylFactGraphDirectory *directory,
    const struct stat *held_main,
    const WylFactArtifactInventoryIdentity *old_identity)
{
  const gchar *allowed[] = { WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,
                             WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME };
  gboolean seen[G_N_ELEMENTS (allowed)] = { FALSE };
  gint scan_fd = openat (directory->graph_fd, ".",
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (scan_fd < 0)
    return errno_to_resolver_error (errno);
  struct stat before = { 0 }, after = { 0 };
  wyrelog_error_t rc = fstat (scan_fd, &before) == 0
      ? WYRELOG_E_OK : WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && !stat_matches (&before, directory->graph_device,
      directory->graph_inode, TRUE, 0700))
    rc = WYRELOG_E_POLICY;
  DIR *scan = NULL;
  if (rc == WYRELOG_E_OK) {
    scan = fdopendir (scan_fd);
    if (scan == NULL)
      rc = errno_to_resolver_error (errno);
    else
      scan_fd = -1;
  }
  guint count = 0;
  while (rc == WYRELOG_E_OK) {
    errno = 0;
    struct dirent *entry = readdir (scan);
    if (entry == NULL) {
      if (errno != 0)
        rc = errno_to_resolver_error (errno);
      break;
    }
    if (++count > 4) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    if (strcmp (entry->d_name, ".") == 0
        || strcmp (entry->d_name, "..") == 0)
      continue;
    guint slot = 0;
    while (slot < G_N_ELEMENTS (allowed)
        && strcmp (entry->d_name, allowed[slot]) != 0)
      slot++;
    if (slot == G_N_ELEMENTS (allowed) || seen[slot]) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    seen[slot] = TRUE;
    struct stat named = { 0 };
    if (fstatat (directory->graph_fd, allowed[slot], &named,
        AT_SYMLINK_NOFOLLOW) != 0) {
      rc = errno == ENOENT ? WYRELOG_E_POLICY : errno_to_resolver_error (errno);
      break;
    }
    if (!S_ISREG (named.st_mode) || named.st_nlink != 1
        || named.st_uid != geteuid ()
        || (named.st_mode & 07777) != 0600
        || (slot == 0 && (named.st_dev != held_main->st_dev
        || named.st_ino != held_main->st_ino))
        || (slot == 1 && (guint64) named.st_ino == old_identity->object)) {
      rc = WYRELOG_E_POLICY;
      break;
    }
  }
  if (rc == WYRELOG_E_OK && !seen[0])
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && fstat (directory->graph_fd, &after) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && !restore_inventory_same_stat (&before, &after))
    rc = WYRELOG_E_POLICY;
  if (scan != NULL)
    closedir (scan);
  if (scan_fd >= 0)
    close (scan_fd);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_restore_darwin_published_terminal_prove
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *replacement_uuid,
    const WylFactGraphDarwinOperationEvidence *replacement_evidence,
    const WylFactArtifactInventoryIdentity *expected_old_main)
{
  if (resolver == NULL || directory == NULL || lease == NULL
      || replacement_evidence == NULL || expected_old_main == NULL
      || !wyl_fact_graph_darwin_operation_uuid_is_valid (replacement_uuid)
      || !restore_inventory_identity_valid (expected_old_main)
      || expected_old_main->object == 0)
    return WYRELOG_E_INVALID;
  /* The decode is pure, so evidence for another operation, or malformed, is
   * refused before any filesystem access; the compare decodes it again. */
  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_darwin_evidence_decode
        (replacement_evidence->bytes, sizeof replacement_evidence->bytes,
          replacement_uuid, &decoded);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  /* Once the namespace is TERMINAL a missing main is a substitution, not an
   * absence. */
  gint fd = -1;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_directory_open_file (directory,
            WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME, FALSE, &fd);
  if (rc == WYRELOG_E_NOT_FOUND)
    rc = WYRELOG_E_POLICY;
  struct stat held = { 0 };
  if (rc == WYRELOG_E_OK && fstat (fd, &held) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_compare (directory->graph_fd, fd,
            replacement_uuid, &decoded);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("darwin-published-terminal",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = darwin_published_inventory (directory, &held, expected_old_main);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  if (fd >= 0)
    close (fd);
  return rc;
}
#endif
#endif
"""

# The real tenant bind-all run (#1303 U6-12).
TENANT_BIND_ALL_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || expected_revision >= G_MAXINT64 || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  g_auto (WylFactOfflineRestoreJournal) current = { 0 };
  WylPolicyOfflineRestoreRecord *record = NULL;
  g_autoptr (GBytes) canonical = NULL;
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_store_load (policy,
          operation_uuid, &current);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &record);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&current, &canonical);
  if (rc == WYRELOG_E_OK && (current.revision != expected_revision
      || !g_bytes_equal (canonical, record->journal_blob)))
    rc = WYRELOG_E_BUSY;
  wyl_policy_offline_restore_record_free (record);
  if (rc == WYRELOG_E_OK && (current.scope !=
      WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || (current.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_VERSION
      && current.version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION)
      || current.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_NONE
      || current.graphs == NULL || current.graphs->len == 0))
    rc = WYRELOG_E_POLICY;

  gboolean seen_unbound = FALSE;
  for (guint i = 0; rc == WYRELOG_E_OK && i < current.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (current.graphs, i);
    if (graph->expected_main_absent || !graph->replay_preflighted
        || graph->transition_state !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
        || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED
        || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_NONE
        || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
        || (seen_unbound && graph->old_provisioning_uuid != NULL)) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    if (graph->old_provisioning_uuid == NULL)
      seen_unbound = TRUE;
  }
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  for (guint i = 0; rc == WYRELOG_E_OK && i < current.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (current.graphs, i);
    if (graph->old_provisioning_uuid != NULL)
      continue;
    gint64 remaining = drain_timeout_us;
    if (deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0) {
        rc = WYRELOG_E_BUSY;
        break;
      }
    }
    g_autofree gchar *graph_id = g_strdup (graph->graph_id);
    g_auto (WylFactOfflineRestoreJournal) next = { 0 };
    wyrelog_error_t bind_rc =
        wyl_fact_offline_restore_tenant_bind_provisioned_old_run
          (policy, fact_root, runtime, operation_uuid, graph_id,
            current.revision, remaining, &next);
    if (bind_rc != WYRELOG_E_OK) {
      rc = wyl_fact_offline_restore_journal_store_load (policy,
              operation_uuid, &next);
      if (rc != WYRELOG_E_OK)
        break;
      WylPolicyOfflineRestoreRecord *loaded = NULL;
      g_autoptr (GBytes) reloaded_bytes = NULL;
      rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
              &loaded);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_offline_restore_journal_encode (&next,
                &reloaded_bytes);
      if (rc == WYRELOG_E_OK && !g_bytes_equal (reloaded_bytes,
          loaded->journal_blob))
        rc = WYRELOG_E_BUSY;
      wyl_policy_offline_restore_record_free (loaded);
      if (rc != WYRELOG_E_OK)
        break;
      g_autoptr (GBytes) current_bytes = NULL;
      rc = wyl_fact_offline_restore_journal_encode (&current, &current_bytes);
      if (rc != WYRELOG_E_OK)
        break;
      if (g_bytes_equal (current_bytes, reloaded_bytes)) {
        rc = bind_rc;
        break;
      }
    }
    rc = tenant_bind_matches_next (&current, &next, graph_id);
    if (rc != WYRELOG_E_OK)
      break;
    wyl_fact_offline_restore_journal_clear (&current);
    current = next;
    memset (&next, 0, sizeof next);
  }
  if (rc == WYRELOG_E_OK) {
    gint64 remaining = drain_timeout_us;
    if (deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc != WYRELOG_E_OK)
      goto done;
    const WylFactOfflineRestoreJournalGraph *first =
        g_ptr_array_index (current.graphs, 0);
    g_auto (WylFactOfflineRestoreJournal) proven = { 0 };
    rc = tenant_bind_provisioned_old_run (policy, fact_root, runtime,
            operation_uuid, first->graph_id, current.revision,
            remaining, &proven, TRUE);
    if (rc == WYRELOG_E_OK) {
      g_autoptr (GBytes) actual = NULL;
      g_autoptr (GBytes) expected = NULL;
      rc = wyl_fact_offline_restore_journal_encode (&current, &expected);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_offline_restore_journal_encode (&proven, &actual);
      if (rc == WYRELOG_E_OK && !g_bytes_equal (expected, actual))
        rc = WYRELOG_E_BUSY;
    }
  }
  if (rc == WYRELOG_E_OK
      && current.version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    *out_committed = current;
    memset (&current, 0, sizeof current);
  }
done:
  return rc;
#endif
}
"""


# The real tenant bind run, trimmed.
TENANT_BIND_RUN_FIXTURE = """\
static wyrelog_error_t
tenant_bind_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed,
    gboolean prove_bound)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
#ifndef __APPLE__
  g_autoptr (GPtrArray) provisioning = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_provisioning_list_for_graph (policy,
            journal.tenant_id, graph_id, &provisioning);
#endif
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_provenance_load_all (policy, &journal, held,
            graph_count);
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    if (g_ptr_array_index (journal.graphs, i) == selected)
      old_uuid = g_strdup (held[i].darwin_provisioning_uuid);
  }
#endif
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    TenantBindGraph *item = &held[i];
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_runtime_manager_quiesce (runtime, &item->key,
              remaining, &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_open (&resolver,
              &item->directory, lease, operation_uuid, &capability,
              &item->provider);
  }
  if (rc == WYRELOG_E_OK) {
    if (prove_bound) {
      rc = wyl_policy_store_tenant_restore_prove_bound_old_with_effect
            (policy, expected, tenant_bind_effect, &effect);
    } else
      rc = wyl_policy_store_tenant_restore_bind_provisioned_old_with_effect
            (policy, expected, graph_id, old_uuid, tenant_bind_effect,
              &effect, &result, &committed);
  }
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  return rc;
#endif
}
"""

# The real tenant bind proof, trimmed around its capture.
TENANT_BIND_PROVE_FIXTURE = """\
static wyrelog_error_t
tenant_bind_prove_graph (TenantBindEffect *context,
    const WylFactOfflineRestoreJournal *journal,
    const WylFactOfflineRestoreJournalGraph *graph,
    TenantBindGraph *held, const gchar *active_uuid)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_verify (context->lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture (held->provider,
            &lifecycle, &initial, &observation);
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation ready = { 0 };
#ifdef __APPLE__
  /* A comment naming wyl_fact_artifact_transition_posix_capture_provisioned
   * (held->provider) is ignored. */
  if (rc == WYRELOG_E_OK
      && g_strcmp0 (active_uuid, held->darwin_provisioning_uuid) != 0)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_capture_provisioned (held, &request,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
            &snapshot, &ready);
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture_provisioned
          (held->provider, active_uuid, &request,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
            &snapshot, &ready);
#endif
  return rc;
}
"""

# The real Apple-only tenant helpers, inside their enclosing conditionals.
TENANT_PROVENANCE_FIXTURE = """\
#if defined(__linux__) || defined(__APPLE__)
#ifdef __linux__
static wyrelog_error_t
tenant_commit_v8_quiesce (wyl_policy_store_t *policy)
{
  return WYRELOG_E_OK;
}
#endif
#ifdef __APPLE__
static wyrelog_error_t
tenant_darwin_provenance_load (wyl_policy_store_t *policy,
    const gchar *tenant_id, const WylFactOfflineRestoreJournalGraph *graph,
    TenantBindGraph *held)
{
  g_autoptr (GPtrArray) provisioning = NULL;
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list_for_graph
        (policy, tenant_id, graph->graph_id, &provisioning);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE
      || evidence_bytes == NULL
      || evidence_length != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
    return WYRELOG_E_POLICY;
  rc = wyl_fact_graph_darwin_evidence_decode (evidence_bytes,
          evidence_length, row->op_uuid, &held->darwin_evidence);
  if (rc == WYRELOG_E_OK)
    held->darwin_provisioning_uuid = g_strdup (row->op_uuid);
  return rc;
}

static wyrelog_error_t
tenant_darwin_provenance_load_all (wyl_policy_store_t *policy,
    const WylFactOfflineRestoreJournal *journal, TenantBindGraph *held,
    guint graph_count)
{
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++)
    rc = tenant_darwin_provenance_load (policy, journal->tenant_id,
            g_ptr_array_index (journal->graphs, i), &held[i]);
  return rc;
}

static void
tenant_darwin_graph_clear (TenantBindGraph *held)
{
  g_clear_pointer (&held->darwin_provisioning_uuid, g_free);
  memset (&held->darwin_evidence, 0, sizeof held->darwin_evidence);
  memset (&held->darwin_replacement_evidence, 0,
      sizeof held->darwin_replacement_evidence);
}
"""

TENANT_CAPTURE_FIXTURE = """\
static wyrelog_error_t
tenant_darwin_capture_provisioned (const TenantBindGraph *held,
    const WylFactArtifactMainTransitionRequest *request,
    WylFactGraphProvisionedRestoreSlot slot,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionObservation *out_observation)
{
  return wyl_fact_artifact_transition_posix_capture_provisioned_with_evidence
           (held->provider, held->darwin_provisioning_uuid,
             &held->darwin_evidence, request, slot, lifecycle, out_snapshot,
             out_observation);
}

static wyrelog_error_t
tenant_darwin_execute_provisioned (const TenantBindGraph *held,
    const WylFactArtifactMainTransitionRequest *request,
    const WylFactArtifactMainTransitionObservation *authorized,
    WylFactArtifactMainTransitionOp op,
    WylFactArtifactMainTransitionEffect *out_effect,
    WylFactArtifactMainTransitionDurabilityEvidence *out_durability)
{
  return wyl_fact_artifact_transition_posix_execute_provisioned_with_evidence
           (held->provider, held->darwin_provisioning_uuid,
             &held->darwin_evidence, request, authorized, op, out_effect,
             out_durability);
}
#endif
#endif
"""

# The real tenant bind effect and stage-sync effect, trimmed around their
# provider calls.
TENANT_SYNC_FIXTURE = """\
static wyrelog_error_t
tenant_bind_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantBindEffect *context = user_data;
  for (guint i = 0; i < context->graph_count; i++) {
    wyrelog_error_t rc = tenant_bind_prove_graph (context, journal, graph,
            &context->graphs[i], uuid);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

static wyrelog_error_t
tenant_sync_staged_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantSyncEffect *context = user_data;
  wyrelog_error_t rc = tenant_bind_effect (canonical_journal, active_uuids,
          &context->binding);
  if (rc != WYRELOG_E_OK || !context->sync)
    return rc;
  for (guint i = 0; i < context->binding.graph_count; i++) {
    TenantBindGraph *held = &context->binding.graphs[i];
    const gchar *uuid = g_ptr_array_index ((GPtrArray *) active_uuids, i);
    rc = wyl_fact_artifact_transition_posix_capture (held->provider,
            &lifecycle, &initial, &observed);
    g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
    WylFactArtifactMainTransitionObservation before = { 0 };
#ifdef __APPLE__
    /* A comment naming wyl_fact_artifact_transition_posix_execute_provisioned
     * (held->provider) is ignored. */
    if (rc == WYRELOG_E_OK
        && g_strcmp0 (uuid, held->darwin_provisioning_uuid) != 0)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK)
      rc = tenant_darwin_capture_provisioned (held, &request,
              WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
              &snapshot, &before);
#else
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_capture_provisioned
            (held->provider, uuid, &request,
              WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
              &snapshot, &before);
#endif
    WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = tenant_darwin_execute_provisioned (held, &request, &before,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
              &context->observed_effect, &durability);
#else
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_execute_provisioned
            (held->provider, uuid, &request, &before,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
              &context->observed_effect, &durability);
#endif
    g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
    WylFactArtifactMainTransitionObservation after = { 0 };
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = tenant_darwin_capture_provisioned (held, &request,
              WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
              &snapshot, &after);
#else
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_capture_provisioned
            (held->provider, uuid, &request,
              WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
              &snapshot, &after);
#endif
    return rc;
  }
  return WYRELOG_E_POLICY;
}
"""

# The real effects of the other five ops, trimmed to their provider and
# shape calls: RETAIN and the rollback-side syncs ported (#1303 U6-3), the
# publish steps not; and the real step run, trimmed.
TENANT_STEP_FIXTURE = """\
static wyrelog_error_t
tenant_retain_prove_graph (TenantBindEffect *context,
    TenantBindGraph *held, const gchar *active_uuid,
    WylFactGraphProvisionedRestoreSlot slot)
{
  wyrelog_error_t rc = check_runtime (context->runtime, &held->key);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture (held->provider,
            &lifecycle, &preliminary, &observed);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK
      && g_strcmp0 (active_uuid, held->darwin_provisioning_uuid) != 0)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_capture_provisioned (held, &request, slot,
            &lifecycle, &snapshot, &proof);
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture_provisioned
          (held->provider, active_uuid, &request, slot, &lifecycle,
            &snapshot, &proof);
#endif
  return rc;
}

static wyrelog_error_t
tenant_retain_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantRetainEffect *context = user_data;
  wyrelog_error_t rc = tenant_retain_prove_graph (&context->binding, held,
          uuid, slot);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN) {
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = tenant_darwin_execute_provisioned (held, &request, &before,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
              &sync_effect, &durability);
#else
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_execute_provisioned
            (held->provider, uuid, &request, &before,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
              &sync_effect, &durability);
#endif
    rc = tenant_retain_prove_graph (&context->binding, held, uuid,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN);
    if (rc != WYRELOG_E_OK)
      return rc;
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = tenant_darwin_execute_provisioned (held, &request, &synced,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN, &retain_effect,
              &durability);
#else
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_execute_provisioned
            (held->provider, uuid, &request, &synced,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN,
              &retain_effect, &durability);
#endif
    if (rc == WYRELOG_E_OK && tenant_retain_checkpoint != NULL)
      rc = tenant_retain_checkpoint ("restore-retain-after-rename",
              tenant_retain_checkpoint_data);
  }
  rc = tenant_retain_prove_graph (&context->binding, held, uuid,
          WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK);
  if (rc != WYRELOG_E_OK)
    return rc;
#ifdef __APPLE__
  rc = tenant_darwin_execute_provisioned (held, &request, &retained,
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
          &sync_effect, &durability);
#else
  rc = wyl_fact_artifact_transition_posix_execute_provisioned
        (held->provider, uuid, &request, &retained,
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
          &sync_effect, &durability);
#endif
  return rc;
}

static wyrelog_error_t
tenant_sync_rollback_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantSyncRollbackEffect *context = user_data;
  wyrelog_error_t rc = tenant_retain_prove_graph (&context->binding, held,
          uuid, slot);
  for (guint j = 0; rc == WYRELOG_E_OK && j < count; j++) {
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = tenant_darwin_execute_provisioned (held, &request, &observed,
              operations[j], &effect, &durability);
#else
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_execute_provisioned
            (held->provider, uuid, &request, &observed, operations[j],
              &effect, &durability);
#endif
  }
  return rc;
}

static wyrelog_error_t
tenant_publish_prove_published (TenantBindEffect *context,
    const WylFactOfflineRestoreJournal *journal,
    const WylFactOfflineRestoreJournalGraph *graph,
    TenantBindGraph *held, const gchar *active_uuid)
{
  wyrelog_error_t rc = check_runtime (context->runtime, &held->key);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK
      && g_strcmp0 (active_uuid, held->darwin_provisioning_uuid) != 0)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open
            (context->resolver, &held->directory, context->lease,
              held->darwin_provisioning_uuid, &held->darwin_evidence,
              journal->operation_uuid, &graph->expected_main_identity,
              &graph->staged_main_identity, graph->logical_bytes));
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_tenant_post_publish_shape_open
          (context->resolver, &held->directory, context->lease, active_uuid,
            journal->operation_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity);
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture (held->provider,
            &lifecycle, &preliminary, &observed);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_capture_provisioned (held, &request,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
            &lifecycle, &snapshot, &proof);
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture_provisioned
          (held->provider, active_uuid, &request,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
            &lifecycle, &snapshot, &proof);
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
            &proof, &result, &transition);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open
            (context->resolver, &held->directory, context->lease,
              held->darwin_provisioning_uuid, &held->darwin_evidence,
              journal->operation_uuid, &graph->expected_main_identity,
              &graph->staged_main_identity, graph->logical_bytes));
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_tenant_post_publish_shape_open
          (context->resolver, &held->directory, context->lease, active_uuid,
            journal->operation_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity);
#endif
  return rc;
}

static wyrelog_error_t
tenant_publish_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantPublishEffect *context = user_data;
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (published)
    rc = tenant_publish_prove_published (&context->binding, &journal,
            graph, held, uuid);
  else
    rc = tenant_retain_prove_graph (&context->binding, held, uuid,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!published) {
    for (guint j = 0; j < G_N_ELEMENTS (prerequisites); j++) {
#ifdef __APPLE__
      if (rc == WYRELOG_E_OK)
        rc = tenant_darwin_execute_provisioned (held, &request, &observed,
                prerequisites[j], &effect, &durability);
#else
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_artifact_transition_posix_execute_provisioned
              (held->provider, uuid, &request, &observed,
                prerequisites[j], &effect, &durability);
#endif
      rc = tenant_retain_prove_graph (&context->binding, held, uuid,
              WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK);
      if (rc != WYRELOG_E_OK)
        return rc;
    }
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = tenant_darwin_execute_provisioned (held, &request, &observed,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH, &effect,
              &durability);
#else
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_execute_provisioned
            (held->provider, uuid, &request, &observed,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,
              &effect, &durability);
#endif
    rc = tenant_publish_prove_published (&context->binding, &journal,
            graph, held, uuid);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_execute_provisioned (held, &request, &observed,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
            &effect, &durability);
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_execute_provisioned
          (held->provider, uuid, &request, &observed,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
            &effect, &durability);
#endif
  if (rc == WYRELOG_E_OK)
    rc = tenant_publish_prove_published (&context->binding, &journal,
            graph, held, uuid);
  if (rc == WYRELOG_E_OK && context->execute) {
    TenantPublishEffect final = *context;
    final.execute = FALSE;
    return tenant_publish_effect (canonical_journal, active_uuids, &final);
  }
  return rc;
}

static wyrelog_error_t
tenant_commit_step_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactArtifactMainTransitionOp operation,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_provenance_load_all (policy, &journal, held,
            graph_count);
#endif
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    TenantBindGraph *item = &held[i];
    if (rc == WYRELOG_E_OK)
      rc = tenant_commit_v5_quiesce (policy, lease, &resolver, runtime,
              &journal, canonical, &item->key, remaining,
              &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_open (&resolver,
              &item->directory, lease, operation_uuid, &capability,
              &item->provider);
  }
  if (rc == WYRELOG_E_OK) {
    if (operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED)
      rc = wyl_policy_store_tenant_restore_sync_staged_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_SYNC_STAGED_BEGIN,
              tenant_sync_staged_effect, &sync_effect, &result, &committed);
    else if (operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN)
      rc = wyl_policy_store_tenant_restore_retain_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_RETAIN_BEGIN,
              tenant_retain_effect, &retain_effect, &result, &committed);
    else if (operation ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE)
      rc = wyl_policy_store_tenant_restore_sync_rollback_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_SYNC_ROLLBACK_BEGIN,
              tenant_sync_rollback_effect, &rollback_effect,
              &result, &committed);
    else if (operation ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR)
      rc = wyl_policy_store_tenant_restore_sync_retain_dir_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_SYNC_RETAIN_DIR_BEGIN,
              tenant_sync_rollback_effect, &rollback_effect,
              &result, &committed);
    else if (operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH)
      rc = wyl_policy_store_tenant_restore_publish_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_PUBLISH_BEGIN,
              tenant_publish_effect, &publish_effect, &result, &committed);
    else
      rc = wyl_policy_store_tenant_restore_sync_publish_dir_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_SYNC_PUBLISH_DIR_BEGIN,
              tenant_publish_effect, &publish_effect, &result, &committed);
  }
  if (rc == WYRELOG_E_OK) {
    if (operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED)
      rc = wyl_policy_store_tenant_restore_sync_staged_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_SYNC_STAGED_COMPLETE,
              tenant_sync_staged_effect, &sync_effect, &result, &committed);
    else if (operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN)
      rc = wyl_policy_store_tenant_restore_retain_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_RETAIN_COMPLETE,
              tenant_retain_effect, &retain_effect, &result, &committed);
    else if (operation ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE)
      rc = wyl_policy_store_tenant_restore_sync_rollback_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_SYNC_ROLLBACK_COMPLETE,
              tenant_sync_rollback_effect, &rollback_effect,
              &result, &committed);
    else if (operation ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR)
      rc = wyl_policy_store_tenant_restore_sync_retain_dir_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_SYNC_RETAIN_DIR_COMPLETE,
              tenant_sync_rollback_effect, &rollback_effect,
              &result, &committed);
    else if (operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH)
      rc = wyl_policy_store_tenant_restore_publish_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_PUBLISH_COMPLETE,
              tenant_publish_effect, &publish_effect, &result, &committed);
    else
      rc = wyl_policy_store_tenant_restore_sync_publish_dir_step_with_effect
            (policy, expected, graph_id,
              WYL_POLICY_TENANT_RESTORE_SYNC_PUBLISH_DIR_COMPLETE,
              tenant_publish_effect, &publish_effect, &result, &committed);
  }
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  return rc;
#endif
}
"""


TENANT_V5_PROVE_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_v5_prove_complete
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\\0'
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) canonical = NULL;
  TenantBindGraph *held = NULL;
  guint graph_count = 0;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK && journal.revision != expected_revision)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK
      && (journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || journal.graphs == NULL || journal.graphs->len == 0
      || journal.policy_generation_published
      || journal.lifecycle_handoff_complete))
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK && i < journal.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    if (tenant_commit_v5_graph_phase (graph) != 6)
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = tenant_commit_v5_prove_reacquire (policy, lease, &resolver,
            &journal, canonical);
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  /* Every graph's ACTIVE record and evidence, read after the first
   * reacquire has proved each record ACTIVE under the journal's old
   * operation and before any graph is quiesced or opened.  The reacquires
   * pin that operation before this read and after the shape, so the held
   * operation is the journal's by construction, and with no transaction
   * here no stale compare could differ from it. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_provenance_load_all (policy, &journal, held,
            graph_count);
#endif
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  for (guint i = 0; i < graph_count; i++)
    held[i].directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *item = &held[i];
    rc = wyl_fact_graph_key_init (&item->key, journal.tenant_id,
            graph->graph_id);
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc == WYRELOG_E_OK)
      rc = tenant_commit_v5_quiesce (policy, lease, &resolver, runtime,
              &journal, canonical, &item->key, remaining,
              &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
              journal.tenant_id, graph->graph_id, FALSE, &item->directory);
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_darwin_anchor_graph (&item->directory,
              graph, item->darwin_provisioning_uuid, &item->darwin_evidence);
#endif
  }
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
#ifdef __APPLE__
    /* The published namespace by the held evidence, with no replacement
     * reserved; a locator refusal here is an operator wedge (ADR 0006). */
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open
              (&resolver, &held[i].directory, lease,
            held[i].darwin_provisioning_uuid, &held[i].darwin_evidence,
            operation_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity, graph->logical_bytes));
#else
    rc = wyl_fact_graph_restore_tenant_post_publish_shape_open
          (&resolver, &held[i].directory, lease, graph->old_provisioning_uuid,
            operation_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity);
#endif
  }
  if (rc == WYRELOG_E_OK)
    rc = tenant_commit_v5_prove_reacquire (policy, lease, &resolver,
            &journal, canonical);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (canonical, out_committed);
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_graph_directory_clear (&held[i].directory);
    g_clear_pointer (&held[i].quiescence,
        wyl_fact_graph_quiescence_token_release);
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  return rc;
#endif
}
"""


# The reservation (#1303 U6-7): its effect inside the scope it is defined
# in, then the run.
TENANT_RESERVE_FIXTURE = """\
#if defined(__linux__) || defined(__APPLE__)

static wyrelog_error_t tenant_reserve_effect(GBytes *canonical_journal,
    const GPtrArray *active_uuids,
    const GPtrArray *replacement_uuids,
    gpointer user_data) {
  TenantBindEffect *context = user_data;
  g_auto(WylFactOfflineRestoreJournal) journal = {0};
  wyrelog_error_t rc =
      wyl_fact_offline_restore_journal_decode(canonical_journal, &journal);
  if (rc != WYRELOG_E_OK ||
      journal.version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION ||
      journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT ||
      journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT ||
      journal.graphs->len != context->graph_count || active_uuids == NULL ||
      replacement_uuids == NULL || active_uuids->len != context->graph_count ||
      replacement_uuids->len != context->graph_count)
    return WYRELOG_E_POLICY;
  for (guint pass = 0; pass < 2; pass++) {
    for (guint i = 0; i < context->graph_count; i++) {
      const WylFactOfflineRestoreJournalGraph *graph =
          g_ptr_array_index(journal.graphs, i);
      TenantBindGraph *held = &context->graphs[i];
      const gchar *old_uuid = g_ptr_array_index((GPtrArray *)active_uuids, i);
      const gchar *new_uuid =
          g_ptr_array_index((GPtrArray *)replacement_uuids, i);
      if (old_uuid == NULL || new_uuid == NULL ||
          g_strcmp0(held->key.tenant_id, journal.tenant_id) != 0 ||
          g_strcmp0(held->key.graph_id, graph->graph_id) != 0 ||
          g_strcmp0(old_uuid, graph->old_provisioning_uuid) != 0 ||
          graph->transition_state !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE ||
          graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE ||
          graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED ||
          graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE)
        return WYRELOG_E_POLICY;
#ifdef WYL_TEST_HANDLE_SEAMS
      if (pass == 0 && tenant_reserve_checkpoint != NULL) {
        rc = tenant_reserve_checkpoint(graph->graph_id, new_uuid,
                tenant_reserve_checkpoint_data);
        if (rc != WYRELOG_E_OK)
          return rc;
      }
#endif
      rc = wyl_fact_root_writer_lease_verify(context->lease);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_graph_resolver_revalidate(context->resolver);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_root_writer_lease_authorizes_resolver(context->lease,
                context->resolver);
      if (rc == WYRELOG_E_OK)
        rc = check_runtime(context->runtime, &held->key);
#ifdef __APPLE__
      /* The published namespace by the held ACTIVE evidence, with the
       * replacement this transaction is about to commit, as a graph
       * restore proves its reserved phase.  Its closed inventory admits no
       * provisioning name at all, so nothing is under the replacement yet
       * (ADR 0006, "Restore replacement evidence").  The held operation is
       * graph->old_provisioning_uuid by construction: the evidence read
       * refuses another, and old_uuid was compared with it above, so there
       * is no stale-operation BUSY here. */
      if (rc == WYRELOG_E_OK)
        rc = darwin_post_publish_refusal
              (wyl_fact_graph_restore_darwin_post_publish_shape_open
                  (context->resolver, &held->directory, context->lease,
                held->darwin_provisioning_uuid, &held->darwin_evidence,
                journal.operation_uuid, new_uuid,
                &graph->expected_main_identity,
                &graph->staged_main_identity, graph->logical_bytes));
#else
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_graph_restore_tenant_reserved_post_publish_shape_open(
          context->resolver, &held->directory, context->lease, old_uuid,
          journal.operation_uuid, new_uuid, &graph->expected_main_identity,
          &graph->staged_main_identity);
#endif
      if (rc != WYRELOG_E_OK)
        return rc;
    }
  }
  return WYRELOG_E_OK;
}
#endif

wyrelog_error_t
wyl_fact_offline_restore_tenant_reserve_replacements_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || expected_revision >= G_MAXINT64 || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  WylPolicyOfflineRestoreRecord *expected = NULL;
  WylPolicyOfflineRestoreRecord *committed = NULL;
  TenantBindGraph *held = NULL;
  guint graph_count = 0;
  g_autoptr (GBytes) canonical = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
  if (rc == WYRELOG_E_OK
      && (journal.revision != expected_revision
      || !g_bytes_equal (canonical, expected->journal_blob)))
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK
      && (journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || journal.graphs == NULL || journal.graphs->len == 0))
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK && i < journal.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    if (graph->expected_main_absent || graph->old_provisioning_uuid == NULL
        || graph->transition_state !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
        || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
        || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
        || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE)
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  /* Every graph's ACTIVE record and evidence, read before any graph is
   * quiesced or opened and so before the reservation transaction: a
   * missing, malformed or foreign record refuses with the journal
   * untouched. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_provenance_load_all (policy, &journal, held,
            graph_count);
#endif
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  for (guint i = 0; i < graph_count; i++)
    held[i].directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *item = &held[i];
    rc = wyl_fact_graph_key_init (&item->key, journal.tenant_id,
            graph->graph_id);
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc == WYRELOG_E_OK)
      rc = tenant_commit_v5_quiesce (policy, lease, &resolver, runtime,
              &journal, canonical, &item->key, remaining,
              &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
              journal.tenant_id, graph->graph_id, FALSE, &item->directory);
  }
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  if (rc == WYRELOG_E_OK) {
    TenantBindEffect effect = {
      .lease = lease, .resolver = &resolver, .runtime = runtime,
      .graphs = held, .graph_count = graph_count,
    };
    rc = wyl_policy_store_tenant_restore_reserve_replacements_with_effect
          (policy, expected, tenant_reserve_effect, &effect,
            &result, &committed);
  }
  if (rc == WYRELOG_E_OK
      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (committed->journal_blob,
            out_committed);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_graph_directory_clear (&held[i].directory);
    g_clear_pointer (&held[i].quiescence,
        wyl_fact_graph_quiescence_token_release);
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  wyl_policy_offline_restore_record_free (committed);
  wyl_policy_offline_restore_record_free (expected);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  return rc;
#endif
}
"""


# The companion step (#1303 U6-8): its effect's struct, the Darwin
# checkpoint and binding helper, the Linux opener and the effect, inside the
# scope they are defined in, then the run, exactly as formatted in the
# source.
TENANT_COMPANION_FIXTURE = """\
#if defined(__linux__) || defined(__APPLE__)
typedef struct
{
  TenantBindEffect binding;
  const WylFactOfflineRestoreJournal *journal;
  GBytes *encoded;
#ifdef __APPLE__
  /* The companion step only: the selected row's replacement evidence, as
   * compared on a fresh descriptor before the transaction. */
  GBytes *darwin_evidence;
  /* Selection only: every row as loaded and compared on a fresh
   * descriptor before the transaction, in journal order. */
  const GPtrArray *darwin_rows;
#endif
} TenantCompanionEffect;
#ifdef __APPLE__

#ifdef WYL_TEST_HANDLE_SEAMS
static wyrelog_error_t
tenant_companion_darwin_checkpoint (const gchar *point)
{
  return tenant_companion_checkpoint == NULL ? WYRELOG_E_OK
         : tenant_companion_checkpoint (point,
             tenant_companion_checkpoint_data);
}
#endif

/* The macOS binding of the selected graph's replacement main (ADR 0006,
 * "Restore replacement evidence"), as the graph companion step does it in
 * darwin_companion_recover: under the root lease and every graph's
 * quiescence, the published namespace by the old ACTIVE evidence and the
 * journal pins; the replacement evidence captured only while the reserved
 * row has none, decoded against the replacement, persisted write-once and
 * re-read; then, on both paths, the stored bytes compared on a fresh
 * descriptor.  *out_evidence is those bytes as the store holds them, for
 * the transaction's effect to require, and stays NULL on any refusal. */
static wyrelog_error_t
tenant_darwin_companion_evidence (wyl_policy_store_t *policy,
    const WylPolicyOfflineRestoreRecord *expected,
    const WylFactOfflineRestoreJournal *journal, TenantBindGraph *held,
    guint graph_count, WylFactGraphResolver *resolver,
    WylFactRootWriterLease *lease, WylFactGraphRuntimeManager *runtime,
    const gchar *graph_id, GBytes **out_evidence)
{
  *out_evidence = NULL;
  guint selected = graph_count;
  for (guint i = 0; i < graph_count; i++) {
    if (g_str_equal (((const WylFactOfflineRestoreJournalGraph *)
        g_ptr_array_index (journal->graphs, i))->graph_id, graph_id)) {
      selected = i;
      break;
    }
  }
  if (selected == graph_count)
    return WYRELOG_E_POLICY;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (journal->graphs, selected);
  TenantBindGraph *item = &held[selected];
  g_autoptr (GPtrArray) rows = NULL;
  g_autoptr (GPtrArray) stored = NULL;
  wyrelog_error_t rc = wyl_policy_store_tenant_restore_replacement_rows_load
        (policy, expected, &rows);
  if (rc == WYRELOG_E_OK && rows->len != graph_count)
    rc = WYRELOG_E_POLICY;
  const WylPolicyTenantRestoreReplacementRow *row = rc == WYRELOG_E_OK
      ? g_ptr_array_index (rows, selected) : NULL;
  if (rc == WYRELOG_E_OK && !g_str_equal (row->graph_id, graph_id))
    rc = WYRELOG_E_POLICY;
  /* ADR 0006: a row that advanced without evidence is never recaptured and
   * its main never read. */
  if (rc == WYRELOG_E_OK && row->darwin_operation_evidence == NULL
      && !g_str_equal (row->phase, "reserved"))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &item->key);
  /* The pins only; the capture or compare below proves the bytes. */
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_post_publish_shape_open (resolver,
            &item->directory, lease, item->darwin_provisioning_uuid,
            &item->darwin_evidence, journal->operation_uuid,
            graph->replacement_provisioning_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            graph->logical_bytes));
  if (rc == WYRELOG_E_OK && row->darwin_operation_evidence == NULL) {
    WylFactGraphDarwinOperationEvidence captured = { 0 };
#ifdef WYL_TEST_HANDLE_SEAMS
    rc = tenant_companion_darwin_checkpoint
          ("tenant-companion-darwin-before-capture");
#endif
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal
            (wyl_fact_graph_directory_capture_darwin_replacement_evidence
                (&item->directory, graph->replacement_provisioning_uuid,
              &graph->staged_main_identity, graph->logical_bytes,
              graph->checksum, &captured));
    /* The store keeps the envelope opaque; decode it against the
     * replacement here, before it is persisted. */
    WylFactGraphDarwinOperationEvidence decoded = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal (wyl_fact_graph_darwin_evidence_decode
                (captured.bytes, sizeof captured.bytes,
              graph->replacement_provisioning_uuid, &decoded));
    g_autoptr (GBytes) bytes = rc == WYRELOG_E_OK
        ? g_bytes_new (captured.bytes, sizeof captured.bytes) : NULL;
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    /* The setter's INVALID and NOT_FOUND, and a STALE, NOT_FOUND or
     * CONFLICT result, are an operator wedge under the held root lease and
     * quiescence, not a retry; its other errors pass through. */
    if (rc == WYRELOG_E_OK) {
      rc = wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
            (policy, expected, graph_id, bytes, &result);
      if (rc == WYRELOG_E_INVALID || rc == WYRELOG_E_NOT_FOUND
          || (rc == WYRELOG_E_OK
          && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED
          && result != WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY))
        rc = WYRELOG_E_POLICY;
    }
    /* The durable re-read: still reserved, now with exactly these bytes. */
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_tenant_restore_replacement_rows_load (policy,
              expected, &stored);
    if (rc == WYRELOG_E_OK && stored->len != graph_count)
      rc = WYRELOG_E_POLICY;
    row = rc == WYRELOG_E_OK ? g_ptr_array_index (stored, selected) : NULL;
    if (rc == WYRELOG_E_OK && (!g_str_equal (row->graph_id, graph_id)
        || !g_str_equal (row->phase, "reserved")
        || row->darwin_operation_evidence == NULL
        || !g_bytes_equal (row->darwin_operation_evidence, bytes)))
      rc = WYRELOG_E_POLICY;
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK)
      rc = tenant_companion_darwin_checkpoint
            ("tenant-companion-darwin-evidence-stored");
#endif
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = tenant_companion_darwin_checkpoint
          ("tenant-companion-darwin-before-compare");
#endif
  WylFactGraphDarwinOperationEvidence compared = { 0 };
  if (rc == WYRELOG_E_OK
      && g_bytes_get_size (row->darwin_operation_evidence)
      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    memcpy (compared.bytes, g_bytes_get_data (row->darwin_operation_evidence,
        NULL), sizeof compared.bytes);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&item->directory, graph->replacement_provisioning_uuid,
            &graph->staged_main_identity, graph->logical_bytes,
            graph->checksum, &compared));
  if (rc == WYRELOG_E_OK)
    *out_evidence = g_bytes_ref (row->darwin_operation_evidence);
  return rc;
}
#endif
#ifdef __linux__

static wyrelog_error_t
tenant_companion_open_graph (TenantCompanionEffect *effect,
    guint index, const gchar *phase,
    WylFactGraphRestorePostPublishLayout *out_layout,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (effect->journal->graphs, index);
  TenantBindGraph *held = &effect->binding.graphs[index];
  *out_layout = WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  *out_witness = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (effect->binding.lease, effect->binding.resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->binding.runtime, &held->key);
  if (rc == WYRELOG_E_OK && g_str_equal (phase, "reserved"))
    rc = wyl_fact_graph_restore_post_publish_reserved_shape_open
          (effect->binding.resolver, &held->directory,
            effect->binding.lease, graph->old_provisioning_uuid,
            effect->journal->operation_uuid,
            graph->replacement_provisioning_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            out_layout, out_witness);
  else if (rc == WYRELOG_E_OK && g_str_equal (phase, "companion_synced")) {
    rc = wyl_fact_graph_restore_post_publish_shape_open
          (effect->binding.resolver, &held->directory,
            effect->binding.lease, graph->old_provisioning_uuid,
            effect->journal->operation_uuid,
            graph->replacement_provisioning_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION,
            out_witness);
    if (rc == WYRELOG_E_OK)
      *out_layout = WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION;
  } else if (rc == WYRELOG_E_OK)
    rc = WYRELOG_E_POLICY;
  return rc;
}
#endif

static wyrelog_error_t
tenant_companion_effect (GBytes *canonical_journal,
    const GPtrArray *rows, guint selected_index, gpointer user_data)
{
  TenantCompanionEffect *effect = user_data;
  if (!g_bytes_equal (canonical_journal, effect->encoded)
      || rows->len != effect->binding.graph_count
      || selected_index >= rows->len)
    return WYRELOG_E_POLICY;
#ifdef __APPLE__
  /* Inside the policy writer transaction: the selected row carries the
   * bytes compared before it.  Every row is its graph's, and evidence a
   * row carries decodes against that graph's own replacement, so bytes
   * copied from a sibling refuse; a synced row must carry some.  Then
   * every graph's published namespace is proved twice by its old ACTIVE
   * evidence and the journal pins, as the reservation proves it.  The held
   * operation is the journal's by construction, so there is no
   * stale-operation BUSY.  A sibling's bytes are not hashed again here:
   * its own step compared them, and the macOS selection step compares
   * every row on a fresh descriptor before the old ACTIVE records go.
   * Nothing on disk changes. */
  const WylPolicyTenantRestoreReplacementRow *selected_row =
      g_ptr_array_index ((GPtrArray *) rows, selected_index);
  if (selected_row->darwin_operation_evidence == NULL
      || effect->darwin_evidence == NULL
      || !g_bytes_equal (selected_row->darwin_operation_evidence,
      effect->darwin_evidence))
    return WYRELOG_E_POLICY;
  for (guint i = 0; i < rows->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (effect->journal->graphs, i);
    const WylPolicyTenantRestoreReplacementRow *row =
        g_ptr_array_index ((GPtrArray *) rows, i);
    if (!g_str_equal (row->graph_id, graph->graph_id)
        || g_strcmp0 (effect->binding.graphs[i].key.graph_id,
        graph->graph_id) != 0
        || (row->darwin_operation_evidence == NULL
        && !g_str_equal (row->phase, "reserved")))
      return WYRELOG_E_POLICY;
    gsize length = 0;
    gconstpointer bytes = row->darwin_operation_evidence == NULL ? NULL
        : g_bytes_get_data (row->darwin_operation_evidence, &length);
    WylFactGraphDarwinOperationEvidence decoded = { 0 };
    if (row->darwin_operation_evidence != NULL
        && wyl_fact_graph_darwin_evidence_decode (bytes, length,
        graph->replacement_provisioning_uuid, &decoded) != WYRELOG_E_OK)
      return WYRELOG_E_POLICY;
  }
  for (guint pass = 0; pass < 2; pass++) {
    for (guint i = 0; i < rows->len; i++) {
      const WylFactOfflineRestoreJournalGraph *graph =
          g_ptr_array_index (effect->journal->graphs, i);
      TenantBindGraph *held = &effect->binding.graphs[i];
      wyrelog_error_t rc = WYRELOG_E_OK;
#ifdef WYL_TEST_HANDLE_SEAMS
      if (pass == 0)
        rc = tenant_companion_darwin_checkpoint
              ("tenant-companion-darwin-effect");
#endif
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_root_writer_lease_verify (effect->binding.lease);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_graph_resolver_revalidate (effect->binding.resolver);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_root_writer_lease_authorizes_resolver
              (effect->binding.lease, effect->binding.resolver);
      if (rc == WYRELOG_E_OK)
        rc = check_runtime (effect->binding.runtime, &held->key);
      if (rc == WYRELOG_E_OK)
        rc = darwin_post_publish_refusal
              (wyl_fact_graph_restore_darwin_post_publish_shape_open
                  (effect->binding.resolver, &held->directory,
                effect->binding.lease, held->darwin_provisioning_uuid,
                &held->darwin_evidence, effect->journal->operation_uuid,
                graph->replacement_provisioning_uuid,
                &graph->expected_main_identity,
                &graph->staged_main_identity, graph->logical_bytes));
      if (rc != WYRELOG_E_OK)
        return rc;
    }
  }
  return WYRELOG_E_OK;
#else
  WylFactGraphRestorePostPublishLayout *layouts = g_try_new0
        (WylFactGraphRestorePostPublishLayout, rows->len);
  if (layouts == NULL)
    return WYRELOG_E_NOMEM;
  WylFactGraphProvisionedRestoreWitness *selected_witness = NULL;
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (guint i = 0; rc == WYRELOG_E_OK && i < rows->len; i++) {
    WylFactGraphProvisionedRestoreWitness *witness = NULL;
    const WylPolicyTenantRestoreReplacementRow *row =
        g_ptr_array_index ((GPtrArray *) rows, i);
    rc = tenant_companion_open_graph (effect, i, row->phase, &layouts[i],
            &witness);
    if (rc == WYRELOG_E_OK && i == selected_index)
      selected_witness = witness;
    else
      wyl_fact_graph_provisioned_restore_witness_free (witness);
  }
  const WylFactOfflineRestoreJournalGraph *selected =
      g_ptr_array_index (effect->journal->graphs, selected_index);
  TenantBindGraph *held = &effect->binding.graphs[selected_index];
  WylFactGraphProvisionedRestoreWitness *dual = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_companion_link_post_publish_for_layout
          (effect->binding.resolver, &held->directory,
            effect->binding.lease,
            layouts[selected_index] ==
            WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK ?
            selected_witness : NULL,
            selected->old_provisioning_uuid,
            effect->journal->operation_uuid,
            selected->replacement_provisioning_uuid,
            &selected->expected_main_identity,
            &selected->staged_main_identity, layouts[selected_index], &dual);
  wyl_fact_graph_provisioned_restore_witness_free (selected_witness);
  wyl_fact_graph_provisioned_restore_witness_free (dual);
  for (guint i = 0; rc == WYRELOG_E_OK && i < rows->len; i++) {
    WylFactGraphProvisionedRestoreWitness *witness = NULL;
    WylFactGraphRestorePostPublishLayout now =
        WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
    const WylPolicyTenantRestoreReplacementRow *row =
        g_ptr_array_index ((GPtrArray *) rows, i);
    const gchar *required = i == selected_index ? "companion_synced" :
        row->phase;
    rc = tenant_companion_open_graph (effect, i, required, &now, &witness);
    wyl_fact_graph_provisioned_restore_witness_free (witness);
    if (rc == WYRELOG_E_OK && i != selected_index && now != layouts[i])
      rc = WYRELOG_E_BUSY;
  }
  g_free (layouts);
  return rc;
#endif
}
#endif

wyrelog_error_t
wyl_fact_offline_restore_tenant_companion_sync_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || graph_id == NULL
      || expected_revision == 0 || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  WylPolicyOfflineRestoreRecord *expected = NULL;
  TenantBindGraph *held = NULL;
  guint graph_count = 0;
  g_autoptr (GBytes) canonical = NULL;
#ifdef __APPLE__
  g_autoptr (GBytes) darwin_evidence = NULL;
#endif
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
  if (rc == WYRELOG_E_OK
      && (journal.revision != expected_revision
      || !g_bytes_equal (canonical, expected->journal_blob)
      || journal.version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_REPLACEMENTS_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || journal.graphs == NULL || journal.graphs->len == 0))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  /* Every graph's ACTIVE record and evidence, read before any graph is
   * quiesced or opened and so before the companion transaction. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_provenance_load_all (policy, &journal, held,
            graph_count);
#endif
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  for (guint i = 0; i < graph_count; i++)
    held[i].directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *item = &held[i];
    rc = wyl_fact_graph_key_init (&item->key, journal.tenant_id,
            graph->graph_id);
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc == WYRELOG_E_OK)
      rc = tenant_commit_v6_quiesce (policy, lease, &resolver, runtime,
              expected, &item->key, remaining, &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
              journal.tenant_id, graph->graph_id, FALSE, &item->directory);
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK) {
      item->directory.checkpoint = tenant_companion_checkpoint;
      item->directory.checkpoint_data = tenant_companion_checkpoint_data;
    }
#endif
  }
#ifdef __APPLE__
  /* The selected graph's replacement evidence, bound and compared under
   * the lease and every graph's quiescence, before the transaction. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_companion_evidence (policy, expected, &journal, held,
            graph_count, &resolver, lease, runtime, graph_id,
            &darwin_evidence);
#endif
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  if (rc == WYRELOG_E_OK) {
    TenantCompanionEffect effect = {
      .binding = { .lease = lease, .resolver = &resolver,
                   .runtime = runtime, .graphs = held,
                   .graph_count = graph_count },
      .journal = &journal, .encoded = canonical,
#ifdef __APPLE__
      .darwin_evidence = darwin_evidence,
#endif
    };
    rc = wyl_policy_store_tenant_restore_companion_sync_with_effect
          (policy, expected, graph_id, tenant_companion_effect, &effect,
            &result);
  }
  if (rc == WYRELOG_E_OK
      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED
      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (canonical, out_committed);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_graph_directory_clear (&held[i].directory);
    g_clear_pointer (&held[i].quiescence,
        wyl_fact_graph_quiescence_token_release);
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  wyl_policy_offline_restore_record_free (expected);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  return rc;
#endif
}
"""


# Selection (#1303 U6-9): the Darwin checkpoint and proof helper, the
# effect inside the scope it is defined in, then the run, exactly as
# formatted in the source.
TENANT_SELECT_FIXTURE = """\
#ifdef __APPLE__
#ifdef WYL_TEST_HANDLE_SEAMS
static wyrelog_error_t
tenant_select_darwin_checkpoint (const gchar *point)
{
  return tenant_select_checkpoint == NULL ? WYRELOG_E_OK
         : tenant_select_checkpoint (point, tenant_select_checkpoint_data);
}
#endif

/* The macOS proof before tenant selection (ADR 0006, "Restore replacement
 * evidence"), for every graph, as the graph selection makes it in
 * darwin_select_replacement.  First, with no I/O, each row must be its
 * graph's, companion_synced and carry evidence of the envelope size, the
 * held ACTIVE operation must be the journal's old one, and the old ACTIVE
 * evidence rebuilt from the row's bytes, the old operation and the old
 * main must equal the held ACTIVE evidence: the transaction deletes that
 * record, and the v7 proof and FINALIZE rebuild it from the same bytes on
 * the restore_selected record, so a wedge on any row refuses before any
 * main is hashed.  Then, under the
 * root lease and every graph's quiescence, each graph's published
 * namespace by its old ACTIVE evidence and the journal pins, and each
 * row's bytes compared on a fresh descriptor.  *out_rows is the rows as
 * loaded and compared, for the transaction's effect to require, and stays
 * NULL on any refusal. */
static wyrelog_error_t
tenant_darwin_select_evidence (wyl_policy_store_t *policy,
    const WylPolicyOfflineRestoreRecord *expected,
    const WylFactOfflineRestoreJournal *journal, TenantBindGraph *held,
    guint graph_count, WylFactGraphResolver *resolver,
    WylFactRootWriterLease *lease, WylFactGraphRuntimeManager *runtime,
    GPtrArray **out_rows)
{
  *out_rows = NULL;
  g_autoptr (GPtrArray) rows = NULL;
  wyrelog_error_t rc = wyl_policy_store_tenant_restore_replacement_rows_load
        (policy, expected, &rows);
  if (rc == WYRELOG_E_OK && rows->len != graph_count)
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal->graphs, i);
    const WylPolicyTenantRestoreReplacementRow *row =
        g_ptr_array_index (rows, i);
    TenantBindGraph *item = &held[i];
    if (!g_str_equal (row->graph_id, graph->graph_id)
        || !g_str_equal (row->phase, "companion_synced")
        || row->darwin_operation_evidence == NULL
        || g_bytes_get_size (row->darwin_operation_evidence)
        != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK && (graph->old_provisioning_uuid == NULL
        || g_strcmp0 (item->darwin_provisioning_uuid,
        graph->old_provisioning_uuid) != 0))
      rc = WYRELOG_E_POLICY;
    WylFactGraphDarwinOperationEvidence compared = { 0 };
    WylFactGraphDarwinOperationEvidence rebuilt = { 0 };
    if (rc == WYRELOG_E_OK)
      memcpy (compared.bytes, g_bytes_get_data
            (row->darwin_operation_evidence, NULL), sizeof compared.bytes);
    if (rc == WYRELOG_E_OK
        && (wyl_fact_graph_darwin_evidence_rebind (&compared,
        graph->replacement_provisioning_uuid, graph->old_provisioning_uuid,
        graph->expected_main_identity.object, &rebuilt) != WYRELOG_E_OK
        || !wyl_fact_graph_darwin_evidence_equal (&rebuilt,
        &item->darwin_evidence)))
      rc = WYRELOG_E_POLICY;
  }
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal->graphs, i);
    const WylPolicyTenantRestoreReplacementRow *row =
        g_ptr_array_index (rows, i);
    TenantBindGraph *item = &held[i];
#ifdef WYL_TEST_HANDLE_SEAMS
    item->directory.checkpoint = tenant_select_checkpoint;
    item->directory.checkpoint_data = tenant_select_checkpoint_data;
#endif
    if (rc == WYRELOG_E_OK)
      rc = check_runtime (runtime, &item->key);
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal
            (wyl_fact_graph_restore_darwin_post_publish_shape_open (resolver,
              &item->directory, lease, item->darwin_provisioning_uuid,
              &item->darwin_evidence, journal->operation_uuid,
              graph->replacement_provisioning_uuid,
              &graph->expected_main_identity, &graph->staged_main_identity,
              graph->logical_bytes));
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK)
      rc = tenant_select_darwin_checkpoint
            ("tenant-select-darwin-before-compare");
#endif
    WylFactGraphDarwinOperationEvidence compared = { 0 };
    memcpy (compared.bytes, g_bytes_get_data (row->darwin_operation_evidence,
        NULL), sizeof compared.bytes);
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal
            (wyl_fact_graph_directory_compare_darwin_replacement_evidence
                (&item->directory, graph->replacement_provisioning_uuid,
              &graph->staged_main_identity, graph->logical_bytes,
              graph->checksum, &compared));
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = tenant_select_darwin_checkpoint ("tenant-select-darwin-compared");
#endif
  if (rc == WYRELOG_E_OK)
    *out_rows = g_steal_pointer (&rows);
  return rc;
}

#endif
#if defined(__linux__) || defined(__APPLE__)
static wyrelog_error_t
tenant_select_effect (GBytes *canonical_journal, const GPtrArray *rows,
    gpointer user_data)
{
  (void) rows;
  TenantCompanionEffect *effect = user_data;
  if (!g_bytes_equal (canonical_journal, effect->encoded)
      || effect->journal->graphs->len != effect->binding.graph_count)
    return WYRELOG_E_POLICY;
#ifdef __APPLE__
  /* Inside the policy writer transaction: every row is its graph's and
   * carries exactly the bytes compared on a fresh descriptor before it,
   * the bytes the store copies into the graph's RESTORE_SELECTED record.
   * Then every graph's published namespace is proved twice by its old
   * ACTIVE evidence and the journal pins, the last proof of each old main
   * before the store deletes that ACTIVE record.  The held operation is
   * the journal's by construction, so there is no stale-operation BUSY.
   * Nothing on disk changes. */
  if (rows->len != effect->binding.graph_count
      || effect->darwin_rows == NULL || effect->darwin_rows->len != rows->len)
    return WYRELOG_E_POLICY;
  for (guint i = 0; i < rows->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (effect->journal->graphs, i);
    const WylPolicyTenantRestoreReplacementRow *row =
        g_ptr_array_index ((GPtrArray *) rows, i);
    const WylPolicyTenantRestoreReplacementRow *compared =
        g_ptr_array_index ((GPtrArray *) effect->darwin_rows, i);
    if (!g_str_equal (row->graph_id, graph->graph_id)
        || g_strcmp0 (effect->binding.graphs[i].key.graph_id,
        graph->graph_id) != 0
        || row->darwin_operation_evidence == NULL
        || !g_bytes_equal (row->darwin_operation_evidence,
        compared->darwin_operation_evidence))
      return WYRELOG_E_POLICY;
  }
  for (guint pass = 0; pass < 2; pass++) {
    for (guint i = 0; i < rows->len; i++) {
      const WylFactOfflineRestoreJournalGraph *graph =
          g_ptr_array_index (effect->journal->graphs, i);
      TenantBindGraph *held = &effect->binding.graphs[i];
      wyrelog_error_t rc = WYRELOG_E_OK;
#ifdef WYL_TEST_HANDLE_SEAMS
      if (pass == 0)
        rc = tenant_select_darwin_checkpoint ("tenant-select-darwin-effect");
#endif
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_root_writer_lease_verify (effect->binding.lease);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_graph_resolver_revalidate (effect->binding.resolver);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_root_writer_lease_authorizes_resolver
              (effect->binding.lease, effect->binding.resolver);
      if (rc == WYRELOG_E_OK)
        rc = check_runtime (effect->binding.runtime, &held->key);
      if (rc == WYRELOG_E_OK)
        rc = darwin_post_publish_refusal
              (wyl_fact_graph_restore_darwin_post_publish_shape_open
                  (effect->binding.resolver, &held->directory,
                effect->binding.lease, held->darwin_provisioning_uuid,
                &held->darwin_evidence, effect->journal->operation_uuid,
                graph->replacement_provisioning_uuid,
                &graph->expected_main_identity,
                &graph->staged_main_identity, graph->logical_bytes));
      if (rc != WYRELOG_E_OK)
        return rc;
    }
  }
  return WYRELOG_E_OK;
#else
  for (guint pass = 0; pass < 2; pass++) {
    for (guint i = 0; i < effect->binding.graph_count; i++) {
      WylFactGraphRestorePostPublishLayout layout =
          WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
      WylFactGraphProvisionedRestoreWitness *witness = NULL;
      wyrelog_error_t rc = tenant_companion_open_graph (effect, i,
              "companion_synced", &layout, &witness);
      wyl_fact_graph_provisioned_restore_witness_free (witness);
      if (rc != WYRELOG_E_OK)
        return rc;
      if (layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION)
        return WYRELOG_E_POLICY;
    }
  }
  return WYRELOG_E_OK;
#endif
}
#endif

wyrelog_error_t
wyl_fact_offline_restore_tenant_select_replacements_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  WylPolicyOfflineRestoreRecord *expected = NULL;
  WylPolicyOfflineRestoreRecord *committed = NULL;
  TenantBindGraph *held = NULL;
  guint graph_count = 0;
  g_autoptr (GBytes) canonical = NULL;
#ifdef __APPLE__
  g_autoptr (GPtrArray) darwin_rows = NULL;
#endif
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
  if (rc == WYRELOG_E_OK
      && (journal.revision != expected_revision
      || !g_bytes_equal (canonical, expected->journal_blob)
      || journal.version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_REPLACEMENTS_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || journal.graphs == NULL || journal.graphs->len == 0))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  /* Every graph's ACTIVE record and evidence, read before any graph is
   * quiesced or opened and so before the selection transaction. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_provenance_load_all (policy, &journal, held,
            graph_count);
#endif
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  for (guint i = 0; i < graph_count; i++)
    held[i].directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *item = &held[i];
    rc = wyl_fact_graph_key_init (&item->key, journal.tenant_id,
            graph->graph_id);
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc == WYRELOG_E_OK)
      rc = tenant_commit_v6_quiesce (policy, lease, &resolver, runtime,
              expected, &item->key, remaining, &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
              journal.tenant_id, graph->graph_id, FALSE, &item->directory);
  }
#ifdef __APPLE__
  /* Every row checked and every row's replacement evidence compared under
   * the lease and every graph's quiescence, before the transaction. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_select_evidence (policy, expected, &journal, held,
            graph_count, &resolver, lease, runtime, &darwin_rows);
#endif
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  if (rc == WYRELOG_E_OK) {
    TenantCompanionEffect effect = {
      .binding = { .lease = lease, .resolver = &resolver,
                   .runtime = runtime, .graphs = held,
                   .graph_count = graph_count },
      .journal = &journal, .encoded = canonical,
#ifdef __APPLE__
      .darwin_rows = darwin_rows,
#endif
    };
    rc = wyl_policy_store_tenant_restore_select_with_effect (policy,
            expected, tenant_select_effect, &effect, &result, &committed);
  }
  if (rc == WYRELOG_E_OK
      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (committed->journal_blob,
            out_committed);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_graph_directory_clear (&held[i].directory);
    g_clear_pointer (&held[i].quiescence,
        wyl_fact_graph_quiescence_token_release);
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  wyl_policy_offline_restore_record_free (committed);
  wyl_policy_offline_restore_record_free (expected);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  return rc;
#endif
}
"""


# The v7 proof (#1303 U6-10), exactly as formatted in the source.
TENANT_V7_PROVE_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_v7_prove_selected
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\\0'
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  WylPolicyOfflineRestoreRecord *expected = NULL;
  g_autoptr (GBytes) canonical = NULL;
  TenantBindGraph *held = NULL;
  guint graph_count = 0;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
  if (rc == WYRELOG_E_OK && (journal.revision != expected_revision
      || expected->revision != expected_revision
      || !g_bytes_equal (canonical, expected->journal_blob)))
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK
      && (journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || !journal.replacement_selected_pending_cleanup
      || journal.policy_generation_published
      || journal.lifecycle_handoff_complete || journal.graphs == NULL
      || journal.graphs->len == 0))
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK && i < journal.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    if (graph->expected_main_absent || !graph->replay_preflighted
        || graph->transition_terminal
        || graph->old_provisioning_uuid == NULL
        || graph->replacement_provisioning_uuid == NULL
        || graph->transition_state !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
        || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
        || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
        || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED)
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove (policy,
            expected);
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  /* Every graph's restore_selected record and rebuilt old evidence, read
   * after the store proved the selected vector and before any graph is
   * quiesced or opened. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_selected_provenance_load_all (policy, &journal, held,
            graph_count);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = tenant_select_darwin_checkpoint ("tenant-select-darwin-v7-loaded");
#endif
#endif
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  for (guint i = 0; i < graph_count; i++)
    held[i].directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *item = &held[i];
    rc = wyl_fact_graph_key_init (&item->key, journal.tenant_id,
            graph->graph_id);
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc == WYRELOG_E_OK)
      rc = tenant_commit_v7_quiesce (policy, lease, &resolver, runtime,
              expected, &item->key, remaining, &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
              journal.tenant_id, graph->graph_id, FALSE, &item->directory);
  }
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
#ifdef __APPLE__
    /* DUAL by the rebuilt old evidence proves the new main by device,
     * inode and size only, so every graph's replacement evidence is
     * compared on a fresh descriptor (ADR 0006). */
#ifdef WYL_TEST_HANDLE_SEAMS
    held[i].directory.checkpoint = tenant_select_checkpoint;
    held[i].directory.checkpoint_data = tenant_select_checkpoint_data;
#endif
    WylFactGraphRestoreSelectedCleanupShape shape =
        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
    rc = check_runtime (runtime, &held[i].key);
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal
            (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
                (&resolver, &held[i].directory, lease,
              held[i].darwin_provisioning_uuid, &held[i].darwin_evidence,
              operation_uuid, graph->replacement_provisioning_uuid,
              &graph->expected_main_identity, &graph->staged_main_identity,
              graph->logical_bytes, &shape));
    if (rc == WYRELOG_E_OK
        && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)
      rc = WYRELOG_E_POLICY;
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK)
      rc = tenant_select_darwin_checkpoint
            ("tenant-select-darwin-v7-before-compare");
#endif
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal
            (wyl_fact_graph_directory_compare_darwin_replacement_evidence
                (&held[i].directory, graph->replacement_provisioning_uuid,
              &graph->staged_main_identity, graph->logical_bytes,
              graph->checksum, &held[i].darwin_replacement_evidence));
#else
    WylFactGraphRestoreSelectedCleanupShape shape =
        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
    rc = check_runtime (runtime, &held[i].key);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_restore_selected_cleanup_shape_open
            (&resolver, &held[i].directory, lease,
              graph->old_provisioning_uuid, operation_uuid,
              graph->replacement_provisioning_uuid,
              &graph->expected_main_identity, &graph->staged_main_identity,
              &shape);
    if (rc == WYRELOG_E_OK
        && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)
      rc = WYRELOG_E_POLICY;
#endif
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove (policy,
            expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (canonical, out_committed);
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_graph_directory_clear (&held[i].directory);
    g_clear_pointer (&held[i].quiescence,
        wyl_fact_graph_quiescence_token_release);
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  wyl_policy_offline_restore_record_free (expected);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  return rc;
#endif
}
"""

# The tenant FINALIZE block, exact source: the effect, the Apple seams
# helper, the shapes, the effect and the promotion effect, then the run.
TENANT_FINALIZE_FIXTURE = """\
#if defined(__linux__) || defined(__APPLE__)
typedef struct
{
  TenantBindEffect binding;
  const WylFactOfflineRestoreJournal *journal;
  GBytes *canonical;
  guint target;
} TenantFinalizeEffect;

#ifdef __APPLE__
#ifdef WYL_TEST_HANDLE_SEAMS
static wyrelog_error_t
tenant_finalize_darwin_checkpoint (const gchar *point)
{
  return finalize_checkpoint == NULL ? WYRELOG_E_OK
         : finalize_checkpoint (point, finalize_checkpoint_data);
}

#endif
#endif
static wyrelog_error_t
tenant_finalize_shapes (TenantFinalizeEffect *effect,
    gboolean target_completed)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (effect->binding.lease, effect->binding.resolver);
  for (guint i = 0; rc == WYRELOG_E_OK
      && i < effect->binding.graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (effect->journal->graphs, i);
    TenantBindGraph *held = &effect->binding.graphs[i];
    rc = check_runtime (effect->binding.runtime, &held->key);
    WylFactGraphRestoreSelectedCleanupShape shape =
        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
#ifdef __APPLE__
    /* By the old evidence rebuilt from the restore_selected record; the
     * Darwin shape is DUAL or TERMINAL, never PARTIAL. */
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal
            (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
                (effect->binding.resolver, &held->directory,
              effect->binding.lease, held->darwin_provisioning_uuid,
              &held->darwin_evidence, effect->journal->operation_uuid,
              graph->replacement_provisioning_uuid,
              &graph->expected_main_identity, &graph->staged_main_identity,
              graph->logical_bytes, &shape));
#else
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_restore_selected_cleanup_shape_open
            (effect->binding.resolver, &held->directory,
              effect->binding.lease, graph->old_provisioning_uuid,
              effect->journal->operation_uuid,
              graph->replacement_provisioning_uuid,
              &graph->expected_main_identity,
              &graph->staged_main_identity, &shape);
#endif
    if (rc != WYRELOG_E_OK)
      break;
    gboolean finalized = graph->transition_state ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED;
    gboolean pending = graph->attempt ==
        WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN;
    if (i == effect->target && target_completed)
      finalized = TRUE;
    if ((finalized && shape !=
        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
        || (!finalized && !pending && shape !=
        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)
        || (!finalized && pending && shape !=
        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL
        && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_PARTIAL
        && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL))
      rc = WYRELOG_E_POLICY;
  }
  return rc;
}

static wyrelog_error_t
tenant_finalize_effect (GBytes *canonical_journal, gpointer user_data)
{
  TenantFinalizeEffect *effect = user_data;
  if (!g_bytes_equal (canonical_journal, effect->canonical)
      || effect->journal->graphs->len != effect->binding.graph_count)
    return WYRELOG_E_POLICY;
  wyrelog_error_t rc = tenant_finalize_shapes (effect, FALSE);
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (effect->journal->graphs, effect->target);
#ifdef __APPLE__
  /* The Darwin cleanup proves the target's old main at the rollback name
   * by its rebuilt evidence before it unlinks that name, and ends in a
   * TERMINAL proof. */
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_restore_darwin_selected_cleanup_execute
              (effect->binding.resolver,
            &effect->binding.graphs[effect->target].directory,
            effect->binding.lease,
            effect->binding.graphs[effect->target].darwin_provisioning_uuid,
            &effect->binding.graphs[effect->target].darwin_evidence,
            effect->journal->operation_uuid,
            graph->replacement_provisioning_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            graph->logical_bytes));
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_execute
          (effect->binding.resolver,
            &effect->binding.graphs[effect->target].directory,
            effect->binding.lease, graph->old_provisioning_uuid,
            effect->journal->operation_uuid,
            graph->replacement_provisioning_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity);
#endif
  if (rc == WYRELOG_E_OK)
    rc = tenant_finalize_shapes (effect, TRUE);
  return rc;
}
#endif
#if defined(__linux__) || defined(__APPLE__)

static wyrelog_error_t
tenant_promotion_effect (GBytes *canonical_journal, gpointer user_data)
{
  TenantFinalizeEffect *effect = user_data;
  if (!g_bytes_equal (canonical_journal, effect->canonical)
      || effect->journal->graphs->len != effect->binding.graph_count)
    return WYRELOG_E_POLICY;
#ifdef __APPLE__
  /* Inside the promoting transaction: the shapes again, then every
   * graph's replacement evidence compared on a fresh descriptor, then the
   * lease and every runtime again.  Promotion makes each record's
   * evidence ACTIVE and cannot be undone, so no byte may change between
   * a compare and the commit; the compares hold the store's mutexes for a
   * full read of every main (ADR 0006). */
  wyrelog_error_t rc = tenant_finalize_shapes (effect, FALSE);
  for (guint i = 0; rc == WYRELOG_E_OK
      && i < effect->binding.graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (effect->journal->graphs, i);
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK)
      rc = tenant_finalize_darwin_checkpoint
            ("tenant-promote-darwin-before-compare");
#endif
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal
            (wyl_fact_graph_directory_compare_darwin_replacement_evidence
                (&effect->binding.graphs[i].directory,
              graph->replacement_provisioning_uuid,
              &graph->staged_main_identity, graph->logical_bytes,
              graph->checksum,
              &effect->binding.graphs[i].darwin_replacement_evidence));
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver
          (effect->binding.lease, effect->binding.resolver);
  for (guint i = 0; rc == WYRELOG_E_OK
      && i < effect->binding.graph_count; i++)
    rc = check_runtime (effect->binding.runtime,
            &effect->binding.graphs[i].key);
  return rc;
#else
  return tenant_finalize_shapes (effect, FALSE);
#endif
}
#endif

wyrelog_error_t
wyl_fact_offline_restore_tenant_finalize_graph_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || graph_id == NULL
      || expected_revision == 0 || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  WylPolicyOfflineRestoreRecord *expected = NULL;
  WylPolicyOfflineRestoreRecord *committed = NULL;
  TenantBindGraph *held = NULL;
  guint graph_count = 0;
  guint target = 0;
  gboolean found = FALSE;
  g_autoptr (GBytes) canonical = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
  if (rc == WYRELOG_E_OK
      && (journal.revision != expected_revision
      || !g_bytes_equal (canonical, expected->journal_blob)
      || journal.version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || !journal.replacement_selected_pending_cleanup
      || journal.policy_generation_published
      || journal.lifecycle_handoff_complete || journal.graphs == NULL
      || journal.graphs->len == 0))
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK
      && i < journal.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    if (g_strcmp0 (graph->graph_id, graph_id) == 0) {
      target = i;
      found = TRUE;
    }
  }
  if (rc == WYRELOG_E_OK && !found)
    rc = WYRELOG_E_POLICY;
  const WylFactOfflineRestoreJournalGraph *selected = rc == WYRELOG_E_OK ?
      g_ptr_array_index (journal.graphs, target) : NULL;
  gboolean fresh = selected != NULL && selected->attempt ==
      WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
  if (rc == WYRELOG_E_OK
      && (selected->transition_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
      || selected->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
      || selected->pending_op != (fresh ?
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE :
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE)
      || (!fresh && selected->attempt !=
      WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  /* Every graph's restore_selected record and rebuilt old evidence, read
   * before any graph is quiesced or opened. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_selected_provenance_load_all (policy, &journal, held,
            graph_count);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = tenant_finalize_darwin_checkpoint ("tenant-finalize-darwin-loaded");
#endif
#endif
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  for (guint i = 0; i < graph_count; i++)
    held[i].directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *item = &held[i];
    rc = wyl_fact_graph_key_init (&item->key, journal.tenant_id,
            graph->graph_id);
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc == WYRELOG_E_OK)
      rc = tenant_commit_v7_quiesce (policy, lease, &resolver, runtime,
              expected, &item->key, remaining, &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
              journal.tenant_id, graph->graph_id, FALSE, &item->directory);
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK) {
      item->directory.checkpoint = finalize_checkpoint;
      item->directory.checkpoint_data = finalize_checkpoint_data;
    }
#endif
  }
  TenantFinalizeEffect effect = {
    .binding = { .lease = lease, .resolver = &resolver,
                 .runtime = runtime, .graphs = held,
                 .graph_count = graph_count },
    .journal = &journal, .canonical = canonical, .target = target,
  };
  if (rc == WYRELOG_E_OK)
    rc = tenant_finalize_shapes (&effect, FALSE);
#ifdef __APPLE__
  /* The shapes prove the target's new main by device, inode and size
   * only, so its replacement evidence is compared on a fresh descriptor
   * before anything is journaled (ADR 0006). */
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = tenant_finalize_darwin_checkpoint
          ("tenant-finalize-darwin-before-compare");
#endif
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&held[target].directory, selected->replacement_provisioning_uuid,
            &selected->staged_main_identity, selected->logical_bytes,
            selected->checksum, &held[target].darwin_replacement_evidence));
#endif
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  if (rc == WYRELOG_E_OK && fresh) {
    rc = wyl_policy_store_tenant_restore_selected_finalize_step
          (policy, expected, graph_id,
            WYL_POLICY_TENANT_RESTORE_SELECTED_FINALIZE_BEGIN,
            NULL, NULL, &result, &committed);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK) {
      wyl_fact_offline_restore_journal_clear (&journal);
      rc = wyl_fact_offline_restore_journal_decode
            (committed->journal_blob, &journal);
      if (rc == WYRELOG_E_OK) {
        wyl_policy_offline_restore_record_free (expected);
        expected = committed;
        committed = NULL;
        g_clear_pointer (&canonical, g_bytes_unref);
        canonical = g_bytes_ref (expected->journal_blob);
        effect.canonical = canonical;
      }
    }
  }
#ifdef __APPLE__
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = tenant_finalize_darwin_checkpoint
          ("tenant-finalize-darwin-before-complete");
#endif
#endif
  if (rc == WYRELOG_E_OK) {
    result = WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_tenant_restore_selected_finalize_step
          (policy, expected, graph_id,
            WYL_POLICY_TENANT_RESTORE_SELECTED_FINALIZE_COMPLETE,
            tenant_finalize_effect, &effect, &result, &committed);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (committed->journal_blob,
            out_committed);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_graph_directory_clear (&held[i].directory);
    g_clear_pointer (&held[i].quiescence,
        wyl_fact_graph_quiescence_token_release);
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  wyl_policy_offline_restore_record_free (committed);
  wyl_policy_offline_restore_record_free (expected);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  return rc;
#endif
}
"""
# The tenant promotion run, exact source (#1303 U6-11).
TENANT_PROMOTE_FIXTURE = """\
wyrelog_error_t
wyl_fact_offline_restore_tenant_promote_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  WylPolicyOfflineRestoreRecord *expected = NULL;
  WylPolicyOfflineRestoreRecord *committed = NULL;
  TenantBindGraph *held = NULL;
  guint graph_count = 0;
  g_autoptr (GBytes) canonical = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &canonical);
  if (rc == WYRELOG_E_OK
      && (journal.revision != expected_revision
      || !g_bytes_equal (canonical, expected->journal_blob)
      || journal.version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || !journal.replacement_selected_pending_cleanup
      || journal.policy_generation_published
      || journal.lifecycle_handoff_complete || journal.graphs == NULL
      || journal.graphs->len == 0))
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK
      && i < journal.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    if (graph->transition_state !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED
        || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
        || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
        || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
        || !graph->transition_terminal)
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK) {
    held = g_try_new0 (TenantBindGraph, journal.graphs->len);
    if (held == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      graph_count = journal.graphs->len;
  }
#ifdef __APPLE__
  /* Every graph's restore_selected record and replacement evidence, read
   * before any graph is quiesced or opened. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_selected_provenance_load_all (policy, &journal, held,
            graph_count);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = tenant_finalize_darwin_checkpoint ("tenant-promote-darwin-loaded");
#endif
#endif
  gint64 deadline = 0;
  if (drain_timeout_us > 0) {
    gint64 now = g_get_monotonic_time ();
    deadline = drain_timeout_us > G_MAXINT64 - now ? G_MAXINT64 :
        now + drain_timeout_us;
  }
  for (guint i = 0; i < graph_count; i++)
    held[i].directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *item = &held[i];
    rc = wyl_fact_graph_key_init (&item->key, journal.tenant_id,
            graph->graph_id);
    gint64 remaining = drain_timeout_us;
    if (rc == WYRELOG_E_OK && deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        rc = WYRELOG_E_BUSY;
    }
    if (rc == WYRELOG_E_OK)
      rc = tenant_commit_v7_quiesce (policy, lease, &resolver, runtime,
              expected, &item->key, remaining, &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
              journal.tenant_id, graph->graph_id, FALSE, &item->directory);
#ifdef __APPLE__
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK) {
      item->directory.checkpoint = finalize_checkpoint;
      item->directory.checkpoint_data = finalize_checkpoint_data;
    }
#endif
#endif
  }
  TenantFinalizeEffect effect = {
    .binding = { .lease = lease, .resolver = &resolver,
                 .runtime = runtime, .graphs = held,
                 .graph_count = graph_count },
    .journal = &journal, .canonical = canonical,
  };
#ifdef __APPLE__
  /* Before the transaction the shapes only: every main is read once, by
   * the compare inside the effect. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_finalize_shapes (&effect, FALSE);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = tenant_finalize_darwin_checkpoint
          ("tenant-promote-darwin-before-transaction");
#endif
#else
  if (rc == WYRELOG_E_OK)
    rc = tenant_promotion_effect (canonical, &effect);
#endif
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_selected_promote_with_effect
          (policy, expected, tenant_promotion_effect, &effect, &result,
            &committed);
  if (rc == WYRELOG_E_OK
      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (committed->journal_blob,
            out_committed);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_graph_directory_clear (&held[i].directory);
    g_clear_pointer (&held[i].quiescence,
        wyl_fact_graph_quiescence_token_release);
    wyl_fact_graph_key_clear (&held[i].key);
#ifdef __APPLE__
    tenant_darwin_graph_clear (&held[i]);
#endif
  }
  g_free (held);
  wyl_policy_offline_restore_record_free (committed);
  wyl_policy_offline_restore_record_free (expected);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  return rc;
#endif
}
"""

# The selected load and its every-graph wrapper (#1303 U6-10), exactly as
# formatted in the source, inside the Apple block that encloses them.
TENANT_SELECTED_PROVENANCE_FIXTURE = """\
#ifdef __APPLE__
/* After selection a graph's old ACTIVE record is gone, and its one
 * provisioning record is RESTORE_SELECTED under the journal's replacement
 * operation, carrying the replacement evidence the selection copied from
 * the tenant replacement row.  That evidence, decoded against the
 * replacement, keeps its volume and graph directory file IDs; with the
 * journal's old operation and old main file ID it rebuilds the old main's
 * evidence (ADR 0006, "Restore replacement evidence"), which the selection
 * proved equal to the deleted ACTIVE record's.  Any other record, missing
 * or short evidence, or bytes that do not decode against the replacement,
 * are refused with no graph I/O.  The record's evidence is written once:
 * the provisioning immutable trigger refuses any change to it once set,
 * the selection inserts the only restore_selected record and no path
 * deletes one, and the tenant row's evidence admits only its first write
 * (store.c tenant_restore_replacement_update_guard_sql; the phase updates
 * that drop that guard write no evidence).  The store requires the two
 * equal in its v7 reacquire and inside each FINALIZE transaction, so the
 * bytes read here are the bytes those checks hold. */
static wyrelog_error_t
tenant_darwin_selected_provenance_load (wyl_policy_store_t *policy,
    const gchar *tenant_id, const WylFactOfflineRestoreJournalGraph *graph,
    TenantBindGraph *held)
{
  g_autoptr (GPtrArray) provisioning = NULL;
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list_for_graph
        (policy, tenant_id, graph->graph_id, &provisioning);
  if (rc == WYRELOG_E_OK && provisioning->len != 1)
    rc = WYRELOG_E_POLICY;
  if (rc != WYRELOG_E_OK)
    return rc;
  const WylPolicyGraphProvisioningRecord *row =
      g_ptr_array_index (provisioning, 0);
  if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED
      || g_strcmp0 (row->op_uuid, graph->replacement_provisioning_uuid) != 0
      || g_strcmp0 (row->store_uuid, graph->store_uuid) != 0
      || graph->old_provisioning_uuid == NULL
      || row->darwin_operation_evidence == NULL
      || g_bytes_get_size (row->darwin_operation_evidence)
      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
    return WYRELOG_E_POLICY;
  memcpy (held->darwin_replacement_evidence.bytes,
      g_bytes_get_data (row->darwin_operation_evidence, NULL),
      sizeof held->darwin_replacement_evidence.bytes);
  if (wyl_fact_graph_darwin_evidence_rebind
        (&held->darwin_replacement_evidence,
      graph->replacement_provisioning_uuid, graph->old_provisioning_uuid,
      graph->expected_main_identity.object, &held->darwin_evidence)
      != WYRELOG_E_OK) {
    tenant_darwin_graph_clear (held);
    return WYRELOG_E_POLICY;
  }
  held->darwin_provisioning_uuid = g_strdup (graph->old_provisioning_uuid);
  return WYRELOG_E_OK;
}

/* Every graph's restore_selected record and rebuilt evidence, into the
 * held graph of the same index, read before any graph is quiesced or
 * opened. */
static wyrelog_error_t
tenant_darwin_selected_provenance_load_all (wyl_policy_store_t *policy,
    const WylFactOfflineRestoreJournal *journal, TenantBindGraph *held,
    guint graph_count)
{
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++)
    rc = tenant_darwin_selected_provenance_load (policy, journal->tenant_id,
            g_ptr_array_index (journal->graphs, i), &held[i]);
  return rc;
}
#endif
"""

# The tenant ACTIVE load after promotion (#1303 U6-11), as it stands in
# the authority source, inside the #ifdef __APPLE__ that encloses it there.
TENANT_ACTIVE_PROVENANCE_FIXTURE = """\
#ifdef __APPLE__
/* After promotion a graph's one provisioning record is ACTIVE under the
 * journal's replacement operation and carries the evidence it was selected
 * with: promotion changes only its phase, and the immutable trigger keeps
 * the evidence it was written with.  That evidence, decoded against the
 * replacement, names the live main by its volume UUID and file ID, which a
 * remount or a reboot does not change.  Any other record, missing or short
 * evidence, or bytes that do not decode against the replacement, are
 * refused with no graph I/O. */
static wyrelog_error_t
tenant_darwin_active_provenance_load (wyl_policy_store_t *policy,
    const gchar *tenant_id, const WylFactOfflineRestoreJournalGraph *graph,
    TenantBindGraph *held)
{
  g_autoptr (GPtrArray) provisioning = NULL;
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list_for_graph
        (policy, tenant_id, graph->graph_id, &provisioning);
  if (rc == WYRELOG_E_OK && provisioning->len != 1)
    rc = WYRELOG_E_POLICY;
  if (rc != WYRELOG_E_OK)
    return rc;
  const WylPolicyGraphProvisioningRecord *row =
      g_ptr_array_index (provisioning, 0);
  gsize evidence_length = 0;
  gconstpointer evidence_bytes = row->darwin_operation_evidence == NULL
    ? NULL : g_bytes_get_data (row->darwin_operation_evidence,
          &evidence_length);
  if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE
      || g_strcmp0 (row->op_uuid, graph->replacement_provisioning_uuid) != 0
      || g_strcmp0 (row->store_uuid, graph->store_uuid) != 0
      || evidence_bytes == NULL
      || evidence_length != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
    return WYRELOG_E_POLICY;
  if (wyl_fact_graph_darwin_evidence_decode (evidence_bytes, evidence_length,
      graph->replacement_provisioning_uuid,
      &held->darwin_replacement_evidence) != WYRELOG_E_OK) {
    tenant_darwin_graph_clear (held);
    return WYRELOG_E_POLICY;
  }
  return WYRELOG_E_OK;
}

/* Every graph's ACTIVE record and replacement evidence after promotion,
 * into the held graph of the same index, read before any graph is
 * quiesced or opened. */
static wyrelog_error_t
tenant_darwin_active_provenance_load_all (wyl_policy_store_t *policy,
    const WylFactOfflineRestoreJournal *journal, TenantBindGraph *held,
    guint graph_count)
{
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++)
    rc = tenant_darwin_active_provenance_load (policy, journal->tenant_id,
            g_ptr_array_index (journal->graphs, i), &held[i]);
  return rc;
}
#endif
"""

POSITIVE = {
    GRAPH_BIND_RUN: GRAPH_BIND_RUN_FIXTURE,
    "graph_bind_prove_effect": BIND_FIXTURE,
    "graph_capture_provisioned": CAPTURE_FIXTURE,
    "graph_execute_provisioned": EXECUTE_FIXTURE,
    "graph_provenance_load": PROVENANCE_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_sync_staged_run":
        SYNC_STAGED_RUN_FIXTURE,
    "sync_staged_capture_ready": CAPTURE_READY_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_retain_run": RETAIN_RUN_FIXTURE,
    "retain_capture": RETAIN_CAPTURE_FIXTURE,
    "retain_effect": RETAIN_EFFECT_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_sync_retained_run":
        SYNC_RETAINED_RUN_FIXTURE,
    "sync_retained_effect": SYNC_RETAINED_EFFECT_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_publish_run": PUBLISH_RUN_FIXTURE,
    "publish_capture": PUBLISH_CAPTURE_FIXTURE,
    "publish_effect": PUBLISH_EFFECT_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_companion_recover":
        COMPANION_FIXTURE,
    "darwin_companion_recover": DARWIN_RECOVER_FIXTURE,
    "darwin_companion_effect": DARWIN_EFFECT_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_select_replacement_run":
        SELECT_RUN_FIXTURE,
    "darwin_select_replacement": DARWIN_SELECT_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_finalize_run":
        FINALIZE_RUN_FIXTURE,
    "darwin_finalize_selected": DARWIN_FINALIZE_FIXTURE,
    "darwin_finalize_effect": DARWIN_FINALIZE_EFFECT_FIXTURE,
    "graph_selected_provenance_load": SELECTED_PROVENANCE_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_finalized_prove_terminal":
        TERMINAL_RUN_FIXTURE,
    "darwin_finalized_prove_terminal": DARWIN_TERMINAL_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_promote_run": PROMOTE_RUN_FIXTURE,
    "darwin_promote_selected": DARWIN_PROMOTE_FIXTURE,
    "darwin_promote_effect": DARWIN_PROMOTE_EFFECT_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_published_prove_terminal":
        PUBLISHED_RUN_FIXTURE,
    "darwin_published_prove_terminal": DARWIN_PUBLISHED_FIXTURE,
    "wyl_fact_offline_restore_graph_commit_select_resume_run":
        SELECT_RESUME_RUN_FIXTURE,
    "darwin_selected_namespace_prove": DARWIN_SELECTED_PROVE_FIXTURE,
    "restore_unseal_graph": RESTORE_UNSEAL_FIXTURE,
    "restore_unseal_policy_active": RESTORE_UNSEAL_POLICY_FIXTURE,
    TENANT_V8_TAIL: TENANT_V8_TAIL_FIXTURE,
    TENANT_V8_OPERATOR: TENANT_V8_OPERATOR_FIXTURE,
    TENANT_V8_ABSORB: TENANT_V8_ABSORB_FIXTURE,
    TENANT_BIND_ALL_RUN: TENANT_BIND_ALL_FIXTURE,
    TENANT_BIND_RUN: TENANT_BIND_RUN_FIXTURE,
    TENANT_BIND_PROVE: TENANT_BIND_PROVE_FIXTURE,
    TENANT_PROVENANCE: TENANT_PROVENANCE_FIXTURE,
    TENANT_CAPTURE: TENANT_CAPTURE_FIXTURE,
    TENANT_SYNC_EFFECT: TENANT_SYNC_FIXTURE,
    TENANT_STEP_RUN: TENANT_STEP_FIXTURE,
    TENANT_V5_PROVE: TENANT_V5_PROVE_FIXTURE,
    TENANT_RESERVE_RUN: TENANT_RESERVE_FIXTURE,
    TENANT_COMPANION_RUN: TENANT_COMPANION_FIXTURE,
    TENANT_SELECT_RUN: TENANT_SELECT_FIXTURE,
    TENANT_V7_PROVE: TENANT_V7_PROVE_FIXTURE,
    TENANT_FINALIZE_RUN: TENANT_FINALIZE_FIXTURE,
    TENANT_PROMOTE_RUN: TENANT_PROMOTE_FIXTURE,
    TENANT_SELECTED_PROVENANCE: TENANT_SELECTED_PROVENANCE_FIXTURE,
    TENANT_ACTIVE_PROVENANCE: TENANT_ACTIVE_PROVENANCE_FIXTURE,
}


RESUME_POSITIVE = {
    FINALIZE_RESUME_RUN: FINALIZE_RESUME_RUN_FIXTURE,
    PROMOTE_RESUME_RUN: PROMOTE_RESUME_RUN_FIXTURE,
    TENANT_V5_RUN: TENANT_RESUME_FIXTURE,
}


def drop_apple_arm(text: str) -> str:
    text = re.sub(r"#ifdef __APPLE__.*?#else\n", "", text, count=1,
                  flags=re.DOTALL)
    head, sep, tail = text.rpartition("#endif\n")
    return head + tail


def replace(old: str, new: str, count: int = -1):
    return lambda text: text.replace(old, new, count)


B = "graph_bind_prove_effect"
C = "graph_capture_provisioned"
X = "graph_execute_provisioned"
P = "graph_provenance_load"
R = "wyl_fact_offline_restore_graph_commit_sync_staged_run"
Q = "sync_staged_capture_ready"
T = "wyl_fact_offline_restore_graph_commit_retain_run"
K = "retain_capture"
E = "retain_effect"
U = "wyl_fact_offline_restore_graph_commit_sync_retained_run"
F = "sync_retained_effect"
V = "wyl_fact_offline_restore_graph_commit_publish_run"
W = "publish_capture"
H = "publish_effect"
Y = "wyl_fact_offline_restore_graph_commit_companion_recover"
Z = "darwin_companion_recover"
G = "darwin_companion_effect"
S = "wyl_fact_offline_restore_graph_commit_select_replacement_run"
D = "darwin_select_replacement"
N = "wyl_fact_offline_restore_graph_commit_finalize_run"
J = "darwin_finalize_selected"
A = "darwin_finalize_effect"
L = "graph_selected_provenance_load"
TR = "wyl_fact_offline_restore_graph_commit_finalized_prove_terminal"
DT = "darwin_finalized_prove_terminal"
PR = "wyl_fact_offline_restore_graph_commit_promote_run"
DP = "darwin_promote_selected"
PE = "darwin_promote_effect"
PP = "wyl_fact_offline_restore_graph_commit_published_prove_terminal"
DB = "darwin_published_prove_terminal"
SR = "wyl_fact_offline_restore_graph_commit_select_resume_run"
SP = "darwin_selected_namespace_prove"
RU = "restore_unseal_graph"
RESTORE_UNSEAL_CLEAR_LINE = (
    "    wyl_fact_graph_unseal_outcome_clear (&outcome);\n"
)


def restore_unseal_added(call: str):
    return replace(RESTORE_UNSEAL_CLEAR_LINE,
                   "    if (rc == WYRELOG_E_OK)\n      rc = " + call + ";\n"
                   + RESTORE_UNSEAL_CLEAR_LINE)


FINALIZE_SHAPE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open\n"
    "            (&resolver, &directory, lease, provenance.uuid,\n"
    "            &provenance.evidence, operation_uuid, row->replacement_uuid,\n"
    "            &graph->expected_main_identity, &graph->staged_main_identity,"
    "\n"
    "            graph->logical_bytes, &shape));\n"
)
FINALIZE_COMPARE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_directory_compare_darwin_replacement_evidence\n"
    "              (&directory, row->replacement_uuid,"
    " &graph->staged_main_identity,\n"
    "            graph->logical_bytes, graph->checksum, &expected));\n"
)
FINALIZE_BEGIN_LINES = (
    "  if (rc == WYRELOG_E_OK && fresh)\n"
    "    rc = wyl_policy_store_graph_restore_selected_finalize_begin (policy,"
    "\n"
    "            row, &before, &after, &result);\n"
)
FINALIZE_COMPLETE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_graph_restore_selected_finalize_with_effect\n"
    "          (policy, row, &before, &after, darwin_finalize_effect, &effect,"
    "\n"
    "            &result);\n"
)
FINALIZE_EARLY_EVIDENCE_LINES = (
    "  if (rc == WYRELOG_E_OK && (row->darwin_operation_evidence == NULL\n"
    "      || g_bytes_get_size (row->darwin_operation_evidence)\n"
    "      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE))\n"
    "    rc = WYRELOG_E_POLICY;\n"
)
FINALIZE_RESOLVER_OPEN_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);\n"
)
FINALIZE_EXECUTE_CALL_LINE = (
    "          (wyl_fact_graph_restore_darwin_selected_cleanup_execute\n"
)
TERMINAL_SHAPE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open\n"
    "              (&resolver, &directory, lease, provenance.uuid,\n"
    "            &provenance.evidence, journal.operation_uuid,\n"
    "            row->replacement_uuid, &graph->expected_main_identity,\n"
    "            &graph->staged_main_identity, graph->logical_bytes,"
    " &shape));\n"
)
TERMINAL_COMPARE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_directory_compare_darwin_replacement_evidence\n"
    "              (&directory, row->replacement_uuid,"
    " &graph->staged_main_identity,\n"
    "            graph->logical_bytes, graph->checksum, &expected));\n"
)
TERMINAL_PROVENANCE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = graph_selected_provenance_load (policy, &journal, row,"
    " &provenance);\n"
)
TERMINAL_FINAL_PERSISTED_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = check_finalized_persisted (policy, journal.operation_uuid,"
    " encoded,\n"
    "            row, &journal);\n"
)
TERMINAL_EARLY_EVIDENCE_LINES = FINALIZE_EARLY_EVIDENCE_LINES
TERMINAL_RESOLVER_OPEN_LINES = FINALIZE_RESOLVER_OPEN_LINES
TERMINAL_SHAPE_TEST = (
    "shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL"
)
PROMOTE_PROVENANCE_LINES = TERMINAL_PROVENANCE_LINES
PROMOTE_SHAPE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open\n"
    "              (&resolver, &directory, lease, provenance.uuid,\n"
    "            &provenance.evidence, operation_uuid,"
    " row->replacement_uuid,\n"
    "            &graph->expected_main_identity,"
    " &graph->staged_main_identity,\n"
    "            graph->logical_bytes, &shape));\n"
)
PROMOTE_RECHECK_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = check_finalized_persisted (policy, operation_uuid, encoded,"
    " row,\n"
    "            &journal);\n"
)
PROMOTE_STORE_LINES = (
    "  if (rc == WYRELOG_E_OK) {\n"
    "    rc = wyl_policy_store_graph_restore_selected_promote_with_effect\n"
    "          (policy, row, &before, darwin_promote_effect, &effect,"
    " &result);\n"
)
PROMOTE_UNSEAL_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = restore_unseal_graph (policy, fact_root, runtime,\n"
    "            out_committed->tenant_id, out_committed->selected_graph_id,\n"
    "            drain_timeout_us);\n"
)
PROMOTE_EFFECT_SHAPE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open\n"
    "              (effect->resolver, effect->directory, effect->lease,\n"
    "            effect->provenance->uuid, &effect->provenance->evidence,\n"
    "            effect->journal->operation_uuid, current->replacement_uuid,\n"
    "            &graph->expected_main_identity,"
    " &graph->staged_main_identity,\n"
    "            graph->logical_bytes, &shape));\n"
)
PROMOTE_EFFECT_COMPARE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_directory_compare_darwin_replacement_evidence\n"
    "              (effect->directory, current->replacement_uuid,\n"
    "            &graph->staged_main_identity, graph->logical_bytes,\n"
    "            graph->checksum, effect->expected));\n"
)
PROMOTE_EFFECT_EVIDENCE_LINES = (
    "  if (rc == WYRELOG_E_OK && (current->darwin_operation_evidence == NULL\n"
    "      || !evidence_equal (current->darwin_operation_evidence,\n"
    "      effect->evidence)))\n"
    "    rc = WYRELOG_E_POLICY;\n"
)
SELECT_SHAPE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_shape (&resolver, &directory, lease,"
    " &journal,\n"
    "            row, &provenance);\n"
)
SELECT_COMPARE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_directory_compare_darwin_replacement_evidence\n"
    "              (&directory, row->replacement_uuid,"
    " &graph->staged_main_identity,\n"
    "            graph->logical_bytes, graph->checksum, &expected));\n"
)
SELECT_CALL_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_graph_restore_select_with_effect (policy, row,\n"
    "            &before, &after, darwin_companion_effect, &effect,"
    " &result);\n"
)
SELECT_REBIND_LINES = (
    "  if (rc == WYRELOG_E_OK\n"
    "      && (wyl_fact_graph_darwin_evidence_rebind (&expected,\n"
    "      row->replacement_uuid, graph->old_provisioning_uuid,\n"
    "      graph->expected_main_identity.object, &rebuilt) != WYRELOG_E_OK\n"
    "      || !wyl_fact_graph_darwin_evidence_equal (&rebuilt,\n"
    "      &provenance.evidence)))\n"
    "    rc = WYRELOG_E_POLICY;\n"
)
SETTER_LINES = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = wyl_policy_store_graph_restore_replacement_set_darwin"
    "_evidence\n"
    "            (policy, row, raw_journal, bytes, &stored_result, &stored);\n"
)
SYNC_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_graph_restore_replacement_sync_with_effect\n"
    "          (policy, row, raw_journal, darwin_companion_effect, &effect,\n"
    "            &result, out_committed);\n"
)
COMPARE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_directory_compare_darwin_replacement_evidence\n"
    "            (&directory, row->replacement_uuid,"
    " &graph->staged_main_identity,\n"
    "            graph->logical_bytes, graph->checksum, &expected));\n"
)
REREAD_LINES = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = check_persisted (policy, operation_uuid, encoded, row,"
    " &journal);\n"
)


PUBLISHED_PREDICATE_LINES = (
    "  if (finalized->version !="
    " WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION\n"
    "      || finalized->scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH\n"
    "      || finalized->decision !="
    " WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT\n"
    "      || !finalized->replacement_selected_pending_cleanup\n"
    "      || finalized->policy_generation_published\n"
    "      || finalized->lifecycle_handoff_complete || graph == NULL\n"
    "      || graph->transition_state !=\n"
    "      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED\n"
    "      || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE\n"
    "      || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE\n"
    "      || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED\n"
    "      || !graph->transition_terminal || !graph->replay_preflighted)\n"
    "    return WYRELOG_E_POLICY;\n"
)
PUBLISHED_NO_RECEIPT_LINES = (
    "  if (receipt == NULL)\n"
    "    return WYRELOG_E_POLICY;\n"
)
PUBLISHED_MARK_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_offline_restore_journal_mark_policy_published"
    " (&terminal);\n"
)
PUBLISHED_AUTHORITY_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_read_graph_authority (policy,"
    " finalized->tenant_id,\n"
    "            finalized->selected_graph_id, &authority);\n"
)
PUBLISHED_UNSEAL_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = restore_unseal_graph (policy, fact_root, runtime,\n"
    "            finalized->tenant_id, finalized->selected_graph_id,\n"
    "            drain_timeout_us);\n"
)
PUBLISHED_ARM_CALL = (
    "             finalized, drain_timeout_us, out_committed);\n#else"
)


SELECT_RESUME_GATE_LINE = "#if !defined(__linux__) && !defined(__APPLE__)\n"
SELECT_RESUME_REFUSAL_LINES = (
    "  (void) drain_timeout_us;\n"
    "  return WYRELOG_E_POLICY;\n"
    "#else\n"
)
SELECT_RESUME_DARWIN_LINES = (
    "      rc = darwin_selected_namespace_prove (policy, fact_root, runtime,\n"
    "              operation_uuid, revision, remaining, canonical, row);\n"
)
SELECT_RESUME_LINUX_LINES = (
    "      rc = selected_replacement_namespace_prove (policy, fact_root,"
    " runtime,\n"
    "              operation_uuid, revision, remaining, canonical, row);\n"
)
SELECT_RESUME_ARM_LINES = (
    "#ifdef __APPLE__\n" + SELECT_RESUME_DARWIN_LINES + "#else\n"
    + SELECT_RESUME_LINUX_LINES + "#endif\n"
)
SELECT_RESUME_STEP_LINES = (
    "    rc = wyl_fact_offline_restore_graph_commit_select_replacement_run\n"
)
SELECTED_PROVE_PROVENANCE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = graph_selected_provenance_load (policy, &journal, row,"
    " &provenance);\n"
)
SELECTED_PROVE_SHAPE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open\n"
    "              (&resolver, &directory, lease, provenance.uuid,\n"
    "            &provenance.evidence, operation_uuid,"
    " row->replacement_uuid,\n"
    "            &graph->expected_main_identity,"
    " &graph->staged_main_identity,\n"
    "            graph->logical_bytes, &shape));\n"
)
SELECTED_PROVE_DUAL_LINES = (
    "  if (rc == WYRELOG_E_OK\n"
    "      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)\n"
    "    rc = WYRELOG_E_POLICY;\n"
)
SELECTED_PROVE_COMPARE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_directory_compare_darwin_replacement_evidence\n"
    "              (&directory, row->replacement_uuid,"
    " &graph->staged_main_identity,\n"
    "            graph->logical_bytes, graph->checksum, &expected));\n"
)
SELECTED_PROVE_OPEN_LINES = (
    "    rc = darwin_post_publish_refusal"
    " (wyl_fact_graph_resolver_open_directory\n"
    "              (&resolver, &locator, FALSE, &directory));\n"
)
SELECTED_PROVE_EVIDENCE_LINES = (
    "  if (rc == WYRELOG_E_OK && (row->darwin_operation_evidence == NULL\n"
    "      || g_bytes_get_size (row->darwin_operation_evidence)\n"
    "      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE))\n"
    "    rc = WYRELOG_E_POLICY;\n"
)
SELECTED_PROVE_KEY_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,\n"
    "            journal.selected_graph_id);\n"
)
SELECTED_PROVE_PERSISTED_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = check_finalized_persisted (policy, operation_uuid,"
    " expected_journal,\n"
    "            expected_row, &journal);\n"
)


def selected_added(call: str):
    return replace(SELECTED_PROVE_COMPARE_LINES,
                   SELECTED_PROVE_COMPARE_LINES
                   + "  if (rc == WYRELOG_E_OK)\n    rc = " + call + ";\n")


def published_added(call: str):
    return replace(PUBLISHED_UNSEAL_LINES,
                   "  if (rc == WYRELOG_E_OK)\n    rc = " + call + ";\n"
                   + PUBLISHED_UNSEAL_LINES)


def effect_peek(helper_bodies: str):
    """The promote effect calling effect_peek, prepended with its body."""
    def transform(text: str) -> str:
        return helper_bodies + text.replace(
            PROMOTE_EFFECT_SHAPE_LINES,
            "  if (rc == WYRELOG_E_OK)\n    rc = effect_peek (effect);\n"
            + PROMOTE_EFFECT_SHAPE_LINES, 1)
    return transform


EFFECT_PEEK_STORE = (
    "static wyrelog_error_t\n"
    "effect_peek (DarwinPromoteEffect *effect)\n"
    "{\n"
    "  return wyl_policy_store_offline_restore_load (effect->policy,"
    " NULL, NULL);\n"
    "}\n"
)
EFFECT_PEEK_TRANSITIVE = (
    "static wyrelog_error_t\n"
    "effect_peek_inner (DarwinPromoteEffect *effect)\n"
    "{\n"
    "  return wyl_policy_store_offline_restore_load (effect->policy,"
    " NULL, NULL);\n"
    "}\n"
    "static wyrelog_error_t\n"
    "effect_peek (DarwinPromoteEffect *effect)\n"
    "{\n"
    "  return effect_peek_inner (effect);\n"
    "}\n"
)


def move_before(block: str, anchor: str):
    def transform(text: str) -> str:
        assert block in text and anchor in text
        text = text.replace(block, "", 1)
        return text.replace(anchor, block + anchor, 1)
    return transform


TENANT_BIND_GATE_LINE = "#if !defined(__linux__) && !defined(__APPLE__)\n"
TENANT_STALE_LINES = (
    "  if (rc == WYRELOG_E_OK\n"
    "      && g_strcmp0 (active_uuid, held->darwin_provisioning_uuid) != 0)\n"
    "    rc = WYRELOG_E_BUSY;\n"
)
TENANT_PROVENANCE_LOOP = TENANT_BIND_RUN_FIXTURE[
    TENANT_BIND_RUN_FIXTURE.index("#ifdef __APPLE__\n  if (rc"):
    TENANT_BIND_RUN_FIXTURE.index("#endif\n", TENANT_BIND_RUN_FIXTURE.index(
        "#ifdef __APPLE__\n  if (rc")) + len("#endif\n")]
TENANT_LOAD_ALL_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_provenance_load_all (policy, &journal, held,\n"
    "            graph_count);\n"
)
TENANT_STEP_LOAD = "#ifdef __APPLE__\n" + TENANT_LOAD_ALL_LINES + "#endif\n"
TENANT_STEP_GATE_LINE = "#if !defined(__linux__) && !defined(__APPLE__)\n"
TENANT_STEP_REFUSAL = (
    "  (void) drain_timeout_us;\n  return WYRELOG_E_POLICY;\n#else\n"
)
# The interim refusal U6-2 and U6-3 kept at the top of the gate's #else,
# admitting the four steps ported before #1303 U6-4b.  U6-4b removed it; it
# survives here only in TENANT_INTERIM_FIXTURE, the positive fixture with
# the block put back, on which the interim rules are self-tested so that a
# refusal cannot come back malformed or stale.
TENANT_INTERIM_BLOCK = (
    "#ifdef __APPLE__\n"
    "  /* #1303 U6-3 interim: PUBLISH and SYNC_PUBLISH_DIR are not yet"
    " ported. */\n"
    "  if (operation != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED\n"
    "      && operation != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN\n"
    "      && operation !="
    " WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE\n"
    "      && operation !="
    " WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR) {\n"
    "    (void) drain_timeout_us;\n"
    "    return WYRELOG_E_POLICY;\n"
    "  }\n"
    "#endif\n"
)
TENANT_INTERIM_ANCHOR = (
    TENANT_STEP_GATE_LINE + TENANT_STEP_REFUSAL
)
assert TENANT_INTERIM_BLOCK not in TENANT_STEP_FIXTURE
assert TENANT_STEP_FIXTURE.count(TENANT_INTERIM_ANCHOR) == 1
TENANT_INTERIM_FIXTURE = TENANT_STEP_FIXTURE.replace(
    TENANT_INTERIM_ANCHOR, TENANT_INTERIM_ANCHOR + TENANT_INTERIM_BLOCK, 1)


def tenant_interim_test(*ops: str) -> str:
    """The interim refusal's test, admitting exactly ``ops``."""
    return "  if (" + "\n      && ".join(
        f"operation != {TENANT_OP_PREFIX}{op}" for op in ops) + ") {\n"


TENANT_ADMITTED_OPS = ("SYNC_STAGED", "RETAIN", "SYNC_ROLLBACK_FILE",
                       "SYNC_RETAIN_DIR")
TENANT_INTERIM_TEST = tenant_interim_test(*TENANT_ADMITTED_OPS)
assert TENANT_INTERIM_TEST in TENANT_INTERIM_FIXTURE
TENANT_PROVE_STALE_LINES = TENANT_STALE_LINES
TENANT_PROVE_HELPER = (
    "    rc = tenant_darwin_capture_provisioned (held, &request, slot,\n"
    "            &lifecycle, &snapshot, &proof);\n"
)
TENANT_PROVE_ARM = (
    "#ifdef __APPLE__\n" + TENANT_PROVE_STALE_LINES + "  if (rc =="
    " WYRELOG_E_OK)\n" + TENANT_PROVE_HELPER + "#else\n"
)
TENANT_RETAIN_DIR_HELPER = (
    "  rc = tenant_darwin_execute_provisioned (held, &request, &retained,\n"
    "          WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,\n"
    "          &sync_effect, &durability);\n"
)
TENANT_RETAIN_RETAIN_HELPER = (
    "      rc = tenant_darwin_execute_provisioned (held, &request, &synced,\n"
    "              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN,"
    " &retain_effect,\n              &durability);\n"
)
TENANT_RETAIN_STAGED_HELPER = (
    "      rc = tenant_darwin_execute_provisioned (held, &request, &before,\n"
    "              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,\n"
    "              &sync_effect, &durability);\n"
)
TENANT_RETAIN_DIR_ARM = (
    "#ifdef __APPLE__\n" + TENANT_RETAIN_DIR_HELPER + "#else\n"
)
TENANT_RETAIN_REPROOF = (
    "  rc = tenant_retain_prove_graph (&context->binding, held, uuid,\n"
    "          WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK);\n"
    "  if (rc != WYRELOG_E_OK)\n    return rc;\n"
)
TENANT_ROLLBACK_HELPER = (
    "      rc = tenant_darwin_execute_provisioned (held, &request,"
    " &observed,\n"
    "              operations[j], &effect, &durability);\n"
)
TENANT_PUBLISH_STALE_LINES = TENANT_STALE_LINES
TENANT_PUBLISH_DARWIN_SHAPE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_restore_darwin_unreserved_post_publish"
    "_shape_open\n"
    "            (context->resolver, &held->directory, context->lease,\n"
    "              held->darwin_provisioning_uuid, &held->darwin_evidence,\n"
    "              journal->operation_uuid, &graph->expected_main_identity,\n"
    "              &graph->staged_main_identity, graph->logical_bytes));\n"
)
TENANT_PUBLISH_LINUX_SHAPE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_graph_restore_tenant_post_publish_shape_open\n"
    "          (context->resolver, &held->directory, context->lease,"
    " active_uuid,\n"
    "            journal->operation_uuid, &graph->expected_main_identity,\n"
    "            &graph->staged_main_identity);\n"
)
TENANT_PUBLISH_FIRST_ARM = (
    "#ifdef __APPLE__\n" + TENANT_PUBLISH_STALE_LINES
    + TENANT_PUBLISH_DARWIN_SHAPE + "#else\n"
)
TENANT_PUBLISH_LAST_ARM = (
    "#ifdef __APPLE__\n" + TENANT_PUBLISH_DARWIN_SHAPE + "#else\n"
    + TENANT_PUBLISH_LINUX_SHAPE + "#endif\n"
)
TENANT_PUBLISH_CAPTURE_HELPER = (
    "    rc = tenant_darwin_capture_provisioned (held, &request,\n"
    "            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,\n"
    "            &lifecycle, &snapshot, &proof);\n"
)
TENANT_PUBLISH_ADMIT = (
    "    rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,\n"
    "            &proof, &result, &transition);\n"
)
TENANT_PUBLISH_PREREQ_HELPER = (
    "        rc = tenant_darwin_execute_provisioned (held, &request,"
    " &observed,\n"
    "                prerequisites[j], &effect, &durability);\n"
)
TENANT_PUBLISH_RENAME_HELPER = (
    "      rc = tenant_darwin_execute_provisioned (held, &request,"
    " &observed,\n"
    "              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH, &effect,\n"
    "              &durability);\n"
)
TENANT_PUBLISH_DIR_HELPER = (
    "    rc = tenant_darwin_execute_provisioned (held, &request, &observed,\n"
    "            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,\n"
    "            &effect, &durability);\n"
)
TENANT_PUBLISH_DIR_PLAIN = (
    "    rc = wyl_fact_artifact_transition_posix_execute_provisioned\n"
    "          (held->provider, uuid, &request, &observed,\n"
    "            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,\n"
    "            &effect, &durability);\n"
)
TENANT_PUBLISH_REPROOF = (
    "    rc = tenant_publish_prove_published (&context->binding, &journal,\n"
    "            graph, held, uuid);\n"
    "    if (rc != WYRELOG_E_OK)\n      return rc;\n  }\n"
)


def in_function(name: str, transform):
    """``transform`` applied to the definition of ``name`` alone."""
    def apply(text: str) -> str:
        start, _ = function_definition(text, name)
        body = function_body(text, name)
        end = text.index(body, start) + len(body)
        return text[:start] + transform(text[start:end]) + text[end:]
    return apply


def tenant_on_interim(transform):
    """``transform`` applied to TENANT_INTERIM_FIXTURE instead of the
    positive fixture: the interim rules guard against the refusal's
    return."""
    return lambda text: transform(TENANT_INTERIM_FIXTURE)


def tenant_interim(*ops: str):
    """The interim refusal rewritten to admit exactly ``ops``."""
    return replace(TENANT_INTERIM_TEST, tenant_interim_test(*ops), 1)


def tenant_admitted(*ops: str):
    """The interim refusal admitting SYNC_STAGED and ``ops``."""
    return tenant_interim("SYNC_STAGED", *ops)


TENANT_SYNC_STALE_LINES = (
    "    if (rc == WYRELOG_E_OK\n"
    "        && g_strcmp0 (uuid, held->darwin_provisioning_uuid) != 0)\n"
    "      rc = WYRELOG_E_BUSY;\n"
)
TENANT_SYNC_AFTER_ARM = TENANT_SYNC_FIXTURE[
    TENANT_SYNC_FIXTURE.index(
        "#ifdef __APPLE__\n    if (rc == WYRELOG_E_OK)\n"
        "      rc = tenant_darwin_capture_provisioned (held, &request,\n"
        "              WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN,"
        " &lifecycle,\n              &snapshot, &after);"):
    TENANT_SYNC_FIXTURE.index(
        "    return rc;\n  }\n  return WYRELOG_E_POLICY;")]
TENANT_SYNC_AFTER_PLAIN = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = wyl_fact_artifact_transition_posix_capture_provisioned\n"
    "            (held->provider, uuid, &request,\n"
    "              WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN,"
    " &lifecycle,\n"
    "              &snapshot, &after);\n"
)
TENANT_SYNC_EXECUTE_HELPER = (
    "      rc = tenant_darwin_execute_provisioned (held, &request, &before,\n"
    "              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,\n"
    "              &context->observed_effect, &durability);\n"
)
TENANT_SYNC_BEFORE_HELPER = (
    "      rc = tenant_darwin_capture_provisioned (held, &request,\n"
    "              WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN,"
    " &lifecycle,\n"
    "              &snapshot, &before);\n"
)
# A helper outside the tenant_* family that still names the name-only
# execute, reached from an effect.
TENANT_SNEAKY_HELPER = (
    "static wyrelog_error_t\n"
    "darwin_sneaky (TenantBindGraph *held, const gchar *uuid)\n"
    "{\n"
    "  return wyl_fact_artifact_transition_posix_execute_provisioned\n"
    "           (held->provider, uuid, NULL, NULL,\n"
    "             WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN, NULL, NULL);\n"
    "}\n\n"
)
TENANT_SNEAKY_CALL = "    (void) darwin_sneaky (held, uuid);\n"


def tenant_sneaky(effect: str, anchor: str):
    """The helper defined ahead of ``effect`` and called at ``anchor``."""
    head = f"static wyrelog_error_t\n{effect} (GBytes *canonical_journal,"

    def transform(text: str) -> str:
        assert head in text and anchor in text
        text = text.replace(head, TENANT_SNEAKY_HELPER + head, 1)
        return text.replace(anchor, TENANT_SNEAKY_CALL + anchor, 1)
    return transform


TENANT_RETAIN_SNEAKY = tenant_sneaky(
    "tenant_retain_effect", "    if (rc == WYRELOG_E_OK && tenant_retain_"
    "checkpoint != NULL)\n")

TENANT_HELD_ALLOC_LINES = (
    "    held = g_try_new0 (TenantBindGraph, journal.graphs->len);\n"
    "    if (held == NULL)\n"
    "      rc = WYRELOG_E_NOMEM;\n"
    "    else\n"
    "      graph_count = journal.graphs->len;\n"
)
TENANT_HELD_ALLOC_HEAD = (
    "    graph_count = journal.graphs->len;\n"
    "    held = g_try_new0 (TenantBindGraph, graph_count);\n"
    "    if (held == NULL)\n"
    "      rc = WYRELOG_E_NOMEM;\n"
)
TENANT_STEP_CLEAR = (
    "#ifdef __APPLE__\n    tenant_darwin_graph_clear (&held[i]);\n#endif\n"
)


V5_GATE_LINE = "#if !defined(__linux__) && !defined(__APPLE__)\n"
V5_REFUSAL_LINES = (
    "  (void) drain_timeout_us;\n  return WYRELOG_E_POLICY;\n#else\n"
)
V5_LOAD_ARM = (
    "#ifdef __APPLE__\n"
    "  /* Every graph's ACTIVE record and evidence, read after the first\n"
    "   * reacquire has proved each record ACTIVE under the journal's old\n"
    "   * operation and before any graph is quiesced or opened.  The"
    " reacquires\n"
    "   * pin that operation before this read and after the shape, so the"
    " held\n"
    "   * operation is the journal's by construction, and with no"
    " transaction\n"
    "   * here no stale compare could differ from it. */\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_provenance_load_all (policy, &journal, held,\n"
    "            graph_count);\n"
    "#endif\n"
)
V5_DARWIN_SHAPE = (
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_restore_darwin_unreserved_post_publish"
    "_shape_open\n"
    "              (&resolver, &held[i].directory, lease,\n"
    "            held[i].darwin_provisioning_uuid, &held[i].darwin_evidence,\n"
    "            operation_uuid, &graph->expected_main_identity,\n"
    "            &graph->staged_main_identity, graph->logical_bytes));\n"
)
V5_LINUX_SHAPE = (
    "    rc = wyl_fact_graph_restore_tenant_post_publish_shape_open\n"
    "          (&resolver, &held[i].directory, lease,"
    " graph->old_provisioning_uuid,\n"
    "            operation_uuid, &graph->expected_main_identity,\n"
    "            &graph->staged_main_identity);\n"
)
V5_SHAPE_ARM = (
    "#ifdef __APPLE__\n"
    "    /* The published namespace by the held evidence, with no"
    " replacement\n"
    "     * reserved; a locator refusal here is an operator wedge"
    " (ADR 0006). */\n"
    + V5_DARWIN_SHAPE + "#else\n" + V5_LINUX_SHAPE + "#endif\n"
)
V5_SHAPE_LOOP = (
    "  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {\n"
    "    const WylFactOfflineRestoreJournalGraph *graph =\n"
    "        g_ptr_array_index (journal.graphs, i);\n"
    + V5_SHAPE_ARM + "  }\n"
)
V5_SECOND_REACQUIRE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_commit_v5_prove_reacquire (policy, lease, &resolver,\n"
    "            &journal, canonical);\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_offline_restore_journal_decode"
)
V5_DEADLINE_LINE = "  gint64 deadline = 0;\n"
V5_FIRST_REACQUIRE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_commit_v5_prove_reacquire (policy, lease, &resolver,\n"
    "            &journal, canonical);\n"
    "  if (rc == WYRELOG_E_OK) {\n"
    "    held = g_try_new0"
)
V5_FREE_LINE = "  g_free (held);\n"


def tenant_v5_sneaky(text: str) -> str:
    """TENANT_SNEAKY_HELPER defined ahead of the completion proof and
    called from its shared arm, outside every Apple arm."""
    head = "wyrelog_error_t\n" + TENANT_V5_PROVE + "\n"
    assert head in text and V5_FREE_LINE in text
    text = text.replace(head, TENANT_SNEAKY_HELPER + head, 1)
    return text.replace(V5_FREE_LINE, TENANT_SNEAKY_CALL + V5_FREE_LINE, 1)


RS = TENANT_RESERVE_RUN
RESERVE_EFFECT_HEAD = "static wyrelog_error_t tenant_reserve_effect(GBytes"
RESERVE_LINUX_SHAPE = (
    "      if (rc == WYRELOG_E_OK)\n"
    "        rc = wyl_fact_graph_restore_tenant_reserved_post_publish_shape_"
    "open(\n"
    "          context->resolver, &held->directory, context->lease,"
    " old_uuid,\n"
    "          journal.operation_uuid, new_uuid,"
    " &graph->expected_main_identity,\n"
    "          &graph->staged_main_identity);\n"
)
RESERVE_DARWIN_SHAPE = (
    "      if (rc == WYRELOG_E_OK)\n"
    "        rc = darwin_post_publish_refusal\n"
    "              (wyl_fact_graph_restore_darwin_post_publish_shape_open\n"
    "                  (context->resolver, &held->directory, context->lease,\n"
    "                held->darwin_provisioning_uuid, &held->darwin_evidence,\n"
    "                journal.operation_uuid, new_uuid,\n"
    "                &graph->expected_main_identity,\n"
    "                &graph->staged_main_identity, graph->logical_bytes));\n"
)
RESERVE_ARM_OPEN = "#ifdef __APPLE__\n      /* The published namespace"
RESERVE_STORE_LINES = (
    "    rc = wyl_policy_store_tenant_restore_reserve_replacements_with_"
    "effect\n"
    "          (policy, expected, tenant_reserve_effect, &effect,\n"
    "            &result, &committed);\n"
)
RESERVE_LOAD_ARM = (
    "#ifdef __APPLE__\n"
    "  /* Every graph's ACTIVE record and evidence, read before any graph is\n"
    "   * quiesced or opened and so before the reservation transaction: a\n"
    "   * missing, malformed or foreign record refuses with the journal\n"
    "   * untouched. */\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_provenance_load_all (policy, &journal, held,\n"
    "            graph_count);\n"
    "#endif\n"
)
RESERVE_CLEANUP_LOOP = (
    "  for (guint i = 0; i < graph_count; i++) {\n"
    "    wyl_fact_graph_directory_clear (&held[i].directory);\n"
)
RESERVE_RESULT_LINE = "  WylPolicyOfflineRestoreStoreResult result =\n"
RESERVE_VERIFY_LINE = (
    "      rc = wyl_fact_root_writer_lease_verify(context->lease);\n")


def reserve_arm_dropped(text: str) -> str:
    """The Darwin shape arm of the effect removed, its #else kept."""
    start = text.index(RESERVE_ARM_OPEN)
    end = text.index("#else\n", start) + len("#else\n")
    text = text[:start] + text[end:]
    return text.replace(RESERVE_LINUX_SHAPE + "#endif\n", RESERVE_LINUX_SHAPE,
                        1)


def reserve_sneaky(text: str) -> str:
    """TENANT_SNEAKY_HELPER defined ahead of the effect and called from its
    shared text, outside the Apple arm."""
    assert RESERVE_EFFECT_HEAD in text and RESERVE_VERIFY_LINE in text
    text = text.replace(RESERVE_EFFECT_HEAD,
                        TENANT_SNEAKY_HELPER + RESERVE_EFFECT_HEAD, 1)
    return text.replace(RESERVE_VERIFY_LINE,
                        TENANT_SNEAKY_CALL + RESERVE_VERIFY_LINE, 1)


CO = TENANT_COMPANION_RUN
COMPANION_ARM_OPEN = (
    "#ifdef __APPLE__\n  /* Inside the policy writer transaction: the selected"
)
COMPANION_EQUAL_LINES = (
    "      || !g_bytes_equal (selected_row->darwin_operation_evidence,\n"
    "      effect->darwin_evidence))\n"
)
COMPANION_SYNCED_LINES = (
    "        || (row->darwin_operation_evidence == NULL\n"
    "        && !g_str_equal (row->phase, \"reserved\")))\n"
)
COMPANION_ROW_DECODE = (
    "    if (row->darwin_operation_evidence != NULL\n"
    "        && wyl_fact_graph_darwin_evidence_decode (bytes, length,\n"
    "        graph->replacement_provisioning_uuid, &decoded)"
    " != WYRELOG_E_OK)\n"
    "      return WYRELOG_E_POLICY;\n"
)
COMPANION_EFFECT_SHAPE_HEAD = (
    "        rc = darwin_post_publish_refusal\n"
    "              (wyl_fact_graph_restore_darwin_post_publish_shape_open\n"
    "                  (effect->binding.resolver, &held->directory,\n"
)
COMPANION_EFFECT_SHAPE_UUIDS = (
    "                effect->binding.lease, held->darwin_provisioning_uuid,\n"
    "                &held->darwin_evidence,"
    " effect->journal->operation_uuid,\n"
    "                graph->replacement_provisioning_uuid,\n"
)
COMPANION_EFFECT_ELSE = (
    "  return WYRELOG_E_OK;\n#else\n"
    "  WylFactGraphRestorePostPublishLayout *layouts = g_try_new0\n"
)
COMPANION_EFFECT_TAIL = "  g_free (layouts);\n  return rc;\n#endif\n}\n"
COMPANION_HELPER_SYNCED = (
    "  if (rc == WYRELOG_E_OK && row->darwin_operation_evidence == NULL\n"
    "      && !g_str_equal (row->phase, \"reserved\"))\n"
    "    rc = WYRELOG_E_POLICY;\n"
)
COMPANION_HELPER_BRANCH = (
    "  if (rc == WYRELOG_E_OK && row->darwin_operation_evidence == NULL) {\n"
)
COMPANION_CAPTURE_LINES = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = darwin_post_publish_refusal\n"
    "            (wyl_fact_graph_directory_capture_darwin_replacement_"
    "evidence\n"
    "                (&item->directory,"
    " graph->replacement_provisioning_uuid,\n"
    "              &graph->staged_main_identity, graph->logical_bytes,\n"
    "              graph->checksum, &captured));\n"
)
COMPANION_DECODE_LINES = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = darwin_post_publish_refusal"
    " (wyl_fact_graph_darwin_evidence_decode\n"
    "                (captured.bytes, sizeof captured.bytes,\n"
    "              graph->replacement_provisioning_uuid, &decoded));\n"
)
COMPANION_SETTER_LINES = (
    "      rc = wyl_policy_store_tenant_restore_replacement_"
    "set_darwin_evidence\n"
    "            (policy, expected, graph_id, bytes, &result);\n"
)
COMPANION_REREAD_LINES = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = wyl_policy_store_tenant_restore_replacement_rows_load"
    " (policy,\n"
    "              expected, &stored);\n"
)
COMPANION_COMPARE_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_directory_compare_darwin_replacement_evidence\n"
    "              (&item->directory, graph->replacement_provisioning_uuid,\n"
    "            &graph->staged_main_identity, graph->logical_bytes,\n"
    "            graph->checksum, &compared));\n"
)
COMPANION_HELPER_CALL = (
    "#ifdef __APPLE__\n"
    "  /* The selected graph's replacement evidence, bound and compared"
    " under\n"
    "   * the lease and every graph's quiescence, before the transaction. */\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_companion_evidence (policy, expected, &journal,"
    " held,\n"
    "            graph_count, &resolver, lease, runtime, graph_id,\n"
    "            &darwin_evidence);\n"
    "#endif\n"
)
COMPANION_STORE_LINES = (
    "    rc = wyl_policy_store_tenant_restore_companion_sync_with_effect\n"
    "          (policy, expected, graph_id, tenant_companion_effect,"
    " &effect,\n"
    "            &result);\n"
)
COMPANION_LOAD_ARM = (
    "#ifdef __APPLE__\n"
    "  /* Every graph's ACTIVE record and evidence, read before any graph is\n"
    "   * quiesced or opened and so before the companion transaction. */\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_provenance_load_all (policy, &journal, held,\n"
    "            graph_count);\n"
    "#endif\n"
)
COMPANION_CLEANUP_LOOP = (
    "  for (guint i = 0; i < graph_count; i++) {\n"
    "    wyl_fact_graph_directory_clear (&held[i].directory);\n"
)
COMPANION_DECODE_SELECTED = (
    "((const WylFactOfflineRestoreJournalGraph *) g_ptr_array_index\n"
    "        (effect->journal->graphs, selected_index))"
    "->replacement_provisioning_uuid"
)


def companion_arm_dropped(text: str) -> str:
    """The Darwin arm of the effect removed, its Linux #else kept."""
    start = text.index(COMPANION_ARM_OPEN)
    end = text.index(COMPANION_EFFECT_ELSE, start) + len(
        "  return WYRELOG_E_OK;\n#else\n")
    text = text[:start] + text[end:]
    return text.replace(COMPANION_EFFECT_TAIL,
                        "  g_free (layouts);\n  return rc;\n}\n", 1)


def companion_moved(lines: str, anchor: str, after: bool = False):
    """``lines`` removed, then put back before (or after) ``anchor``."""
    def transform(text: str) -> str:
        assert text.count(lines) == 1 and anchor in text
        text = text.replace(lines, "", 1)
        return text.replace(anchor, anchor + lines if after
                            else lines + anchor, 1)
    return transform


def companion_setter_first(text: str) -> str:
    """The setter block moved ahead of the decode in the branch."""
    setter = (
        "    if (rc == WYRELOG_E_OK) {\n" + COMPANION_SETTER_LINES)
    assert text.count(setter) == 1
    text = text.replace(setter, "    if (rc == WYRELOG_E_OK) {\n"
                        "      rc = WYRELOG_E_OK;\n", 1)
    return text.replace(COMPANION_DECODE_LINES, "    if (rc == WYRELOG_E_OK)\n"
                        + COMPANION_SETTER_LINES + COMPANION_DECODE_LINES, 1)


SE = TENANT_SELECT_RUN
TSEL_ARM_OPEN = (
    "#ifdef __APPLE__\n  /* Inside the policy writer transaction: every row is"
)
TSEL_EFFECT_ELSE = "  return WYRELOG_E_OK;\n#else\n  for (guint pass = 0;"
TSEL_EFFECT_TAIL = "  return WYRELOG_E_OK;\n#endif\n}\n#endif\n"
TSEL_EQUAL_LINES = (
    "        || row->darwin_operation_evidence == NULL\n"
    "        || !g_bytes_equal (row->darwin_operation_evidence,\n"
    "        compared->darwin_operation_evidence))\n"
)
TSEL_PASSES = (
    "  for (guint pass = 0; pass < 2; pass++) {\n    for (guint i = 0;"
    " i < rows->len; i++) {\n"
)
TSEL_EFFECT_RETURN = (
    "      if (rc != WYRELOG_E_OK)\n        return rc;\n    }\n  }\n"
    "  return WYRELOG_E_OK;\n#else\n"
)
TSEL_EFFECT_SHAPE_UUIDS = (
    "                effect->binding.lease, held->darwin_provisioning_uuid,\n"
    "                &held->darwin_evidence,"
    " effect->journal->operation_uuid,\n"
    "                graph->replacement_provisioning_uuid,\n"
)
TSEL_EFFECT_VERIFY = (
    "      if (rc == WYRELOG_E_OK)\n"
    "        rc = wyl_fact_root_writer_lease_verify (effect->binding.lease);\n"
)
TSEL_LINUX_BODY = (
    "      wyrelog_error_t rc = tenant_companion_open_graph (effect, i,\n"
    "              \"companion_synced\", &layout, &witness);\n"
)
TSEL_LENGTH_LINES = (
    "  if (rows->len != effect->binding.graph_count\n"
    "      || effect->darwin_rows == NULL || effect->darwin_rows->len !="
    " rows->len)\n"
    "    return WYRELOG_E_POLICY;\n"
)
TSEL_HELPER_HEAD = (
    "#ifdef __APPLE__\n#ifdef WYL_TEST_HANDLE_SEAMS\nstatic wyrelog_error_t\n"
    "tenant_select_darwin_checkpoint"
)
TSEL_ROW_CHECK_LINES = (
    "    if (!g_str_equal (row->graph_id, graph->graph_id)\n"
    "        || !g_str_equal (row->phase, \"companion_synced\")\n"
    "        || row->darwin_operation_evidence == NULL\n"
    "        || g_bytes_get_size (row->darwin_operation_evidence)\n"
    "        != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)\n"
    "      rc = WYRELOG_E_POLICY;\n"
)
TSEL_PIN_LINES = (
    "    if (rc == WYRELOG_E_OK && (graph->old_provisioning_uuid == NULL\n"
    "        || g_strcmp0 (item->darwin_provisioning_uuid,\n"
    "        graph->old_provisioning_uuid) != 0))\n"
    "      rc = WYRELOG_E_POLICY;\n"
)
TSEL_REBIND_LINES = (
    "    if (rc == WYRELOG_E_OK\n"
    "        && (wyl_fact_graph_darwin_evidence_rebind (&compared,\n"
    "        graph->replacement_provisioning_uuid,"
    " graph->old_provisioning_uuid,\n"
    "        graph->expected_main_identity.object, &rebuilt) !="
    " WYRELOG_E_OK\n"
    "        || !wyl_fact_graph_darwin_evidence_equal (&rebuilt,\n"
    "        &item->darwin_evidence)))\n"
    "      rc = WYRELOG_E_POLICY;\n"
)
TSEL_HELPER_SHAPE = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = darwin_post_publish_refusal\n"
    "            (wyl_fact_graph_restore_darwin_post_publish_shape_open"
    " (resolver,\n"
    "              &item->directory, lease, item->darwin_provisioning_uuid,\n"
    "              &item->darwin_evidence, journal->operation_uuid,\n"
    "              graph->replacement_provisioning_uuid,\n"
    "              &graph->expected_main_identity,"
    " &graph->staged_main_identity,\n"
    "              graph->logical_bytes));\n"
)
TSEL_HELPER_RUNTIME = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = check_runtime (runtime, &item->key);\n"
)
TSEL_COMPARE_LINES = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = darwin_post_publish_refusal\n"
    "            (wyl_fact_graph_directory_compare_darwin_replacement_"
    "evidence\n"
    "                (&item->directory,"
    " graph->replacement_provisioning_uuid,\n"
    "              &graph->staged_main_identity, graph->logical_bytes,\n"
    "              graph->checksum, &compared));\n"
)
TSEL_SECOND_LOOP = (
    "  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {\n"
    "    const WylFactOfflineRestoreJournalGraph *graph =\n"
    "        g_ptr_array_index (journal->graphs, i);\n"
    "    const WylPolicyTenantRestoreReplacementRow *row =\n"
    "        g_ptr_array_index (rows, i);\n"
    "    TenantBindGraph *item = &held[i];\n"
    "#ifdef WYL_TEST_HANDLE_SEAMS\n"
)
TSEL_OUT_LINES = (
    "  if (rc == WYRELOG_E_OK)\n    *out_rows = g_steal_pointer (&rows);\n"
)
TSEL_HELPER_LENGTH_LINES = (
    "  if (rc == WYRELOG_E_OK && rows->len != graph_count)\n"
    "    rc = WYRELOG_E_POLICY;\n"
)
TSEL_HELPER_RETURN = "  return rc;\n}\n\n#endif\n#if defined(__linux__)"
TSEL_HELPER_CALL = (
    "#ifdef __APPLE__\n"
    "  /* Every row checked and every row's replacement evidence compared"
    " under\n"
    "   * the lease and every graph's quiescence, before the transaction. */\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_select_evidence (policy, expected, &journal,"
    " held,\n"
    "            graph_count, &resolver, lease, runtime, &darwin_rows);\n"
    "#endif\n"
)
TSEL_STORE_LINES = (
    "    rc = wyl_policy_store_tenant_restore_select_with_effect (policy,\n"
    "            expected, tenant_select_effect, &effect, &result,"
    " &committed);\n"
)
TSEL_INIT_LINES = (
    "#ifdef __APPLE__\n      .darwin_rows = darwin_rows,\n#endif\n"
)
TSEL_LOAD_ARM = (
    "#ifdef __APPLE__\n"
    "  /* Every graph's ACTIVE record and evidence, read before any graph is\n"
    "   * quiesced or opened and so before the selection transaction. */\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_provenance_load_all (policy, &journal, held,\n"
    "            graph_count);\n"
    "#endif\n"
)
TSEL_QUIESCE_END = (
    "              journal.tenant_id, graph->graph_id, FALSE,"
    " &item->directory);\n  }\n"
)


def select_arm_dropped(text: str) -> str:
    """The Darwin arm of the selection effect removed, its Linux #else
    kept."""
    start = text.index(TSEL_ARM_OPEN)
    end = text.index(TSEL_EFFECT_ELSE, start) + len(
        "  return WYRELOG_E_OK;\n#else\n")
    text = text[:start] + text[end:]
    return text.replace(TSEL_EFFECT_TAIL,
                        "  return WYRELOG_E_OK;\n}\n#endif\n", 1)


def select_linux_emptied(text: str) -> str:
    """The selection effect's #else holding no Linux body."""
    start = text.index(TSEL_EFFECT_ELSE) + len(
        "  return WYRELOG_E_OK;\n#else\n")
    end = text.index(TSEL_EFFECT_TAIL, start)
    return text[:start] + text[end:]


V7 = TENANT_V7_PROVE
TSP = TENANT_SELECTED_PROVENANCE
TV7_LOAD = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_selected_provenance_load_all (policy, &journal,"
    " held,\n"
    "            graph_count);\n"
)
TV7_LOADED = (
    "#ifdef WYL_TEST_HANDLE_SEAMS\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_select_darwin_checkpoint"
    " (\"tenant-select-darwin-v7-loaded\");\n"
    "#endif\n"
)
TV7_FIRST_REACQUIRE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove (policy,\n"
    "            expected);\n"
    "  if (rc == WYRELOG_E_OK) {\n"
)
TV7_SECOND_REACQUIRE = (
    "    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease,"
    " &resolver);\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove (policy,\n"
    "            expected);\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_offline_restore_journal_decode"
)
TV7_QUIESCE_END = (
    "              journal.tenant_id, graph->graph_id, FALSE,"
    " &item->directory);\n  }\n"
)
TV7_RUNTIME = "    rc = check_runtime (runtime, &held[i].key);\n"
TV7_SHAPE = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = darwin_post_publish_refusal\n"
    "            (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open\n"
    "                (&resolver, &held[i].directory, lease,\n"
    "              held[i].darwin_provisioning_uuid,"
    " &held[i].darwin_evidence,\n"
    "              operation_uuid, graph->replacement_provisioning_uuid,\n"
    "              &graph->expected_main_identity,"
    " &graph->staged_main_identity,\n"
    "              graph->logical_bytes, &shape));\n"
)
TV7_DUAL = (
    "              graph->logical_bytes, &shape));\n"
    "    if (rc == WYRELOG_E_OK\n"
    "        && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)\n"
    "      rc = WYRELOG_E_POLICY;\n"
)
TV7_BEFORE_COMPARE = (
    "#ifdef WYL_TEST_HANDLE_SEAMS\n"
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = tenant_select_darwin_checkpoint\n"
    "            (\"tenant-select-darwin-v7-before-compare\");\n"
    "#endif\n"
)
TV7_COMPARE = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = darwin_post_publish_refusal\n"
    "            (wyl_fact_graph_directory_compare_darwin_replacement_"
    "evidence\n"
    "                (&held[i].directory,"
    " graph->replacement_provisioning_uuid,\n"
    "              &graph->staged_main_identity, graph->logical_bytes,\n"
    "              graph->checksum, &held[i].darwin_replacement_evidence));\n"
)
TV7_ARM_ELSE = "#else\n    WylFactGraphRestoreSelectedCleanupShape shape ="
TV7_ARM_END = (
    "        && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)\n"
    "      rc = WYRELOG_E_POLICY;\n#endif\n  }\n"
)
TSP_PINS = (
    "  if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED\n"
    "      || g_strcmp0 (row->op_uuid, graph->replacement_provisioning_uuid)"
    " != 0\n"
    "      || g_strcmp0 (row->store_uuid, graph->store_uuid) != 0\n"
    "      || graph->old_provisioning_uuid == NULL\n"
    "      || row->darwin_operation_evidence == NULL\n"
    "      || g_bytes_get_size (row->darwin_operation_evidence)\n"
    "      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)\n"
    "    return WYRELOG_E_POLICY;\n"
)
TSP_REBIND = (
    "  if (wyl_fact_graph_darwin_evidence_rebind\n"
    "        (&held->darwin_replacement_evidence,\n"
    "      graph->replacement_provisioning_uuid,"
    " graph->old_provisioning_uuid,\n"
    "      graph->expected_main_identity.object, &held->darwin_evidence)\n"
    "      != WYRELOG_E_OK) {\n"
    "    tenant_darwin_graph_clear (held);\n"
    "    return WYRELOG_E_POLICY;\n"
    "  }\n"
)
TSP_KEEP = (
    "  held->darwin_provisioning_uuid = g_strdup"
    " (graph->old_provisioning_uuid);\n"
)


def v7_arm_dropped(text: str) -> str:
    """The Darwin arm of the v7 proof loop removed, its Linux #else kept
    unconditionally."""
    start = text.index("#ifdef __APPLE__\n    /* DUAL by the rebuilt")
    middle = text.index(TV7_ARM_ELSE, start)
    text = text[:start] + text[middle + len("#else\n"):]
    return text.replace(TV7_ARM_END, TV7_ARM_END.replace("#endif\n", "", 1),
                        1)


def v7_linux_emptied(text: str) -> str:
    """The v7 proof loop's #else holding no Linux body."""
    start = text.index(TV7_ARM_ELSE) + len("#else\n")
    end = text.index(TV7_ARM_END, start) + len(TV7_ARM_END) - len(
        "#endif\n  }\n")
    return text[:start] + text[end:]


def v7_moved(old: str, anchor: str, after: bool = False):
    """``old`` taken out and put back before, or after, ``anchor``."""
    def transform(text: str) -> str:
        assert text.count(old) == 1 and text.count(anchor) == 1
        text = text.replace(old, "", 1)
        return text.replace(anchor, anchor + old if after else old + anchor,
                            1)
    return transform


V7_MUTANTS = (
    ("tenant v7: gate back to #ifndef __linux__", V7,
     replace(V5_GATE_LINE, "#ifndef __linux__\n", 1),
     "E_TENANT_V7_PROVE_GATE"),
    ("tenant v7: journal record load before the gate", V7,
     replace(V5_GATE_LINE,
             "  (void) wyl_policy_store_offline_restore_load (policy,\n"
             "      operation_uuid, NULL);\n" + V5_GATE_LINE, 1),
     "E_TENANT_V7_PROVE_GATE"),
    ("tenant v7: Apple arm dropped", V7, v7_arm_dropped,
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: compare removed", V7, replace(TV7_COMPARE, "", 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: compare for the first graph only", V7,
     replace(TV7_COMPARE, "    if (i == 0)\n" + TV7_COMPARE, 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: compare for one graph by its name", V7, replace(
        TV7_COMPARE, "    if (g_str_equal (graph->graph_id, \"alpha\")) {\n"
        + TV7_COMPARE + "    }\n", 1), "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: loop left after one compare", V7,
     replace(TV7_COMPARE, TV7_COMPARE + "    break;\n", 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: loop accepts early", V7, replace(
        TV7_COMPARE, TV7_COMPARE + "    if (rc == WYRELOG_E_OK)\n"
        "      goto done;\n", 1), "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: DUAL test removed", V7, replace(
        TV7_DUAL, "              graph->logical_bytes, &shape));\n", 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: TERMINAL accepted in place of DUAL", V7, replace(
        TV7_DUAL, TV7_DUAL.replace("_DUAL)", "_TERMINAL)"), 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: shape with the replacement evidence as the old one", V7,
     replace("              held[i].darwin_provisioning_uuid,"
             " &held[i].darwin_evidence,\n",
             "              graph->old_provisioning_uuid,"
             " &held[i].darwin_replacement_evidence,\n", 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: shape with the old operation as replacement", V7, replace(
        "              operation_uuid, graph->replacement_provisioning_uuid,\n"
        "              &graph->expected_main_identity,",
        "              operation_uuid, graph->old_provisioning_uuid,\n"
        "              &graph->expected_main_identity,", 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: shape without the refusal mapping", V7, replace(
        "      rc = darwin_post_publish_refusal\n"
        "            (wyl_fact_graph_restore_darwin_selected_cleanup_"
        "shape_open",
        "      rc = (wyl_fact_graph_restore_darwin_selected_cleanup_"
        "shape_open",
        1), "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: compare without the refusal mapping", V7, replace(
        "      rc = darwin_post_publish_refusal\n"
        "            (wyl_fact_graph_directory_compare_darwin_replacement_",
        "      rc = (wyl_fact_graph_directory_compare_darwin_replacement_", 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: compare against the old evidence", V7, replace(
        "              graph->checksum,"
        " &held[i].darwin_replacement_evidence));",
        "              graph->checksum, &held[i].darwin_evidence));", 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: compare against the old operation", V7, replace(
        "                (&held[i].directory,"
        " graph->replacement_provisioning_uuid,\n",
        "                (&held[i].directory, graph->old_provisioning_uuid,\n",
        1), "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: runtime check after the shape", V7, lambda text: replace(
        TV7_DUAL, TV7_DUAL + TV7_RUNTIME, 1)(replace(
            TV7_RUNTIME + TV7_SHAPE, TV7_SHAPE, 1)(text)),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: Linux shape in the Apple arm", V7, replace(
        TV7_COMPARE, TV7_COMPARE + "    (void)"
        " wyl_fact_graph_restore_selected_cleanup_shape_open (NULL, NULL,\n"
        "        NULL, NULL, NULL, NULL, NULL, NULL, NULL);\n", 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: Linux #else emptied", V7, v7_linux_emptied,
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: second reacquire removed", V7, replace(
        TV7_SECOND_REACQUIRE, TV7_SECOND_REACQUIRE.replace(
            "  if (rc == WYRELOG_E_OK)\n"
            "    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove"
            " (policy,\n            expected);\n", "", 1), 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: loaded point after the quiesce loop", V7,
     v7_moved(TV7_LOADED, TV7_QUIESCE_END, after=True),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: loaded point dropped", V7, replace(TV7_LOADED, "", 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: before-compare point after the compare", V7,
     v7_moved(TV7_BEFORE_COMPARE, TV7_COMPARE, after=True),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: selected load removed", V7, replace(TV7_LOAD, "", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v7: selected load after the quiesce loop", V7,
     v7_moved(TV7_LOAD, TV7_QUIESCE_END, after=True),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v7: selected load before the first reacquire", V7,
     v7_moved(TV7_LOAD, TV7_FIRST_REACQUIRE), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v7: ACTIVE load in place of the selected one", V7, replace(
        "tenant_darwin_selected_provenance_load_all (",
        "tenant_darwin_provenance_load_all (", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v7: held evidence never cleared", V7,
     replace(TENANT_STEP_CLEAR, "", 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v7: unported shape outside the Apple arms", V7, replace(
        TV7_FIRST_REACQUIRE, "  (void) wyl_fact_graph_restore_tenant_post_"
        "publish_shape_open (NULL,\n      NULL);\n" + TV7_FIRST_REACQUIRE, 1),
     "E_TENANT_V7_PROVE_PORTED"),
    ("tenant v7 load: outside #ifdef __APPLE__", TSP, lambda text: replace(
        "  return WYRELOG_E_OK;\n}\n\n/* Every graph's restore_selected",
        "  return WYRELOG_E_OK;\n}\n#ifdef __APPLE__\n\n"
        "/* Every graph's restore_selected", 1)(replace(
            "/* After selection a graph's old ACTIVE",
            "#endif\n/* After selection a graph's old ACTIVE", 1)(text)),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: ACTIVE record admitted", TSP, replace(
        "WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED",
        "WYL_POLICY_GRAPH_PROVISIONING_ACTIVE", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: more than one record admitted", TSP, replace(
        "provisioning->len != 1", "provisioning->len == 0", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: replacement pin removed", TSP, replace(
        "      || g_strcmp0 (row->op_uuid,"
        " graph->replacement_provisioning_uuid) != 0\n", "", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: store pin removed", TSP, replace(
        "      || g_strcmp0 (row->store_uuid, graph->store_uuid) != 0\n", "",
        1), "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: old operation not required", TSP, replace(
        "      || graph->old_provisioning_uuid == NULL\n", "", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: NULL and size test removed, bytes zeroed", TSP,
     replace(TSP_PINS, TSP_PINS.replace(
         "      || graph->old_provisioning_uuid == NULL\n"
         "      || row->darwin_operation_evidence == NULL\n"
         "      || g_bytes_get_size (row->darwin_operation_evidence)\n"
         "      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)\n",
         "      || graph->old_provisioning_uuid == NULL)\n") + "  if"
         " (row->darwin_operation_evidence != NULL)\n", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: rebind result ignored", TSP, replace(
        TSP_REBIND, "  (void) wyl_fact_graph_darwin_evidence_rebind\n"
        "        (&held->darwin_replacement_evidence,\n"
        "      graph->replacement_provisioning_uuid,"
        " graph->old_provisioning_uuid,\n"
        "      graph->expected_main_identity.object,"
        " &held->darwin_evidence);\n", 1), "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: rebind refusal keeps the held graph", TSP, replace(
        "    tenant_darwin_graph_clear (held);\n"
        "    return WYRELOG_E_POLICY;\n",
        "    return WYRELOG_E_POLICY;\n", 1), "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: rebind operations swapped", TSP, replace(
        "      graph->replacement_provisioning_uuid,"
        " graph->old_provisioning_uuid,\n",
        "      graph->old_provisioning_uuid,"
        " graph->replacement_provisioning_uuid,\n", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: rebind for the staged main", TSP, replace(
        "      graph->expected_main_identity.object,",
        "      graph->staged_main_identity.object,", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: old operation kept before the rebind", TSP,
     v7_moved(TSP_KEEP, TSP_REBIND), "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: bytes copied before the pins", TSP, v7_moved(
        "  memcpy (held->darwin_replacement_evidence.bytes,\n"
        "      g_bytes_get_data (row->darwin_operation_evidence, NULL),\n"
        "      sizeof held->darwin_replacement_evidence.bytes);\n", TSP_PINS),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: wrapper loads the ACTIVE records", TSP, replace(
        "    rc = tenant_darwin_selected_provenance_load (policy,",
        "    rc = tenant_darwin_provenance_load (policy,", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: clear keeps the replacement evidence",
     TENANT_PROVENANCE, replace(
         "  memset (&held->darwin_replacement_evidence, 0,\n"
         "      sizeof held->darwin_replacement_evidence);\n", "", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: operation pin weakened to &&", TSP, replace(
        "      || g_strcmp0 (row->op_uuid,",
        "      && g_strcmp0 (row->op_uuid,", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: store pin weakened to &&", TSP, replace(
        "      || g_strcmp0 (row->store_uuid,",
        "      && g_strcmp0 (row->store_uuid,", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: old operation test weakened to &&", TSP, replace(
        "      || graph->old_provisioning_uuid == NULL\n",
        "      && graph->old_provisioning_uuid == NULL\n", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: record pins made false", TSP, replace(
        "      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)\n"
        "    return WYRELOG_E_POLICY;\n",
        "      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE && FALSE)\n"
        "    return WYRELOG_E_POLICY;\n", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: count refusal assigns OK", TSP, replace(
        "provisioning->len != 1)\n    rc = WYRELOG_E_POLICY;\n",
        "provisioning->len != 1)\n    rc = WYRELOG_E_OK;\n", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: count refusal only for no record", TSP, replace(
        "provisioning->len != 1)\n",
        "provisioning->len != 1 && provisioning->len == 0)\n", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7 load: count refusal never returned", TSP, replace(
        "    rc = WYRELOG_E_POLICY;\n  if (rc != WYRELOG_E_OK)\n"
        "    return rc;\n", "    rc = WYRELOG_E_POLICY;\n", 1),
     "E_TENANT_SELECTED_PROVENANCE"),
    ("tenant v7: second reacquire result cast away", V7, replace(
        TV7_SECOND_REACQUIRE, TV7_SECOND_REACQUIRE.replace(
            "  if (rc == WYRELOG_E_OK)\n"
            "    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove"
            " (policy,\n            expected);\n",
            "  (void) wyl_policy_store_tenant_restore_reacquire_v7_prove"
            " (policy,\n            expected);\n", 1), 1),
     "E_TENANT_V7_PROVE_ARM"),
    ("tenant v7: selected load result cast away", V7, replace(
        TV7_LOAD,
        "  (void) tenant_darwin_selected_provenance_load_all (policy,"
        " &journal, held,\n            graph_count);\n", 1),
     "E_TENANT_V7_PROVE_ARM"),
)


TFN = TENANT_FINALIZE_RUN
TV8 = TENANT_V8_TAIL
TAP = TENANT_ACTIVE_PROVENANCE
TAP_LOAD_ALL = (
    "/* Every graph's ACTIVE record and replacement evidence after"
    " promotion,\n")
TAP_HELPER_END = "  return WYRELOG_E_OK;\n}\n\n" + TAP_LOAD_ALL
TV8_DECODE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_offline_restore_journal_decode")
TV8_REACQUIRE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_tenant_restore_reacquire_v8_prove (policy,\n"
    "            expected);\n")
TV8_ABSORB = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = tenant_v8_absorb_wal (policy, fact_root, journal.tenant_id,\n"
    "              graph->graph_id, &held[i].directory);\n")
TV8_ENDIF = (
    "      rc = WYRELOG_E_POLICY;\n#endif\n  }\n")
TV8_POINT_BLOCK = (
    "#ifdef WYL_TEST_HANDLE_SEAMS\n  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_finalize_darwin_checkpoint (\"tenant-v8-darwin-loaded\");\n"
    "#endif\n")
TV8_LOAD = (
    "#ifdef __APPLE__\n"
    "  /* Every graph's ACTIVE record and replacement evidence, read before"
    " any\n"
    "   * graph is quiesced or opened. */\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_active_provenance_load_all (policy, &journal,"
    " held,\n"
    "            graph_count);\n" + TV8_POINT_BLOCK + "#endif\n")
TV8_QUIESCED = (
    "      item->directory.checkpoint_data = finalize_checkpoint_data;\n"
    "    }\n#endif\n#endif\n  }\n")
TPR = TENANT_PROMOTE_RUN
TFN_SHAPE_ARM = (
    "#ifdef __APPLE__\n"
    "    /* By the old evidence rebuilt from the restore_selected record; the\n"
    "     * Darwin shape is DUAL or TERMINAL, never PARTIAL. */\n"
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = darwin_post_publish_refusal\n"
    "            (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open\n"
    "                (effect->binding.resolver, &held->directory,\n"
    "              effect->binding.lease, held->darwin_provisioning_uuid,\n"
    "              &held->darwin_evidence, effect->journal->operation_uuid,\n"
    "              graph->replacement_provisioning_uuid,\n"
    "              &graph->expected_main_identity,"
    " &graph->staged_main_identity,\n"
    "              graph->logical_bytes, &shape));\n"
    "#else\n"
)
TFN_LINUX_SHAPE = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = wyl_fact_graph_restore_selected_cleanup_shape_open\n"
    "            (effect->binding.resolver, &held->directory,\n"
    "              effect->binding.lease, graph->old_provisioning_uuid,\n"
    "              effect->journal->operation_uuid,\n"
    "              graph->replacement_provisioning_uuid,\n"
    "              &graph->expected_main_identity,\n"
    "              &graph->staged_main_identity, &shape);\n"
)
TFN_EXECUTE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_restore_darwin_selected_cleanup_execute\n"
    "              (effect->binding.resolver,\n"
    "            &effect->binding.graphs[effect->target].directory,\n"
    "            effect->binding.lease,\n"
    "            effect->binding.graphs[effect->target]."
    "darwin_provisioning_uuid,\n"
    "            &effect->binding.graphs[effect->target].darwin_evidence,\n"
    "            effect->journal->operation_uuid,\n"
    "            graph->replacement_provisioning_uuid,\n"
    "            &graph->expected_main_identity,"
    " &graph->staged_main_identity,\n"
    "            graph->logical_bytes));\n"
)
TFN_LINUX_EXECUTE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_graph_restore_selected_cleanup_execute\n"
    "          (effect->binding.resolver,\n"
    "            &effect->binding.graphs[effect->target].directory,\n"
    "            effect->binding.lease, graph->old_provisioning_uuid,\n"
    "            effect->journal->operation_uuid,\n"
    "            graph->replacement_provisioning_uuid,\n"
    "            &graph->expected_main_identity,"
    " &graph->staged_main_identity);\n"
)
TFN_COMPARE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_refusal\n"
    "          (wyl_fact_graph_directory_compare_darwin_replacement_evidence\n"
    "              (&held[target].directory,"
    " selected->replacement_provisioning_uuid,\n"
    "            &selected->staged_main_identity, selected->logical_bytes,\n"
    "            selected->checksum,"
    " &held[target].darwin_replacement_evidence));\n"
)
TFN_LOAD = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_darwin_selected_provenance_load_all (policy, &journal,"
    " held,\n"
    "            graph_count);\n"
)
TFN_LOADED = (
    "#ifdef WYL_TEST_HANDLE_SEAMS\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_finalize_darwin_checkpoint"
    " (\"tenant-finalize-darwin-loaded\");\n"
    "#endif\n"
)
TFN_BEFORE_COMPARE = (
    "#ifdef WYL_TEST_HANDLE_SEAMS\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_finalize_darwin_checkpoint\n"
    "          (\"tenant-finalize-darwin-before-compare\");\n"
    "#endif\n"
)
TFN_BEFORE_COMPLETE = (
    "#ifdef __APPLE__\n"
    "#ifdef WYL_TEST_HANDLE_SEAMS\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_finalize_darwin_checkpoint\n"
    "          (\"tenant-finalize-darwin-before-complete\");\n"
    "#endif\n"
    "#endif\n"
)
TFN_SHAPES_CALL = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_finalize_shapes (&effect, FALSE);\n"
)
TFN_BEGIN = "  if (rc == WYRELOG_E_OK && fresh) {\n"
TFN_QUIESCE_END = (
    "      item->directory.checkpoint_data = finalize_checkpoint_data;\n"
    "    }\n"
    "#endif\n"
    "  }\n"
)
TFN_CLEAR = (
    "#ifdef __APPLE__\n"
    "    tenant_darwin_graph_clear (&held[i]);\n"
    "#endif\n"
)
TFN_SPLIT = (
    "}\n#endif\n#if defined(__linux__) || defined(__APPLE__)\n\n"
    "static wyrelog_error_t\ntenant_promotion_effect"
)
TPE_COMPARE = (
    "    if (rc == WYRELOG_E_OK)\n"
    "      rc = darwin_post_publish_refusal\n"
    "            (wyl_fact_graph_directory_compare_darwin_replacement"
    "_evidence\n"
    "                (&effect->binding.graphs[i].directory,\n"
    "              graph->replacement_provisioning_uuid,\n"
    "              &graph->staged_main_identity, graph->logical_bytes,\n"
    "              graph->checksum,\n"
    "              &effect->binding.graphs[i].darwin_replacement_evidence));\n"
)
TPE_RUNTIME = (
    "  for (guint i = 0; rc == WYRELOG_E_OK\n"
    "      && i < effect->binding.graph_count; i++)\n"
    "    rc = check_runtime (effect->binding.runtime,\n"
    "            &effect->binding.graphs[i].key);\n"
    "  return rc;\n"
)
TPE_ELSE = "#else\n  return tenant_finalize_shapes (effect, FALSE);\n#endif\n"
TPR_PRETXN = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_finalize_shapes (&effect, FALSE);\n"
    "#ifdef WYL_TEST_HANDLE_SEAMS\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_finalize_darwin_checkpoint\n"
    "          (\"tenant-promote-darwin-before-transaction\");\n"
    "#endif\n"
)
TPR_QUIESCE_END = (
    "      item->directory.checkpoint_data = finalize_checkpoint_data;\n"
    "    }\n"
    "#endif\n"
    "#endif\n"
    "  }\n"
)
TPR_LOADED = (
    "#ifdef WYL_TEST_HANDLE_SEAMS\n"
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = tenant_finalize_darwin_checkpoint"
    " (\"tenant-promote-darwin-loaded\");\n"
    "#endif\n"
)
FINALIZE_MUTANTS = (
    ("tenant finalize: gate back to #ifndef __linux__", TFN,
     replace(V5_GATE_LINE, "#ifndef __linux__\n", 1),
     "E_TENANT_FINALIZE_GATE"),
    ("tenant finalize: journal record load before the gate", TFN,
     replace(V5_GATE_LINE,
             "  (void) wyl_policy_store_offline_restore_load (policy,\n"
             "      operation_uuid, NULL);\n" + V5_GATE_LINE, 1),
     "E_TENANT_FINALIZE_GATE"),
    ("tenant finalize: shapes back to #ifdef __linux__", TFN, replace(
        "#if defined(__linux__) || defined(__APPLE__)\ntypedef struct",
        "#ifdef __linux__\ntypedef struct", 1), "E_TENANT_FINALIZE_SHAPES"),
    ("tenant finalize: shape arm dropped", TFN, replace(
        TFN_SHAPE_ARM + TFN_LINUX_SHAPE + "#endif\n", TFN_LINUX_SHAPE, 1),
     "E_TENANT_FINALIZE_SHAPES"),
    ("tenant finalize: Linux shape in the Apple arm", TFN, replace(
        TFN_SHAPE_ARM, "#ifdef __APPLE__\n" + TFN_LINUX_SHAPE + "#else\n", 1),
     "E_TENANT_FINALIZE_SHAPES"),
    ("tenant finalize: shape with the replacement evidence", TFN, replace(
        "              &held->darwin_evidence, effect->journal",
        "              &held->darwin_replacement_evidence, effect->journal",
        1), "E_TENANT_FINALIZE_SHAPES"),
    ("tenant finalize: shape with the journal's old operation", TFN, replace(
        "effect->binding.lease, held->darwin_provisioning_uuid,",
        "effect->binding.lease, graph->old_provisioning_uuid,", 1),
     "E_TENANT_FINALIZE_SHAPES"),
    ("tenant finalize: shape without the refusal mapping", TFN, replace(
        "      rc = darwin_post_publish_refusal\n"
        "            (wyl_fact_graph_restore_darwin_selected_cleanup_shape_"
        "open",
        "      rc = (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open",
        1), "E_TENANT_FINALIZE_SHAPES"),
    ("tenant finalize: shape with a second statement in the arm", TFN,
     replace("              graph->logical_bytes, &shape));\n#else\n",
             "              graph->logical_bytes, &shape));\n"
             "    rc = WYRELOG_E_OK;\n#else\n", 1),
     "E_TENANT_FINALIZE_SHAPES"),
    ("tenant finalize: fresh graph accepted TERMINAL", TFN, replace(
        "        || (!finalized && !pending && shape !=\n"
        "        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)",
        "        || (!finalized && !pending && shape !=\n"
        "        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)", 1),
     "E_TENANT_FINALIZE_SHAPES"),
    ("tenant finalize: shapes without the runtime check", TFN, replace(
        "    rc = check_runtime (effect->binding.runtime, &held->key);\n",
        "", 1), "E_TENANT_FINALIZE_SHAPES"),
    ("tenant finalize: execute arm dropped", TFN, replace(
        TFN_EXECUTE, "", 1), "E_TENANT_FINALIZE_EFFECT"),
    ("tenant finalize: Linux execute in the Apple arm", TFN, replace(
        TFN_EXECUTE, TFN_LINUX_EXECUTE, 1), "E_TENANT_FINALIZE_EFFECT"),
    ("tenant finalize: execute on the first graph", TFN, replace(
        "            &effect->binding.graphs[effect->target].directory,\n"
        "            effect->binding.lease,\n",
        "            &effect->binding.graphs[0].directory,\n"
        "            effect->binding.lease,\n", 1), "E_TENANT_FINALIZE_EFFECT"),
    ("tenant finalize: execute with the replacement evidence", TFN, replace(
        "            &effect->binding.graphs[effect->target].darwin_evidence,",
        "            &effect->binding.graphs[effect->target]."
        "darwin_replacement_evidence,", 1), "E_TENANT_FINALIZE_EFFECT"),
    ("tenant finalize: execute without the refusal mapping", TFN, replace(
        "    rc = darwin_post_publish_refusal\n"
        "          (wyl_fact_graph_restore_darwin_selected_cleanup_execute",
        "    rc = (wyl_fact_graph_restore_darwin_selected_cleanup_execute", 1),
     "E_TENANT_FINALIZE_EFFECT"),
    ("tenant finalize: final shapes dropped", TFN, replace(
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = tenant_finalize_shapes (effect, TRUE);\n", "", 1),
     "E_TENANT_FINALIZE_EFFECT"),
    ("tenant finalize: effect answers BUSY", TFN, replace(
        "    rc = tenant_finalize_shapes (effect, TRUE);\n",
        "    rc = tenant_finalize_shapes (effect, TRUE);\n"
        "  if (rc == WYRELOG_E_POLICY)\n    rc = WYRELOG_E_BUSY;\n", 1),
     "E_TENANT_FINALIZE_EFFECT"),
    ("tenant finalize: compare removed", TFN, replace(TFN_COMPARE, "", 1),
     "E_TENANT_FINALIZE_COMPARE"),
    ("tenant finalize: compare of the first graph", TFN, replace(
        "              (&held[target].directory,",
        "              (&held[0].directory,", 1), "E_TENANT_FINALIZE_COMPARE"),
    ("tenant finalize: compare against the old evidence", TFN, replace(
        " &held[target].darwin_replacement_evidence));",
        " &held[target].darwin_evidence));", 1),
     "E_TENANT_FINALIZE_COMPARE"),
    ("tenant finalize: compare without the refusal mapping", TFN, replace(
        "    rc = darwin_post_publish_refusal\n"
        "          (wyl_fact_graph_directory_compare_darwin_replacement_"
        "evidence",
        "    rc = (wyl_fact_graph_directory_compare_darwin_replacement_"
        "evidence", 1), "E_TENANT_FINALIZE_COMPARE"),
    ("tenant finalize: compare before the shapes", TFN,
     v7_moved(TFN_COMPARE, TFN_SHAPES_CALL), "E_TENANT_FINALIZE_COMPARE"),
    ("tenant finalize: compare after BEGIN", TFN,
     v7_moved(TFN_COMPARE, TFN_BEFORE_COMPLETE), "E_TENANT_FINALIZE_COMPARE"),
    ("tenant finalize: selected load result cast away", TFN, replace(
        TFN_LOAD,
        "  (void) tenant_darwin_selected_provenance_load_all (policy,"
        " &journal, held,\n            graph_count);\n", 1),
     "E_TENANT_FINALIZE_COMPARE"),
    ("tenant finalize: selected load removed", TFN, replace(TFN_LOAD, "", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant finalize: selected load after the quiesce loop", TFN,
     v7_moved(TFN_LOAD, TFN_QUIESCE_END, after=True),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant finalize: ACTIVE load in place of the selected one", TFN,
     replace("    rc = tenant_darwin_selected_provenance_load_all (policy,",
             "    rc = tenant_darwin_provenance_load_all (policy,", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant finalize: held evidence never cleared", TFN,
     replace(TFN_CLEAR, "", 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant finalize: loaded point dropped", TFN,
     replace(TFN_LOADED, "", 1), "E_TENANT_FINALIZE_POINTS"),
    ("tenant finalize: loaded point after the quiesce loop", TFN,
     v7_moved(TFN_LOADED, TFN_QUIESCE_END, after=True),
     "E_TENANT_FINALIZE_POINTS"),
    ("tenant finalize: before-compare point after the compare", TFN,
     v7_moved(TFN_BEFORE_COMPARE, TFN_COMPARE, after=True),
     "E_TENANT_FINALIZE_POINTS"),
    ("tenant finalize: before-complete point before BEGIN", TFN,
     v7_moved(TFN_BEFORE_COMPLETE, TFN_BEGIN), "E_TENANT_FINALIZE_POINTS"),
    ("tenant finalize: before-complete point outside #ifdef __APPLE__", TFN,
     replace(TFN_BEFORE_COMPLETE, TFN_BEFORE_COMPLETE[len("#ifdef __APPLE__\n"):
                                                       -len("#endif\n")], 1),
     "E_TENANT_FINALIZE_POINTS"),
    ("tenant finalize: checkpoint helper outside the seams", TFN,
     lambda text: replace(
         "#endif\n#endif\nstatic wyrelog_error_t\ntenant_finalize_shapes",
         "#endif\nstatic wyrelog_error_t\ntenant_finalize_shapes", 1)(
         replace("#ifdef __APPLE__\n#ifdef WYL_TEST_HANDLE_SEAMS\n"
                 "static wyrelog_error_t\ntenant_finalize_darwin_checkpoint",
                 "#ifdef __APPLE__\nstatic wyrelog_error_t\n"
                 "tenant_finalize_darwin_checkpoint", 1)(text)),
     "E_TENANT_FINALIZE_POINTS"),
    ("tenant v8: gate closed", TV8, replace(
        "#if !defined(__linux__) && !defined(__APPLE__)\n"
        "  (void) drain_timeout_us;",
        "#ifndef __linux__\n  (void) drain_timeout_us;", 1),
     "E_TENANT_V8_GATE"),
    ("tenant v8: journal read before the gate", TV8, replace(
        "    return WYRELOG_E_INVALID;\n#if",
        "    return WYRELOG_E_INVALID;\n"
        "  (void) wyl_fact_offline_restore_journal_store_load (policy,\n"
        "      operation_uuid, out_committed);\n#if", 1), "E_TENANT_V8_GATE"),
    ("tenant v8: gate arm does more than refuse", TV8, replace(
        "  (void) drain_timeout_us;\n  return WYRELOG_E_POLICY;\n#else",
        "  (void) drain_timeout_us;\n  (void) fact_root;\n"
        "  return WYRELOG_E_POLICY;\n#else", 1), "E_TENANT_V8_GATE"),
    ("tenant v8: WAL absorbed after the proof", TV8, lambda text: replace(
        TV8_ENDIF, TV8_ABSORB + TV8_ENDIF, 1)(replace(TV8_ABSORB, "", 1)(
            text)), "E_TENANT_V8_ARM"),
    ("tenant v8: WAL not absorbed", TV8, replace(TV8_ABSORB, "", 1),
     "E_TENANT_V8_ARM"),
    ("tenant v8: proof unwrapped", TV8, replace(
        "      rc = darwin_post_publish_refusal\n"
        "            (wyl_fact_graph_restore_darwin_published_terminal_prove\n"
        "                (&resolver, &held[i].directory, lease,\n"
        "              graph->replacement_provisioning_uuid,\n"
        "              &held[i].darwin_replacement_evidence,\n"
        "              &graph->expected_main_identity));\n",
        "      rc = wyl_fact_graph_restore_darwin_published_terminal_prove\n"
        "                (&resolver, &held[i].directory, lease,\n"
        "              graph->replacement_provisioning_uuid,\n"
        "              &held[i].darwin_replacement_evidence,\n"
        "              &graph->expected_main_identity);\n", 1),
     "E_TENANT_V8_ARM"),
    ("tenant v8: proof by the old operation", TV8, replace(
        "                (&resolver, &held[i].directory, lease,\n"
        "              graph->replacement_provisioning_uuid,",
        "                (&resolver, &held[i].directory, lease,\n"
        "              graph->old_provisioning_uuid,", 1), "E_TENANT_V8_ARM"),
    ("tenant v8: proof by the old evidence", TV8, replace(
        "              &held[i].darwin_replacement_evidence,\n"
        "              &graph->expected_main_identity));",
        "              &held[i].darwin_evidence,\n"
        "              &graph->expected_main_identity));", 1),
     "E_TENANT_V8_ARM"),
    ("tenant v8: size compare re-added", TV8, replace(
        "              &graph->expected_main_identity));\n#else",
        "              &graph->expected_main_identity));\n"
        "    if (rc == WYRELOG_E_OK)\n"
        "      rc = darwin_post_publish_refusal\n"
        "            (wyl_fact_graph_directory_compare_darwin_replacement_"
        "evidence\n"
        "                (&held[i].directory,"
        " graph->replacement_provisioning_uuid,\n"
        "              &graph->staged_main_identity, graph->logical_bytes,\n"
        "              graph->checksum,"
        " &held[i].darwin_replacement_evidence));\n#else", 1),
     "E_TENANT_V8_ARM"),
    ("tenant v8: Linux shape on macOS", TV8, lambda text: replace(
        "#ifdef __APPLE__\n    /* The graph is live", "    /* The graph is"
        " live", 1)(replace(
            "              &graph->expected_main_identity));\n#else\n",
            "              &graph->expected_main_identity));\n", 1)(text))
     .replace(TV8_ENDIF, "  }\n", 1), "E_TENANT_V8_ARM"),
    ("tenant v8: second reacquire dropped", TV8, replace(
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_policy_store_tenant_restore_reacquire_v8_prove (policy,\n"
        "            expected);\n"
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_offline_restore_journal_decode",
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_offline_restore_journal_decode", 1),
     "E_TENANT_V8_ARM"),
    ("tenant v8: evidence loaded after the first quiesce", TV8,
     lambda text: replace(
         TV8_QUIESCED, TV8_QUIESCED + TV8_LOAD, 1)(replace(
             TV8_LOAD, "", 1)(text)), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v8: selected records loaded", TV8, replace(
        "    rc = tenant_darwin_active_provenance_load_all (policy, &journal,",
        "    rc = tenant_darwin_selected_provenance_load_all (policy,"
        " &journal,", 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v8: held evidence not cleared", TV8, replace(
        "#ifdef __APPLE__\n    tenant_darwin_graph_clear (&held[i]);\n"
        "#endif\n", "", 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v8: held evidence cleared on success only", TV8, replace(
        "    tenant_darwin_graph_clear (&held[i]);\n",
        "    if (rc == WYRELOG_E_OK)\n"
        "      tenant_darwin_graph_clear (&held[i]);\n", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v8: loaded point dropped", TV8, replace(
        "#ifdef WYL_TEST_HANDLE_SEAMS\n  if (rc == WYRELOG_E_OK)\n"
        "    rc = tenant_finalize_darwin_checkpoint (\"tenant-v8-darwin-loaded"
        "\");\n#endif\n", "", 1), "E_TENANT_V8_POINTS"),
    ("tenant v8: loaded point before the load", TV8, lambda text: replace(
        "#ifdef __APPLE__\n  /* Every graph's ACTIVE record",
        "#ifdef __APPLE__\n" + TV8_POINT_BLOCK
        + "  /* Every graph's ACTIVE record", 1)(replace(
            TV8_POINT_BLOCK, "", 1)(text)),
     "E_TENANT_V8_POINTS"),
    ("tenant v8: unported shape outside the Apple arms", TV8, replace(
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_offline_restore_journal_decode",
        "  if (rc == WYRELOG_E_OK && graph_count == 0)\n"
        "    rc = wyl_fact_graph_restore_tenant_post_publish_shape_open"
        " (NULL);\n"
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_offline_restore_journal_decode", 1),
     "E_TENANT_V8_PORTED"),
    ("tenant v8 load: decoded against the old operation", TAP, replace(
        "      graph->replacement_provisioning_uuid,\n"
        "      &held->darwin_replacement_evidence)",
        "      graph->old_provisioning_uuid,\n"
        "      &held->darwin_replacement_evidence)", 1),
     "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: phase unpinned", TAP, replace(
        "  if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE\n"
        "      || g_strcmp0 (row->op_uuid,",
        "  if (g_strcmp0 (row->op_uuid,", 1),
     "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: selected phase", TAP, replace(
        "row->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE",
        "row->phase != WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED", 1),
     "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: operation unpinned", TAP, replace(
        "      || g_strcmp0 (row->op_uuid, graph->replacement_provisioning_uuid)"
        " != 0\n", "", 1), "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: store unpinned", TAP, replace(
        "      || g_strcmp0 (row->store_uuid, graph->store_uuid) != 0\n", "",
        1), "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: size unpinned", TAP, replace(
        "      || evidence_bytes == NULL\n"
        "      || evidence_length !="
        " WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)",
        "      || evidence_bytes == NULL)", 1),
     "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: count unpinned", TAP, replace(
        "  if (rc == WYRELOG_E_OK && provisioning->len != 1)\n"
        "    rc = WYRELOG_E_POLICY;\n", "  if (rc == WYRELOG_E_OK &&"
        " provisioning->len == 0)\n    rc = WYRELOG_E_POLICY;\n", 1),
     "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: decode failure kept", TAP, replace(
        "      &held->darwin_replacement_evidence) != WYRELOG_E_OK) {\n"
        "    tenant_darwin_graph_clear (held);\n"
        "    return WYRELOG_E_POLICY;\n  }",
        "      &held->darwin_replacement_evidence) != WYRELOG_E_OK) {\n"
        "    tenant_darwin_graph_clear (held);\n  }", 1),
     "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: evidence compared", TAP, replace(
        "  return WYRELOG_E_OK;\n}\n\n/* Every graph's ACTIVE",
        "  return wyl_fact_graph_directory_compare_darwin_replacement_evidence"
        " (NULL);\n}\n\n/* Every graph's ACTIVE", 1),
     "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: every graph skipped", TAP, replace(
        "    rc = tenant_darwin_active_provenance_load (policy,"
        " journal->tenant_id,\n"
        "            g_ptr_array_index (journal->graphs, i), &held[i]);\n",
        "    rc = WYRELOG_E_OK;\n", 1), "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: helper off the Apple arm", TAP, lambda text: replace(
        TAP_LOAD_ALL, "#ifdef __APPLE__\n" + TAP_LOAD_ALL, 1)(replace(
            "#ifdef __APPLE__\n/* After promotion", "/* After promotion",
            1)(text)), "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: load_all off the Apple arm", TAP, lambda text: replace(
        TAP_LOAD_ALL, "#endif\n" + TAP_LOAD_ALL, 1)(text)
     .removesuffix("#endif\n"), "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: provisioning listed twice", TAP, replace(
        TAP_HELPER_END, "  (void) wyl_policy_store_graph_provisioning_list_for_graph"
        " (policy,\n      tenant_id, graph->graph_id, &provisioning);\n"
        + TAP_HELPER_END, 1), "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: second decode against the old operation", TAP,
     replace(TAP_HELPER_END, "  (void) wyl_fact_graph_darwin_evidence_decode"
             " (evidence_bytes,\n      evidence_length,"
             " graph->old_provisioning_uuid,\n"
             "      &held->darwin_replacement_evidence);\n"
             + TAP_HELPER_END, 1), "E_TENANT_V8_ACTIVE_PROVENANCE"),
    ("tenant v8 load: unported shape in the load", TAP, replace(
        "            g_ptr_array_index (journal->graphs, i), &held[i]);\n"
        "  return rc;\n}\n#endif\n",
        "            g_ptr_array_index (journal->graphs, i), &held[i]);\n"
        "  if (rc == WYRELOG_E_OK && graph_count == 0)\n"
        "    rc = wyl_fact_graph_restore_tenant_post_publish_shape_open"
        " (NULL);\n  return rc;\n}\n#endif\n", 1), "E_TENANT_V8_PORTED"),
    ("tenant promote: ACTIVE load as well", TPR, replace(
        "    rc = tenant_darwin_selected_provenance_load_all (policy, &journal,"
        " held,\n            graph_count);\n",
        "    rc = tenant_darwin_selected_provenance_load_all (policy, &journal,"
        " held,\n            graph_count);\n  if (rc == WYRELOG_E_OK)\n"
        "    rc = tenant_darwin_active_provenance_load_all (policy, &journal,"
        " held,\n            graph_count);\n", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v8: second Apple arm with an #else", TV8, replace(
        TV8_DECODE, "#ifdef __APPLE__\n  (void) graph_count;\n#else\n"
        "  (void) graph_count;\n#endif\n" + TV8_DECODE, 1),
     "E_TENANT_V8_ARM"),
    ("tenant v8: WAL absorbed before the runtime check", TV8, replace(
        "    rc = check_runtime (runtime, &held[i].key);\n" + TV8_ABSORB,
        "    rc = tenant_v8_absorb_wal (policy, fact_root, journal.tenant_id,\n"
        "        graph->graph_id, &held[i].directory);\n"
        "    if (rc == WYRELOG_E_OK)\n"
        "      rc = check_runtime (runtime, &held[i].key);\n", 1),
     "E_TENANT_V8_ARM"),
    ("tenant v8: second proof after the loop", TV8, replace(
        TV8_DECODE, "  if (rc == WYRELOG_E_OK && graph_count == 0)\n"
        "    rc = wyl_fact_graph_restore_darwin_published_terminal_prove"
        " (NULL,\n        NULL, NULL, NULL, NULL, NULL);\n" + TV8_DECODE, 1),
     "E_TENANT_V8_ARM"),
    ("tenant v8: second absorb after the loop", TV8, replace(
        TV8_DECODE, "  if (rc == WYRELOG_E_OK && graph_count == 0)\n"
        "    rc = tenant_v8_absorb_wal (policy, fact_root, NULL, NULL, NULL);\n"
        + TV8_DECODE, 1), "E_TENANT_V8_ARM"),
    ("tenant v8: size compare after the loop", TV8, replace(
        TV8_DECODE, "  if (rc == WYRELOG_E_OK && graph_count == 0)\n"
        "    rc = wyl_fact_graph_directory_compare_darwin_replacement_evidence"
        " (NULL);\n" + TV8_DECODE, 1), "E_TENANT_V8_ARM"),
    ("tenant v8: second reacquire before the proof loop", TV8, lambda text:
     replace("  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {\n"
             "    const WylFactOfflineRestoreJournalGraph *graph =\n"
             "        g_ptr_array_index (journal.graphs, i);\n#ifndef __APPLE__",
             TV8_REACQUIRE
             + "  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count;"
             " i++) {\n"
             "    const WylFactOfflineRestoreJournalGraph *graph =\n"
             "        g_ptr_array_index (journal.graphs, i);\n#ifndef __APPLE__",
             1)(replace(TV8_REACQUIRE + TV8_DECODE, TV8_DECODE, 1)(text)),
     "E_TENANT_V8_ARM"),
    ("tenant v8: loaded point off the Apple arm", TV8, replace(
        "            graph_count);\n" + TV8_POINT_BLOCK + "#endif\n",
        "            graph_count);\n#endif\n" + TV8_POINT_BLOCK, 1),
     "E_TENANT_V8_POINTS"),
    ("tenant v8: second point by the FINALIZE seam", TV8, replace(
        TV8_POINT_BLOCK, TV8_POINT_BLOCK.replace(
            "#endif\n", "  if (rc == WYRELOG_E_OK)\n"
            "    rc = tenant_finalize_darwin_checkpoint"
            " (\"tenant-v8-darwin-again\");\n#endif\n"), 1),
     "E_TENANT_V8_POINTS"),
    ("tenant finalize: unported shape outside the Apple arms", TFN, replace(
        TFN_SHAPES_CALL, TFN_SHAPES_CALL
        + "  if (rc == WYRELOG_E_OK && graph_count == 0)\n"
        "    rc = wyl_fact_graph_restore_tenant_post_publish_shape_open"
        " (NULL);\n", 1), "E_TENANT_FINALIZE_PORTED"),
    # The tenant promotion (#1303 U6-11): the run and its effect, which
    # lives in the FINALIZE fixture.
    ("tenant promote: gate back to #ifndef __linux__", TPR,
     replace(V5_GATE_LINE, "#ifndef __linux__\n", 1),
     "E_TENANT_PROMOTE_GATE"),
    ("tenant promote: journal record load before the gate", TPR,
     replace(V5_GATE_LINE,
             "  (void) wyl_policy_store_offline_restore_load (policy,\n"
             "      operation_uuid, NULL);\n" + V5_GATE_LINE, 1),
     "E_TENANT_PROMOTE_GATE"),
    ("tenant promote: effect under #ifdef __linux__", TFN, replace(
        TFN_SPLIT, "}\n#endif\n#ifdef __linux__\n\nstatic wyrelog_error_t\n"
        "tenant_promotion_effect", 1), "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: effect's macOS arm dropped", TFN, lambda text: re.sub(
        r"#ifdef __APPLE__\n  /\* Inside the promoting.*?#else\n(  return "
        r"tenant_finalize_shapes \(effect, FALSE\);\n)#endif\n", r"\1", text,
        count=1, flags=re.S), "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: effect compares nothing", TFN,
     replace(TPE_COMPARE, "", 1), "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: effect compares the first graph only", TFN,
     replace(TPE_COMPARE, "    if (i == 0)\n  {\n" + TPE_COMPARE + "  }\n", 1),
     "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: effect leaves after the first compare", TFN,
     replace(TPE_COMPARE, TPE_COMPARE + "    break;\n", 1),
     "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: effect compares against the old evidence", TFN,
     replace("              &effect->binding.graphs[i]."
             "darwin_replacement_evidence));\n",
             "              &effect->binding.graphs[i]."
             "darwin_evidence));\n", 1),
     "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: effect's compare unwrapped", TFN, replace(
        TPE_COMPARE, TPE_COMPARE.replace(
            "darwin_post_publish_refusal\n            (", "(", 1), 1),
     "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: effect's runtime recheck dropped", TFN,
     replace(TPE_RUNTIME, "  return rc;\n", 1), "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: effect's lease recheck dropped", TFN, replace(
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_root_writer_lease_authorizes_resolver\n"
        "          (effect->binding.lease, effect->binding.resolver);\n"
        + TPE_RUNTIME, TPE_RUNTIME, 1), "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: effect's #else compares too", TFN, replace(
        TPE_ELSE, "#else\n  (void) " + COMPARE_CALL + ";\n"
        "  return tenant_finalize_shapes (effect, FALSE);\n#endif\n", 1),
     "E_TENANT_PROMOTE_EFFECT"),
    ("tenant promote: compare before the transaction", TPR, replace(
        TPR_PRETXN, TPR_PRETXN + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = darwin_post_publish_refusal\n"
        "          (" + COMPARE_CALL + "\n"
        "              (&held[0].directory, NULL, NULL, 0, NULL,\n"
        "            &held[0].darwin_replacement_evidence));\n", 1),
     "E_TENANT_PROMOTE_PRETXN"),
    ("tenant promote: macOS runs the effect before the transaction", TPR,
     replace(TPR_PRETXN, TPR_PRETXN.replace(
         "tenant_finalize_shapes (&effect, FALSE)",
         "tenant_promotion_effect (canonical, &effect)", 1), 1),
     "E_TENANT_PROMOTE_PRETXN"),
    ("tenant promote: no shapes before the transaction on macOS", TPR,
     replace(TPR_PRETXN, TPR_PRETXN.split("#ifdef", 1)[0].replace(
         "tenant_finalize_shapes (&effect, FALSE)",
         "wyl_fact_root_writer_lease_verify (lease)", 1)
         + "#ifdef" + TPR_PRETXN.split("#ifdef", 1)[1], 1),
     "E_TENANT_PROMOTE_PRETXN"),
    ("tenant promote: before-transaction point ahead of the shapes", TPR,
     replace(TPR_PRETXN, "#ifdef WYL_TEST_HANDLE_SEAMS\n"
             + TPR_PRETXN.split("#ifdef WYL_TEST_HANDLE_SEAMS\n", 1)[1]
             + TPR_PRETXN.split("#ifdef WYL_TEST_HANDLE_SEAMS\n", 1)[0], 1),
     "E_TENANT_PROMOTE_PRETXN"),
    ("tenant promote: shapes run twice before the transaction", TPR,
     replace(TPR_PRETXN, TPR_PRETXN.split("#ifdef", 1)[0] + TPR_PRETXN, 1),
     "E_TENANT_PROMOTE_PRETXN"),
    ("tenant promote: before-transaction point in the #else", TPR,
     replace(TPR_PRETXN + "#else\n", TPR_PRETXN.split("#ifdef", 1)[0]
             + "#else\n" + "#ifdef" + TPR_PRETXN.split("#ifdef", 1)[1], 1),
     "E_TENANT_PROMOTE_PRETXN"),
    ("tenant promote: a check between the point and the store call", TPR,
     replace("#endif\n  WylPolicyOfflineRestoreStoreResult result =",
             "#endif\n  if (rc == WYRELOG_E_OK)\n"
             "    rc = wyl_fact_root_writer_lease_verify (lease);\n"
             "  WylPolicyOfflineRestoreStoreResult result =", 1),
     "E_TENANT_PROMOTE_PRETXN"),
    ("tenant promote: compare in its own macOS block before the shapes", TPR,
     replace("  };\n#ifdef __APPLE__\n", "  };\n#ifdef __APPLE__\n"
             "  if (rc == WYRELOG_E_OK)\n"
             "    rc = darwin_post_publish_refusal\n"
             "          (" + COMPARE_CALL + "\n"
             "              (&held[0].directory, NULL, NULL, 0, NULL,\n"
             "            &held[0].darwin_replacement_evidence));\n"
             "#endif\n#ifdef __APPLE__\n", 1),
     "E_TENANT_PROMOTE_PRETXN"),
    ("tenant promote: loaded point dropped", TPR,
     replace(TPR_LOADED, "", 1), "E_TENANT_PROMOTE_POINTS"),
    ("tenant promote: loaded point after the quiesce loop", TPR,
     v7_moved(TPR_LOADED, TPR_QUIESCE_END, after=True),
     "E_TENANT_PROMOTE_POINTS"),
    ("tenant promote: unported shape in the pre-transaction arm", TPR, replace(
        TPR_PRETXN, TPR_PRETXN + "  if (rc == WYRELOG_E_OK && graph_count"
        " == 0)\n    rc = wyl_fact_graph_restore_tenant_post_publish_shape"
        "_open (NULL);\n", 1), "E_TENANT_PROMOTE_PRETXN"),
    ("tenant promote: unported shape after the store call", TPR, replace(
        "  if (rc == WYRELOG_E_OK\n"
        "      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)\n",
        "  if (rc == WYRELOG_E_OK && graph_count == 0)\n"
        "    rc = wyl_fact_graph_restore_tenant_post_publish_shape_open"
        " (NULL);\n  if (rc == WYRELOG_E_OK\n"
        "      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)\n", 1),
     "E_TENANT_PROMOTE_PORTED"),
    # Only the transitive check sees this one: a helper only promotion
    # reaches, so the FINALIZE rules do not see it first.
    ("tenant promote: unported call in a helper the run reaches", TPR,
     lambda text: replace(
         "wyrelog_error_t\nwyl_fact_offline_restore_tenant_promote_run\n",
         "static void\ntenant_promote_extra (void)\n{\n"
         "  (void) wyl_fact_graph_restore_selected_cleanup_shape_open"
         " (NULL);\n}\n\n"
         "wyrelog_error_t\nwyl_fact_offline_restore_tenant_promote_run\n",
         1)(replace("  if (rc == WYRELOG_E_OK\n"
                    "      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_"
                    "APPLIED)\n",
                    "  tenant_promote_extra ();\n  if (rc == WYRELOG_E_OK\n"
                    "      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_"
                    "APPLIED)\n", 1)(text)), "E_TENANT_PROMOTE_PORTED"),
    ("tenant promote: evidence not loaded", TPR, replace(
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = tenant_darwin_selected_provenance_load_all (policy,"
        " &journal, held,\n            graph_count);\n", "", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant promote: held evidence not cleared", TPR, replace(
        TFN_CLEAR, "", 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    # Only the transitive check sees this one: the run, its shapes and its
    # effect still name no unported call, but a helper the run reaches does.
    ("tenant finalize: unported call in a helper the run reaches", TFN,
     replace("tenant_finalize_darwin_checkpoint (const gchar *point)\n{\n",
             "tenant_finalize_darwin_checkpoint (const gchar *point)\n{\n"
             "  (void) wyl_fact_graph_restore_selected_cleanup_shape_open"
             " (NULL);\n", 1), "E_TENANT_FINALIZE_PORTED"),
)


# The anchor, dropped from each step in turn.
ANCHOR_MUTANTS = tuple(
    (f"{name}: directory anchor removed", name,
     replace(DARWIN_ANCHOR_CALL + " (", "keep_unanchored ("),
     "E_ROUTE_HELPER")
    for name in (GRAPH_BIND_RUN, R, T, U, V, Z, D, J, DT, DP, SP)
) + (
    ("darwin_selected_namespace_prove: anchor outside the refusal map", SP,
     replace("darwin_post_publish_refusal\n          (" + DARWIN_ANCHOR_CALL
             + " (&directory, graph,\n            provenance.uuid,"
             " &provenance.evidence));",
             DARWIN_ANCHOR_CALL + " (&directory, graph,\n"
             "            provenance.uuid, &provenance.evidence);"),
     "E_SELECTED_PROVE_REFUSAL"),
)

MUTANTS = (
    ("bind: swap to name-only", B, replace(
        "capture_provisioned_with_evidence\n          (provider, old_uuid,"
        " evidence,",
        "capture_provisioned\n          (provider, old_uuid,"),
     "E_NO_DARWIN_CALL"),
    ("bind: drop the Apple arm", B, lambda text: re.sub(
        r"#ifdef __APPLE__.*?#else\n", "", text, flags=re.DOTALL
    ).replace("#endif\n", ""), "E_APPLE_ARMS"),
    ("bind: Windows arm swaps to the name-only capture", B, replace(
        "transition_windows_capture_provisioned_with_evidence\n"
        "          (provider, old_uuid, windows_evidence,",
        "transition_posix_capture_provisioned\n"
        "          (provider, old_uuid,"), "E_NO_WINDOWS_CALL"),
    ("bind: Windows arm dropped", B, replace(
        "#ifdef G_OS_WIN32\n", "#if 0\n"), "E_WINDOWS_ARMS"),
    ("bind: plain capture in the Windows arm", B, replace(
        "            &s, &o);\n#else",
        "            &s, &o);\n  rc = wyl_fact_artifact_transition_capture"
        " (provider, &lifecycle, &s, &o);\n#else"), "E_WINDOWS_PLAIN_CALL"),
    ("bind: Windows backend capture in the Windows arm", B, replace(
        "            &s, &o);\n#else",
        "            &s, &o);\n  rc = wyl_fact_artifact_transition_windows"
        "_capture (provider, &lifecycle, &s, &o);\n#else"),
     "E_WINDOWS_PLAIN_CALL"),
    ("bind: plain capture beside the evidence call", B, replace(
        "#else",
        "  rc = wyl_fact_artifact_transition_posix_capture (provider,"
        " &lifecycle, &s, &o);\n#else"), "E_DARWIN_PLAIN_CALL"),
    ("bind: facade capture beside the evidence call", B, replace(
        "#else",
        "  rc = wyl_fact_artifact_transition_capture (provider,"
        " &lifecycle, &s, &o);\n#else"), "E_DARWIN_PLAIN_CALL"),
    ("bind: facade observe beside the evidence call", B, replace(
        "#else",
        "  rc = wyl_fact_artifact_transition_observe (provider,"
        " &lifecycle, &o);\n#else"), "E_DARWIN_PLAIN_CALL"),
    ("bind: evidence call twice", B, replace(
        "#else",
        "  rc = wyl_fact_artifact_transition_posix_capture_provisioned"
        "_with_evidence (provider, old_uuid, evidence, &request, slot,"
        " &lifecycle, &s, &o);\n#else"), "E_NO_DARWIN_CALL"),
    ("bind: Linux arm loses its call", B, replace(
        "    rc = wyl_fact_artifact_transition_posix_capture_provisioned\n"
        "          (provider, old_uuid, &request, slot, &lifecycle, &s,"
        " &o);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_LINUX_ARM"),
    ("bind: function missing", B, replace(
        "graph_bind_prove_effect", "graph_bind_prove_other"),
     "E_NO_FUNCTION"),
    ("capture: Darwin arm swaps to name-only", C, replace(
        "posix_capture_provisioned_with_evidence\n"
        "           (provider, provenance->uuid, &provenance->evidence,",
        "posix_capture_provisioned\n"
        "           (provider, provenance->uuid,"), "E_NO_DARWIN_CALL"),
    ("capture: Apple arm dropped", C, drop_apple_arm, "E_APPLE_ARMS"),
    ("capture: facade capture beside the evidence call", C, replace(
        "out_observation);\n#else",
        "out_observation);\n  wyl_fact_artifact_transition_capture"
        " (provider, lifecycle, out_snapshot, out_observation);\n#else", 1),
     "E_DARWIN_PLAIN_CALL"),
    ("capture: Windows arm dropped", C, replace(
        "#ifdef G_OS_WIN32\n", "#if 0\n"), "E_WINDOWS_ARMS"),
    ("execute: Darwin arm swaps to name-only", X, replace(
        "posix_execute_provisioned_with_evidence\n"
        "           (provider, provenance->uuid, &provenance->evidence,",
        "posix_execute_provisioned\n"
        "           (provider, provenance->uuid,"), "E_NO_DARWIN_CALL"),
    ("execute: Darwin arm calls the public execute", X, replace(
        "posix_execute_provisioned_with_evidence\n"
        "           (provider, provenance->uuid, &provenance->evidence,",
        "posix_execute\n"
        "           (provider,"), "E_NO_DARWIN_CALL"),
    ("execute: facade execute beside the evidence call", X, replace(
        "out_durability);\n#else",
        "out_durability);\n  wyl_fact_artifact_transition_execute"
        " (provider, request, authorized, op, out_effect);\n#else", 1),
     "E_DARWIN_PLAIN_CALL"),
    ("execute: evidence call twice", X, replace(
        "out_durability);\n#else",
        "out_durability);\n  wyl_fact_artifact_transition_posix_execute"
        "_provisioned_with_evidence (provider, uuid, evidence, request,"
        " authorized, op, out_effect, out_durability);\n#else", 1),
     "E_NO_DARWIN_CALL"),
    ("execute: Windows arm calls the plain Windows execute", X, replace(
        "windows_execute_provisioned_with_evidence\n"
        "           (provider, provenance->uuid, &provenance->evidence,",
        "windows_execute\n"
        "           (provider,"), "E_NO_WINDOWS_CALL"),
    ("execute: Linux arm loses its call", X, replace(
        "  return wyl_fact_artifact_transition_posix_execute_provisioned"
        " (provider,\n"
        "             provenance->uuid, request, authorized, op, out_effect,\n"
        "             out_durability);\n",
        "  return WYRELOG_E_OK;\n"), "E_LINUX_ARM"),
    ("execute: function renamed", X, replace(
        "graph_execute_provisioned (", "graph_execute_other ("),
     "E_NO_FUNCTION"),
    ("provenance: decode removed", P, replace(
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_darwin_evidence_decode (evidence_bytes,\n"
        "            evidence_length, record->op_uuid,"
        " &out_provenance->evidence);\n", ""), "E_NO_DARWIN_CALL"),
    ("provenance: Apple arm dropped", P, drop_apple_arm, "E_APPLE_ARMS"),
    ("sync_staged_run: facade execute replaces the helper", R, replace(
        "graph_execute_provisioned (",
        "wyl_fact_artifact_transition_execute ("),
     "E_ROUTE_DIRECT"),
    ("sync_staged_run: evidence execute beside the helper", R, replace(
        "  wyl_fact_artifact_transition_free (provider);",
        "  rc = wyl_fact_artifact_transition_posix_execute_provisioned_with"
        "_evidence (provider, uuid, evidence, &request, &observation, op,"
        " &effect, &durability);\n"
        "  wyl_fact_artifact_transition_free (provider);"), "E_ROUTE_DIRECT"),
    ("capture_ready: evidence capture replaces the helper", Q, replace(
        "graph_capture_provisioned (",
        "wyl_fact_artifact_transition_posix_capture_provisioned_with_evidence"
        " ("),
     "E_ROUTE_DIRECT"),
    ("capture_ready: helper call removed", Q, replace(
        "    rc = graph_capture_provisioned (provider, provenance, &request,\n"
        "            slot, &lifecycle, &snapshot, out_observation);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("retain_run: provenance load removed", T, replace(
        "    rc = graph_provenance_load (policy, &journal, row,"
        " &provenance);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("retain_run: evidence execute beside the effect", T, replace(
        "  wyl_fact_artifact_transition_free (provider);",
        "  rc = wyl_fact_artifact_transition_posix_execute_provisioned_with"
        "_evidence (provider, uuid, evidence, &request, &observation, op,"
        " &effect, &durability);\n"
        "  wyl_fact_artifact_transition_free (provider);"), "E_ROUTE_DIRECT"),
    ("retain_capture: name-only capture replaces the helper", K, replace(
        "graph_capture_provisioned (",
        "wyl_fact_artifact_transition_posix_capture_provisioned ("),
     "E_ROUTE_DIRECT"),
    ("retain_capture: helper call removed", K, replace(
        "  rc = graph_capture_provisioned (provider, provenance, &request,"
        " slot,\n"
        "          &lifecycle, out_snapshot, out_observation);\n", ""),
     "E_ROUTE_HELPER"),
    ("retain_effect: plain execute for RETAIN", E, replace(
        "graph_execute_provisioned (",
        "wyl_fact_artifact_transition_posix_execute (", 1),
     "E_ROUTE_DIRECT"),
    ("retain_effect: evidence capture bypasses the helper", E, replace(
        "    rc = retain_capture (provider, journal, provenance,\n"
        "            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,",
        "    rc = wyl_fact_artifact_transition_posix_capture_provisioned_with"
        "_evidence (provider, journal, provenance,\n"
        "            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,"),
     "E_ROUTE_DIRECT"),
    ("retain_effect: facade execute for SYNC_RETAIN_DIR", E, replace(
        "    rc = graph_execute_provisioned (provider, provenance,"
        " &request,\n"
        "            &retained,",
        "    rc = wyl_fact_artifact_transition_execute (provider,"
        " provenance, &request,\n"
        "            &retained,"), "E_ROUTE_DIRECT"),
    ("retain_effect: every helper capture removed", E, replace(
        "retain_capture (", "wyl_fact_artifact_transition_capture ("),
     "E_ROUTE_HELPER"),
    ("sync_retained_run: provenance load removed", U, replace(
        "    rc = graph_provenance_load (policy, &journal, row,"
        " &provenance);\n",
        ""), "E_ROUTE_HELPER"),
    ("sync_retained_effect: Windows execute in the loop", F, replace(
        "graph_execute_provisioned (",
        "wyl_fact_artifact_transition_windows_execute ("),
     "E_ROUTE_DIRECT"),
    ("sync_retained_effect: helper execute removed", F, replace(
        "    rc = graph_execute_provisioned (context->provider,\n"
        "            context->provenance, &request, &observation,"
        " operation,\n"
        "            &effect, &durability);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("publish_run: provenance load removed", V, replace(
        "    rc = graph_provenance_load (policy, &journal, row,"
        " &provenance);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("publish_run: evidence execute beside the effect", V, replace(
        "  wyl_fact_artifact_transition_free (provider);",
        "  rc = wyl_fact_artifact_transition_posix_execute_provisioned_with"
        "_evidence (provider, uuid, evidence, &request, &observation, op,"
        " &effect, &durability);\n"
        "  wyl_fact_artifact_transition_free (provider);"), "E_ROUTE_DIRECT"),
    ("publish_capture: evidence capture replaces the helper", W, replace(
        "retain_capture (",
        "wyl_fact_artifact_transition_posix_capture_provisioned_with_evidence"
        " ("), "E_ROUTE_DIRECT"),
    ("publish_capture: facade capture replaces the helper", W, replace(
        "retain_capture (", "wyl_fact_artifact_transition_capture ("),
     "E_ROUTE_HELPER"),
    ("publish_effect: plain execute for PUBLISH", H, replace(
        "    rc = graph_execute_provisioned (context->provider,\n"
        "            context->provenance, &request, &observation,\n"
        "            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,",
        "    rc = wyl_fact_artifact_transition_posix_execute"
        " (context->provider,\n"
        "            context->provenance, &request, &observation,\n"
        "            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,"),
     "E_ROUTE_DIRECT"),
    ("publish_effect: Windows execute for SYNC_PUBLISH_DIR", H, replace(
        "    rc = graph_execute_provisioned (context->provider,\n"
        "            context->provenance, &request, &observation,\n"
        "            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,",
        "    rc = wyl_fact_artifact_transition_windows_execute"
        " (context->provider,\n"
        "            context->provenance, &request, &observation,\n"
        "            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,"),
     "E_ROUTE_DIRECT"),
    ("publish_effect: every helper capture removed", H, replace(
        "publish_capture (", "wyl_fact_artifact_transition_capture ("),
     "E_ROUTE_HELPER"),
    ("publish_effect: facade execute replaces every helper", H, replace(
        "graph_execute_provisioned (",
        "wyl_fact_artifact_transition_execute ("), "E_ROUTE_DIRECT"),
    ("companion: Apple arm dropped", Y, drop_apple_arm, "E_COMPANION_ARMS"),
    ("companion: Apple arm refuses instead of the call", Y, replace(
        "  return darwin_companion_recover (policy, fact_root, runtime,\n"
        "             operation_uuid, expected_revision, drain_timeout_us,\n"
        "             out_committed);\n",
        "  return WYRELOG_E_POLICY;\n"), "E_COMPANION_ROUTE"),
    ("companion: Apple arm calls the setter directly", Y, replace(
        "             out_committed);\n#else",
        "             out_committed);\n"
        "  rc = wyl_policy_store_graph_restore_replacement_set_darwin_evidence"
        " (policy, row, raw_journal, bytes, &result, &stored);\n#else"),
     "E_COMPANION_DIRECT"),
    ("companion: Linux arm calls the setter", Y, replace(
        "  return rc;\n#endif",
        "  rc = wyl_policy_store_graph_restore_replacement_set_darwin_evidence"
        " (policy, row, raw_journal, bytes, &result, &stored);\n"
        "  return rc;\n#endif"), "E_COMPANION_LEAK"),
    ("companion: function renamed", Z, replace(
        "darwin_companion_recover (", "darwin_companion_other ("),
     "E_NO_FUNCTION"),
    ("darwin recover: capture twice", Z, replace(
        SETTER_LINES,
        "    if (rc == WYRELOG_E_OK)\n"
        "      rc = wyl_fact_graph_directory_capture_darwin_replacement"
        "_evidence"
        " (&directory, uuid, staged, size, checksum, &captured);\n"
        + SETTER_LINES), "E_COMPANION_CALLS"),
    ("darwin recover: compare removed", Z, replace(COMPARE_LINES, ""),
     "E_COMPANION_CALLS"),
    ("darwin recover: mark beside the sync", Z, replace(
        "  return rc;\n}",
        "  rc = wyl_policy_store_graph_restore_replacement_mark_companion"
        "_synced"
        " (policy, row, raw_journal, &result, out_committed);\n"
        "  return rc;\n}"), "E_COMPANION_CALLS"),
    ("darwin recover: reload removed", Z, replace(
        "      row = g_steal_pointer (&stored);\n", ""),
     "E_COMPANION_RELOAD"),
    ("darwin recover: sync before the setter", Z,
     move_before(SYNC_LINES, SETTER_LINES), "E_COMPANION_ORDER"),
    ("darwin recover: compare before the setter", Z,
     move_before(COMPARE_LINES, SETTER_LINES), "E_COMPANION_ORDER"),
    ("darwin recover: re-read removed", Z, replace(REREAD_LINES, ""),
     "E_COMPANION_REREAD"),
    ("darwin recover: prologue check_persisted removed", Z, replace(
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = check_persisted (policy, operation_uuid, encoded, row,"
        " &journal);\n", ""), "E_COMPANION_PERSISTED"),
    ("darwin recover: sync with another expected row", Z, replace(
        "          (policy, row, raw_journal, darwin_companion_effect,",
        "          (policy, expected, raw_journal, darwin_companion_effect,"),
     "E_COMPANION_ROW"),
    ("darwin recover: check_policy dropped", Z, replace(
        "    rc = check_policy (policy, &journal, row);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("darwin recover: graph_commit_quiesce dropped", Z, replace(
        "    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,\n"
        "            operation_uuid, encoded, row, FALSE, &key,"
        " drain_timeout_us,\n"
        "            &quiescence);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("darwin recover: bind dropped", Z, replace(
        "    rc = wyl_policy_store_bind_fact_root_authorized (policy,"
        " fact_root, lease);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("darwin effect: runtime check dropped", G, replace(
        "    rc = check_runtime (effect->runtime, effect->key);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("select: Apple arm dropped", S, drop_apple_arm, "E_SELECT_ARMS"),
    ("select: Darwin step called twice", S, replace(
        "             out_committed);\n#else",
        "             out_committed);\n"
        "  rc = darwin_select_replacement (policy, fact_root, runtime,"
        " operation_uuid, expected_revision, drain_timeout_us,"
        " out_committed);\n#else"), "E_SELECT_ROUTE"),
    ("select: Apple arm compares directly", S, replace(
        "             out_committed);\n#else",
        "             out_committed);\n"
        "  rc = wyl_fact_graph_directory_compare_darwin_replacement_evidence"
        " (&directory, uuid, staged, size, checksum, &expected);\n#else"),
     "E_SELECT_DIRECT"),
    ("select: Linux arm calls the Darwin step", S, replace(
        "  return rc;\n#endif",
        "  rc = darwin_select_replacement (policy, fact_root, runtime,"
        " operation_uuid, expected_revision, drain_timeout_us,"
        " out_committed);\n"
        "  return rc;\n#endif"), "E_SELECT_LEAK"),
    ("darwin select: compare removed", D, replace(SELECT_COMPARE_LINES, ""),
     "E_SELECT_CALLS"),
    ("darwin select: rebind removed", D, replace(SELECT_REBIND_LINES, ""),
     "E_SELECT_CALLS"),
    ("darwin select: capture added", D, replace(
        SELECT_CALL_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_directory_capture_darwin_replacement"
        "_evidence (&directory, uuid, staged, size, checksum, &captured);\n"
        + SELECT_CALL_LINES), "E_SELECT_CALLS"),
    ("darwin select: open_shape beside the Darwin shape", D, replace(
        SELECT_SHAPE_LINES,
        SELECT_SHAPE_LINES
        + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = open_shape (&resolver, &directory, lease, &journal, row,"
        " &layout, NULL);\n"), "E_SELECT_CALLS"),
    ("darwin select: compare after the selection", D,
     move_before(SELECT_CALL_LINES, SELECT_COMPARE_LINES), "E_SELECT_ORDER"),
    ("darwin select: shape after the compare", D,
     move_before(SELECT_COMPARE_LINES, SELECT_SHAPE_LINES), "E_SELECT_ORDER"),
    ("darwin select: rebind after the shape", D,
     move_before(SELECT_SHAPE_LINES, SELECT_REBIND_LINES), "E_SELECT_ORDER"),
    ("darwin select: Linux effect", D, replace(
        "&before, &after, darwin_companion_effect,",
        "&before, &after, select_replacement_effect,"), "E_SELECT_EFFECT"),
    ("darwin select: another expected row", D, replace(
        "select_with_effect (policy, row,",
        "select_with_effect (policy, journal_row,"), "E_SELECT_EFFECT"),
    ("darwin select: provenance load dropped", D, replace(
        "    rc = graph_provenance_load (policy, &journal, row,"
        " &provenance);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("darwin select: check_persisted dropped", D, replace(
        "    rc = check_persisted (policy, operation_uuid, encoded, row,"
        " &journal);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("darwin select: graph_commit_quiesce dropped", D, replace(
        "    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,\n"
        "            operation_uuid, encoded, row, FALSE, &key,"
        " drain_timeout_us,\n"
        "            &quiescence);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("darwin effect: shape dropped", G, replace(
        "    rc = darwin_post_publish_shape (effect->resolver,"
        " effect->directory,\n"
        "            effect->lease, effect->journal, current,"
        " effect->provenance);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("finalize: Apple arm dropped", N, drop_apple_arm, "E_FINALIZE_ARMS"),
    ("finalize: Darwin step called twice", N, replace(
        "             out_committed);\n#else",
        "             out_committed);\n"
        "  rc = darwin_finalize_selected (policy, fact_root, runtime,"
        " operation_uuid, expected_revision, drain_timeout_us,"
        " out_committed);\n#else"), "E_FINALIZE_ROUTE"),
    ("finalize: Apple arm executes directly", N, replace(
        "             out_committed);\n#else",
        "             out_committed);\n"
        "  rc = wyl_fact_graph_restore_darwin_selected_cleanup_execute"
        " (&resolver, &directory, lease, uuid, &evidence, operation_uuid,"
        " replacement, &old_main, &new_main, size);\n#else"),
     "E_FINALIZE_DIRECT"),
    ("finalize: Linux arm calls the Darwin step", N, replace(
        "  return rc;\n#endif",
        "  rc = darwin_finalize_selected (policy, fact_root, runtime,"
        " operation_uuid, expected_revision, drain_timeout_us,"
        " out_committed);\n"
        "  return rc;\n#endif"), "E_FINALIZE_LEAK"),
    ("finalize: Linux arm takes the Darwin shape", N, replace(
        "    rc = wyl_fact_graph_restore_selected_cleanup_shape_open"
        " (&resolver,",
        "    rc = wyl_fact_graph_restore_darwin_selected_cleanup_shape_open"
        " (&resolver,"), "E_FINALIZE_LEAK"),
    ("darwin finalize: ACTIVE loader swapped in", J, replace(
        "    rc = graph_selected_provenance_load (policy,",
        "    rc = graph_provenance_load (policy,"), "E_ROUTE_HELPER"),
    ("darwin finalize: ACTIVE loader beside", J, replace(
        "    rc = graph_selected_provenance_load (policy, &journal, row,"
        " &provenance);\n",
        "    rc = graph_selected_provenance_load (policy, &journal, row,"
        " &provenance);\n"
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = graph_provenance_load (policy, &journal, row,"
        " &provenance);\n"), "E_FINALIZE_CALLS"),
    ("darwin finalize: early row-evidence refusal dropped", J,
     replace(FINALIZE_EARLY_EVIDENCE_LINES, ""),
     "E_FINALIZE_EARLY_EVIDENCE"),
    ("darwin finalize: row-evidence refusal after the resolver open", J,
     move_before(FINALIZE_RESOLVER_OPEN_LINES, FINALIZE_EARLY_EVIDENCE_LINES),
     "E_FINALIZE_EARLY_EVIDENCE"),
    ("darwin finalize: compare dropped", J,
     replace(FINALIZE_COMPARE_LINES, ""), "E_FINALIZE_CALLS"),
    ("darwin finalize: shape dropped", J,
     replace(FINALIZE_SHAPE_LINES, ""), "E_FINALIZE_CALLS"),
    ("darwin finalize: begin dropped", J,
     replace(FINALIZE_BEGIN_LINES, ""), "E_FINALIZE_CALLS"),
    ("darwin finalize: rebind called directly", J, replace(
        FINALIZE_SHAPE_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_darwin_evidence_rebind (&expected, uuid,"
        " old_uuid, object, &rebuilt);\n" + FINALIZE_SHAPE_LINES),
     "E_FINALIZE_CALLS"),
    ("darwin finalize: execute outside the effect", J, replace(
        FINALIZE_BEGIN_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_restore_darwin_selected_cleanup_execute"
        " (&resolver, &directory, lease, uuid, &evidence, operation_uuid,"
        " replacement, &old_main, &new_main, size);\n"
        + FINALIZE_BEGIN_LINES), "E_FINALIZE_CALLS"),
    ("darwin finalize: Linux shape beside the Darwin one", J, replace(
        FINALIZE_SHAPE_LINES,
        FINALIZE_SHAPE_LINES
        + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_restore_selected_cleanup_shape_open"
        " (&resolver, &directory, lease, old, operation_uuid, replacement,"
        " &old_main, &new_main, &shape);\n"), "E_FINALIZE_CALLS"),
    ("darwin finalize: begin after the completion", J,
     move_before(FINALIZE_COMPLETE_LINES, FINALIZE_BEGIN_LINES),
     "E_FINALIZE_ORDER"),
    ("darwin finalize: compare after begin", J,
     move_before(FINALIZE_BEGIN_LINES, FINALIZE_COMPARE_LINES),
     "E_FINALIZE_ORDER"),
    ("darwin finalize: shape after the compare", J,
     move_before(FINALIZE_COMPARE_LINES, FINALIZE_SHAPE_LINES),
     "E_FINALIZE_ORDER"),
    ("darwin finalize: Linux effect", J, replace(
        "&before, &after, darwin_finalize_effect,",
        "&before, &after, finalize_selected_effect,"), "E_FINALIZE_EFFECT"),
    ("darwin finalize: another expected row", J, replace(
        "          (policy, row, &before, &after, darwin_finalize_effect,",
        "          (policy, journal_row, &before, &after,"
        " darwin_finalize_effect,"), "E_FINALIZE_EFFECT"),
    ("darwin finalize: graph_commit_quiesce dropped", J, replace(
        "    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,\n"
        "            operation_uuid, encoded, row, TRUE, &key,"
        " drain_timeout_us,\n"
        "            &quiescence);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("darwin finalize: check_runtime dropped", J, replace(
        "    rc = check_runtime (runtime, &key);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("darwin finalize: bind dropped", J, replace(
        "    rc = wyl_policy_store_bind_fact_root_authorized (policy,"
        " fact_root, lease);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("finalize effect: Linux execute instead", A, replace(
        FINALIZE_EXECUTE_CALL_LINE,
        "          (wyl_fact_graph_restore_selected_cleanup_execute\n"),
     "E_ROUTE_HELPER"),
    ("finalize effect: Linux execute beside", A, replace(
        "  return rc;\n}",
        "  rc = wyl_fact_graph_restore_selected_cleanup_execute (resolver,"
        " directory, lease, old, operation_uuid, replacement, &old_main,"
        " &new_main);\n"
        "  return rc;\n}"), "E_FINALIZE_EFFECT_EXECUTE"),
    ("finalize effect: no row evidence check", A, replace(
        "  if (rc == WYRELOG_E_OK && (current->darwin_operation_evidence =="
        " NULL\n"
        "      || !evidence_equal (current->darwin_operation_evidence,\n"
        "      effect->evidence)))\n"
        "    rc = WYRELOG_E_POLICY;\n", ""), "E_FINALIZE_EFFECT_EVIDENCE"),
    ("finalize effect: runtime check dropped", A, replace(
        "    rc = check_runtime (effect->runtime, effect->key);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("selected loader: rebind removed", L, replace(
        "wyl_fact_graph_darwin_evidence_rebind (&selected,",
        "wyl_fact_graph_darwin_evidence_decode (&selected,"),
     "E_FINALIZE_PROVENANCE"),
    ("selected loader: ACTIVE record read", L, replace(
        "WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED",
        "WYL_POLICY_GRAPH_PROVISIONING_ACTIVE"), "E_FINALIZE_PROVENANCE"),
    ("selected loader: row equality dropped", L, replace(
        "      || !evidence_equal (record->darwin_operation_evidence,\n"
        "      row->darwin_operation_evidence))\n", "      )\n"),
     "E_FINALIZE_PROVENANCE"),
    ("terminal: Apple arm dropped", TR, drop_apple_arm, "E_TERMINAL_ARMS"),
    ("terminal: Darwin step called twice", TR, replace(
        "             finalized, drain_timeout_us, out_committed);\n#else",
        "             finalized, drain_timeout_us, out_committed);\n"
        "  rc = darwin_finalized_prove_terminal (policy, fact_root, runtime,"
        " finalized, drain_timeout_us, out_committed);\n#else"),
     "E_TERMINAL_ROUTE"),
    ("terminal: Apple arm proves the shape directly", TR, replace(
        "             finalized, drain_timeout_us, out_committed);\n#else",
        "             finalized, drain_timeout_us, out_committed);\n"
        "  rc = wyl_fact_graph_restore_darwin_selected_cleanup_shape_open"
        " (&resolver, &directory, lease, uuid, &evidence, operation_uuid,"
        " replacement, &old_main, &new_main, size, &shape);\n#else"),
     "E_TERMINAL_DIRECT"),
    ("terminal: Linux arm calls the Darwin step", TR, replace(
        "  return rc;\n#endif",
        "  rc = darwin_finalized_prove_terminal (policy, fact_root, runtime,"
        " finalized, drain_timeout_us, out_committed);\n"
        "  return rc;\n#endif"), "E_TERMINAL_LEAK"),
    ("terminal: Linux arm takes the Darwin shape", TR, replace(
        "    rc = wyl_fact_graph_restore_selected_cleanup_shape_open(",
        "    rc = wyl_fact_graph_restore_darwin_selected_cleanup_shape_open("),
     "E_TERMINAL_LEAK"),
    ("darwin terminal: compare dropped", DT,
     replace(TERMINAL_COMPARE_LINES, ""), "E_TERMINAL_CALLS"),
    ("darwin terminal: provenance load dropped", DT,
     replace(TERMINAL_PROVENANCE_LINES, ""), "E_ROUTE_HELPER"),
    ("darwin terminal: ACTIVE loader swapped in", DT, replace(
        "    rc = graph_selected_provenance_load (policy,",
        "    rc = graph_provenance_load (policy,"), "E_ROUTE_HELPER"),
    ("darwin terminal: ACTIVE loader beside", DT, replace(
        TERMINAL_PROVENANCE_LINES,
        TERMINAL_PROVENANCE_LINES
        + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = graph_provenance_load (policy, &journal, row,"
        " &provenance);\n"), "E_TERMINAL_CALLS"),
    ("darwin terminal: rebind called directly", DT, replace(
        TERMINAL_SHAPE_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_darwin_evidence_rebind (&expected, uuid,"
        " old_uuid, object, &rebuilt);\n" + TERMINAL_SHAPE_LINES),
     "E_TERMINAL_CALLS"),
    ("darwin terminal: compare before the shape", DT,
     move_before(TERMINAL_COMPARE_LINES, TERMINAL_SHAPE_LINES),
     "E_TERMINAL_ORDER"),
    ("darwin terminal: shape before the provenance load", DT,
     move_before(TERMINAL_SHAPE_LINES, TERMINAL_PROVENANCE_LINES),
     "E_TERMINAL_ORDER"),
    ("darwin terminal: cleanup executed", DT, replace(
        TERMINAL_FINAL_PERSISTED_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_restore_darwin_selected_cleanup_execute"
        " (&resolver, &directory, lease, uuid, &evidence, operation_uuid,"
        " replacement, &old_main, &new_main, size);\n"
        + TERMINAL_FINAL_PERSISTED_LINES), "E_TERMINAL_MUTATES"),
    ("darwin terminal: store begin added", DT, replace(
        TERMINAL_FINAL_PERSISTED_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_policy_store_graph_restore_selected_finalize_begin"
        " (policy, row, &before, &after, &result);\n"
        + TERMINAL_FINAL_PERSISTED_LINES), "E_TERMINAL_MUTATES"),
    ("darwin terminal: journal attempt begun", DT, replace(
        TERMINAL_FINAL_PERSISTED_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_offline_restore_journal_begin_attempt (&journal,"
        " journal.selected_graph_id, op);\n"
        + TERMINAL_FINAL_PERSISTED_LINES), "E_TERMINAL_MUTATES"),
    ("darwin terminal: DUAL accepted", DT, replace(
        TERMINAL_SHAPE_TEST,
        "shape == WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID"),
     "E_TERMINAL_SHAPE"),
    ("darwin terminal: DUAL named", DT, replace(
        TERMINAL_SHAPE_TEST,
        TERMINAL_SHAPE_TEST
        + "\n      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL"),
     "E_TERMINAL_SHAPE"),
    ("darwin terminal: final persisted check dropped", DT,
     replace(TERMINAL_FINAL_PERSISTED_LINES, ""), "E_TERMINAL_PERSISTED"),
    ("darwin terminal: persisted check before the compare", DT,
     move_before(TERMINAL_FINAL_PERSISTED_LINES, TERMINAL_COMPARE_LINES),
     "E_TERMINAL_PERSISTED"),
    ("darwin terminal: early row-evidence refusal dropped", DT,
     replace(TERMINAL_EARLY_EVIDENCE_LINES, ""),
     "E_TERMINAL_EARLY_EVIDENCE"),
    ("darwin terminal: row-evidence refusal after the resolver open", DT,
     move_before(TERMINAL_RESOLVER_OPEN_LINES, TERMINAL_EARLY_EVIDENCE_LINES),
     "E_TERMINAL_EARLY_EVIDENCE"),
    ("darwin terminal: quiesce_missing_closed dropped", DT, replace(
        "      rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed"
        " (runtime,\n"
        "              &key, drain_timeout_us, &quiescence);\n",
        "      rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("darwin terminal: check_runtime dropped", DT, replace(
        "    rc = check_runtime (runtime, &key);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("promote: Apple arm dropped", PR, drop_apple_arm, "E_PROMOTE_ARMS"),
    ("promote: Darwin step called twice", PR, replace(
        "             expected_revision, drain_timeout_us, out_committed);\n"
        "#else",
        "             expected_revision, drain_timeout_us, out_committed);\n"
        "  rc = darwin_promote_selected (policy, fact_root, runtime,"
        " operation_uuid, expected_revision, drain_timeout_us,"
        " out_committed);\n#else"), "E_PROMOTE_ROUTE"),
    ("promote: Apple arm calls the store promotion", PR, replace(
        "             expected_revision, drain_timeout_us, out_committed);\n"
        "#else",
        "             expected_revision, drain_timeout_us, out_committed);\n"
        "  rc = wyl_policy_store_graph_restore_selected_promote_with_effect"
        " (policy, row, &before, darwin_promote_effect, &effect,"
        " &result);\n#else"), "E_PROMOTE_DIRECT"),
    ("promote: Linux arm calls the Darwin step", PR, replace(
        "  return rc;\n#endif",
        "  rc = darwin_promote_selected (policy, fact_root, runtime,"
        " operation_uuid, expected_revision, drain_timeout_us,"
        " out_committed);\n  return rc;\n#endif"), "E_PROMOTE_LEAK"),
    ("promote: Linux arm passes the Darwin effect", PR, replace(
        "          (policy, row, &before, promote_selected_terminal_effect,",
        "          (policy, row, &before, darwin_promote_effect,"),
     "E_PROMOTE_LEAK"),
    ("darwin promote: provenance load dropped", DP,
     replace(PROMOTE_PROVENANCE_LINES, ""), "E_ROUTE_HELPER"),
    ("darwin promote: ACTIVE loader swapped in", DP, replace(
        "    rc = graph_selected_provenance_load (policy,",
        "    rc = graph_provenance_load (policy,"), "E_ROUTE_HELPER"),
    ("darwin promote: ACTIVE loader beside", DP, replace(
        PROMOTE_PROVENANCE_LINES,
        PROMOTE_PROVENANCE_LINES
        + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = graph_provenance_load (policy, &journal, row,"
        " &provenance);\n"), "E_PROMOTE_CALLS"),
    ("darwin promote: rebind called directly", DP, replace(
        PROMOTE_SHAPE_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_darwin_evidence_rebind (&expected, uuid,"
        " old_uuid, object, &rebuilt);\n" + PROMOTE_SHAPE_LINES),
     "E_PROMOTE_CALLS"),
    ("darwin promote: shape dropped", DP,
     replace(PROMOTE_SHAPE_LINES, ""), "E_PROMOTE_CALLS"),
    ("darwin promote: shape after the store promotion", DP,
     move_before(PROMOTE_SHAPE_LINES, PROMOTE_UNSEAL_LINES),
     "E_PROMOTE_ORDER"),
    ("darwin promote: recheck dropped", DP,
     replace(PROMOTE_RECHECK_LINES, ""), "E_ROUTE_HELPER"),
    ("darwin promote: recheck before the shape", DP,
     move_before(PROMOTE_RECHECK_LINES, PROMOTE_SHAPE_LINES),
     "E_PROMOTE_PERSISTED"),
    ("darwin promote: recheck after the store promotion", DP,
     move_before(PROMOTE_RECHECK_LINES, PROMOTE_UNSEAL_LINES),
     "E_PROMOTE_PERSISTED"),
    ("darwin promote: Linux effect passed", DP, replace(
        "darwin_promote_effect, &effect,",
        "promote_selected_terminal_effect, &effect,"), "E_PROMOTE_EFFECT"),
    ("darwin promote: current row passed", DP, replace(
        "          (policy, row, &before, darwin_promote_effect,",
        "          (policy, current, &before, darwin_promote_effect,"),
     "E_PROMOTE_EFFECT"),
    ("darwin promote: DUAL accepted", DP, replace(
        TERMINAL_SHAPE_TEST,
        "shape == WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID"),
     "E_PROMOTE_SHAPE"),
    ("darwin promote: DUAL named", DP, replace(
        TERMINAL_SHAPE_TEST,
        TERMINAL_SHAPE_TEST
        + "\n      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL"),
     "E_PROMOTE_SHAPE"),
    ("darwin promote: early row-evidence refusal dropped", DP,
     replace(FINALIZE_EARLY_EVIDENCE_LINES, ""), "E_PROMOTE_EARLY_EVIDENCE"),
    ("darwin promote: row-evidence refusal after the resolver open", DP,
     move_before(FINALIZE_RESOLVER_OPEN_LINES, FINALIZE_EARLY_EVIDENCE_LINES),
     "E_PROMOTE_EARLY_EVIDENCE"),
    ("darwin promote: cleanup executed", DP, replace(
        PROMOTE_RECHECK_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_restore_darwin_selected_cleanup_execute"
        " (&resolver, &directory, lease, uuid, &evidence, operation_uuid,"
        " replacement, &old_main, &new_main, size);\n"
        + PROMOTE_RECHECK_LINES), "E_PROMOTE_CALLS"),
    ("darwin promote: FINALIZE completion added", DP, replace(
        PROMOTE_RECHECK_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_policy_store_graph_restore_selected_finalize_with_effect"
        " (policy, row, &before, &after, darwin_finalize_effect, &effect,"
        " &result);\n" + PROMOTE_RECHECK_LINES), "E_PROMOTE_CALLS"),
    ("darwin promote: compare added", DP, replace(
        PROMOTE_RECHECK_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_directory_compare_darwin_replacement_evidence"
        " (&directory, row->replacement_uuid, &identity, size, checksum,"
        " &expected);\n" + PROMOTE_RECHECK_LINES), "E_PROMOTE_CALLS"),
    ("darwin promote: unseal dropped", DP, replace(
        "restore_unseal_graph (", "restore_keep_sealed ("), "E_ROUTE_HELPER"),
    ("darwin promote: receipt lookup dropped", DP, replace(
        "wyl_policy_store_offline_restore_receipt_lookup (",
        "receipt_unread ("), "E_ROUTE_HELPER"),
    ("darwin promote: unseal before the store promotion", DP, replace(
        PROMOTE_STORE_LINES,
        "  rc = restore_unseal_graph (policy, fact_root, runtime, tenant,"
        " graph, drain_timeout_us);\n" + PROMOTE_STORE_LINES),
     "E_PROMOTE_ORDER"),
    ("promote effect: compare dropped", PE,
     replace(PROMOTE_EFFECT_COMPARE_LINES, ""), "E_ROUTE_HELPER"),
    ("promote effect: shape dropped", PE,
     replace(PROMOTE_EFFECT_SHAPE_LINES, ""), "E_ROUTE_HELPER"),
    ("promote effect: Linux shape swapped in", PE, replace(
        "          (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open"
        "\n",
        "          (wyl_fact_graph_restore_selected_cleanup_shape_open\n"),
     "E_ROUTE_HELPER"),
    ("promote effect: check_runtime dropped", PE, replace(
        "    rc = check_runtime (effect->runtime, effect->key);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_ROUTE_HELPER"),
    ("promote effect: compare before the shape", PE,
     move_before(PROMOTE_EFFECT_COMPARE_LINES, PROMOTE_EFFECT_SHAPE_LINES),
     "E_PROMOTE_EFFECT_ORDER"),
    ("promote effect: evidence check dropped", PE,
     replace(PROMOTE_EFFECT_EVIDENCE_LINES, ""),
     "E_PROMOTE_EFFECT_EVIDENCE"),
    ("promote effect: row reloaded", PE, replace(
        PROMOTE_EFFECT_SHAPE_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_policy_store_graph_restore_replacement_load (policy,"
        " operation_uuid, &row);\n" + PROMOTE_EFFECT_SHAPE_LINES),
     "E_PROMOTE_EFFECT_REENTERS"),
    ("promote effect: selected provenance reloaded", PE, replace(
        PROMOTE_EFFECT_SHAPE_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = graph_selected_provenance_load (policy, journal, current,"
        " &provenance);\n" + PROMOTE_EFFECT_SHAPE_LINES),
     "E_PROMOTE_EFFECT_REENTERS"),
    ("promote effect: DUAL accepted", PE, replace(
        TERMINAL_SHAPE_TEST,
        "shape == WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID"),
     "E_PROMOTE_SHAPE"),
    ("promote effect: cleanup executed beside the shape", PE, replace(
        PROMOTE_EFFECT_SHAPE_LINES,
        PROMOTE_EFFECT_SHAPE_LINES
        + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_restore_darwin_selected_cleanup_execute"
        " (effect->resolver, effect->directory, effect->lease, uuid,"
        " &evidence, operation_uuid, replacement, &old_main, &new_main,"
        " size);\n"), "E_PROMOTE_EFFECT_MUTATES"),
    ("promote effect: check_finalized_persisted called", PE, replace(
        PROMOTE_EFFECT_SHAPE_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = check_finalized_persisted (policy, operation_uuid, encoded,"
        " current, journal);\n" + PROMOTE_EFFECT_SHAPE_LINES),
     "E_PROMOTE_EFFECT_REENTERS"),
    ("promote effect: check_policy called", PE, replace(
        PROMOTE_EFFECT_SHAPE_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = check_policy (policy, journal, current);\n"
        + PROMOTE_EFFECT_SHAPE_LINES), "E_PROMOTE_EFFECT_REENTERS"),
    ("promote effect: ACTIVE provenance loaded", PE, replace(
        PROMOTE_EFFECT_SHAPE_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = graph_provenance_load (policy, journal, current,"
        " &provenance);\n" + PROMOTE_EFFECT_SHAPE_LINES),
     "E_PROMOTE_EFFECT_REENTERS"),
    ("promote effect: unseal called", PE, replace(
        PROMOTE_EFFECT_SHAPE_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = restore_unseal_graph (policy, fact_root, runtime, tenant,"
        " graph, drain_timeout_us);\n" + PROMOTE_EFFECT_SHAPE_LINES),
     "E_PROMOTE_EFFECT_REENTERS"),
    ("promote effect: local helper reads the store", PE,
     effect_peek(EFFECT_PEEK_STORE), "E_PROMOTE_EFFECT_REENTERS"),
    ("promote effect: local helper reads the store transitively", PE,
     effect_peek(EFFECT_PEEK_TRANSITIVE), "E_PROMOTE_EFFECT_REENTERS"),
    ("published: Apple arm dropped", PP, drop_apple_arm, "E_PUBLISHED_ARMS"),
    ("published: Apple arm calls the promotion instead", PP, replace(
        "  return darwin_published_prove_terminal (policy, fact_root,"
        " runtime,\n",
        "  return darwin_promote_selected (policy, fact_root, runtime,\n"),
     "E_PUBLISHED_ROUTE"),
    ("published: Apple arm looks up the receipt", PP, replace(
        PUBLISHED_ARM_CALL,
        "             finalized, drain_timeout_us, out_committed);\n"
        "  rc = wyl_policy_store_offline_restore_receipt_lookup (policy,"
        " finalized->operation_uuid, &receipt);\n#else"),
     "E_PUBLISHED_DIRECT"),
    ("published: Apple arm unseals", PP, replace(
        PUBLISHED_ARM_CALL,
        "             finalized, drain_timeout_us, out_committed);\n"
        "  rc = restore_unseal_graph (policy, fact_root, runtime, tenant,"
        " graph, drain_timeout_us);\n#else"), "E_PUBLISHED_DIRECT"),
    ("published: Linux arm calls the Darwin proof", PP, replace(
        "  return rc;\n#endif",
        "  rc = darwin_published_prove_terminal (policy, fact_root, runtime,"
        " finalized, drain_timeout_us, out_committed);\n"
        "  return rc;\n#endif"), "E_PUBLISHED_LEAK"),
    ("darwin published: receipt lookup dropped", DB, replace(
        "wyl_policy_store_offline_restore_receipt_lookup (",
        "receipt_unread ("), "E_ROUTE_HELPER"),
    ("darwin published: handoff mark dropped", DB, replace(
        "wyl_fact_offline_restore_journal_mark_lifecycle_handoff (",
        "journal_left_unhanded ("), "E_ROUTE_HELPER"),
    ("darwin published: graph authority read dropped", DB, replace(
        "wyl_policy_store_read_graph_authority (",
        "authority_unread ("), "E_ROUTE_HELPER"),
    ("darwin published: unseal dropped", DB, replace(
        "restore_unseal_graph (", "restore_keep_sealed ("), "E_ROUTE_HELPER"),
    ("darwin published: store published proof added", DB, published_added(
        "wyl_policy_store_graph_restore_published_prove (policy, &record,"
        " &published)"), "E_PUBLISHED_CALLS"),
    ("darwin published: row loaded", DB, published_added(
        "wyl_policy_store_graph_restore_replacement_load (policy,"
        " finalized->operation_uuid, &row)"), "E_PUBLISHED_CALLS"),
    ("darwin published: journal loaded", DB, published_added(
        "wyl_fact_offline_restore_journal_store_load (policy,"
        " finalized->operation_uuid, &journal)"), "E_PUBLISHED_CALLS"),
    ("darwin published: selected provenance loaded", DB, published_added(
        "graph_selected_provenance_load (policy, finalized, row,"
        " &provenance)"), "E_PUBLISHED_CALLS"),
    ("darwin published: TERMINAL proved", DB, published_added(
        "wyl_fact_graph_restore_darwin_selected_cleanup_shape_open"
        " (&resolver, &directory, lease, uuid, &evidence, operation_uuid,"
        " replacement, &old_main, &new_main, size, &shape)"),
     "E_PUBLISHED_CALLS"),
    ("darwin published: bytes compared", DB, published_added(
        "wyl_fact_graph_directory_compare_darwin_replacement_evidence"
        " (&directory, replacement, &identity, size, checksum, &expected)"),
     "E_PUBLISHED_CALLS"),
    ("darwin published: store promotion added", DB, published_added(
        "wyl_policy_store_graph_restore_selected_promote_with_effect"
        " (policy, row, &before, darwin_promote_effect, &effect, &result)"),
     "E_PUBLISHED_MUTATES"),
    ("darwin published: FINALIZED predicate dropped", DB,
     replace(PUBLISHED_PREDICATE_LINES, ""), "E_PUBLISHED_FINALIZED"),
    ("darwin published: FINALIZED predicate after the lookup", DB,
     move_before(PUBLISHED_PREDICATE_LINES, PUBLISHED_NO_RECEIPT_LINES),
     "E_PUBLISHED_FINALIZED"),
    ("darwin published: missing receipt not refused", DB,
     replace(PUBLISHED_NO_RECEIPT_LINES, ""), "E_PUBLISHED_NO_RECEIPT"),
    ("darwin published: unseal before the marks", DB,
     move_before(PUBLISHED_UNSEAL_LINES, PUBLISHED_MARK_LINES),
     "E_PUBLISHED_ORDER"),
    ("darwin published: authority read after the unseal", DB,
     move_before(PUBLISHED_AUTHORITY_LINES,
                 "  if (rc != WYRELOG_E_OK)\n"
                 "    wyl_fact_offline_restore_journal_clear"
                 " (out_committed);\n"), "E_PUBLISHED_ORDER"),
    ("select resume: gate back to #ifndef __linux__", SR, replace(
        SELECT_RESUME_GATE_LINE, "#ifndef __linux__\n"),
     "E_SELECT_RESUME_GATE"),
    ("select resume: gate refusal returns OK", SR, replace(
        SELECT_RESUME_REFUSAL_LINES,
        "  (void) drain_timeout_us;\n  return WYRELOG_E_OK;\n#else\n"),
     "E_SELECT_RESUME_GATE"),
    ("select resume: gate refusal returns OK early", SR, replace(
        SELECT_RESUME_REFUSAL_LINES,
        "  (void) drain_timeout_us;\n  if (drain_timeout_us > 0)\n"
        "    return WYRELOG_E_OK;\n  return WYRELOG_E_POLICY;\n#else\n"),
     "E_SELECT_RESUME_GATE"),
    ("select resume: #ifndef __linux__ inside the shared arm", SR, replace(
        SELECT_RESUME_STEP_LINES, "#ifndef __linux__\n    (void) deadline;\n"
        "#endif\n" + SELECT_RESUME_STEP_LINES), "E_SELECT_RESUME_GATE"),
    ("select resume: gate refusal calls selection", SR, replace(
        SELECT_RESUME_REFUSAL_LINES,
        "  (void) drain_timeout_us;\n"
        "  (void) wyl_fact_offline_restore_graph_commit_select_replacement_run"
        " (policy, fact_root, runtime, operation_uuid, expected_revision, 0,"
        " out_committed);\n"
        "  return WYRELOG_E_POLICY;\n#else\n"), "E_SELECT_RESUME_GATE"),
    ("select resume: Apple arm dropped", SR, replace(
        SELECT_RESUME_ARM_LINES, SELECT_RESUME_LINUX_LINES),
     "E_SELECT_RESUME_ARMS"),
    ("select resume: another conditional in the shared arm", SR, replace(
        SELECT_RESUME_STEP_LINES, "#ifdef G_OS_WIN32\n    (void) deadline;\n"
        "#endif\n" + SELECT_RESUME_STEP_LINES), "E_SELECT_RESUME_ARMS"),
    ("select resume: Apple arm calls the Linux prove", SR, replace(
        "      rc = darwin_selected_namespace_prove (",
        "      rc = selected_replacement_namespace_prove ("),
     "E_SELECT_RESUME_ROUTE"),
    ("select resume: Apple arm accepts", SR, replace(
        SELECT_RESUME_DARWIN_LINES, "      rc = WYRELOG_E_OK;\n"),
     "E_SELECT_RESUME_ROUTE"),
    ("select resume: Linux arm calls the Darwin prove", SR, replace(
        "      rc = selected_replacement_namespace_prove (",
        "      rc = darwin_selected_namespace_prove ("),
     "E_SELECT_RESUME_LEAK"),
    ("select resume: Darwin prove called again in the loop", SR, replace(
        SELECT_RESUME_STEP_LINES,
        "    rc = darwin_selected_namespace_prove (policy, fact_root,"
        " runtime, operation_uuid, revision, remaining, canonical, row);\n"
        + SELECT_RESUME_STEP_LINES), "E_SELECT_RESUME_LEAK"),
    ("select resume: companion step dropped", SR, replace(
        "rc = wyl_fact_offline_restore_graph_commit_companion_recover\n",
        "rc = companion_left_alone\n"), "E_SELECT_RESUME_STEPS"),
    ("select resume: loop selects directly as well", SR, replace(
        SELECT_RESUME_STEP_LINES,
        "    rc = darwin_select_replacement (policy, fact_root, runtime,"
        " operation_uuid, revision, remaining, &selected);\n"
        + SELECT_RESUME_STEP_LINES), "E_SELECT_RESUME_DIRECT"),
    ("select resume: loop compares directly", SR, replace(
        SELECT_RESUME_STEP_LINES,
        "    rc = wyl_fact_graph_directory_compare_darwin_replacement_evidence"
        " (&directory, replacement_uuid, &identity, size, checksum,"
        " &expected);\n" + SELECT_RESUME_STEP_LINES),
     "E_SELECT_RESUME_DIRECT"),
    ("selected prove: final recheck dropped", SP, replace(
        "check_finalized_persisted (", "check_nothing_persisted ("),
     "E_ROUTE_HELPER"),
    ("selected prove: ACTIVE provenance instead", SP, replace(
        "graph_selected_provenance_load (", "graph_provenance_load ("),
     "E_ROUTE_HELPER"),
    ("selected prove: snapshot predicate dropped", SP, replace(
        "selected_replacement_snapshot_valid (", "snapshot_assumed ("),
     "E_ROUTE_HELPER"),
    ("selected prove: provenance loaded twice", SP, replace(
        SELECTED_PROVE_PROVENANCE_LINES,
        SELECTED_PROVE_PROVENANCE_LINES + SELECTED_PROVE_PROVENANCE_LINES),
     "E_SELECTED_PROVE_CALLS"),
    ("selected prove: compare dropped", SP, replace(
        SELECTED_PROVE_COMPARE_LINES, ""), "E_SELECTED_PROVE_CALLS"),
    ("selected prove: check_persisted added", SP, selected_added(
        "check_persisted (policy, operation_uuid, encoded, row, &journal)"),
     "E_SELECTED_PROVE_CALLS"),
    ("selected prove: check_policy added", SP, selected_added(
        "check_policy (policy, &journal, row)"), "E_SELECTED_PROVE_CALLS"),
    ("selected prove: rebind added", SP, selected_added(
        "wyl_fact_graph_darwin_evidence_rebind (&expected, uuid, old, object,"
        " &rebuilt)"), "E_SELECTED_PROVE_CALLS"),
    ("selected prove: compare before the shape", SP, move_before(
        SELECTED_PROVE_COMPARE_LINES, SELECTED_PROVE_SHAPE_LINES),
     "E_SELECTED_PROVE_ORDER"),
    ("selected prove: cleanup executed", SP, selected_added(
        "wyl_fact_graph_restore_darwin_selected_cleanup_execute (&resolver,"
        " &directory, lease, uuid, &evidence, operation_uuid, replacement,"
        " &old_main, &new_main, size)"), "E_SELECTED_PROVE_MUTATES"),
    ("selected prove: store selection added", SP, selected_added(
        "wyl_policy_store_graph_restore_select_with_effect (policy, row,"
        " &before, &after, darwin_companion_effect, &effect, &result)"),
     "E_SELECTED_PROVE_MUTATES"),
    ("selected prove: journal CAS added", SP, selected_added(
        "wyl_fact_offline_restore_journal_store_cas (policy, &before,"
        " &after)"), "E_SELECTED_PROVE_MUTATES"),
    ("selected prove: TERMINAL accepted", SP, replace(
        "shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL",
        "shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL"),
     "E_SELECTED_PROVE_SHAPE"),
    ("selected prove: DUAL test dropped", SP, replace(
        SELECTED_PROVE_DUAL_LINES, ""), "E_SELECTED_PROVE_SHAPE"),
    ("selected prove: compare without the refusal mapping", SP, replace(
        "    rc = darwin_post_publish_refusal\n          ("
        + COMPARE_CALL + "\n", "    rc = (" + COMPARE_CALL + "\n"),
     "E_SELECTED_PROVE_REFUSAL"),
    ("selected prove: shape without the refusal mapping", SP, replace(
        "    rc = darwin_post_publish_refusal\n          ("
        + CLEANUP_SHAPE_CALL + "\n", "    rc = (" + CLEANUP_SHAPE_CALL + "\n"),
     "E_SELECTED_PROVE_REFUSAL"),
    ("selected prove: open_directory without the refusal mapping", SP,
     replace(SELECTED_PROVE_OPEN_LINES,
             "    rc = wyl_fact_graph_resolver_open_directory\n"
             "              (&resolver, &locator, FALSE, &directory);\n"),
     "E_SELECTED_PROVE_REFUSAL"),
    ("selected prove: v2 quiescence", SP, replace(
        "row, TRUE, &key", "row, FALSE, &key"), "E_SELECTED_PROVE_QUIESCE"),
    ("selected prove: TRUE passed elsewhere", SP, replace(
        "operation_uuid, encoded, row, TRUE, &key, timeout_us,",
        "operation_uuid, encoded, row, FALSE, &key, TRUE,"),
     "E_SELECTED_PROVE_QUIESCE"),
    ("selected prove: evidence test after the resolver open", SP,
     move_before(SELECTED_PROVE_EVIDENCE_LINES, SELECTED_PROVE_KEY_LINES),
     "E_SELECTED_PROVE_EARLY_EVIDENCE"),
    ("selected prove: final recheck before the compare", SP, move_before(
        SELECTED_PROVE_PERSISTED_LINES, SELECTED_PROVE_COMPARE_LINES),
     "E_SELECTED_PROVE_PERSISTED"),
    ("restore unseal: back to the operator unseal", RU, replace(
        "wyl_fact_graph_unseal_recovery_with_root_lease (",
        "wyl_fact_graph_unseal_with_root_lease ("),
     "E_RESTORE_UNSEAL_RECOVERY"),
    ("restore unseal: recovery call dropped", RU, replace(
        "wyl_fact_graph_unseal_recovery_with_root_lease (",
        "restore_left_sealed ("), "E_RESTORE_UNSEAL_RECOVERY"),
    ("restore unseal: recovery called twice", RU, restore_unseal_added(
        "wyl_fact_graph_unseal_recovery_with_root_lease (policy, fact_root,"
        " root_lease, &context.info, runtime, drain_timeout_us, &outcome)"),
     "E_RESTORE_UNSEAL_RECOVERY"),
    ("restore unseal: test unseal added", RU, restore_unseal_added(
        "wyl_fact_graph_unseal_for_test (policy, fact_root, &context.info,"
        " runtime, drain_timeout_us, &outcome)"),
     "E_RESTORE_UNSEAL_RECOVERY"),
    ("restore unseal: bounded unseal added", RU, restore_unseal_added(
        "wyl_fact_graph_unseal_with_root_lease_bounded (policy, fact_root,"
        " root_lease, &context.info, runtime, drain_timeout_us, job,"
        " &outcome)"), "E_RESTORE_UNSEAL_RECOVERY"),
    ("restore unseal: store unseal added", RU, restore_unseal_added(
        "wyl_policy_store_unseal_fact_graph_with_result (policy, tenant_id,"
        " graph_id, &result)"), "E_RESTORE_UNSEAL_RECOVERY"),
    ("tenant v8: POLICY skipped without the operator read",
     TENANT_V8_TAIL, replace(
         "    if (rc == WYRELOG_E_POLICY)\n"
         "      rc = tenant_v8_operator_state (policy, journal.tenant_id,\n"
         "              graph->graph_id);\n",
         "    if (rc == WYRELOG_E_POLICY)\n      rc = WYRELOG_E_OK;\n"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: operator read on every answer", TENANT_V8_TAIL, replace(
        "    if (rc == WYRELOG_E_POLICY)\n",
        "    if (rc != WYRELOG_E_OK)\n"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: tail unseals a skipped graph", TENANT_V8_TAIL, replace(
        "              graph->graph_id);\n  }\n",
        "              graph->graph_id);\n"
        "    wyl_policy_store_unseal_fact_graph (policy, journal.tenant_id,"
        " graph->graph_id);\n  }\n"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: operator read accepts ACTIVE", TENANT_V8_OPERATOR, replace(
        "WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED",
        "WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: operator read skips the authority", TENANT_V8_OPERATOR,
     replace("wyl_policy_store_read_graph_authority",
             "wyl_policy_store_read_graph_cached"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: operator read transitions the graph", TENANT_V8_OPERATOR,
     replace("  wyl_policy_graph_authority_record_free (authority);\n",
             "  wyl_policy_store_transition_graph_authority (policy);\n"
             "  wyl_policy_graph_authority_record_free (authority);\n"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: operator read also accepts ACTIVE", TENANT_V8_OPERATOR,
     replace("      || authority->lifecycle_state =="
             " WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED;\n",
             "      || authority->lifecycle_state =="
             " WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED\n"
             "      || authority->lifecycle_state =="
             " WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE;\n"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: operator read answers OK unconditionally",
     TENANT_V8_OPERATOR, replace(
         "  WylPolicyGraphAuthorityRecord *authority = NULL;\n",
         "  return WYRELOG_E_OK;\n"
         "  WylPolicyGraphAuthorityRecord *authority = NULL;\n"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: operator read turns a failed read into OK",
     TENANT_V8_OPERATOR, replace(
         "  if (rc != WYRELOG_E_OK)\n    return rc;\n",
         "  if (rc != WYRELOG_E_OK)\n    return WYRELOG_E_OK;\n"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: operator read turns a failed read into POLICY",
     TENANT_V8_OPERATOR, replace(
         "  if (rc != WYRELOG_E_OK)\n    return rc;\n",
         "  if (rc != WYRELOG_E_OK)\n    return WYRELOG_E_POLICY;\n"),
     "E_TENANT_V8_OPERATOR_STATE"),
    ("tenant v8: absorb closes checked", TENANT_V8_ABSORB, replace(
        "wyl_fact_store_close_final (store)",
        "wyl_fact_store_close_checked (store)"),
     "E_TENANT_V8_ABSORB_CLOSE"),
    ("tenant v8: absorb closes void", TENANT_V8_ABSORB, replace(
        "  rc = wyl_fact_store_close_final (store);\n",
        "  wyl_fact_store_close (store);\n"),
     "E_TENANT_V8_ABSORB_CLOSE"),
    ("tenant v8: absorb closes twice", TENANT_V8_ABSORB, replace(
        "  rc = wyl_fact_store_close_final (store);\n",
        "  rc = wyl_fact_store_close_checked (store);\n"
        "  rc = wyl_fact_store_close_final (store);\n"),
     "E_TENANT_V8_ABSORB_CLOSE"),
    ("restore unseal: early accept skips the policy read", RU, replace(
        "restore_unseal_policy_active (&context,",
        "restore_unseal_skip_policy (&context,"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: accept before the policy read", RU, replace(
        "      gboolean active = FALSE;\n",
        "      goto done;\n      gboolean active = FALSE;\n"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: policy read drops the lifecycle test",
     "restore_unseal_policy_active", replace(
         "WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE",
         "WYL_POLICY_GRAPH_LIFECYCLE_SEALED"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: policy read ignores the seal bit",
     "restore_unseal_policy_active", replace(
         "!authority->sealed_compatibility",
         "authority->sealed_compatibility"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: early accept on a negative read", RU, replace(
        "if (policy_rc != WYRELOG_E_OK || active) {",
        "if (policy_rc != WYRELOG_E_OK || !active) {"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: early accept swallows a read error", RU, replace(
        "        rc = policy_rc;\n", "        rc = WYRELOG_E_OK;\n"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: early accept always", RU, replace(
        "if (policy_rc != WYRELOG_E_OK || active) {",
        "if (policy_rc != WYRELOG_E_OK || TRUE) {"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: policy read takes a vanished row as active",
     "restore_unseal_policy_active", replace(
         "  if (rc == WYRELOG_E_NOT_FOUND)\n    return WYRELOG_E_OK;\n",
         "  if (rc == WYRELOG_E_NOT_FOUND) {\n    *out_active = TRUE;\n"
         "    return WYRELOG_E_OK;\n  }\n"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: policy read joins its tests with or",
     "restore_unseal_policy_active", replace(
         "WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE\n      &&",
         "WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE\n      ||"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: policy read skips the authority",
     "restore_unseal_policy_active", replace(
         "wyl_policy_store_read_graph_authority",
         "wyl_policy_store_read_graph_cached"),
     "E_RESTORE_UNSEAL_EARLY_ACCEPT"),
    ("restore unseal: authority transition added", RU, restore_unseal_added(
        "wyl_policy_store_transition_graph_authority (policy, tenant_id,"
        " graph_id, from, to, error, generation, reconciliation, &result)"),
     "E_RESTORE_UNSEAL_RECOVERY"),
    ("tenant bind all: gate back to #ifndef __linux__", TENANT_BIND_ALL_RUN,
     replace(TENANT_BIND_ALL_GATE + "\n", "#ifndef __linux__\n"),
     "E_TENANT_BIND_ALL_GATE"),
    ("tenant bind all: gate refusal returns OK", TENANT_BIND_ALL_RUN,
     replace("  (void) drain_timeout_us;\n  return WYRELOG_E_POLICY;\n",
             "  (void) drain_timeout_us;\n  return WYRELOG_E_OK;\n"),
     "E_TENANT_BIND_ALL_GATE"),
    ("tenant bind all: store load before the gate", TENANT_BIND_ALL_RUN,
     replace(TENANT_BIND_ALL_GATE + "\n",
             "  WylPolicyOfflineRestoreRecord *early = NULL;\n"
             "  (void) wyl_policy_store_offline_restore_load (policy,"
             " operation_uuid,\n      &early);\n" + TENANT_BIND_ALL_GATE
             + "\n"),
     "E_TENANT_BIND_ALL_GATE"),
    ("tenant bind all: journal load before the gate", TENANT_BIND_ALL_RUN,
     replace(TENANT_BIND_ALL_GATE + "\n",
             "  WylFactOfflineRestoreJournal early = { 0 };\n"
             "  (void) wyl_fact_offline_restore_journal_store_load (policy,"
             " operation_uuid,\n      &early);\n" + TENANT_BIND_ALL_GATE
             + "\n"),
     "E_TENANT_BIND_ALL_GATE"),
    ("tenant bind all: an Apple refusal in the shared arm",
     TENANT_BIND_ALL_RUN, replace(
         "  gboolean seen_unbound = FALSE;\n",
         "#ifdef __APPLE__\n  rc = WYRELOG_E_POLICY;\n#endif\n"
         "  gboolean seen_unbound = FALSE;\n"),
     "E_TENANT_BIND_ALL_SHARED"),
    ("tenant bind all: a __linux__ arm in the shared arm",
     TENANT_BIND_ALL_RUN, replace(
         "  gboolean seen_unbound = FALSE;\n",
         "#ifdef __linux__\n  (void) 0;\n#endif\n"
         "  gboolean seen_unbound = FALSE;\n"),
     "E_TENANT_BIND_ALL_SHARED"),
    ("tenant bind all: opens a graph directory itself", TENANT_BIND_ALL_RUN,
     replace("  gboolean seen_unbound = FALSE;\n",
             "  WylFactGraphDirectory *dir = NULL;\n"
             "  rc = wyl_policy_store_open_fact_graph_directory (policy,"
             " fact_root,\n      &dir);\n"
             "  gboolean seen_unbound = FALSE;\n"),
     "E_TENANT_BIND_ALL_SHARED"),
    ("tenant bind all: loads the evidence itself", TENANT_BIND_ALL_RUN,
     replace("  gboolean seen_unbound = FALSE;\n",
             "  rc = tenant_darwin_provenance_load_all (policy, &current,"
             " NULL, 0);\n  gboolean seen_unbound = FALSE;\n"),
     "E_TENANT_BIND_ALL_SHARED"),
    ("tenant bind all: prove-bound run dropped", TENANT_BIND_ALL_RUN,
     replace("    rc = tenant_bind_provisioned_old_run (policy, fact_root,"
             " runtime,\n",
             "    rc = tenant_bind_skipped (policy, fact_root, runtime,\n"),
     "E_TENANT_BIND_ALL_PROVE"),
    ("tenant bind all: prove-bound run with FALSE", TENANT_BIND_ALL_RUN,
     replace("            remaining, &proven, TRUE);\n",
             "            remaining, &proven, FALSE);\n"),
     "E_TENANT_BIND_ALL_PROVE"),
    ("tenant bind all: a second prove-bound run", TENANT_BIND_ALL_RUN,
     replace("            remaining, &proven, TRUE);\n",
             "            remaining, &proven, TRUE);\n"
             "    rc = tenant_bind_provisioned_old_run (policy, fact_root,"
             " runtime,\n            operation_uuid, first->graph_id,"
             " current.revision,\n            remaining, &proven, FALSE);\n"),
     "E_TENANT_BIND_ALL_PROVE"),
    ("tenant bind all: final version check dropped", TENANT_BIND_ALL_RUN,
     replace("      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION)\n"
             "    rc = WYRELOG_E_POLICY;\n  if (rc == WYRELOG_E_OK) {\n",
             "      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION)\n"
             "    (void) 0;\n  if (rc == WYRELOG_E_OK) {\n"),
     "E_TENANT_BIND_ALL_PROVE"),
    ("tenant bind: gate back to #ifndef __linux__", TENANT_BIND_RUN, replace(
        TENANT_BIND_GATE_LINE, "#ifndef __linux__\n"), "E_TENANT_BIND_GATE"),
    ("tenant bind: gate refusal returns OK", TENANT_BIND_RUN, replace(
        TENANT_BIND_GATE_LINE + "  (void) drain_timeout_us;\n"
        "  return WYRELOG_E_POLICY;\n",
        TENANT_BIND_GATE_LINE + "  (void) drain_timeout_us;\n"
        "  return WYRELOG_E_OK;\n"), "E_TENANT_BIND_GATE"),
    ("tenant bind: journal load before the gate", TENANT_BIND_RUN, replace(
        TENANT_BIND_GATE_LINE,
        "  WylFactOfflineRestoreJournal early = { 0 };\n"
        "  (void) wyl_fact_offline_restore_journal_store_load (policy,"
        " operation_uuid,\n      &early);\n" + TENANT_BIND_GATE_LINE),
     "E_TENANT_BIND_GATE"),
    ("tenant bind: Apple arm calls the name-only capture", TENANT_BIND_PROVE,
     replace("    rc = tenant_darwin_capture_provisioned (held, &request,\n",
             "    rc = wyl_fact_artifact_transition_posix_capture_provisioned"
             " (held->provider,\n            active_uuid, &request,\n"),
     "E_TENANT_BIND_ARM"),
    ("tenant bind: Apple arm calls the evidence capture directly",
     TENANT_BIND_PROVE, replace(
         "#else\n",
         "  rc = wyl_fact_artifact_transition_posix_capture_provisioned"
         "_with_evidence (held->provider, active_uuid, evidence, &request,"
         " slot, &lifecycle, &snapshot, &ready);\n#else\n", 1),
     "E_TENANT_BIND_ARM"),
    ("tenant bind: stale UUID compare deleted", TENANT_BIND_PROVE, replace(
        TENANT_STALE_LINES, ""), "E_TENANT_BIND_ARM"),
    ("tenant bind: stale UUID is POLICY", TENANT_BIND_PROVE, replace(
        TENANT_STALE_LINES, TENANT_STALE_LINES.replace(
            "WYRELOG_E_BUSY", "WYRELOG_E_POLICY")), "E_TENANT_BIND_ARM"),
    ("tenant bind: stale UUID compare after the capture", TENANT_BIND_PROVE,
     lambda text: text.replace(TENANT_STALE_LINES, "", 1).replace(
         "#else\n", TENANT_STALE_LINES + "#else\n", 1),
     "E_TENANT_BIND_ARM"),
    ("tenant bind: Apple arm duplicated", TENANT_BIND_PROVE, replace(
        "  return rc;\n}\n",
        "#ifdef __APPLE__\n  rc = WYRELOG_E_OK;\n#endif\n  return rc;\n}\n"),
     "E_TENANT_BIND_ARM"),
    ("tenant bind: #else arm calls the helper", TENANT_BIND_PROVE, replace(
        "    rc = wyl_fact_artifact_transition_posix_capture_provisioned\n"
        "          (held->provider, active_uuid, &request,\n",
        "    rc = tenant_darwin_capture_provisioned (held, &request,\n"),
     "E_TENANT_BIND_ARM"),
    ("tenant capture: helper calls the plain capture", TENANT_CAPTURE,
     replace("  return wyl_fact_artifact_transition_posix_capture_provisioned"
             "_with_evidence\n           (held->provider,"
             " held->darwin_provisioning_uuid,\n"
             "             &held->darwin_evidence,",
             "  return wyl_fact_artifact_transition_posix_capture_provisioned"
             "\n           (held->provider, held->darwin_provisioning_uuid,"
             "\n"), "E_TENANT_CAPTURE_HELPER"),
    ("tenant capture: helper adds a plain observe", TENANT_CAPTURE, replace(
        "{\n  return",
        "{\n  (void) wyl_fact_artifact_transition_posix_observe"
        " (held->provider,\n      lifecycle, out_observation);\n  return"),
     "E_TENANT_CAPTURE_HELPER"),
    ("tenant capture: helper outside the Apple block", TENANT_CAPTURE,
     lambda text: "#endif\n#ifdef __linux__\n" + text,
     "E_TENANT_CAPTURE_HELPER"),
    ("tenant capture: helper in the #else of the Apple block",
     TENANT_CAPTURE, lambda text: "#else\n" + text,
     "E_TENANT_CAPTURE_HELPER"),
    ("tenant provenance: decode against the journal's UUID",
     TENANT_PROVENANCE, replace(
         "evidence_length, row->op_uuid, &held->darwin_evidence);",
         "evidence_length, graph->old_provisioning_uuid,"
         " &held->darwin_evidence);"), "E_TENANT_PROVENANCE"),
    ("tenant provenance: ACTIVE dropped", TENANT_PROVENANCE, replace(
        "  if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE\n"
        "      || evidence_bytes == NULL\n",
        "  if (evidence_bytes == NULL\n"), "E_TENANT_PROVENANCE"),
    ("tenant provenance: decode dropped", TENANT_PROVENANCE, replace(
        "  rc = wyl_fact_graph_darwin_evidence_decode (evidence_bytes,\n"
        "          evidence_length, row->op_uuid, &held->darwin_evidence);\n",
        ""), "E_TENANT_PROVENANCE"),
    ("tenant provenance: load outside the Apple block", TENANT_PROVENANCE,
     replace("#endif\n#ifdef __APPLE__\n", "#endif\n#ifdef __linux__\n"),
     "E_TENANT_PROVENANCE"),
    ("tenant bind: provenance load after the transaction", TENANT_BIND_RUN,
     lambda text: text.replace(TENANT_PROVENANCE_LOOP, "", 1).replace(
         "  for (guint i = 0; i < graph_count; i++) {\n",
         TENANT_PROVENANCE_LOOP
         + "  for (guint i = 0; i < graph_count; i++) {\n", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant bind: provenance load after the quiesce", TENANT_BIND_RUN,
     lambda text: text.replace(TENANT_PROVENANCE_LOOP, "", 1).replace(
         "  if (rc == WYRELOG_E_OK) {\n    if (prove_bound) {\n",
         TENANT_PROVENANCE_LOOP
         + "  if (rc == WYRELOG_E_OK) {\n    if (prove_bound) {\n", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant bind: provenance load outside an Apple arm", TENANT_BIND_RUN,
     replace(TENANT_PROVENANCE_LOOP, TENANT_PROVENANCE_LOOP.replace(
         "#ifdef __APPLE__\n", "#ifdef __linux__\n", 1)),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant bind: held evidence never cleared", TENANT_BIND_RUN, replace(
        "#ifdef __APPLE__\n    tenant_darwin_graph_clear (&held[i]);\n"
        "#endif\n", ""), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant bind: the old inline provenance loop", TENANT_BIND_RUN, replace(
        TENANT_LOAD_ALL_LINES,
        "  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++)\n"
        "    rc = tenant_darwin_provenance_load (policy, journal.tenant_id,\n"
        "            g_ptr_array_index (journal.graphs, i), &held[i]);\n"),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant provenance: load_all stops loading", TENANT_PROVENANCE, replace(
        "    rc = tenant_darwin_provenance_load (policy, journal->tenant_id,\n"
        "            g_ptr_array_index (journal->graphs, i), &held[i]);\n",
        "    rc = WYRELOG_E_OK;\n"), "E_TENANT_PROVENANCE"),
    ("tenant execute: helper calls the plain execute", TENANT_CAPTURE,
     replace("  return wyl_fact_artifact_transition_posix_execute_provisioned"
             "_with_evidence\n           (held->provider,"
             " held->darwin_provisioning_uuid,\n"
             "             &held->darwin_evidence, request, authorized,",
             "  return wyl_fact_artifact_transition_posix_execute_provisioned"
             "\n           (held->provider, held->darwin_provisioning_uuid,"
             "\n             request, authorized,"),
     "E_TENANT_EXECUTE_HELPER"),
    ("tenant execute: helper calls the evidence execute twice",
     TENANT_CAPTURE, replace(
         "    WylFactArtifactMainTransitionDurabilityEvidence *out_durability)"
         "\n{\n",
         "    WylFactArtifactMainTransitionDurabilityEvidence *out_durability)"
         "\n{\n  (void) wyl_fact_artifact_transition_posix_execute_provisioned"
         "_with_evidence\n    (held->provider, NULL, NULL, request,"
         " authorized, op, out_effect,\n      out_durability);\n"),
     "E_TENANT_EXECUTE_HELPER"),
    ("tenant execute: helper outside the Apple block", TENANT_CAPTURE,
     replace("}\n\nstatic wyrelog_error_t\ntenant_darwin_execute_provisioned",
             "}\n#endif\n#ifdef __linux__\nstatic wyrelog_error_t\n"
             "tenant_darwin_execute_provisioned"), "E_TENANT_EXECUTE_HELPER"),
    ("tenant step: gate back to #ifndef __linux__", TENANT_STEP_RUN, replace(
        TENANT_STEP_GATE_LINE, "#ifndef __linux__\n"), "E_TENANT_STEP_GATE"),
    ("tenant step: gate refusal returns OK", TENANT_STEP_RUN, replace(
        TENANT_STEP_GATE_LINE + TENANT_STEP_REFUSAL,
        TENANT_STEP_GATE_LINE + TENANT_STEP_REFUSAL.replace(
            "WYRELOG_E_POLICY", "WYRELOG_E_OK")), "E_TENANT_STEP_GATE"),
    ("tenant step: journal load before the gate", TENANT_STEP_RUN, replace(
        TENANT_STEP_GATE_LINE,
        "  WylFactOfflineRestoreJournal early = { 0 };\n"
        "  (void) wyl_fact_offline_restore_journal_store_load (policy,"
        " operation_uuid,\n      &early);\n" + TENANT_STEP_GATE_LINE),
     "E_TENANT_STEP_GATE"),
    ("tenant step: interim refusing PUBLISH re-added", TENANT_STEP_RUN,
     tenant_on_interim(lambda text: text), "E_TENANT_STEP_INTERIM_STALE"),
    ("tenant step: SYNC_PUBLISH_DIR alone refused", TENANT_STEP_RUN,
     tenant_on_interim(tenant_admitted(
         "RETAIN", "SYNC_ROLLBACK_FILE", "SYNC_RETAIN_DIR", "PUBLISH")),
     "E_TENANT_STEP_INTERIM_STALE"),
    ("tenant step: SYNC_STAGED dropped from the interim", TENANT_STEP_RUN,
     tenant_on_interim(tenant_interim(
         "RETAIN", "SYNC_ROLLBACK_FILE", "SYNC_RETAIN_DIR")),
     "E_TENANT_STEP_INTERIM"),
    ("tenant step: RETAIN listed twice", TENANT_STEP_RUN,
     tenant_on_interim(tenant_admitted(
         "RETAIN", "RETAIN", "SYNC_ROLLBACK_FILE", "SYNC_RETAIN_DIR")),
     "E_TENANT_STEP_INTERIM"),
    ("tenant step: interim returns OK", TENANT_STEP_RUN,
     tenant_on_interim(replace(
         TENANT_INTERIM_TEST + "    (void) drain_timeout_us;\n"
         "    return WYRELOG_E_POLICY;\n",
         TENANT_INTERIM_TEST + "    (void) drain_timeout_us;\n"
         "    return WYRELOG_E_OK;\n")), "E_TENANT_STEP_INTERIM"),
    ("tenant step: interim after the lease", TENANT_STEP_RUN,
     tenant_on_interim(lambda text: text.replace(
         TENANT_INTERIM_BLOCK, "", 1).replace(
         "  if (rc == WYRELOG_E_OK)\n    rc = wyl_fact_offline_restore_journal"
         "_store_load", TENANT_INTERIM_BLOCK + "  if (rc == WYRELOG_E_OK)\n"
         "    rc = wyl_fact_offline_restore_journal_store_load", 1)),
     "E_TENANT_STEP_INTERIM"),
    ("tenant step: interim after the journal load", TENANT_STEP_RUN,
     tenant_on_interim(lambda text: text.replace(
         TENANT_INTERIM_BLOCK, "", 1).replace(
         "  if (rc == WYRELOG_E_OK) {\n    held = g_try_new0",
         TENANT_INTERIM_BLOCK + "  if (rc == WYRELOG_E_OK) {\n"
         "    held = g_try_new0", 1)), "E_TENANT_STEP_INTERIM"),
    ("tenant step: every op admitted, refusal kept", TENANT_STEP_RUN,
     tenant_on_interim(tenant_admitted(
         "RETAIN", "SYNC_ROLLBACK_FILE", "SYNC_RETAIN_DIR", "PUBLISH",
         "SYNC_PUBLISH_DIR")), "E_TENANT_STEP_INTERIM"),
    ("tenant step: RETAIN dropped from the admitted list", TENANT_STEP_RUN,
     tenant_on_interim(tenant_admitted(
         "SYNC_ROLLBACK_FILE", "SYNC_RETAIN_DIR", "PUBLISH",
         "SYNC_PUBLISH_DIR")), "E_TENANT_STEP_INTERIM_STALE"),
    ("tenant step: SYNC_RETAIN_DIR alone dropped", TENANT_STEP_RUN,
     tenant_on_interim(tenant_admitted(
         "RETAIN", "SYNC_ROLLBACK_FILE", "PUBLISH", "SYNC_PUBLISH_DIR")),
     "E_TENANT_STEP_INTERIM_STALE"),
    ("tenant step: PUBLISH admitted with an unported non-tenant helper",
     TENANT_STEP_RUN, tenant_sneaky(
         TENANT_PUBLISH_EFFECT,
         "  if (rc == WYRELOG_E_OK && context->execute) {\n"),
     "E_TENANT_STEP_PORTED"),
    ("tenant publish prove: first shape arm calls the Linux shape",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_PROVE, replace(
         TENANT_PUBLISH_FIRST_ARM, "#ifdef __APPLE__\n"
         + TENANT_PUBLISH_STALE_LINES + TENANT_PUBLISH_LINUX_SHAPE
         + "#else\n", 1)), "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: last shape arm removed", TENANT_STEP_RUN,
     in_function(TENANT_PUBLISH_PROVE, replace(
         TENANT_PUBLISH_LAST_ARM, TENANT_PUBLISH_LINUX_SHAPE, 1)),
     "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: shape passes the transaction's operation",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_PROVE, replace(
         "              held->darwin_provisioning_uuid,"
         " &held->darwin_evidence,\n",
         "              active_uuid, &held->darwin_evidence,\n", 1)),
     "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: shape with the old and new mains swapped",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_PROVE, replace(
         "              journal->operation_uuid,"
         " &graph->expected_main_identity,\n"
         "              &graph->staged_main_identity,"
         " graph->logical_bytes));\n",
         "              journal->operation_uuid,"
         " &graph->staged_main_identity,\n"
         "              &graph->expected_main_identity,"
         " graph->logical_bytes));\n", 1)),
     "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: shape with a zero logical size", TENANT_STEP_RUN,
     in_function(TENANT_PUBLISH_PROVE, replace(
         "&graph->staged_main_identity, graph->logical_bytes));\n",
         "&graph->staged_main_identity, 0));\n", 1)),
     "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: shape restore UUID is the active operation",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_PROVE, replace(
         "              journal->operation_uuid,"
         " &graph->expected_main_identity,\n"
         "              &graph->staged_main_identity,"
         " graph->logical_bytes));\n",
         "              active_uuid, &graph->expected_main_identity,\n"
         "              &graph->staged_main_identity,"
         " graph->logical_bytes));\n",
         1)), "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: shape without the refusal mapping",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_PROVE, replace(
         "    rc = darwin_post_publish_refusal\n"
         "          (wyl_fact_graph_restore_darwin_unreserved_post_publish"
         "_shape_open\n",
         "    rc = (wyl_fact_graph_restore_darwin_unreserved_post_publish"
         "_shape_open\n", 1)), "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: capture at READY_MAIN", TENANT_STEP_RUN,
     in_function(TENANT_PUBLISH_PROVE, replace(
         TENANT_PUBLISH_CAPTURE_HELPER, TENANT_PUBLISH_CAPTURE_HELPER.replace(
             "RETAINED_ROLLBACK", "READY_MAIN"))),
     "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: stale UUID compare deleted", TENANT_STEP_RUN,
     in_function(TENANT_PUBLISH_PROVE, replace(
         TENANT_PUBLISH_STALE_LINES, "", 1)), "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: stale UUID is POLICY", TENANT_STEP_RUN,
     in_function(TENANT_PUBLISH_PROVE, replace(
         "    rc = WYRELOG_E_BUSY;\n", "    rc = WYRELOG_E_POLICY;\n", 1)),
     "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: stale UUID compare after the first shape",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_PROVE, lambda text:
         text.replace(TENANT_PUBLISH_STALE_LINES, "", 1).replace(
             "  if (rc == WYRELOG_E_OK)\n" + TENANT_PUBLISH_CAPTURE_HELPER,
             TENANT_PUBLISH_STALE_LINES + "  if (rc == WYRELOG_E_OK)\n"
             + TENANT_PUBLISH_CAPTURE_HELPER, 1)),
     "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: capture arm calls the evidence capture"
     " directly", TENANT_STEP_RUN, in_function(TENANT_PUBLISH_PROVE, replace(
         TENANT_PUBLISH_CAPTURE_HELPER,
         "    rc = wyl_fact_artifact_transition_posix_capture_provisioned"
         "_with_evidence\n          (held->provider, active_uuid, evidence,"
         " &request,\n            WYL_FACT_GRAPH_PROVISIONED_RESTORE_"
         "RETAINED_ROLLBACK,\n            &lifecycle, &snapshot, &proof);\n")),
     "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: first #else loses the Linux shape",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_PROVE, replace(
         TENANT_PUBLISH_FIRST_ARM + TENANT_PUBLISH_LINUX_SHAPE,
         TENANT_PUBLISH_FIRST_ARM, 1)), "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish prove: an unwrapped shape outside the arms",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_PROVE, replace(
         TENANT_PUBLISH_ADMIT, TENANT_PUBLISH_ADMIT
         + "  (void) wyl_fact_graph_restore_darwin_unreserved_post_publish"
         "_shape_open\n      (context->resolver, &held->directory,"
         " context->lease,\n        held->darwin_provisioning_uuid,"
         " &held->darwin_evidence,\n        journal->operation_uuid,"
         " &graph->expected_main_identity,\n"
         "        &graph->staged_main_identity, graph->logical_bytes);\n",
         1)), "E_TENANT_PUBLISH_PROVE_ARM"),
    ("tenant publish: PUBLISH and SYNC_PUBLISH_DIR arms swapped",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_EFFECT, lambda text:
         text.replace(TENANT_PUBLISH_RENAME_HELPER, "@RENAME@", 1).replace(
             TENANT_PUBLISH_DIR_HELPER, TENANT_PUBLISH_DIR_HELPER.replace(
                 "OP_SYNC_PUBLISH_DIR", "OP_PUBLISH"), 1).replace(
             "@RENAME@", TENANT_PUBLISH_RENAME_HELPER.replace(
                 "OP_PUBLISH", "OP_SYNC_PUBLISH_DIR"), 1)),
     "E_TENANT_PUBLISH_ARM"),
    ("tenant publish: prerequisite arm passes a literal op", TENANT_STEP_RUN,
     in_function(TENANT_PUBLISH_EFFECT, replace(
         TENANT_PUBLISH_PREREQ_HELPER, TENANT_PUBLISH_PREREQ_HELPER.replace(
             "prerequisites[j]",
             "WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED"))),
     "E_TENANT_PUBLISH_ARM"),
    ("tenant publish: PUBLISH arm executes on an unproved observation",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_EFFECT, replace(
         TENANT_PUBLISH_RENAME_HELPER, TENANT_PUBLISH_RENAME_HELPER.replace(
             "&request, &observed,", "&request, &before,"))),
     "E_TENANT_PUBLISH_ARM"),
    ("tenant publish: an arm calls the name-only execute", TENANT_STEP_RUN,
     in_function(TENANT_PUBLISH_EFFECT, replace(
         TENANT_PUBLISH_RENAME_HELPER,
         "      rc = wyl_fact_artifact_transition_posix_execute_provisioned"
         " (held->provider,\n              uuid, &request, &observed,"
         " WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,\n"
         "              &effect, &durability);\n")),
     "E_TENANT_PUBLISH_ARM"),
    ("tenant publish: an arm calls the evidence execute directly",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_EFFECT, replace(
         TENANT_PUBLISH_DIR_HELPER,
         "    rc = wyl_fact_artifact_transition_posix_execute_provisioned"
         "_with_evidence (held->provider,\n            uuid, evidence,"
         " &request, &observed,\n"
         "            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,\n"
         "            &effect, &durability);\n")),
     "E_TENANT_PUBLISH_ARM"),
    ("tenant publish: directory flush arm dropped", TENANT_STEP_RUN,
     in_function(TENANT_PUBLISH_EFFECT, replace(
         "#ifdef __APPLE__\n  if (rc == WYRELOG_E_OK)\n"
         + TENANT_PUBLISH_DIR_HELPER + "#else\n  if (rc == WYRELOG_E_OK)\n"
         + TENANT_PUBLISH_DIR_PLAIN + "#endif\n",
         "  if (rc == WYRELOG_E_OK)\n" + TENANT_PUBLISH_DIR_PLAIN, 1)),
     "E_TENANT_PUBLISH_ARM"),
    ("tenant publish: proof before the directory flush deleted",
     TENANT_STEP_RUN, in_function(TENANT_PUBLISH_EFFECT, replace(
         TENANT_PUBLISH_REPROOF, "  }\n", 1)), "E_TENANT_PUBLISH_ARM"),
    ("tenant publish: name-only execute outside the arms", TENANT_STEP_RUN,
     in_function(TENANT_PUBLISH_EFFECT, replace(
         TENANT_PUBLISH_REPROOF, TENANT_PUBLISH_REPROOF
         + "  (void) wyl_fact_artifact_transition_posix_execute_provisioned"
         " (held->provider,\n      uuid, &request, &observed,"
         " context->target, &effect,\n      &durability);\n", 1)),
     "E_TENANT_PUBLISH_ARM"),
    ("tenant step: RETAIN effect callback swapped", TENANT_STEP_RUN, replace(
        "              WYL_POLICY_TENANT_RESTORE_RETAIN_COMPLETE,\n"
        "              tenant_retain_effect,",
        "              WYL_POLICY_TENANT_RESTORE_RETAIN_COMPLETE,\n"
        "              tenant_sync_staged_effect,"), "E_TENANT_STEP_EFFECTS"),
    ("tenant step: provenance load after the quiesce", TENANT_STEP_RUN,
     lambda text: text.replace(TENANT_STEP_LOAD, "", 1).replace(
         "  if (rc == WYRELOG_E_OK) {\n    if (operation ==",
         TENANT_STEP_LOAD + "  if (rc == WYRELOG_E_OK) {\n"
         "    if (operation ==", 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant step: direct provenance load", TENANT_STEP_RUN, replace(
        TENANT_LOAD_ALL_LINES, TENANT_LOAD_ALL_LINES
        + "  if (rc == WYRELOG_E_OK)\n    rc = tenant_darwin_provenance_load"
        " (policy, journal.tenant_id,\n            graph, &held[0]);\n"),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant step: held evidence never cleared", TENANT_STEP_RUN, replace(
        TENANT_STEP_CLEAR, ""), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant sync: an unported call behind a non-tenant helper",
     TENANT_SYNC_EFFECT, tenant_sneaky(
         TENANT_SYNC_EFFECT, "    g_clear_pointer (&snapshot,"),
     "E_TENANT_STEP_PORTED"),
    ("tenant step: RETAIN admitted with an unported non-tenant helper",
     TENANT_STEP_RUN, TENANT_RETAIN_SNEAKY, "E_TENANT_STEP_PORTED"),
    ("tenant retain prove: Apple arm calls the name-only capture",
     TENANT_STEP_RUN, replace(
         TENANT_PROVE_HELPER,
         "    rc = wyl_fact_artifact_transition_posix_capture_provisioned\n"
         "          (held->provider, active_uuid, &request, slot, &lifecycle,"
         "\n            &snapshot, &proof);\n"),
     "E_TENANT_RETAIN_PROVE_ARM"),
    ("tenant retain prove: Apple arm calls the evidence capture directly",
     TENANT_STEP_RUN, replace(
         TENANT_PROVE_HELPER,
         "    rc = wyl_fact_artifact_transition_posix_capture_provisioned"
         "_with_evidence\n          (held->provider, active_uuid, evidence,"
         " &request, slot,\n            &lifecycle, &snapshot, &proof);\n"),
     "E_TENANT_RETAIN_PROVE_ARM"),
    ("tenant retain prove: capture at READY_MAIN, not the slot",
     TENANT_STEP_RUN, replace(
         TENANT_PROVE_HELPER, TENANT_PROVE_HELPER.replace(
             "&request, slot,", "&request,\n"
             "            WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN,")),
     "E_TENANT_RETAIN_PROVE_ARM"),
    ("tenant retain prove: stale UUID compare deleted", TENANT_STEP_RUN,
     replace(TENANT_PROVE_ARM, TENANT_PROVE_ARM.replace(
         TENANT_PROVE_STALE_LINES, "")), "E_TENANT_RETAIN_PROVE_ARM"),
    ("tenant retain prove: stale UUID is POLICY", TENANT_STEP_RUN, replace(
        TENANT_PROVE_ARM, TENANT_PROVE_ARM.replace(
            "rc = WYRELOG_E_BUSY;", "rc = WYRELOG_E_POLICY;")),
     "E_TENANT_RETAIN_PROVE_ARM"),
    ("tenant retain prove: Apple arm removed", TENANT_STEP_RUN, lambda text:
     text.replace(TENANT_PROVE_ARM, "", 1).replace(
         "            &snapshot, &proof);\n#endif\n",
         "            &snapshot, &proof);\n", 1),
     "E_TENANT_RETAIN_PROVE_ARM"),
    ("tenant retain: directory flush arm syncs the rollback file",
     TENANT_STEP_RUN, replace(
         TENANT_RETAIN_DIR_HELPER, TENANT_RETAIN_DIR_HELPER.replace(
             "OP_SYNC_RETAIN_DIR", "OP_SYNC_ROLLBACK_FILE")),
     "E_TENANT_RETAIN_ARM"),
    ("tenant retain: RETAIN and directory flush arms swapped",
     TENANT_STEP_RUN, lambda text: text.replace(
         TENANT_RETAIN_RETAIN_HELPER, "@RETAIN@", 1).replace(
         TENANT_RETAIN_DIR_HELPER, TENANT_RETAIN_RETAIN_HELPER, 1).replace(
         "@RETAIN@", TENANT_RETAIN_DIR_HELPER, 1),
     "E_TENANT_RETAIN_ARM"),
    ("tenant retain: RETAIN arm executes on the pre-sync observation",
     TENANT_STEP_RUN, replace(
         TENANT_RETAIN_RETAIN_HELPER, TENANT_RETAIN_RETAIN_HELPER.replace(
             "&request, &synced,", "&request, &before,")),
     "E_TENANT_RETAIN_ARM"),
    ("tenant retain: an arm calls the name-only execute", TENANT_STEP_RUN,
     replace(TENANT_RETAIN_RETAIN_HELPER,
             "      rc = wyl_fact_artifact_transition_posix_execute_"
             "provisioned (held->provider,\n              uuid, &request,"
             " &synced, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN,\n"
             "              &retain_effect, &durability);\n"),
     "E_TENANT_RETAIN_ARM"),
    ("tenant retain: an arm calls the evidence execute directly",
     TENANT_STEP_RUN, replace(
         TENANT_RETAIN_STAGED_HELPER, TENANT_RETAIN_STAGED_HELPER
         + "      rc = wyl_fact_artifact_transition_posix_execute_provisioned"
         "_with_evidence (held->provider,\n              uuid, evidence,"
         " &request, &before,\n"
         "              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,\n"
         "              &sync_effect, &durability);\n"),
     "E_TENANT_RETAIN_ARM"),
    ("tenant retain: directory flush arm dropped", TENANT_STEP_RUN, replace(
        TENANT_RETAIN_DIR_ARM, ""), "E_TENANT_RETAIN_ARM"),
    ("tenant retain: a capture in an execute arm", TENANT_STEP_RUN, replace(
        TENANT_RETAIN_DIR_HELPER,
        "  rc = tenant_darwin_capture_provisioned (held, &request,\n"
        "          WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,"
        " &lifecycle,\n          &snapshot, &retained);\n"
        + TENANT_RETAIN_DIR_HELPER), "E_TENANT_RETAIN_ARM"),
    ("tenant retain: re-proof before the directory flush deleted",
     TENANT_STEP_RUN, replace(TENANT_RETAIN_REPROOF, ""),
     "E_TENANT_RETAIN_ARM"),
    ("tenant retain: name-only execute outside the arms", TENANT_STEP_RUN,
     replace(TENANT_RETAIN_REPROOF, TENANT_RETAIN_REPROOF
             + "  (void) wyl_fact_artifact_transition_posix_execute_"
             "provisioned (held->provider,\n      uuid, &request, &retained,"
             " op, &sync_effect, &durability);\n"),
     "E_TENANT_RETAIN_ARM"),
    ("tenant rollback: arm passes a literal op", TENANT_STEP_RUN, replace(
        TENANT_ROLLBACK_HELPER, TENANT_ROLLBACK_HELPER.replace(
            "operations[j]",
            "WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE")),
     "E_TENANT_SYNC_ROLLBACK_ARM"),
    ("tenant rollback: arm calls the name-only execute", TENANT_STEP_RUN,
     replace(TENANT_ROLLBACK_HELPER,
             "      rc = wyl_fact_artifact_transition_posix_execute_"
             "provisioned (held->provider,\n              uuid, &request,"
             " &observed, operations[j], &effect,\n"
             "              &durability);\n"),
     "E_TENANT_SYNC_ROLLBACK_ARM"),
    ("tenant rollback: Apple arm removed", TENANT_STEP_RUN, lambda text:
     text.replace("#ifdef __APPLE__\n" + "    if (rc == WYRELOG_E_OK)\n"
                  + TENANT_ROLLBACK_HELPER + "#else\n", "", 1).replace(
         "              &effect, &durability);\n#endif\n  }\n",
         "              &effect, &durability);\n  }\n", 1),
     "E_TENANT_SYNC_ROLLBACK_ARM"),
    ("tenant sync: Apple arm calls the name-only capture", TENANT_SYNC_EFFECT,
     replace(TENANT_SYNC_BEFORE_HELPER,
             "      rc = wyl_fact_artifact_transition_posix_capture_"
             "provisioned (held->provider,\n              uuid, &request,"
             " slot, &lifecycle, &snapshot, &before);\n"),
     "E_TENANT_SYNC_STAGED_ARM"),
    ("tenant sync: Apple arm calls the evidence capture directly",
     TENANT_SYNC_EFFECT, replace(
         TENANT_SYNC_BEFORE_HELPER, TENANT_SYNC_BEFORE_HELPER
         + "    rc = wyl_fact_artifact_transition_posix_capture_provisioned"
         "_with_evidence (held->provider, uuid, evidence, &request, slot,"
         " &lifecycle, &snapshot, &before);\n"),
     "E_TENANT_SYNC_STAGED_ARM"),
    ("tenant sync: execute arm calls the name-only execute",
     TENANT_SYNC_EFFECT, replace(
         TENANT_SYNC_EXECUTE_HELPER,
         "      rc = wyl_fact_artifact_transition_posix_execute_provisioned"
         " (held->provider,\n              uuid, &request, &before, op,"
         " &context->observed_effect,\n              &durability);\n"),
     "E_TENANT_SYNC_STAGED_ARM"),
    ("tenant sync: execute arm calls the evidence execute directly",
     TENANT_SYNC_EFFECT, replace(
         TENANT_SYNC_EXECUTE_HELPER,
         "      rc = wyl_fact_artifact_transition_posix_execute_provisioned"
         "_with_evidence (held->provider,\n              uuid, evidence,"
         " &request, &before, op,\n              &context->observed_effect,"
         " &durability);\n"), "E_TENANT_SYNC_STAGED_ARM"),
    ("tenant sync: stale UUID compare deleted", TENANT_SYNC_EFFECT, replace(
        TENANT_SYNC_STALE_LINES, ""), "E_TENANT_SYNC_STAGED_ARM"),
    ("tenant sync: stale UUID is POLICY", TENANT_SYNC_EFFECT, replace(
        TENANT_SYNC_STALE_LINES, TENANT_SYNC_STALE_LINES.replace(
            "WYRELOG_E_BUSY", "WYRELOG_E_POLICY")),
     "E_TENANT_SYNC_STAGED_ARM"),
    ("tenant sync: after-capture arm dropped", TENANT_SYNC_EFFECT, replace(
        TENANT_SYNC_AFTER_ARM, TENANT_SYNC_AFTER_PLAIN),
     "E_TENANT_SYNC_STAGED_ARM"),
    ("tenant sync: name-only execute outside the arms", TENANT_SYNC_EFFECT,
     replace("    g_clear_pointer (&snapshot,",
             "    (void) wyl_fact_artifact_transition_posix_execute_"
             "provisioned (held->provider,\n        uuid, &request, &before,"
             " op, &effect, &durability);\n    g_clear_pointer (&snapshot,"),
     "E_TENANT_SYNC_STAGED_ARM"),
    ("tenant held: count set before the allocation", TENANT_BIND_RUN,
     replace(TENANT_HELD_ALLOC_LINES, TENANT_HELD_ALLOC_HEAD),
     "E_TENANT_HELD_ALLOC"),
    ("tenant held: count set again after the else", TENANT_BIND_RUN,
     replace(TENANT_HELD_ALLOC_LINES, TENANT_HELD_ALLOC_LINES
             + "    graph_count = journal.graphs->len;\n"),
     "E_TENANT_HELD_ALLOC"),
    ("tenant held: count set unconditionally after the allocation",
     TENANT_STEP_RUN, replace(TENANT_HELD_ALLOC_LINES, (
         "    held = g_try_new0 (TenantBindGraph, journal.graphs->len);\n"
         "    graph_count = journal.graphs->len;\n"
         "    if (held == NULL)\n"
         "      rc = WYRELOG_E_NOMEM;\n")), "E_TENANT_HELD_ALLOC"),
    ("tenant held: else dropped", TENANT_BIND_RUN, replace(
        "      rc = WYRELOG_E_NOMEM;\n    else\n",
        "      rc = WYRELOG_E_NOMEM;\n"), "E_TENANT_HELD_ALLOC"),
    ("tenant held: count set in the NULL arm", TENANT_BIND_RUN, replace(
        TENANT_HELD_ALLOC_LINES,
        "    held = g_try_new0 (TenantBindGraph, journal.graphs->len);\n"
        "    if (held == NULL)\n"
        "      graph_count = journal.graphs->len;\n"
        "    else\n"
        "      rc = WYRELOG_E_NOMEM;\n"), "E_TENANT_HELD_ALLOC"),
    ("tenant held: test inverted", TENANT_BIND_RUN, replace(
        "    if (held == NULL)\n      rc = WYRELOG_E_NOMEM;\n    else\n",
        "    if (held != NULL)\n      rc = WYRELOG_E_NOMEM;\n    else\n"),
     "E_TENANT_HELD_ALLOC"),
    ("tenant held: allocation not stored in held", TENANT_BIND_RUN, replace(
        "    held = g_try_new0 (TenantBindGraph,",
        "    spare = g_try_new0 (TenantBindGraph,"), "E_TENANT_HELD_ALLOC"),
    ("tenant v5 prove: gate back to #ifndef __linux__", TENANT_V5_PROVE,
     replace(V5_GATE_LINE, "#ifndef __linux__\n", 1),
     "E_TENANT_V5_PROVE_GATE"),
    ("tenant v5 prove: refusal returns OK", TENANT_V5_PROVE, replace(
        V5_REFUSAL_LINES, V5_REFUSAL_LINES.replace(
            "WYRELOG_E_POLICY", "WYRELOG_E_OK"), 1),
     "E_TENANT_V5_PROVE_GATE"),
    ("tenant v5 prove: journal load before the gate", TENANT_V5_PROVE,
     replace(V5_GATE_LINE,
             "  (void) wyl_fact_offline_restore_journal_store_load (policy,\n"
             "      operation_uuid, out_committed);\n" + V5_GATE_LINE, 1),
     "E_TENANT_V5_PROVE_GATE"),
    ("tenant v5 prove: Apple shape arm calls the Linux shape",
     TENANT_V5_PROVE, replace(V5_DARWIN_SHAPE, V5_LINUX_SHAPE, 1),
     "E_TENANT_V5_PROVE_ARM"),
    ("tenant v5 prove: shape without the refusal mapping", TENANT_V5_PROVE,
     replace("    rc = darwin_post_publish_refusal\n"
             "          (wyl_fact_graph_restore_darwin_unreserved",
             "    rc = (wyl_fact_graph_restore_darwin_unreserved", 1),
     "E_TENANT_V5_PROVE_ARM"),
    ("tenant v5 prove: shape passes the journal's old operation",
     TENANT_V5_PROVE, replace(
         "            held[i].darwin_provisioning_uuid,"
         " &held[i].darwin_evidence,\n",
         "            graph->old_provisioning_uuid,"
         " &held[i].darwin_evidence,\n", 1),
     "E_TENANT_V5_PROVE_ARM"),
    ("tenant v5 prove: shape with the old and new mains swapped",
     TENANT_V5_PROVE, replace(
         "            operation_uuid, &graph->expected_main_identity,\n"
         "            &graph->staged_main_identity, graph->logical_bytes));\n",
         "            operation_uuid, &graph->staged_main_identity,\n"
         "            &graph->expected_main_identity,"
         " graph->logical_bytes));\n", 1), "E_TENANT_V5_PROVE_ARM"),
    ("tenant v5 prove: shape with a zero logical size", TENANT_V5_PROVE,
     replace("&graph->staged_main_identity, graph->logical_bytes));\n",
             "&graph->staged_main_identity, 0));\n", 1),
     "E_TENANT_V5_PROVE_ARM"),
    ("tenant v5 prove: Apple shape arm dropped", TENANT_V5_PROVE,
     replace(V5_SHAPE_ARM, V5_LINUX_SHAPE, 1), "E_TENANT_V5_PROVE_ARM"),
    ("tenant v5 prove: second reacquire removed", TENANT_V5_PROVE, replace(
        V5_SECOND_REACQUIRE,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_offline_restore_journal_decode", 1),
     "E_TENANT_V5_PROVE_ARM"),
    ("tenant v5 prove: shape before the quiesce loop", TENANT_V5_PROVE,
     lambda text: text.replace(V5_SHAPE_LOOP, "", 1).replace(
         V5_DEADLINE_LINE, V5_SHAPE_LOOP + V5_DEADLINE_LINE, 1),
     "E_TENANT_V5_PROVE_ARM"),
    ("tenant v5 prove: provenance load after the quiesce loop",
     TENANT_V5_PROVE, lambda text: text.replace(V5_LOAD_ARM, "", 1).replace(
         V5_SHAPE_LOOP, V5_LOAD_ARM + V5_SHAPE_LOOP, 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v5 prove: provenance load before the first reacquire",
     TENANT_V5_PROVE, lambda text: text.replace(V5_LOAD_ARM, "", 1).replace(
         V5_FIRST_REACQUIRE, V5_LOAD_ARM + V5_FIRST_REACQUIRE, 1),
     "E_TENANT_V5_PROVE_ARM"),
    ("tenant v5 prove: provenance load outside an Apple arm",
     TENANT_V5_PROVE, replace(V5_LOAD_ARM, V5_LOAD_ARM.replace(
         "#ifdef __APPLE__\n", "#ifdef __linux__\n", 1), 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v5 prove: held evidence never cleared", TENANT_V5_PROVE,
     replace(TENANT_STEP_CLEAR, "", 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant v5 prove: a name-only capture in the shared arm",
     TENANT_V5_PROVE, replace(
         V5_FREE_LINE,
         "  (void) wyl_fact_artifact_transition_posix_capture_provisioned\n"
         "      (NULL, operation_uuid, NULL, 0, NULL, NULL, NULL);\n"
         + V5_FREE_LINE, 1), "E_TENANT_V5_PROVE_PORTED"),
    ("tenant v5 prove: an unported non-tenant helper", TENANT_V5_PROVE,
     tenant_v5_sneaky, "E_TENANT_V5_PROVE_PORTED"),
    ("tenant reserve: gate back to #ifndef __linux__", RS,
     replace(V5_GATE_LINE, "#ifndef __linux__\n", 1),
     "E_TENANT_RESERVE_GATE"),
    ("tenant reserve: refusal returns OK", RS, replace(
        V5_REFUSAL_LINES, V5_REFUSAL_LINES.replace(
            "WYRELOG_E_POLICY", "WYRELOG_E_OK"), 1),
     "E_TENANT_RESERVE_GATE"),
    ("tenant reserve: journal load before the gate", RS,
     replace(V5_GATE_LINE,
             "  (void) wyl_fact_offline_restore_journal_store_load (policy,\n"
             "      operation_uuid, out_committed);\n" + V5_GATE_LINE, 1),
     "E_TENANT_RESERVE_GATE"),
    ("tenant reserve: effect wrapped in #ifdef __linux__ again", RS,
     lambda text: text.replace(
         TENANT_RESERVE_SCOPE + "\n", TENANT_RESERVE_SCOPE
         + "\n#ifdef __linux__\n", 1).replace(
             "#endif\n\nwyrelog_error_t\n",
             "#endif\n#endif\n\nwyrelog_error_t\n", 1),
     "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: Apple arm calls the Linux reserved shape", RS,
     replace(RESERVE_DARWIN_SHAPE, RESERVE_LINUX_SHAPE, 1),
     "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: Apple arm calls the unreserved shape", RS, replace(
        RESERVE_DARWIN_SHAPE, RESERVE_DARWIN_SHAPE.replace(
            "darwin_post_publish_shape_open", UNRESERVED_SHAPE[len(
                "wyl_fact_graph_restore_"):]).replace(
                    " new_uuid,", "", 1), 1), "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: shape without the refusal mapping", RS, replace(
        "        rc = darwin_post_publish_refusal\n"
        "              (" + GRAPH_SHAPE + "\n",
        "        rc = (" + GRAPH_SHAPE + "\n",
        1), "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: shape passes the transaction's old_uuid", RS, replace(
        "                held->darwin_provisioning_uuid,"
        " &held->darwin_evidence,\n",
        "                old_uuid, &held->darwin_evidence,\n", 1),
     "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: shape with the journal's replacement, NULL at v5", RS,
     replace("                journal.operation_uuid, new_uuid,\n",
             "                journal.operation_uuid,"
             " graph->replacement_provisioning_uuid,\n", 1),
     "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: shape with the old and new mains swapped", RS, replace(
        "                &graph->expected_main_identity,\n"
        "                &graph->staged_main_identity,"
        " graph->logical_bytes));\n",
        "                &graph->staged_main_identity,\n"
        "                &graph->expected_main_identity,"
        " graph->logical_bytes));\n", 1), "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: shape with a zero logical size", RS,
     replace("&graph->staged_main_identity, graph->logical_bytes));\n",
             "&graph->staged_main_identity, 0));\n", 1),
     "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: Apple shape arm dropped", RS, reserve_arm_dropped,
     "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: stale ACTIVE compare dropped", RS, replace(
        "          g_strcmp0(old_uuid, graph->old_provisioning_uuid)"
        " != 0 ||\n",
        "", 1), "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: one pass", RS, replace("pass < 2", "pass < 1", 1),
     "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: stale-operation BUSY in the Apple arm", RS, replace(
        RESERVE_ARM_OPEN, "#ifdef __APPLE__\n"
        "      if (rc == WYRELOG_E_OK\n"
        "          && g_strcmp0 (old_uuid, held->darwin_provisioning_uuid)"
        " != 0)\n"
        "        rc = WYRELOG_E_BUSY;\n"
        "      /* The published namespace", 1), "E_TENANT_RESERVE_ARM"),
    ("tenant reserve: store call names the bind effect", RS, replace(
        "(policy, expected, tenant_reserve_effect, &effect,",
        "(policy, expected, tenant_bind_effect, &effect,", 1),
     "E_TENANT_RESERVE_EFFECTS"),
    ("tenant reserve: store call only in the #else of an Apple arm", RS,
     replace(RESERVE_STORE_LINES, "#ifdef __APPLE__\n"
             "    rc = WYRELOG_E_OK;\n#else\n" + RESERVE_STORE_LINES
             + "#endif\n", 1), "E_TENANT_RESERVE_EFFECTS"),
    ("tenant reserve: provenance load after the quiesce loop", RS,
     lambda text: text.replace(RESERVE_LOAD_ARM, "", 1).replace(
         RESERVE_RESULT_LINE, RESERVE_LOAD_ARM + RESERVE_RESULT_LINE, 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant reserve: provenance load outside an Apple arm", RS,
     replace(RESERVE_LOAD_ARM, RESERVE_LOAD_ARM.replace(
         "#ifdef __APPLE__\n", "#ifdef __linux__\n", 1), 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant reserve: held evidence never cleared", RS,
     replace(TENANT_STEP_CLEAR, "", 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant reserve: held evidence cleared only on success", RS,
     replace(TENANT_STEP_CLEAR, "#ifdef __APPLE__\n"
             "    if (rc == WYRELOG_E_OK)\n"
             "      tenant_darwin_graph_clear (&held[i]);\n#endif\n", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant reserve: cleanup loop run only on success", RS, replace(
        RESERVE_CLEANUP_LOOP, "  if (rc == WYRELOG_E_OK)\n"
        + RESERVE_CLEANUP_LOOP, 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant reserve: a name-only capture in the shared arm", RS, replace(
        V5_FREE_LINE,
        "  (void) wyl_fact_artifact_transition_posix_capture_provisioned\n"
        "      (NULL, operation_uuid, NULL, 0, NULL, NULL, NULL);\n"
        + V5_FREE_LINE, 1), "E_TENANT_RESERVE_PORTED"),
    ("tenant reserve: an unported non-tenant helper", RS, reserve_sneaky,
     "E_TENANT_RESERVE_PORTED"),
    ("tenant reserve: count set before the allocation", RS,
     replace(TENANT_HELD_ALLOC_LINES, TENANT_HELD_ALLOC_HEAD, 1),
     "E_TENANT_HELD_ALLOC"),
    ("tenant companion: gate back to #ifndef __linux__", CO,
     replace(V5_GATE_LINE, "#ifndef __linux__\n", 1),
     "E_TENANT_COMPANION_GATE"),
    ("tenant companion: refusal returns OK", CO, replace(
        V5_REFUSAL_LINES, V5_REFUSAL_LINES.replace(
            "WYRELOG_E_POLICY", "WYRELOG_E_OK"), 1),
     "E_TENANT_COMPANION_GATE"),
    ("tenant companion: journal load before the gate", CO,
     replace(V5_GATE_LINE,
             "  (void) wyl_fact_offline_restore_journal_store_load (policy,\n"
             "      operation_uuid, out_committed);\n" + V5_GATE_LINE, 1),
     "E_TENANT_COMPANION_GATE"),
    ("tenant companion: effect wrapped in #ifdef __linux__ again", CO,
     replace("#endif\n\nstatic wyrelog_error_t\ntenant_companion_effect (",
             "#endif\n#ifdef __linux__\n\nstatic wyrelog_error_t\n"
             "tenant_companion_effect (", 1),
     "E_TENANT_COMPANION_ARM"),
    ("tenant companion: Apple arm dropped", CO, companion_arm_dropped,
     "E_TENANT_COMPANION_ARM"),
    ("tenant companion: selected evidence not compared", CO, replace(
        "      || effect->darwin_evidence == NULL\n" + COMPANION_EQUAL_LINES,
        "      || effect->darwin_evidence == NULL)\n", 1),
     "E_TENANT_COMPANION_ARM"),
    ("tenant companion: synced row without evidence admitted", CO, replace(
        "        graph->graph_id) != 0\n" + COMPANION_SYNCED_LINES,
        "        graph->graph_id) != 0)\n", 1), "E_TENANT_COMPANION_ARM"),
    ("tenant companion: row evidence never decoded", CO,
     replace(COMPANION_ROW_DECODE, "", 1), "E_TENANT_COMPANION_ARM"),
    ("tenant companion: every row decoded against the selected graph", CO,
     replace("        graph->replacement_provisioning_uuid, &decoded) !="
             " WYRELOG_E_OK)\n",
             "        " + COMPANION_DECODE_SELECTED + ", &decoded) !="
             " WYRELOG_E_OK)\n", 1), "E_TENANT_COMPANION_ARM"),
    ("tenant companion: shape with the old operation as replacement", CO,
     replace(COMPANION_EFFECT_SHAPE_UUIDS,
             COMPANION_EFFECT_SHAPE_UUIDS.replace(
                 "                graph->replacement_provisioning_uuid,\n",
                 "                graph->old_provisioning_uuid,\n"), 1),
     "E_TENANT_COMPANION_ARM"),
    ("tenant companion: shape with the journal's old operation as held", CO,
     replace(COMPANION_EFFECT_SHAPE_UUIDS,
             COMPANION_EFFECT_SHAPE_UUIDS.replace(
                 "held->darwin_provisioning_uuid,",
                 "graph->old_provisioning_uuid,"), 1),
     "E_TENANT_COMPANION_ARM"),
    ("tenant companion: shape without the refusal mapping", CO, replace(
        COMPANION_EFFECT_SHAPE_HEAD, COMPANION_EFFECT_SHAPE_HEAD.replace(
            "rc = darwin_post_publish_refusal\n              (",
            "rc = (\n              "), 1), "E_TENANT_COMPANION_ARM"),
    ("tenant companion: one pass", CO, replace(
        "  for (guint pass = 0; pass < 2; pass++) {\n    for (guint i = 0;"
        " i < rows->len; i++) {\n",
        "  for (guint pass = 0; pass < 1; pass++) {\n    for (guint i = 0;"
        " i < rows->len; i++) {\n", 1), "E_TENANT_COMPANION_ARM"),
    ("tenant companion: stale-operation BUSY in the Apple arm", CO, replace(
        "      if (rc != WYRELOG_E_OK)\n        return rc;\n    }\n  }\n"
        "  return WYRELOG_E_OK;\n#else\n",
        "      if (rc == WYRELOG_E_OK && held->darwin_provisioning_uuid =="
        " NULL)\n        rc = WYRELOG_E_BUSY;\n"
        "      if (rc != WYRELOG_E_OK)\n        return rc;\n    }\n  }\n"
        "  return WYRELOG_E_OK;\n#else\n", 1), "E_TENANT_COMPANION_ARM"),
    ("tenant companion: capture outside the NULL branch", CO,
     lambda text: text.replace(COMPANION_CAPTURE_LINES, "", 1).replace(
         COMPANION_HELPER_BRANCH,
         "  WylFactGraphDarwinOperationEvidence captured = { 0 };\n"
         + COMPANION_CAPTURE_LINES + COMPANION_HELPER_BRANCH, 1),
     "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: setter before the decode", CO,
     companion_setter_first, "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: setter STALE admitted", CO, replace(
        "          && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED\n"
        "          && result !="
        " WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY))\n",
        "          && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED\n"
        "          && result != WYL_POLICY_OFFLINE_RESTORE_STORE_STALE\n"
        "          && result !="
        " WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY))\n", 1),
     "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: re-read dropped", CO,
     replace(COMPANION_REREAD_LINES, "", 1), "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: compare dropped", CO,
     replace(COMPANION_COMPARE_LINES, "", 1), "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: compare moved before the setter", CO,
     companion_moved(COMPANION_COMPARE_LINES, COMPANION_DECODE_LINES,
                     after=True), "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: synced check moved after the capture", CO,
     companion_moved(COMPANION_HELPER_SYNCED, COMPANION_COMPARE_LINES,
                     after=True), "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: compare without the refusal mapping", CO, replace(
        "    rc = darwin_post_publish_refusal\n"
        "          (wyl_fact_graph_directory_compare_darwin_replacement_"
        "evidence\n",
        "    rc = (wyl_fact_graph_directory_compare_darwin_replacement_"
        "evidence\n", 1), "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: helper call removed", CO,
     replace(COMPANION_HELPER_CALL, "", 1), "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: helper called after the store call", CO,
     companion_moved(COMPANION_HELPER_CALL,
                     "  if (rc == WYRELOG_E_OK\n"
                     "      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_"
                     "APPLIED\n"), "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: store call names the bind effect", CO, replace(
        "(policy, expected, graph_id, tenant_companion_effect, &effect,",
        "(policy, expected, graph_id, tenant_bind_effect, &effect,", 1),
     "E_TENANT_COMPANION_EFFECTS"),
    ("tenant companion: store call only in the #else of an Apple arm", CO,
     replace(COMPANION_STORE_LINES, "#ifdef __APPLE__\n"
             "    rc = WYRELOG_E_OK;\n#else\n" + COMPANION_STORE_LINES
             + "#endif\n", 1), "E_TENANT_COMPANION_EFFECTS"),
    ("tenant companion: a companion link in the run's shared arm", CO,
     replace(V5_FREE_LINE,
             "  (void) wyl_fact_graph_restore_companion_link_post_publish_"
             "for_layout\n"
             "      (NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0,"
             " NULL);\n" + V5_FREE_LINE, 1), "E_TENANT_COMPANION_PORTED"),
    ("tenant companion: Apple arm calls the Linux opener", CO, replace(
        "  for (guint pass = 0; pass < 2; pass++) {\n    for (guint i = 0;"
        " i < rows->len; i++) {\n",
        "  (void) tenant_companion_open_graph (effect, 0, \"reserved\","
        " NULL, NULL);\n"
        "  for (guint pass = 0; pass < 2; pass++) {\n    for (guint i = 0;"
        " i < rows->len; i++) {\n", 1), "E_TENANT_COMPANION_PORTED"),
    ("tenant companion: provenance load after the quiesce loop", CO,
     lambda text: text.replace(COMPANION_LOAD_ARM, "", 1).replace(
         COMPANION_HELPER_CALL, COMPANION_LOAD_ARM + COMPANION_HELPER_CALL,
         1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant companion: held evidence cleared only on success", CO,
     replace(TENANT_STEP_CLEAR, "#ifdef __APPLE__\n"
             "    if (rc == WYRELOG_E_OK)\n"
             "      tenant_darwin_graph_clear (&held[i]);\n#endif\n", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant companion: cleanup loop run only on success", CO, replace(
        COMPANION_CLEANUP_LOOP, "  if (rc == WYRELOG_E_OK)\n"
        + COMPANION_CLEANUP_LOOP, 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant companion: capture against the old operation", CO, replace(
        "                (&item->directory, graph->replacement_provisioning_"
        "uuid,\n              &graph->staged_main_identity,",
        "                (&item->directory, graph->old_provisioning_uuid,\n"
        "              &graph->staged_main_identity,", 1),
     "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: capture-path decode against the old operation", CO,
     replace("                (captured.bytes, sizeof captured.bytes,\n"
             "              graph->replacement_provisioning_uuid,"
             " &decoded));\n",
             "                (captured.bytes, sizeof captured.bytes,\n"
             "              graph->old_provisioning_uuid, &decoded));\n", 1),
     "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: compare against the old operation", CO, replace(
        "              (&item->directory, graph->replacement_provisioning_"
        "uuid,\n            &graph->staged_main_identity,",
        "              (&item->directory, graph->old_provisioning_uuid,\n"
        "            &graph->staged_main_identity,", 1),
     "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: helper hands out NULL", CO, replace(
        "    *out_evidence = g_bytes_ref (row->darwin_operation_evidence);\n",
        "    *out_evidence = NULL;\n", 1), "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: helper runtime check dropped", CO, replace(
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = check_runtime (runtime, &item->key);\n", "", 1),
     "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: re-read phase not required reserved", CO, replace(
        "        || !g_str_equal (row->phase, \"reserved\")\n"
        "        || row->darwin_operation_evidence == NULL\n",
        "        || row->darwin_operation_evidence == NULL\n", 1),
     "E_TENANT_COMPANION_EVIDENCE"),
    ("tenant companion: effect authority sequence dropped", CO, replace(
        "      if (rc == WYRELOG_E_OK)\n"
        "        rc = wyl_fact_root_writer_lease_verify"
        " (effect->binding.lease);\n"
        "      if (rc == WYRELOG_E_OK)\n"
        "        rc = wyl_fact_graph_resolver_revalidate"
        " (effect->binding.resolver);\n"
        "      if (rc == WYRELOG_E_OK)\n"
        "        rc = wyl_fact_root_writer_lease_authorizes_resolver\n"
        "              (effect->binding.lease, effect->binding.resolver);\n",
        "", 1), "E_TENANT_COMPANION_ARM"),
    ("tenant companion: effect runtime check dropped", CO, replace(
        "      if (rc == WYRELOG_E_OK)\n"
        "        rc = check_runtime (effect->binding.runtime, &held->key);\n",
        "", 1), "E_TENANT_COMPANION_ARM"),
    ("tenant companion: count set before the allocation", CO,
     replace(TENANT_HELD_ALLOC_LINES, TENANT_HELD_ALLOC_HEAD, 1),
     "E_TENANT_HELD_ALLOC"),
    ("tenant select: gate back to #ifndef __linux__", SE,
     replace(V5_GATE_LINE, "#ifndef __linux__\n", 1),
     "E_TENANT_SELECT_GATE"),
    ("tenant select: journal record load before the gate", SE,
     replace(V5_GATE_LINE,
             "  (void) wyl_policy_store_offline_restore_load (policy,\n"
             "      operation_uuid, NULL);\n" + V5_GATE_LINE, 1),
     "E_TENANT_SELECT_GATE"),
    ("tenant select: Apple arm dropped", SE, select_arm_dropped,
     "E_TENANT_SELECT_ARM"),
    ("tenant select: effect equality dropped", SE, replace(
        TSEL_EQUAL_LINES,
        "        || row->darwin_operation_evidence == NULL)\n", 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: effect equality compares the row with itself", SE,
     replace("        compared->darwin_operation_evidence))\n",
             "        row->darwin_operation_evidence))\n", 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: effect equality only for the first row", SE, replace(
        TSEL_EQUAL_LINES,
        "        || row->darwin_operation_evidence == NULL\n"
        "        || (i == 0\n"
        "        && !g_bytes_equal (row->darwin_operation_evidence,\n"
        "        compared->darwin_operation_evidence)))\n", 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: effect row loop left by goto", SE, replace(
        TSEL_EQUAL_LINES, TSEL_EQUAL_LINES + "    if (i > 0)\n      goto"
        " out;\n", 1), "E_TENANT_SELECT_ARM"),
    ("tenant select: effect row loop accepts early", SE, replace(
        TSEL_EQUAL_LINES, TSEL_EQUAL_LINES + "    if (g_str_equal"
        " (graph->graph_id, \"zeta\"))\n      return WYRELOG_E_OK;\n", 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: effect row loop skips a graph by goto", SE, replace(
        TSEL_EQUAL_LINES, TSEL_EQUAL_LINES + "    if (g_str_equal"
        " (graph->graph_id, \"zeta\"))\n      goto done;\n", 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: effect row skip behind a // literal", SE, replace(
        TSEL_EQUAL_LINES, TSEL_EQUAL_LINES + "    if (g_str_equal"
        " (graph->graph_id, \"a//b\")) continue;\n", 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: effect row skip after a line comment opening /*", SE,
     replace(
         TSEL_EQUAL_LINES, TSEL_EQUAL_LINES + "    // see /*\n"
         "    if (g_str_equal (graph->graph_id, \"zeta\"))\n      continue;\n"
         "    /* */\n", 1), "E_TENANT_SELECT_ARM"),
    ("tenant select: effect row skip after a /* literal", SE, replace(
        TSEL_EQUAL_LINES, TSEL_EQUAL_LINES + "    if (g_str_equal"
        " (graph->graph_id, \"/*\"))\n      continue;\n"
        "    (void) \"*/\";\n", 1), "E_TENANT_SELECT_ARM"),
    ("tenant select: effect compared rows taken from the store rows", SE,
     replace("        g_ptr_array_index ((GPtrArray *) effect->darwin_rows,"
             " i);\n",
             "        g_ptr_array_index ((GPtrArray *) rows, i);\n", 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: effect length checks dropped", SE,
     replace(TSEL_LENGTH_LINES, "", 1), "E_TENANT_SELECT_ARM"),
    ("tenant select: one pass", SE, replace(
        TSEL_PASSES, TSEL_PASSES.replace("pass < 2", "pass < 1"), 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: stale-operation BUSY in the Apple arm", SE, replace(
        TSEL_EFFECT_RETURN,
        "      if (rc == WYRELOG_E_OK && held->darwin_provisioning_uuid =="
        " NULL)\n        rc = WYRELOG_E_BUSY;\n" + TSEL_EFFECT_RETURN, 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: shape with the old operation as replacement", SE,
     replace(TSEL_EFFECT_SHAPE_UUIDS, TSEL_EFFECT_SHAPE_UUIDS.replace(
         "                graph->replacement_provisioning_uuid,\n",
         "                graph->old_provisioning_uuid,\n"), 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant select: shape with the journal's old operation as held", SE,
     replace(TSEL_EFFECT_SHAPE_UUIDS, TSEL_EFFECT_SHAPE_UUIDS.replace(
         "held->darwin_provisioning_uuid,", "graph->old_provisioning_uuid,"),
         1), "E_TENANT_SELECT_ARM"),
    ("tenant select: effect shape without the refusal mapping", SE, replace(
        "        rc = darwin_post_publish_refusal\n"
        "              (wyl_fact_graph_restore_darwin_post_publish_"
        "shape_open\n",
        "        rc = (wyl_fact_graph_restore_darwin_post_publish_"
        "shape_open\n", 1), "E_TENANT_SELECT_ARM"),
    ("tenant select: effect lease verify dropped", SE,
     replace(TSEL_EFFECT_VERIFY, "", 1), "E_TENANT_SELECT_ARM"),
    ("tenant select: compare in the Apple arm", SE, replace(
        TSEL_PASSES,
        "  (void) wyl_fact_graph_directory_compare_darwin_replacement_"
        "evidence\n      (NULL, NULL, NULL, 0, NULL, NULL);\n"
        + TSEL_PASSES, 1), "E_TENANT_SELECT_ARM"),
    ("tenant select: effect's Linux #else emptied", SE, select_linux_emptied,
     "E_TENANT_SELECT_ARM"),
    ("tenant select: Apple arm reads the companion evidence", SE, replace(
        TSEL_LENGTH_LINES, TSEL_LENGTH_LINES.replace(
            "effect->darwin_rows == NULL ||",
            "effect->darwin_evidence == NULL ||"), 1),
     "E_TENANT_SELECT_ARM"),
    ("tenant companion: Apple arm reads the selection rows", CO, replace(
        "      || effect->darwin_evidence == NULL\n",
        "      || effect->darwin_evidence == NULL\n"
        "      || effect->darwin_rows != NULL\n", 1),
     "E_TENANT_COMPANION_ARM"),
    ("tenant select: helper outside #ifdef __APPLE__", SE, replace(
        TSEL_HELPER_HEAD, TSEL_HELPER_HEAD.replace(
            "#ifdef __APPLE__\n", "#if defined(__APPLE__) ||"
            " defined(__linux__)\n", 1), 1), "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: phase not required companion_synced", SE, replace(
        "        || !g_str_equal (row->phase, \"companion_synced\")\n", "", 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: row without evidence admitted", SE, replace(
        "        || row->darwin_operation_evidence == NULL\n"
        "        || g_bytes_get_size", "        || g_bytes_get_size", 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: evidence size not checked", SE, replace(
        TSEL_ROW_CHECK_LINES, TSEL_ROW_CHECK_LINES.replace(
            "        || row->darwin_operation_evidence == NULL\n"
            "        || g_bytes_get_size (row->darwin_operation_evidence)\n"
            "        != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)\n",
            "        || row->darwin_operation_evidence == NULL)\n"), 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: old-operation pin dropped", SE,
     replace(TSEL_PIN_LINES, "", 1), "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: helper row count not checked", SE,
     replace(TSEL_HELPER_LENGTH_LINES, "", 1), "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: rebuild dropped", SE,
     replace(TSEL_REBIND_LINES, "", 1), "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: rebind operations swapped", SE, replace(
        "        graph->replacement_provisioning_uuid,"
        " graph->old_provisioning_uuid,\n",
        "        graph->old_provisioning_uuid,"
        " graph->replacement_provisioning_uuid,\n", 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: rebind for the staged main", SE, replace(
        "        graph->expected_main_identity.object, &rebuilt)",
        "        graph->staged_main_identity.object, &rebuilt)", 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: rebuild compared with itself", SE, replace(
        "        &item->darwin_evidence)))\n", "        &rebuilt)))\n", 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: rebuild moved after the shape", SE,
     companion_moved(TSEL_REBIND_LINES, TSEL_HELPER_SHAPE, after=True),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: compare dropped", SE,
     replace(TSEL_COMPARE_LINES, "", 1), "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: compare for the first row only", SE, replace(
        TSEL_COMPARE_LINES, "    if (i == 0)\n" + TSEL_COMPARE_LINES, 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: compare for one graph only", SE, replace(
        TSEL_COMPARE_LINES, "    if (g_str_equal (graph->graph_id,"
        " \"alpha\")) {\n" + TSEL_COMPARE_LINES + "    }\n", 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: second loop over the first graph only", SE, replace(
        TSEL_SECOND_LOOP, TSEL_SECOND_LOOP.replace(
            "i < graph_count", "i < 1", 1), 1), "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: second loop left after one compare", SE, replace(
        TSEL_COMPARE_LINES, TSEL_COMPARE_LINES + "    break;\n", 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: compare against the old operation", SE, replace(
        "                (&item->directory,"
        " graph->replacement_provisioning_uuid,\n"
        "              &graph->staged_main_identity, graph->logical_bytes,\n"
        "              graph->checksum, &compared));\n",
        "                (&item->directory, graph->old_provisioning_uuid,\n"
        "              &graph->staged_main_identity, graph->logical_bytes,\n"
        "              graph->checksum, &compared));\n", 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: compare without the refusal mapping", SE, replace(
        TSEL_COMPARE_LINES, TSEL_COMPARE_LINES.replace(
            "      rc = darwin_post_publish_refusal\n"
            "            (wyl_fact_graph_directory_compare",
            "      rc = (wyl_fact_graph_directory_compare", 1), 1),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: runtime check after the shape", SE,
     companion_moved(TSEL_HELPER_RUNTIME, TSEL_HELPER_SHAPE, after=True),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: rows handed out before the compare", SE,
     companion_moved(TSEL_OUT_LINES, TSEL_SECOND_LOOP),
     "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: helper call removed", SE,
     replace(TSEL_HELPER_CALL, "", 1), "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: helper called after the store call", SE,
     companion_moved(TSEL_HELPER_CALL,
                     "  if (rc == WYRELOG_E_OK\n"
                     "      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_"
                     "APPLIED)\n"), "E_TENANT_SELECT_EVIDENCE"),
    ("tenant select: store call only in the #else of an Apple arm", SE,
     replace(TSEL_STORE_LINES, "#ifdef __APPLE__\n"
             "    rc = WYRELOG_E_OK;\n#else\n" + TSEL_STORE_LINES
             + "#endif\n", 1), "E_TENANT_SELECT_EFFECTS"),
    ("tenant select: store call names the companion effect", SE, replace(
        "expected, tenant_select_effect, &effect,",
        "expected, tenant_companion_effect, &effect,", 1),
     "E_TENANT_SELECT_EFFECTS"),
    ("tenant select: compared rows not handed to the effect", SE,
     replace(TSEL_INIT_LINES, "", 1), "E_TENANT_SELECT_EFFECTS"),
    ("tenant select: Apple arm calls the Linux opener", SE, replace(
        TSEL_PASSES,
        "  (void) tenant_companion_open_graph (effect, 0, \"reserved\","
        " NULL, NULL);\n" + TSEL_PASSES, 1), "E_TENANT_SELECT_PORTED"),
    ("tenant select: helper names a Linux shape", SE, replace(
        TSEL_HELPER_RETURN,
        "  (void) wyl_fact_graph_restore_post_publish_shape_open (NULL, NULL,"
        "\n      NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL);\n"
        + TSEL_HELPER_RETURN, 1), "E_TENANT_SELECT_PORTED"),
    ("tenant select: provenance load after the quiesce loop", SE,
     lambda text: text.replace(TSEL_LOAD_ARM, "", 1).replace(
         TSEL_QUIESCE_END, TSEL_QUIESCE_END + TSEL_LOAD_ARM, 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant select: held evidence cleared only on success", SE,
     replace(TENANT_STEP_CLEAR, "#ifdef __APPLE__\n"
             "    if (rc == WYRELOG_E_OK)\n"
             "      tenant_darwin_graph_clear (&held[i]);\n#endif\n", 1),
     "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant select: held evidence never cleared", SE,
     replace(TENANT_STEP_CLEAR, "", 1), "E_TENANT_RUN_PROVENANCE_ORDER"),
    ("tenant select: count set before the allocation", SE,
     replace(TENANT_HELD_ALLOC_LINES, TENANT_HELD_ALLOC_HEAD, 1),
     "E_TENANT_HELD_ALLOC"),
    ("tenant select: allocation without the NULL test", SE,
     replace(TENANT_HELD_ALLOC_LINES,
             "    held = g_try_new0 (TenantBindGraph, journal.graphs->len);\n"
             "    graph_count = journal.graphs->len;\n", 1),
     "E_TENANT_HELD_ALLOC"),
) + V7_MUTANTS + FINALIZE_MUTANTS + ANCHOR_MUTANTS


FR = FINALIZE_RESUME_RUN
PRR = PROMOTE_RESUME_RUN
RESUME_REFUSAL_LINES = (
    "  (void)drain_timeout_us;\n"
    "  return WYRELOG_E_POLICY;\n"
    "#else\n"
)
FINALIZE_RESUME_LOAD_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = graph_selected_load_durable(policy, expected->operation_uuid,"
    " &current,\n"
    "            &record, &row, &current_blob);\n"
)
FINALIZE_RESUME_STEP_LINES = (
    "  rc = wyl_fact_offline_restore_graph_commit_finalize_run(\n"
    "    policy, fact_root, runtime, expected->operation_uuid, revision,\n"
    "    drain_timeout_us, &result);\n"
)
FINALIZE_RESUME_PROOF_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_offline_restore_graph_commit_finalized_prove_terminal(\n"
    "      policy, fact_root, runtime, &result, drain_timeout_us,"
    " out_committed);\n"
)
FINALIZE_RESUME_REVISION_LINE = (
    "  guint64 revision = lost_begin ? pending.revision :"
    " expected->revision;\n"
)


def finalize_resume_added(call: str):
    return replace(FINALIZE_RESUME_REVISION_LINE,
                   "  rc = " + call + ";\n" + FINALIZE_RESUME_REVISION_LINE)


def finalize_resume_load_moved(text: str) -> str:
    return text.replace(FINALIZE_RESUME_LOAD_LINES, "", 1).replace(
        FINALIZE_RESUME_STEP_LINES,
        FINALIZE_RESUME_STEP_LINES + FINALIZE_RESUME_LOAD_LINES, 1)


PROMOTE_RESUME_EXACT_LINE = "  gboolean exact_input = rc == WYRELOG_E_OK &&\n"
PROMOTE_RESUME_STEP_LINES = (
    "  rc = wyl_fact_offline_restore_graph_commit_promote_run(\n"
    "    policy, fact_root, runtime, finalized->operation_uuid,\n"
    "    finalized->revision, drain_timeout_us, &promoted);\n"
)
PROMOTE_RESUME_FIRST_PROOF = (
    "    wyrelog_error_t terminal_rc =\n"
    "        wyl_fact_offline_restore_graph_commit_published_prove_terminal(\n"
)
PROMOTE_RESUME_PROOF_LINES = (
    "  if (rc == WYRELOG_E_OK) {\n"
    + PROMOTE_RESUME_FIRST_PROOF
    + "      policy, fact_root, runtime, finalized, drain_timeout_us,\n"
    "      out_committed);\n"
    "    if (terminal_rc == WYRELOG_E_OK)\n"
    "      return WYRELOG_E_OK;\n"
    "    if (terminal_rc != WYRELOG_E_POLICY)\n"
    "      return terminal_rc;\n"
    "  }\n"
)
PROMOTE_RESUME_LOAD_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_offline_restore_load(policy,"
    " finalized->operation_uuid,\n"
    "            &record);\n"
)


def promote_resume_added(call: str):
    return replace(PROMOTE_RESUME_EXACT_LINE,
                   "  rc = " + call + ";\n" + PROMOTE_RESUME_EXACT_LINE)


def promote_resume_proof_moved(text: str) -> str:
    return text.replace(PROMOTE_RESUME_PROOF_LINES, "", 1).replace(
        PROMOTE_RESUME_LOAD_LINES,
        PROMOTE_RESUME_LOAD_LINES + PROMOTE_RESUME_PROOF_LINES, 1)


TV5 = TENANT_V5_RUN
TENANT_V5_RUN_REVISION_LINE = "  guint64 revision = expected_revision;\n"
TENANT_V5_RUN_RETURN_LINES = (
    "    if (rc != WYRELOG_E_OK)\n"
    "      return rc;\n"
    "    if (committed.revision <= revision)\n"
)
TENANT_V5_RUN_PROVE_LINE = (
    "      return wyl_fact_offline_restore_tenant_commit_v5_prove_complete\n"
)


def tenant_force_clear_replaced(old: str, new: str):
    """The first ``old`` after the name of the v8 forced clear in
    TENANT_RESUME_FIXTURE replaced by ``new``."""
    def transform(text: str) -> str:
        start = re.search(r"(?<![\w])" + TENANT_FORCE_CLEAR + r"\s*\(",
                          text).end()
        return text[:start] + text[start:].replace(old, new, 1)
    return transform


TENANT_FORCE_PROOF_LINES = (
    "  rc = wyl_fact_offline_restore_tenant_commit_v8_prove_terminal"
    " (policy,\n"
    "          fact_root, runtime, operation_uuid, expected_revision,\n"
    "          drain_timeout_us, out_committed);\n"
)
TENANT_FORCE_LEASE_LINE = (
    "  rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);\n"
)
TENANT_FORCE_BIND_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root,"
    " lease);\n"
)
TENANT_FORCE_RELOAD_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,"
    "\n            &expected);\n"
)
TENANT_FORCE_DRAIN_LINES = (
    "    rc = wyl_fact_graph_runtime_manager_drain (runtime, &key,\n"
    "            drain_timeout_us, NULL);\n"
)


def tenant_force_reload_dropped(which: int):
    """The forced clear of TENANT_RESUME_FIXTURE without its ``which``-th
    record reload (0 before the close loop, 1 after the drain)."""
    def transform(text: str) -> str:
        start = re.search(r"(?<![\w])" + TENANT_FORCE_CLEAR + r"\s*\(",
                          text).end()
        at = start
        for _ in range(which + 1):
            at = text.index(TENANT_FORCE_RELOAD_LINES, at) + 1
        at -= 1
        return (text[:at] + text[at + len(TENANT_FORCE_RELOAD_LINES):])
    return transform


TENANT_FORCE_CALL_LINES = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_policy_store_tenant_restore_v8_force_terminalize (policy,\n"
    "            expected, audit);\n"
)
TENANT_FORCE_SETTLE_LINES = (
    "  if (live)\n"
    "    (void) wyl_fact_graph_runtime_manager_open_admission (runtime,"
    " &key);\n"
)
TENANT_FORCE_RELEASE_LINE = (
    "  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);\n"
)


def tenant_force_release_moved(before: str):
    """The forced clear of TENANT_RESUME_FIXTURE with its lease release
    moved in front of ``before``."""
    def transform(text: str) -> str:
        return tenant_force_clear_replaced(
            before, TENANT_FORCE_RELEASE_LINE + before)(
                tenant_force_clear_replaced(
                    TENANT_FORCE_RELEASE_LINE, "")(text))
    return transform


def tenant_resume_one_replaced(old: str, new: str):
    """The first ``old`` after the name of resume_one in
    TENANT_RESUME_FIXTURE, or in the real resume source, replaced by
    ``new``."""
    def transform(text: str) -> str:
        start = re.search(r"(?<![\w])" + TENANT_RESUME_ONE + r"\s*\(",
                          text).end()
        return text[:start] + text[start:].replace(old, new, 1)
    return transform


TENANT_REPLACEMENTS_V7_LINE = (
    "      return wyl_fact_offline_restore_tenant_commit_v7_prove_selected\n"
)
TENANT_REPLACEMENTS_RETURN_LINES = (
    "    wyl_policy_offline_restore_record_free(record);\n"
    "    if (rc != WYRELOG_E_OK)\n      return rc;\n"
    "    revision = result.revision;\n"
)
TENANT_RELOAD_REFUSAL_LINES = (
    "    if (rc != WYRELOG_E_OK) {\n"
    "      wyl_policy_offline_restore_record_free (record);\n"
    "      return rc;\n    }\n"
)
TENANT_RESERVE_CALL_LINES = (
    "        rc = wyl_fact_offline_restore_tenant_reserve_replacements_run\n"
    "              (policy, fact_root, runtime, operation_uuid, revision,\n"
    "                remaining, &result);\n"
)
TENANT_V7_RETURN_LINES = (
    "    if (journal.version ==\n"
    "        WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION) {\n"
    "      wyl_policy_offline_restore_record_free (record);\n"
    "      return wyl_fact_offline_restore_tenant_commit_v7_prove_selected\n"
    "               (policy, fact_root, runtime, operation_uuid, revision,\n"
    "                 remaining, out_committed);\n    }\n"
)


def replacements_run_replaced(old: str, new: str,
                              name: str = TENANT_REPLACEMENTS_RUN):
    """``old`` replaced by ``new`` once, inside the replacements dispatcher,
    or the dispatcher ``name``, of TENANT_RESUME_FIXTURE only."""
    def transform(text: str) -> str:
        start = re.search(r"(?<![\w])" + name + r"\s*\(", text).start()
        end = text.index("\n}\n", start)
        assert text.count(old, start, end) == 1, old
        return text[:start] + text[start:end].replace(old, new, 1) + text[end:]
    return transform


def cleanup_replaced(old: str, new: str):
    """``old`` replaced by ``new`` once, inside the selected-cleanup
    dispatcher of TENANT_RESUME_FIXTURE only."""
    return replacements_run_replaced(old, new, TENANT_SELECTED_CLEANUP_RUN)


# The selected-cleanup dispatcher's FINALIZE call and its v7 store proof,
# exact source.
TENANT_CLEANUP_FINALIZE_LINES = (
    "      rc = wyl_fact_offline_restore_tenant_finalize_graph_run\n"
    "            (policy, fact_root, runtime, operation_uuid,"
    " selected->graph_id,\n"
    "              revision, remaining, &result);\n"
)
TENANT_CLEANUP_PROVE_LINE = (
    "    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove (policy,"
    " record);\n"
)
TENANT_CLEANUP_RESULT_LINE = (
    "    g_auto (WylFactOfflineRestoreJournal) result = { 0 };\n"
)


# The v5 branch's reservation, exact source.
TENANT_RESERVE_BLOCK = (
    "      if (rc == WYRELOG_E_OK) {\n"
    "        rc = wyl_fact_offline_restore_tenant_reserve_replacements_run\n"
    "              (policy, fact_root, runtime, operation_uuid, revision,\n"
    "                remaining, &result);\n"
    "      }\n"
)
RESUME_MUTANTS = (
    ("finalize resume: gate back to #ifndef __linux__", FR, replace(
        REPLAY_GATE + "\n", "#ifndef __linux__\n"),
     "E_FINALIZE_RESUME_GATE"),
    ("finalize resume: gate refusal returns OK", FR, replace(
        RESUME_REFUSAL_LINES,
        "  (void)drain_timeout_us;\n  return WYRELOG_E_OK;\n#else\n"),
     "E_FINALIZE_RESUME_GATE"),
    ("finalize resume: gate refusal returns OK early", FR, replace(
        RESUME_REFUSAL_LINES,
        "  (void)drain_timeout_us;\n  if (drain_timeout_us > 0)\n"
        "    return WYRELOG_E_OK;\n  return WYRELOG_E_POLICY;\n#else\n"),
     "E_FINALIZE_RESUME_GATE"),
    ("finalize resume: #ifndef __linux__ inside the shared arm", FR, replace(
        FINALIZE_RESUME_REVISION_LINE,
        "#ifndef __linux__\n  (void) fresh;\n#endif\n"
        + FINALIZE_RESUME_REVISION_LINE), "E_FINALIZE_RESUME_GATE"),
    ("finalize resume: Apple arm inside the shared arm", FR, replace(
        FINALIZE_RESUME_REVISION_LINE,
        "#ifdef __APPLE__\n  return WYRELOG_E_POLICY;\n#endif\n"
        + FINALIZE_RESUME_REVISION_LINE), "E_FINALIZE_RESUME_ARMS"),
    ("finalize resume: another conditional in the shared arm", FR, replace(
        FINALIZE_RESUME_REVISION_LINE,
        "#ifdef G_OS_WIN32\n  (void) fresh;\n#endif\n"
        + FINALIZE_RESUME_REVISION_LINE), "E_FINALIZE_RESUME_ARMS"),
    ("finalize resume: FINALIZE not called", FR, replace(
        "  rc = wyl_fact_offline_restore_graph_commit_finalize_run(\n",
        "  rc = finalize_skipped(\n"), "E_FINALIZE_RESUME_STEPS"),
    ("finalize resume: FINALIZE called twice", FR, replace(
        FINALIZE_RESUME_STEP_LINES,
        FINALIZE_RESUME_STEP_LINES + FINALIZE_RESUME_STEP_LINES),
     "E_FINALIZE_RESUME_STEPS"),
    ("finalize resume: no proof after FINALIZE", FR, replace(
        FINALIZE_RESUME_PROOF_LINES,
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = journal_moved(&result, out_committed);\n"),
     "E_FINALIZE_RESUME_STEPS"),
    ("finalize resume: load after FINALIZE", FR, finalize_resume_load_moved,
     "E_FINALIZE_RESUME_STEPS"),
    ("finalize resume: store begin called directly", FR,
     finalize_resume_added(
         "wyl_policy_store_graph_restore_selected_finalize_begin(policy,"
         " row, &result)"), "E_FINALIZE_RESUME_DIRECT"),
    ("finalize resume: unseal added", FR, finalize_resume_added(
        "restore_unseal_graph(policy, fact_root, runtime, &result)"),
     "E_FINALIZE_RESUME_DIRECT"),
    ("finalize resume: promotion added", FR, finalize_resume_added(
        "wyl_fact_offline_restore_graph_commit_promote_run(policy, fact_root,"
        " runtime, expected->operation_uuid, revision, 0, &result)"),
     "E_FINALIZE_RESUME_DIRECT"),
    ("finalize resume: journal CAS added", FR, finalize_resume_added(
        "wyl_fact_offline_restore_journal_store_cas(policy, revision,"
        " &pending, &stored, &result)"), "E_FINALIZE_RESUME_DIRECT"),
    ("finalize resume: another store call added", FR, finalize_resume_added(
        "wyl_policy_store_offline_restore_load(policy,"
        " expected->operation_uuid, &record)"), "E_FINALIZE_RESUME_DIRECT"),
    ("promote resume: gate back to #ifndef __linux__", PRR, replace(
        REPLAY_GATE + "\n", "#ifndef __linux__\n"),
     "E_PROMOTE_RESUME_GATE"),
    ("promote resume: gate refusal returns OK", PRR, replace(
        RESUME_REFUSAL_LINES,
        "  (void)drain_timeout_us;\n  return WYRELOG_E_OK;\n#else\n"),
     "E_PROMOTE_RESUME_GATE"),
    ("promote resume: gate refusal returns OK early", PRR, replace(
        RESUME_REFUSAL_LINES,
        "  (void)drain_timeout_us;\n  if (drain_timeout_us > 0)\n"
        "    return WYRELOG_E_OK;\n  return WYRELOG_E_POLICY;\n#else\n"),
     "E_PROMOTE_RESUME_GATE"),
    ("promote resume: #ifndef __linux__ inside the shared arm", PRR,
     replace(PROMOTE_RESUME_EXACT_LINE,
             "#ifndef __linux__\n  (void) rc;\n#endif\n"
             + PROMOTE_RESUME_EXACT_LINE), "E_PROMOTE_RESUME_GATE"),
    ("promote resume: Apple arm inside the shared arm", PRR, replace(
        PROMOTE_RESUME_EXACT_LINE,
        "#ifdef __APPLE__\n  return WYRELOG_E_POLICY;\n#endif\n"
        + PROMOTE_RESUME_EXACT_LINE), "E_PROMOTE_RESUME_ARMS"),
    ("promote resume: another conditional in the shared arm", PRR, replace(
        PROMOTE_RESUME_EXACT_LINE,
        "#ifdef G_OS_WIN32\n  (void) rc;\n#endif\n"
        + PROMOTE_RESUME_EXACT_LINE), "E_PROMOTE_RESUME_ARMS"),
    ("promote resume: promotion not called", PRR, replace(
        "  rc = wyl_fact_offline_restore_graph_commit_promote_run(\n",
        "  rc = promote_skipped(\n"), "E_PROMOTE_RESUME_STEPS"),
    ("promote resume: promotion called twice", PRR, replace(
        PROMOTE_RESUME_STEP_LINES,
        PROMOTE_RESUME_STEP_LINES + PROMOTE_RESUME_STEP_LINES),
     "E_PROMOTE_RESUME_STEPS"),
    ("promote resume: first proof not called", PRR, replace(
        PROMOTE_RESUME_FIRST_PROOF,
        PROMOTE_RESUME_FIRST_PROOF.replace(PUBLISHED_RUN, "proof_skipped")),
     "E_PROMOTE_RESUME_STEPS"),
    ("promote resume: every refusal falls through", PRR, replace(
        "    if (terminal_rc != WYRELOG_E_POLICY)\n",
        "    if (terminal_rc == WYRELOG_E_OK)\n"),
     "E_PROMOTE_RESUME_FALLTHROUGH"),
    ("promote resume: proof refusals not passed through", PRR, replace(
        "    if (terminal_rc != WYRELOG_E_POLICY)\n"
        "      return terminal_rc;\n", ""), "E_PROMOTE_RESUME_FALLTHROUGH"),
    ("promote resume: first proof after the journal load", PRR,
     promote_resume_proof_moved, "E_PROMOTE_RESUME_FALLTHROUGH"),
    ("promote resume: unseal added", PRR, promote_resume_added(
        "restore_unseal_graph(policy, fact_root, runtime,"
        " finalized->tenant_id, finalized->selected_graph_id, 0)"),
     "E_PROMOTE_RESUME_DIRECT"),
    ("promote resume: store promotion added", PRR, promote_resume_added(
        "wyl_policy_store_graph_restore_selected_promote_with_effect(policy,"
        " NULL, NULL, NULL, NULL, NULL)"), "E_PROMOTE_RESUME_DIRECT"),
    ("promote resume: FINALIZE added", PRR, promote_resume_added(
        "wyl_fact_offline_restore_graph_commit_finalize_run(policy,"
        " fact_root, runtime, finalized->operation_uuid, 1, 0, &promoted)"),
     "E_PROMOTE_RESUME_DIRECT"),
    ("promote resume: terminal proof added", PRR, promote_resume_added(
        "wyl_fact_offline_restore_graph_commit_finalized_prove_terminal("
        "policy, fact_root, runtime, finalized, 0, out_committed)"),
     "E_PROMOTE_RESUME_DIRECT"),
    ("promote resume: another store call added", PRR, promote_resume_added(
        "wyl_policy_store_graph_restore_replacement_load(policy,"
        " finalized->operation_uuid, &row)"), "E_PROMOTE_RESUME_DIRECT"),
    ("promote resume: journal store load added", PRR, promote_resume_added(
        "wyl_fact_offline_restore_journal_store_load(policy,"
        " finalized->operation_uuid, &current)"), "E_PROMOTE_RESUME_DIRECT"),
    ("promote resume: journal load called twice", PRR, promote_resume_added(
        "wyl_policy_store_offline_restore_load(policy,"
        " finalized->operation_uuid, &record)"), "E_PROMOTE_RESUME_DIRECT"),
    ("tenant v5 run: gate back to #ifndef __linux__", TV5, replace(
        V5_GATE_LINE, "#ifndef __linux__\n", 1), "E_TENANT_RESUME_FENCE"),
    ("tenant v5 run: gate refusal returns OK", TV5, replace(
        V5_REFUSAL_LINES,
        "  (void) drain_timeout_us;\n  return WYRELOG_E_OK;\n#else\n", 1),
     "E_TENANT_RESUME_FENCE"),
    ("tenant v5 run: Apple arm inside the shared arm", TV5, replace(
        TENANT_V5_RUN_REVISION_LINE,
        "#ifdef __APPLE__\n  (void) runtime;\n#endif\n"
        + TENANT_V5_RUN_REVISION_LINE, 1), "E_TENANT_V5_RUN_ARMS"),
    ("tenant v5 run: POLICY retried", TV5, replace(
        TENANT_V5_RUN_RETURN_LINES,
        "    if (rc == WYRELOG_E_POLICY)\n      continue;\n"
        + TENANT_V5_RUN_RETURN_LINES, 1), "E_TENANT_V5_RUN_NO_RETRY"),
    ("tenant v5 run: BUSY retried", TV5, replace(
        TENANT_V5_RUN_RETURN_LINES,
        "    if (rc == WYRELOG_E_BUSY)\n      continue;\n"
        + TENANT_V5_RUN_RETURN_LINES, 1), "E_TENANT_V5_RUN_NO_RETRY"),
    ("tenant v5 run: every refusal retried", TV5, replace(
        TENANT_V5_RUN_RETURN_LINES,
        "    if (rc != WYRELOG_E_OK)\n      continue;\n", 1),
     "E_TENANT_V5_RUN_NO_RETRY"),
    ("tenant v5 run: a refusal falls through to the next pass", TV5,
     replace(
         TENANT_V5_RUN_RETURN_LINES,
         "    if (rc == WYRELOG_E_OK)\n"
         "      revision = committed.revision;\n"
         "    if (committed.revision <= revision)\n", 1),
     "E_TENANT_V5_RUN_NO_RETRY"),
    ("tenant v5 run: completion proof called twice", TV5, replace(
        TENANT_V5_RUN_PROVE_LINE,
        "    (void) wyl_fact_offline_restore_tenant_commit_v5_prove_complete\n"
        "               (policy, fact_root, runtime, operation_uuid,"
        " revision,\n"
        "                 remaining, out_committed);\n"
        + TENANT_V5_RUN_PROVE_LINE, 1), "E_TENANT_V5_RUN_STEPS"),
    ("tenant v5 run: completion proof not returned", TV5, replace(
        TENANT_V5_RUN_PROVE_LINE,
        TENANT_V5_RUN_PROVE_LINE.replace("return ", "rc = ", 1), 1),
     "E_TENANT_V5_RUN_STEPS"),
    ("tenant v5 run: PUBLISH not called", TV5, replace(
        "rc = wyl_fact_offline_restore_tenant_commit_publish_run\n",
        "rc = publish_skipped\n", 1), "E_TENANT_V5_RUN_STEPS"),
    ("tenant v5 run: a direct shape call", TV5, replace(
        TENANT_V5_RUN_RETURN_LINES,
        "    (void) wyl_fact_graph_restore_darwin_unreserved_post_publish"
        "_shape_open\n"
        "        (NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0);\n"
        + TENANT_V5_RUN_RETURN_LINES, 1), "E_TENANT_V5_RUN_DIRECT"),
    ("tenant v5 run: another store read", TV5, replace(
        TENANT_V5_RUN_RETURN_LINES,
        "    (void) wyl_policy_store_offline_restore_load (policy,"
        " operation_uuid,\n        NULL);\n"
        + TENANT_V5_RUN_RETURN_LINES, 1), "E_TENANT_V5_RUN_DIRECT"),
    ("tenant replacements: gate back to #ifndef __linux__", TV5,
     replacements_run_replaced(V5_GATE_LINE, "#ifndef __linux__\n"),
     "E_TENANT_RESUME_FENCE"),
    ("tenant replacements: gate refusal returns OK", TV5,
     replacements_run_replaced(
         V5_REFUSAL_LINES,
         "  (void) drain_timeout_us;\n  return WYRELOG_E_OK;\n#else\n"),
     "E_TENANT_RESUME_FENCE"),
    ("tenant replacements: Apple POLICY before the v7 proof", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_V7_LINE,
         "#ifdef __APPLE__\n      return WYRELOG_E_POLICY;\n#endif\n"
         + TENANT_REPLACEMENTS_V7_LINE), "E_TENANT_REPLACEMENTS_RUN_ARMS"),
    ("tenant replacements: selection not called", TV5,
     replacements_run_replaced(
         "rc = wyl_fact_offline_restore_tenant_select_replacements_run\n",
         "rc = select_skipped\n"), "E_TENANT_REPLACEMENTS_RUN_STEPS"),
    ("tenant replacements: reservation called twice", TV5,
     replacements_run_replaced(
         "rc = wyl_fact_offline_restore_tenant_reserve_replacements_run\n",
         "rc = wyl_fact_offline_restore_tenant_reserve_replacements_run\n"
         "              (policy, fact_root, runtime, operation_uuid,"
         " revision,\n                remaining, &result);\n"
         "        if (rc == WYRELOG_E_OK)\n"
         "          rc = wyl_fact_offline_restore_tenant_reserve_replacements"
         "_run\n"), "E_TENANT_REPLACEMENTS_RUN_STEPS"),
    ("tenant replacements: v7 proof called but not returned", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_V7_LINE,
         TENANT_REPLACEMENTS_V7_LINE.replace("return ", "rc = ", 1)),
     "E_TENANT_REPLACEMENTS_RUN_STEPS"),
    ("tenant replacements: a direct shape call", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         "    (void) wyl_fact_graph_restore_darwin_post_publish_shape_open\n"
         "        (NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);\n"
         + TENANT_REPLACEMENTS_RETURN_LINES),
     "E_TENANT_REPLACEMENTS_RUN_DIRECT"),
    ("tenant replacements: another store read", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         "    (void) wyl_policy_store_offline_restore_load (policy,"
         " operation_uuid,\n        NULL);\n"
         + TENANT_REPLACEMENTS_RETURN_LINES),
     "E_TENANT_REPLACEMENTS_RUN_DIRECT"),
    ("tenant replacements: a direct promotion", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         "    (void) wyl_fact_offline_restore_tenant_promote_run (policy,"
         " fact_root,\n        runtime, operation_uuid, revision, remaining,"
         " &result);\n" + TENANT_REPLACEMENTS_RETURN_LINES),
     "E_TENANT_REPLACEMENTS_RUN_DIRECT"),
    ("tenant replacements: a direct selected cleanup", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         "    (void) wyl_fact_offline_restore_tenant_selected_cleanup_run"
         " (policy,\n        fact_root, runtime, operation_uuid, revision,"
         " remaining, &result);\n" + TENANT_REPLACEMENTS_RETURN_LINES),
     "E_TENANT_REPLACEMENTS_RUN_DIRECT"),
    ("tenant replacements: a step refusal swallowed", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      if (rc != WYRELOG_E_OK && synced > 0)\n"
         "        rc = WYRELOG_E_OK;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: selection retried in a loop", TV5,
     replacements_run_replaced(
         "        rc = wyl_fact_offline_restore_tenant_select_replacements"
         "_run\n",
         "        for (guint k = 0; k < 2; k++)\n"
         "        rc = wyl_fact_offline_restore_tenant_select_replacements"
         "_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: POLICY retried", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         "    if (rc == WYRELOG_E_POLICY)\n      continue;\n"
         + TENANT_REPLACEMENTS_RETURN_LINES),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: every step refusal retried", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         TENANT_REPLACEMENTS_RETURN_LINES.replace("return rc;", "continue;",
                                                  1)),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a step refusal falls through", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         "    wyl_policy_offline_restore_record_free(record);\n"
         "    if (rc == WYRELOG_E_OK)\n      revision = result.revision;\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a reload refusal falls through", TV5,
     replacements_run_replaced(
         "      wyl_policy_offline_restore_record_free (record);\n"
         "      return rc;\n    }\n",
         "      wyl_policy_offline_restore_record_free (record);\n"
         "      record = NULL;\n    }\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    # Every other right-hand side of rc, at the positions the WYRELOG_E_OK
    # pattern alone missed (#1303 U6-10 C3).
    ("tenant replacements: rc zeroed after the selection", TV5,
     replacements_run_replaced(
         "        if (rc == WYRELOG_E_OK && (synced != journal.graphs->len\n",
         "        rc = 0;\n"
         "        if (rc == WYRELOG_E_OK && (synced != journal.graphs->len\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: rc cast to OK in the v5 branch", TV5,
     replacements_run_replaced(
         "      if (rc == WYRELOG_E_OK && result.revision <= revision)\n",
         "      rc = (wyrelog_error_t) 0;\n"
         "      if (rc == WYRELOG_E_OK && result.revision <= revision)\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a refusal swallowed by a ternary", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      rc = synced > 0 ? WYRELOG_E_OK : rc;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a refusal swallowed by a call", TV5,
     replacements_run_replaced(
         "          g_clear_pointer (&after, g_ptr_array_unref);\n",
         "          rc = MIN (rc, WYRELOG_E_OK);\n"
         "          g_clear_pointer (&after, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a callee's result masked", TV5,
     replacements_run_replaced(
         "      rc = wyl_fact_offline_restore_journal_encode (&journal,"
         " &canonical);\n",
         "      rc = wyl_fact_offline_restore_journal_encode (&journal,"
         " &canonical) * 0;\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a refusal cancelled to 0", TV5,
     replacements_run_replaced(
         "      if (rc == WYRELOG_E_OK && result.revision <= revision)\n"
         "        rc = WYRELOG_E_POLICY;\n",
         "      if (rc == WYRELOG_E_OK && result.revision <= revision)\n"
         "        rc = WYRELOG_E_POLICY - WYRELOG_E_POLICY;\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    # Writes to rc other than a plain assignment, and step results that
    # never reach rc (#1303 U6-10 C3 review).
    ("tenant replacements: rc and-masked to 0", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      rc &= 0;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: rc multiplied by 0", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      rc *= 0;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: rc subtracted from itself", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      rc -= rc;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a parenthesised rc zeroed", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      (rc) = 0;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: rc zeroed through its address", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      *(&rc) = 0;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: rc cleared by memset", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      memset (&rc, 0, sizeof rc);\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: rc incremented", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      rc++;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: rc pre-decremented", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      --rc;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the selection's result cast away", TV5,
     replacements_run_replaced(
         "        rc = wyl_fact_offline_restore_tenant_select_replacements"
         "_run\n",
         "        (void) wyl_fact_offline_restore_tenant_select_replacements"
         "_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_STEPS"),
    ("tenant replacements: the reservation's result in another variable",
     TV5, replacements_run_replaced(
         "        rc = wyl_fact_offline_restore_tenant_reserve_replacements"
         "_run\n",
         "        wyrelog_error_t ignored ="
         " wyl_fact_offline_restore_tenant_reserve_replacements_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_STEPS"),
    ("tenant replacements: the companion step's rc shadowed", TV5,
     replacements_run_replaced(
         "        rc = wyl_fact_offline_restore_tenant_companion_sync_run\n",
         "        wyrelog_error_t rc ="
         " wyl_fact_offline_restore_tenant_companion_sync_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a second rc declared", TV5,
     replacements_run_replaced(
         "    g_auto (WylFactOfflineRestoreJournal) result = { 0 };\n",
         "    g_auto (WylFactOfflineRestoreJournal) result = { 0 };\n"
         "    wyrelog_error_t rc = WYRELOG_E_POLICY;\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a NOMEM assigned", TV5,
     replacements_run_replaced(
         "      if (rc == WYRELOG_E_OK && result.revision <= revision)\n"
         "        rc = WYRELOG_E_POLICY;\n",
         "      if (rc == WYRELOG_E_OK && result.revision <= revision)\n"
         "        rc = WYRELOG_E_NOMEM;\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    # Parenthesised rc, extra returns, break, any rc declarator, the rc
    # and return multisets, directives and uncalled names (#1303 U6-10 C3
    # review 2).
    ("tenant replacements: a doubly parenthesised rc zeroed", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      ((rc)) = 0;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a parenthesised rc and-masked", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      (rc) &= 0;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a parenthesised rc post-decremented", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      (rc)--;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a parenthesised rc pre-incremented", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      ++(rc);\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a step refusal returned as OK", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      if (rc != WYRELOG_E_OK) {\n"
         "        wyl_policy_offline_restore_record_free (record);\n"
         "        return WYRELOG_E_OK;\n"
         "      }\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: any refusal returned as OK", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      if (rc)\n"
         "        return WYRELOG_E_OK;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a refusal breaks out of the reload loop", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      if (rc != WYRELOG_E_OK)\n"
         "        break;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a refusal rewritten to POLICY", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      if (rc != WYRELOG_E_OK)\n"
         "        rc = WYRELOG_E_POLICY;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the companion step's rc shadowed as gint", TV5,
     replacements_run_replaced(
         "        rc = wyl_fact_offline_restore_tenant_companion_sync_run\n",
         "        gint rc ="
         " wyl_fact_offline_restore_tenant_companion_sync_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: rc shadowed in a comma declarator list", TV5,
     replacements_run_replaced(
         "        rc = wyl_fact_offline_restore_tenant_companion_sync_run\n",
         "        wyrelog_error_t ignored, rc ="
         " wyl_fact_offline_restore_tenant_companion_sync_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a BUSY rewritten to POLICY", TV5,
     replacements_run_replaced(
         "            rc = WYRELOG_E_BUSY;\n",
         "            rc = WYRELOG_E_POLICY;\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: rc zeroed by a local macro", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "#define ZAP(v) v = 0\n"
         "      ZAP (rc);\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_ARMS"),
    ("tenant replacements: a name undefined in the body", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "#undef g_clear_pointer\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_ARMS"),
    ("tenant replacements: a graph-scope run's address taken", TV5,
     replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      gpointer f ="
         " (gpointer) wyl_fact_offline_restore_graph_commit_promote;\n"
         "      (void) f;\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n"),
     "E_TENANT_REPLACEMENTS_RUN_DIRECT"),
    ("tenant replacements: the re-encode moved after the steps", TV5,
     lambda text: replacements_run_replaced(
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
         "      rc = wyl_fact_offline_restore_journal_encode (&journal,"
         " &canonical);\n"
         "      g_clear_pointer(&phases, g_ptr_array_unref);\n")(
         replacements_run_replaced(
             "    if (rc == WYRELOG_E_OK)\n"
             "      rc = wyl_fact_offline_restore_journal_encode (&journal,"
             " &canonical);\n", "")(text)),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    # A dropped, weakened or inverted rc guard before a step (#1303 U6-10
    # C3 review 3).
    ("tenant replacements: the reservation's guard dropped", TV5,
     replacements_run_replaced(
         "      if (rc == WYRELOG_E_OK) {\n"
         "        rc = wyl_fact_offline_restore_tenant_reserve_replacements"
         "_run\n",
         "      {\n"
         "        rc = wyl_fact_offline_restore_tenant_reserve_replacements"
         "_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the selection's guard dropped", TV5,
     replacements_run_replaced(
         "      } else if (rc == WYRELOG_E_OK) {\n"
         "        rc = wyl_fact_offline_restore_tenant_select_replacements"
         "_run\n",
         "      } else {\n"
         "        rc = wyl_fact_offline_restore_tenant_select_replacements"
         "_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the second phases load's guard dropped", TV5,
     replacements_run_replaced(
         "        if (rc == WYRELOG_E_OK) {\n"
         "          GPtrArray *after = NULL;\n",
         "        {\n"
         "          GPtrArray *after = NULL;\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the reservation's guard weakened", TV5,
     replacements_run_replaced(
         "      if (rc == WYRELOG_E_OK) {\n"
         "        rc = wyl_fact_offline_restore_tenant_reserve_replacements"
         "_run\n",
         "      if (rc == WYRELOG_E_OK || TRUE) {\n"
         "        rc = wyl_fact_offline_restore_tenant_reserve_replacements"
         "_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the reservation's guard inverted", TV5,
     replacements_run_replaced(
         "      if (rc == WYRELOG_E_OK) {\n"
         "        rc = wyl_fact_offline_restore_tenant_reserve_replacements"
         "_run\n",
         "      if (rc != WYRELOG_E_OK) {\n"
         "        rc = wyl_fact_offline_restore_tenant_reserve_replacements"
         "_run\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    # The same guards and right-hand sides, in another order: only the
    # order of the pinned sequence sees it.
    ("tenant replacements: the reservation moved before the v5 deadline",
     TV5, lambda text: replacements_run_replaced(
         "      if (rc == WYRELOG_E_OK) {\n"
         "        wyl_fact_offline_restore_journal_clear (&result);\n",
         TENANT_RESERVE_BLOCK
         + "      if (rc == WYRELOG_E_OK) {\n"
         "        wyl_fact_offline_restore_journal_clear (&result);\n")(
         replacements_run_replaced(TENANT_RESERVE_BLOCK, "")(text)),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    # A refusal return wrapped in a new condition: its heads change.
    ("tenant replacements: the step's refusal return made conditional",
     TV5, replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES + "    steps++;\n",
         "    if (result.revision > 0) {\n"
         + TENANT_REPLACEMENTS_RETURN_LINES + "    steps++;\n    }\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the reload's refusal return only on pass 0",
     TV5, replacements_run_replaced(
         TENANT_RELOAD_REFUSAL_LINES,
         "    if (steps == 0) {\n" + TENANT_RELOAD_REFUSAL_LINES
         + "    }\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the reload's refusal return before a deadline",
     TV5, replacements_run_replaced(
         TENANT_RELOAD_REFUSAL_LINES,
         "    if (deadline > 0) {\n" + TENANT_RELOAD_REFUSAL_LINES
         + "    }\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    # The same returns under the same heads, in another order: only the
    # order of the pinned sequence sees it.
    ("tenant replacements: the v7 proof taken before the reload's refusal",
     TV5, replacements_run_replaced(
         TENANT_RELOAD_REFUSAL_LINES + TENANT_V7_RETURN_LINES,
         TENANT_V7_RETURN_LINES + TENANT_RELOAD_REFUSAL_LINES),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    # Only the refusal compare sees a backoff that writes neither rc nor
    # a return.
    ("tenant replacements: a backoff on a busy refusal", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         "    if (rc == WYRELOG_E_BUSY)\n      g_usleep (1000);\n"
         + TENANT_REPLACEMENTS_RETURN_LINES),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    # No head is read for a braceless do or a case label: only the
    # control keyword ban sees these.
    ("tenant replacements: the reservation retried in a braceless do",
     TV5, replacements_run_replaced(
         TENANT_RESERVE_CALL_LINES,
         "        do\n" + TENANT_RESERVE_CALL_LINES
         + "        while (rc != WYRELOG_E_OK && result.revision == 0);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the step's refusal return behind a case",
     TV5, replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         "    switch (result.revision > 0)\n    case 1:\n"
         + TENANT_REPLACEMENTS_RETURN_LINES),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the reload's refusal return behind a case",
     TV5, replacements_run_replaced(
         TENANT_RELOAD_REFUSAL_LINES,
         "    switch (steps == 0)\n    case 1:\n"
         + TENANT_RELOAD_REFUSAL_LINES),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: a direct graph promotion", TV5,
     replacements_run_replaced(
         TENANT_REPLACEMENTS_RETURN_LINES,
         "    (void) wyl_fact_offline_restore_graph_commit_promote_run"
         " (policy,\n        fact_root, runtime, operation_uuid, revision,"
         " remaining, &result);\n" + TENANT_REPLACEMENTS_RETURN_LINES),
     "E_TENANT_REPLACEMENTS_RUN_DIRECT"),
    ("tenant selected cleanup: gate back to #ifndef __linux__", TV5,
     cleanup_replaced(V5_GATE_LINE, "#ifndef __linux__\n"),
     "E_TENANT_RESUME_FENCE"),
    ("tenant selected cleanup: gate refusal returns OK", TV5,
     cleanup_replaced(
         "  (void)drain_timeout_us;\n  return WYRELOG_E_POLICY;\n#else\n",
         "  (void)drain_timeout_us;\n  return WYRELOG_E_OK;\n#else\n"),
     "E_TENANT_RESUME_FENCE"),
    ("tenant selected cleanup: Apple POLICY before promotion", TV5,
     cleanup_replaced(
         TENANT_CLEANUP_RESULT_LINE,
         "#ifdef __APPLE__\n    if (selected == NULL)\n"
         "      return WYRELOG_E_POLICY;\n#endif\n"
         + TENANT_CLEANUP_RESULT_LINE),
     "E_TENANT_SELECTED_CLEANUP_RUN_ARMS"),
    ("tenant selected cleanup: FINALIZE not called", TV5,
     cleanup_replaced(TENANT_CLEANUP_FINALIZE_LINES,
                      "      rc = WYRELOG_E_POLICY;\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_STEPS"),
    ("tenant selected cleanup: promotion not called", TV5,
     cleanup_replaced(
         "      rc = wyl_fact_offline_restore_tenant_promote_run (policy,"
         " fact_root,\n              runtime, operation_uuid, revision,"
         " remaining, &result);\n",
         "      rc = WYRELOG_E_POLICY;\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_STEPS"),
    ("tenant selected cleanup: FINALIZE's result dropped", TV5,
     cleanup_replaced(
         "      rc = wyl_fact_offline_restore_tenant_finalize_graph_run\n",
         "      (void) wyl_fact_offline_restore_tenant_finalize_graph_run\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_STEPS"),
    ("tenant selected cleanup: the store's v7 proof dropped", TV5,
     cleanup_replaced(
         TENANT_CLEANUP_PROVE_LINE,
         "    (void) wyl_policy_store_tenant_restore_reacquire_v7_prove"
         " (policy,\n        record);\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_STEPS"),
    ("tenant selected cleanup: the v8 proof not returned", TV5,
     cleanup_replaced(
         "      return wyl_fact_offline_restore_tenant_commit_v8_prove"
         "_terminal\n",
         "      (void) wyl_fact_offline_restore_tenant_commit_v8_prove"
         "_terminal\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_STEPS"),
    ("tenant selected cleanup: the v8 proof assigned, not returned", TV5,
     cleanup_replaced(
         "      return wyl_fact_offline_restore_tenant_commit_v8_prove"
         "_terminal\n",
         "      rc = wyl_fact_offline_restore_tenant_commit_v8_prove"
         "_terminal\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_STEPS"),
    ("tenant selected cleanup: FINALIZE retried once on refusal", TV5,
     cleanup_replaced(
         "    wyl_policy_offline_restore_record_free (record);\n"
         "    if (rc != WYRELOG_E_OK)\n      return rc;\n"
         "    if (result.version",
         "    if (selected != NULL && rc != WYRELOG_E_OK)\n"
         + TENANT_CLEANUP_FINALIZE_LINES
         + "    wyl_policy_offline_restore_record_free (record);\n"
         "    if (rc != WYRELOG_E_OK)\n      return rc;\n"
         "    if (result.version"),
     "E_TENANT_SELECTED_CLEANUP_RUN_STEPS"),
    ("tenant selected cleanup: another store read", TV5,
     cleanup_replaced(
         TENANT_CLEANUP_RESULT_LINE,
         "    (void) wyl_policy_store_offline_restore_load (policy,"
         " operation_uuid,\n        NULL);\n" + TENANT_CLEANUP_RESULT_LINE),
     "E_TENANT_SELECTED_CLEANUP_RUN_DIRECT"),
    ("tenant selected cleanup: a direct graph promotion", TV5,
     cleanup_replaced(
         TENANT_CLEANUP_RESULT_LINE,
         "    (void) wyl_fact_offline_restore_graph_commit_promote_run"
         " (policy,\n        fact_root, runtime, operation_uuid, revision,"
         " remaining, NULL);\n" + TENANT_CLEANUP_RESULT_LINE),
     "E_TENANT_SELECTED_CLEANUP_RUN_DIRECT"),
    ("tenant selected cleanup: UNKNOWN priority inverted", TV5,
     cleanup_replaced("(unknown && !selected_unknown)",
                      "(!unknown && selected_unknown)"),
     "E_TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST"),
    # Only the pins of #1303 U6-11 C1 see these: no head, rc write, return
    # or jump moves.
    ("tenant selected cleanup: the selected graph's UNKNOWN not kept", TV5,
     cleanup_replaced("        selected_unknown = unknown;\n", ""),
     "E_TENANT_SELECTED_CLEANUP_RUN_UNKNOWN_FIRST"),
    ("tenant selected cleanup: an unproven graph left before rc is set",
     TV5, cleanup_replaced(
         "        rc = WYRELOG_E_POLICY;\n        break;\n      }\n"
         "      if (finalized)",
         "        break;\n        rc = WYRELOG_E_POLICY;\n      }\n"
         "      if (finalized)"),
     "E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY"),
    ("tenant selected cleanup: an unready graph left before rc is set",
     TV5, cleanup_replaced(
         "        rc = WYRELOG_E_POLICY;\n        break;\n      }\n"
         "      if (selected == NULL",
         "        break;\n        rc = WYRELOG_E_POLICY;\n      }\n"
         "      if (selected == NULL"),
     "E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY"),
    ("tenant selected cleanup: a step not counted", TV5,
     cleanup_replaced("    steps++;\n", ""),
     "E_TENANT_SELECTED_CLEANUP_RUN_LIMIT"),
    ("tenant selected cleanup: a step counted twice", TV5,
     cleanup_replaced("    steps++;\n", "    steps++;\n    steps++;\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_LIMIT"),
    ("tenant selected cleanup: a step also counted per graph", TV5,
     cleanup_replaced("      if (finalized)\n",
                      "      steps++;\n      if (finalized)\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_LIMIT"),
    ("tenant selected cleanup: a step counted before its result is"
     " checked", TV5,
     lambda text: cleanup_replaced(
         "    if (result.version !=\n",
         "    steps++;\n    if (result.version !=\n")(
             cleanup_replaced("    steps++;\n", "")(text)),
     "E_TENANT_SELECTED_CLEANUP_RUN_LIMIT"),
    ("tenant selected cleanup: a FINALIZE refusal swallowed", TV5,
     cleanup_replaced(
         "    if (result.version !=\n",
         "    if (selected != NULL && result.revision == 0)\n      rc = 0;\n"
         "    if (result.version !=\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY"),
    ("tenant selected cleanup: a POLICY retried by continue", TV5,
     cleanup_replaced(
         TENANT_CLEANUP_RESULT_LINE,
         "    if (rc == WYRELOG_E_POLICY)\n      continue;\n"
         + TENANT_CLEANUP_RESULT_LINE),
     "E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY"),
    # Only the jump pin sees these: no rc write or return moves.
    ("tenant selected cleanup: the FINALIZED skip inverted", TV5,
     cleanup_replaced("      if (finalized)\n",
                      "      if (!finalized)\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY"),
    ("tenant selected cleanup: an unready graph skipped, not refused", TV5,
     cleanup_replaced(
         "        rc = WYRELOG_E_POLICY;\n        break;\n      }\n"
         "      if (selected == NULL",
         "        rc = WYRELOG_E_POLICY;\n        continue;\n      }\n"
         "      if (selected == NULL"),
     "E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY"),
    # A for whose condition assigns rc keeps every head: only the exact
    # for count sees it (#1303 U6-10 C4, N1).
    ("tenant selected cleanup: the v7 store proof retried in a for"
     " condition", TV5,
     cleanup_replaced(
         TENANT_CLEANUP_PROVE_LINE,
         "    for (;\n        rc = wyl_policy_store_tenant_restore_reacquire"
         "_v7_prove (policy,\n            record);)\n      ;\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY"),
    # A line splice inside the while of a braceless do: only the ban, on
    # spliced text, sees it.
    ("tenant selected cleanup: the v7 store proof retried in a spliced do",
     TV5, cleanup_replaced(
         TENANT_CLEANUP_PROVE_LINE,
         "    do\n" + TENANT_CLEANUP_PROVE_LINE
         + "    wh\\\nile (rc != WYRELOG_E_OK);\n"),
     "E_TENANT_SELECTED_CLEANUP_RUN_NO_RETRY"),
    ("tenant replacements: the reservation retried in a for condition",
     TV5, replacements_run_replaced(
         TENANT_RESERVE_CALL_LINES,
         "        for (;\n            rc = wyl_fact_offline_restore_tenant"
         "_reserve_replacements_run\n              (policy, fact_root,"
         " runtime, operation_uuid, revision,\n                remaining,"
         " &result);)\n          ;\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant replacements: the reservation retried in a spliced do", TV5,
     replacements_run_replaced(
         TENANT_RESERVE_CALL_LINES,
         "        do\n" + TENANT_RESERVE_CALL_LINES
         + "        wh\\\nile (rc != WYRELOG_E_OK && result.revision =="
         " 0);\n"),
     "E_TENANT_REPLACEMENTS_RUN_NO_RETRY"),
    ("tenant resume one: gate back to Linux only", TV5,
     tenant_resume_one_replaced(V5_GATE_LINE, "#ifndef __linux__\n"),
     "E_TENANT_RESUME_FENCE"),
    ("tenant resume one: journal load before the gate", TV5,
     tenant_resume_one_replaced(
         "    return WYRELOG_E_INVALID;\n#if",
         "    return WYRELOG_E_INVALID;\n"
         "  (void) wyl_fact_offline_restore_journal_store_load (policy,\n"
         "      operation_uuid, out_committed);\n#if"),
     "E_TENANT_RESUME_ONE_GATE"),
    ("tenant resume one: an Apple refusal in the shared arm", TV5,
     tenant_resume_one_replaced(
         "#else\n",
         "#else\n#ifdef __APPLE__\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_TENANT_RESUME_ONE_ARMS"),
    ("tenant force clear: gate back to Linux only", TV5,
     tenant_force_clear_replaced(V5_GATE_LINE, "#ifndef __linux__\n"),
     "E_TENANT_RESUME_FENCE"),
    ("tenant force clear: forced on any refusal", TV5,
     tenant_force_clear_replaced("if (rc != WYRELOG_E_POLICY)",
                                 "if (rc == WYRELOG_E_OK)"),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: forced on BUSY too", TV5,
     tenant_force_clear_replaced(
         "if (rc != WYRELOG_E_POLICY)",
         "if (rc != WYRELOG_E_POLICY && rc != WYRELOG_E_BUSY)"),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the proof run twice", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_PROOF_LINES,
         TENANT_FORCE_PROOF_LINES + TENANT_FORCE_PROOF_LINES),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the proof's result dropped", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_PROOF_LINES,
         TENANT_FORCE_PROOF_LINES.replace("  rc = ", "  (void) ", 1)),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: forced before the proof", TV5,
     lambda text: tenant_force_clear_replaced(
         TENANT_FORCE_PROOF_LINES,
         TENANT_FORCE_CALL_LINES + TENANT_FORCE_PROOF_LINES)(
             tenant_force_clear_replaced(TENANT_FORCE_CALL_LINES, "")(text)),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the gate block resets rc", TV5,
     tenant_force_clear_replaced(
         "  if (rc != WYRELOG_E_POLICY) {\n",
         "  if (rc != WYRELOG_E_POLICY) {\n    rc = WYRELOG_E_OK;\n"),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the lease taken before the proof", TV5,
     lambda text: tenant_force_clear_replaced(
         TENANT_FORCE_PROOF_LINES,
         TENANT_FORCE_LEASE_LINE + TENANT_FORCE_PROOF_LINES)(
             tenant_force_clear_replaced(
                 TENANT_FORCE_LEASE_LINE, "  rc = WYRELOG_E_OK;\n")(text)),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the root never bound", TV5,
     tenant_force_clear_replaced(TENANT_FORCE_BIND_LINES, ""),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: no reload before the close", TV5,
     tenant_force_reload_dropped(0), "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: no reload after the drain", TV5,
     tenant_force_reload_dropped(1), "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the reload after the drain only in a comment",
     TV5, lambda text: tenant_force_reload_dropped(1)(text).replace(
         TENANT_FORCE_DRAIN_LINES, TENANT_FORCE_DRAIN_LINES
         + "  /* rc = wyl_policy_store_offline_restore_load (policy, x); */\n",
         1),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the lease released after the bind", TV5,
     tenant_force_release_moved(TENANT_FORCE_RELOAD_LINES),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the lease released before the settling", TV5,
     tenant_force_release_moved(TENANT_FORCE_SETTLE_LINES),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the lease never released", TV5,
     tenant_force_clear_replaced(TENANT_FORCE_RELEASE_LINE, ""),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the lease released twice", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_RELEASE_LINE,
         TENANT_FORCE_RELEASE_LINE + TENANT_FORCE_RELEASE_LINE),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the lease released only on commit", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_RELEASE_LINE,
         "  if (rc == WYRELOG_E_OK)\n" + TENANT_FORCE_RELEASE_LINE),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: the lease released in a braced branch", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_RELEASE_LINE,
         "  if (rc == WYRELOG_E_OK) {\n" + TENANT_FORCE_RELEASE_LINE
         + "  }\n"),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: another pointer released", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_RELEASE_LINE,
         TENANT_FORCE_RELEASE_LINE.replace("&lease", "&other")),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: a goto with the lease held", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_LEASE_LINE,
         TENANT_FORCE_LEASE_LINE
         + "  if (rc != WYRELOG_E_OK)\n    goto out;\n"),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: a g_return_val_if_fail with the lease held", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_LEASE_LINE,
         TENANT_FORCE_LEASE_LINE
         + "  g_return_val_if_fail (lease != NULL, WYRELOG_E_INVALID);\n"),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: an early return with the lease held", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_LEASE_LINE,
         TENANT_FORCE_LEASE_LINE
         + "  if (rc != WYRELOG_E_OK)\n    return rc;\n"),
     "E_TENANT_FORCE_ORDER"),
    ("tenant force clear: forced twice", TV5,
     tenant_force_clear_replaced(
         TENANT_FORCE_CALL_LINES,
         TENANT_FORCE_CALL_LINES + TENANT_FORCE_CALL_LINES),
     "E_TENANT_FORCE_ORDER"),
    ("tenant resume: an unlisted dispatcher", TV5, lambda text: text
     + "\nwyrelog_error_t\nwyl_fact_offline_restore_tenant_extra_run\n"
     "  (gint64 drain_timeout_us)\n{\n" + V5_GATE_LINE + V5_REFUSAL_LINES
     + "  return WYRELOG_E_OK;\n#endif\n}\n", "E_TENANT_RESUME_FENCE"),
)


HTTP_COMMIT_ELSE_LINE = (
    "      wyl_fact_offline_restore_journal_clear (&journal);\n"
)
HTTP_COMMIT_BIND = (
    "      rc = graph_scope\n"
    "          ? wyl_fact_offline_restore_graph_bind_provisioned_old_run\n"
    "            (write.store, ctx->fact_root, runtime, values[5],"
    " values[2],\n"
    "              expected_revision, 30 * G_USEC_PER_SEC, &journal)\n"
    "          :"
    " wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run\n"
    "            (write.store, ctx->fact_root, runtime, values[5],\n"
    "              expected_revision, 30 * G_USEC_PER_SEC, &journal);\n"
)
HTTP_COMMIT_ADMIT = (
    "        rc = graph_scope\n"
    "            ? wyl_fact_offline_restore_graph_commit_admit_run"
    " (write.store,\n"
)


def http_admit_first(text: str) -> str:
    """The graph admission moved ahead of the bind."""
    start = text.index("      if (rc == WYRELOG_E_OK) {\n")
    end = text.index("      }\n#endif\n") + len("      }\n")
    admit = text[start:end]
    text = text[:start] + text[end:]
    return text.replace(HTTP_COMMIT_BIND, admit + HTTP_COMMIT_BIND, 1)


def http_tenant_cleanup_first(text: str) -> str:
    """The tenant v8 answer and cleanup moved ahead of resume_one, still
    guarded."""
    start = text.index(
        "        rc = wyl_fact_offline_restore_tenant_commit_resume_one")
    middle = text.index("        if (rc == WYRELOG_E_OK && published)\n")
    end = text.index("      } else {\n        rc = WYRELOG_E_OK;")
    return text[:start] + text[middle:end] + text[start:middle] + text[end:]


HTTP_FORCE_LINES = (
    "    if (rc == WYRELOG_E_OK && force_clear) {\n"
    "      WylFactOfflineRestoreJournal finished = { 0 };\n"
    "      rc = wyl_fact_offline_restore_tenant_commit_v8_force_clear"
    " (write.store,\n"
    "              ctx->fact_root, runtime, values[5], expected_revision,\n"
    "              30 * G_USEC_PER_SEC, &audit, &forced, &finished);\n"
    "      wyl_fact_offline_restore_journal_clear (&finished);\n"
    "    }\n"
)
HTTP_FINISH_LINES = (
    "    if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)\n"
    "      rc = wyl_daemon_policy_write_finish_result (&write, rc);\n"
)
HTTP_RECEIPT_FINISH_LINES = (
    "        rc = wyl_daemon_policy_write_finish_result (&write,"
    " WYRELOG_E_OK);\n"
)
HTTP_ACQUIRE_LINES = (
    "    wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,\n"
    "            WYL_DAEMON_POLICY_WRITE_OWNER_FACT_RESTORE, &write);\n"
)


def http_force_moved(text: str, before: str, after: str) -> str:
    """The force-clear block moved from its place to between ``before``
    and ``after``, which are adjacent in ``text`` once it is gone."""
    text = text.replace(HTTP_FORCE_LINES, "", 1)
    return text.replace(before + after, before + HTTP_FORCE_LINES + after, 1)


def http_else_added(lines: str):
    return replace(HTTP_COMMIT_ELSE_LINE, HTTP_COMMIT_ELSE_LINE + lines, 1)


HTTP_SEAL_ACQUIRE_LINES = (
    "  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,\n"
    "          WYL_DAEMON_POLICY_WRITE_OWNER_GRAPH_SEAL, &write);\n"
)
HTTP_RECONCILE_ACQUIRE_LINES = (
    "  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,\n"
    "          WYL_DAEMON_POLICY_WRITE_OWNER_GRAPH_RECONCILE, &write);\n"
)
HTTP_RECONCILE_CALL_LINES = (
    "    rc = wyl_handle_reconcile_fact_graph_for_restore (ctx->handle,\n"
    "            write.lease, &lookup.info, 50 * 1000, &outcome);\n"
)

HTTP_MUTANTS = (
    ("http: a plain finish before the force", replace(
        HTTP_FORCE_LINES,
        "    wyl_daemon_policy_write_finish (&write);\n" + HTTP_FORCE_LINES, 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: a clear before the force", replace(
        HTTP_FORCE_LINES,
        "    wyl_daemon_policy_write_clear (&write);\n" + HTTP_FORCE_LINES, 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: graph seal without its policy write", replace(
        HTTP_SEAL_ACQUIRE_LINES,
        "  wyrelog_error_t rc = WYRELOG_E_OK;\n", 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: graph reconcile without its policy write", replace(
        HTTP_RECONCILE_ACQUIRE_LINES,
        "  wyrelog_error_t rc = WYRELOG_E_OK;\n", 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: graph reconcile before its policy write", lambda text: text
     .replace(HTTP_RECONCILE_CALL_LINES, "", 1)
     .replace(HTTP_RECONCILE_ACQUIRE_LINES,
              "  wyrelog_error_t rc = WYRELOG_E_OK;\n"
              + HTTP_RECONCILE_CALL_LINES.replace("    rc =", "  rc =", 1)
              + HTTP_RECONCILE_ACQUIRE_LINES.replace(
                  "  wyrelog_error_t rc =", "  rc =", 1), 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: graph reconcile after a finalize", replace(
        "    handled = TRUE;\n",
        "    handled = TRUE;\n"
        "    wyl_daemon_policy_write_finalize (&write);\n", 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: a second graph reconcile caller in the file", lambda text: text
     + "\nstatic void\nother_handler (void)\n{\n"
     + HTTP_RECONCILE_CALL_LINES + "}\n", "E_TENANT_FORCE_SERIALIZED"),
    ("http: force clear after the policy write finishes",
     lambda text: http_force_moved(text, HTTP_FINISH_LINES, "}\n"),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: force clear between the finish and a later policy write",
     lambda text: http_force_moved(text, HTTP_FINISH_LINES, "}\n").replace(
         HTTP_FORCE_LINES + "}\n", HTTP_FORCE_LINES
         + "    rc = wyl_daemon_policy_write_acquire (ctx, msg, 0, &write);\n"
         + HTTP_FINISH_LINES + "}\n", 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: policy write finished before the force", replace(
        HTTP_FORCE_LINES, HTTP_FINISH_LINES + HTTP_FORCE_LINES, 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: policy write finished inside the force block", replace(
        "      WylFactOfflineRestoreJournal finished = { 0 };\n",
        "      WylFactOfflineRestoreJournal finished = { 0 };\n"
        "      rc = wyl_daemon_policy_write_finish_result (&write, rc);\n", 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: force in the receipt branch after its finish",
     lambda text: http_force_moved(text, HTTP_RECEIPT_FINISH_LINES,
                                   "      g_autoptr"),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: the receipt branch no longer returns", replace(
        "null}\");\n      return;\n", "null}\");\n", 1),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: force clear before the policy write is taken",
     lambda text: http_force_moved(text, "{\n", HTTP_ACQUIRE_LINES),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: force clear with no policy write",
     replace(HTTP_ACQUIRE_LINES, "    wyrelog_error_t rc = WYRELOG_E_OK;\n"),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: a second force clear caller in the file", lambda text: text
     + "\nstatic void\nother_handler (void)\n{\n" + HTTP_FORCE_LINES
     + "}\n", "E_TENANT_FORCE_SERIALIZED"),
    ("http: force clear called twice in the handler", replace(
        HTTP_FORCE_LINES, HTTP_FORCE_LINES + HTTP_FORCE_LINES),
     "E_TENANT_FORCE_SERIALIZED"),
    ("http: gate back to macOS and Windows", replace(
        "#ifdef G_OS_WIN32\n",
        "#if defined(__APPLE__) || defined(G_OS_WIN32)\n"),
     "E_HTTP_COMMIT_GATE"),
    ("http: gate #ifndef __linux__", replace(
        "#ifdef G_OS_WIN32\n", "#ifndef __linux__\n"),
     "E_HTTP_COMMIT_GATE"),
    ("http: Windows block removed", lambda text: re.sub(
        r"#ifdef G_OS_WIN32\n.*?#else\n", "", text, flags=re.DOTALL
    ).replace("#endif\n", ""), "E_HTTP_COMMIT_GATE"),
    ("http: refusal becomes OK", replace(
        "      rc = WYRELOG_E_POLICY;\n#else\n",
        "      rc = WYRELOG_E_OK;\n#else\n"), "E_HTTP_COMMIT_GATE"),
    ("http: #ifndef __linux__ in the shared arm", http_else_added(
        "#ifndef __linux__\n      rc = WYRELOG_E_POLICY;\n#endif\n"),
     "E_HTTP_COMMIT_GATE"),
    ("http: #if !defined(__linux__) in the shared arm", http_else_added(
        "#if !defined(__linux__)\n      rc = WYRELOG_E_POLICY;\n#endif\n"),
     "E_HTTP_COMMIT_GATE"),
    ("http: #ifdef __linux__ in the shared arm", http_else_added(
        "#ifdef __linux__\n      (void) 0;\n#endif\n"),
     "E_HTTP_COMMIT_GATE"),
    ("http: graph admission before the bind", http_admit_first,
     "E_HTTP_COMMIT_ORDER"),
    ("http: tenant bind all dropped", replace(
        "          :"
        " wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run\n",
        "          : wyl_fact_offline_restore_tenant_bind_other\n"),
     "E_HTTP_COMMIT_ORDER"),
    ("http: admission not under the bind's OK", replace(
        "      if (rc == WYRELOG_E_OK) {\n        guint64 bound_revision",
        "      {\n        guint64 bound_revision"), "E_HTTP_COMMIT_ORDER"),
    ("http: an Apple block elsewhere", replace(
        "    if (rc == WYRELOG_E_OK && resume) {\n",
        "#ifdef __APPLE__\n    rc = WYRELOG_E_POLICY;\n#endif\n"
        "    if (rc == WYRELOG_E_OK && resume) {\n"), "E_HTTP_NO_APPLE"),
    ("http: a second commit anchor", replace(
        "    if (rc == WYRELOG_E_OK && resume) {\n",
        "    if (rc == WYRELOG_E_OK && commit) {\n    }\n"
        "    if (rc == WYRELOG_E_OK && resume) {\n"), "E_HTTP_COMMIT_ANCHOR"),
    ("http: tenant v8 cleanup unconditional", replace(
        "        else if (rc == WYRELOG_E_OK && journal.version ==\n"
        "            WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION)"
        "\n", "        else if (rc == WYRELOG_E_OK)\n"),
     "E_HTTP_TENANT_RESUME_ORDER"),
    # The defect fixed in #1303 U6-12: the cleanup called again on a
    # journal resume_one already finished from v8, which answers 404.
    ("http: tenant cleanup again on an already-v8 journal", replace(
        "        if (rc == WYRELOG_E_OK && published)\n"
        "          response_publication_eligible = FALSE;\n"
        "        else if (rc == WYRELOG_E_OK && journal.version ==\n",
        "        if (rc == WYRELOG_E_OK && journal.version ==\n"),
     "E_HTTP_TENANT_RESUME_ORDER"),
    ("http: tenant cleanup after promotion dropped", replace(
        "        else if (rc == WYRELOG_E_OK && journal.version ==\n",
        "        else if (rc == WYRELOG_E_OK && published && journal.version"
        " ==\n"),
     "E_HTTP_TENANT_RESUME_ORDER"),
    ("http: tenant v8 answer eligible", replace(
        "          response_publication_eligible = FALSE;\n",
        "          response_publication_eligible = TRUE;\n"),
     "E_HTTP_TENANT_RESUME_ORDER"),
    ("http: tenant published read after resume_one", replace(
        "                30 * G_USEC_PER_SEC, &journal);\n"
        "        if (rc == WYRELOG_E_OK && published)\n",
        "                30 * G_USEC_PER_SEC, &journal);\n"
        "        published = journal.version ==\n            "
        "WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION;\n"
        "        if (rc == WYRELOG_E_OK && published)\n"),
     "E_HTTP_TENANT_RESUME_ORDER"),
    ("http: tenant cleanup before resume_one", http_tenant_cleanup_first,
     "E_HTTP_TENANT_RESUME_ORDER"),
    ("http: tenant cleanup at the request's revision", replace(
        "                  journal.revision, 30 * G_USEC_PER_SEC, &journal);",
        "                  expected_revision, 30 * G_USEC_PER_SEC,"
        " &journal);"),
     "E_HTTP_TENANT_RESUME_ORDER"),
    ("http: tenant resume_one dropped", replace(
        "rc = wyl_fact_offline_restore_tenant_commit_resume_one (write.store,",
        "rc = wyl_fact_offline_restore_tenant_commit_v5_run (write.store,"),
     "E_HTTP_TENANT_RESUME_ORDER"),
)

PREPARE_GRAPH_GATE_LINES = (
    "#ifdef G_OS_WIN32\n"
    "  /* The graph commit steps after admission stop at PUBLISHED_DURABLE"
    " on\n"
)
PREPARE_GRAPH_REVALIDATE = (
    "  return WYRELOG_E_POLICY;\n#endif\n"
    "  wyrelog_error_t rc = wyl_fact_offline_backup_bundle_revalidate"
    " (bundle);\n  return rc;\n#endif\n}\n"
)


def prepare_graph_added(lines: str):
    """lines added to the graph admit body after its platform gate."""
    return lambda text: text[:text.rindex(PREPARE_GRAPH_REVALIDATE)] + (
        "  return WYRELOG_E_POLICY;\n#endif\n" + lines
        + "  wyrelog_error_t rc = wyl_fact_offline_backup_bundle_revalidate"
        " (bundle);\n  return rc;\n#endif\n}\n")


def prepare_graph_gate(new: str):
    return replace(PREPARE_GRAPH_GATE_LINES,
                   new + PREPARE_GRAPH_GATE_LINES[len("#ifdef G_OS_WIN32\n"):])


PREPARE_TENANT_GATE_LINES = (
    "#ifdef G_OS_WIN32\n"
    "  /* The commit steps after admission are Linux-only on macOS (#1303 U5)\n"
)
PREPARE_TENANT_GATE_END = "  return WYRELOG_E_POLICY;\n#endif\n"


def prepare_tenant_gate_end(text: str) -> int:
    """The offset just past the tenant admit run's platform gate."""
    start = text.index(PREPARE_TENANT_GATE_LINES)
    return (text.index(PREPARE_TENANT_GATE_END, start)
            + len(PREPARE_TENANT_GATE_END))


def prepare_tenant_added(lines: str):
    """lines added to the tenant admit body just after its platform gate,
    before the bundle revalidation and the journal load."""
    return lambda text: (text[:prepare_tenant_gate_end(text)] + lines
                         + text[prepare_tenant_gate_end(text):])


PREPARE_MUTANTS = (
    ("graph admit: gate back to macOS and Windows", prepare_graph_gate(
        "#if defined(__APPLE__) || defined(G_OS_WIN32)\n"),
     "E_GRAPH_ADMIT_GATE"),
    ("graph admit: gate #ifndef __linux__", prepare_graph_gate(
        "#ifndef __linux__\n"), "E_GRAPH_ADMIT_GATE"),
    ("graph admit: gate deleted", lambda text: text[:text.index(
        PREPARE_GRAPH_GATE_LINES)] + text[text.rindex(
            PREPARE_GRAPH_REVALIDATE) + len("  return WYRELOG_E_POLICY;\n"
                                            "#endif\n"):],
     "E_GRAPH_ADMIT_GATE"),
    ("graph admit: refusal returns OK", lambda text: text[:text.rindex(
        PREPARE_GRAPH_REVALIDATE)] + PREPARE_GRAPH_REVALIDATE.replace(
            "  return WYRELOG_E_POLICY;\n", "  return WYRELOG_E_OK;\n", 1),
     "E_GRAPH_ADMIT_GATE"),
    ("graph admit: #ifndef __linux__ in the body", prepare_graph_added(
        "#ifndef __linux__\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_GRAPH_ADMIT_GATE"),
    ("graph admit: #if !defined(__linux__) in the body", prepare_graph_added(
        "#if !defined(__linux__)\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_GRAPH_ADMIT_GATE"),
    ("graph admit: #ifdef __linux__ in the body", prepare_graph_added(
        "#ifdef __linux__\n  (void) 0;\n#endif\n"), "E_GRAPH_ADMIT_GATE"),
    ("graph admit: an Apple block in the body", prepare_graph_added(
        "#ifdef __APPLE__\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_GRAPH_ADMIT_GATE"),
    ("graph admit: #ifdef __MACH__ in the body", prepare_graph_added(
        "#ifdef __MACH__\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_GRAPH_ADMIT_GATE"),
    ("graph admit: #if TARGET_OS_OSX in the body", prepare_graph_added(
        "#if TARGET_OS_OSX\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_GRAPH_ADMIT_GATE"),
    ("tenant admit: gate back to macOS and Windows", replace(
        PREPARE_TENANT_GATE_LINES,
        "#if defined(__APPLE__) || defined(G_OS_WIN32)\n"
        + PREPARE_TENANT_GATE_LINES[len("#ifdef G_OS_WIN32\n"):]),
     "E_TENANT_ADMIT_GATE"),
    ("tenant admit: gate deleted", lambda text: text[:text.index(
        PREPARE_TENANT_GATE_LINES)] + text[prepare_tenant_gate_end(text):],
     "E_TENANT_ADMIT_GATE"),
    ("tenant admit: refusal returns OK", lambda text: text[
        :prepare_tenant_gate_end(text) - len(PREPARE_TENANT_GATE_END)]
     + "  return WYRELOG_E_OK;\n#endif\n"
     + text[prepare_tenant_gate_end(text):], "E_TENANT_ADMIT_GATE"),
    ("tenant admit: an Apple refusal before the journal load",
     prepare_tenant_added(
         "#ifdef __APPLE__\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_TENANT_ADMIT_GATE"),
    ("tenant admit: #ifndef __linux__ in the body", prepare_tenant_added(
        "#ifndef __linux__\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_TENANT_ADMIT_GATE"),
    ("tenant admit: #ifdef __MACH__ in the body", prepare_tenant_added(
        "#ifdef __MACH__\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_TENANT_ADMIT_GATE"),
    ("tenant admit: #if TARGET_OS_OSX in the body", prepare_tenant_added(
        "#if TARGET_OS_OSX\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_TENANT_ADMIT_GATE"),
    ("tenant admit: a second #ifdef G_OS_WIN32 in the body",
     prepare_tenant_added(
         "#ifdef G_OS_WIN32\n  return WYRELOG_E_POLICY;\n#endif\n"),
     "E_TENANT_ADMIT_GATE"),
)


LOCATOR_UNRESERVED_CALL = """\
  return darwin_post_publish_namespace (resolver, directory, lease,
             old_provisioning_uuid, old_evidence, restore_uuid, NULL,
             expected_old_main, expected_new_main, logical_bytes);
"""
LOCATOR_GRAPH_CALL = """\
  return darwin_post_publish_namespace (resolver, directory, lease,
             old_provisioning_uuid, old_evidence, restore_uuid,
             replacement_uuid, expected_old_main, expected_new_main,
             logical_bytes);
"""
LOCATOR_FORKED_INVENTORY = """\
  return darwin_post_publish_inventory (directory, restore_uuid,
             expected_old_main, expected_new_main, logical_bytes, FALSE);
"""
LOCATOR_GRAPH_REFUSAL = """\
  if (replacement_uuid == NULL)
    return WYRELOG_E_INVALID;
"""
LOCATOR_INVENTORY_LAST = "expected_new_main, logical_bytes, TRUE);"
LOCATOR_GUARDED_DERIVE = (
    "  if (rc == WYRELOG_E_OK && replacement_uuid != NULL)\n"
)
LOCATOR_FIRST_AUTHORITY = (
    "    rc = darwin_post_publish_authority (resolver, directory, lease);\n"
)
LOCATOR_UNRESERVED_DEFINITION = (
    "wyrelog_error_t\n"
    "wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open\n"
)


def locator_core_replace(old: str, new: str):
    """Replace ``old`` once inside the core's definition only, so a mutant
    applies the same way to the fixture and to the whole locator file."""
    def transform(text: str) -> str:
        start = text.index("darwin_post_publish_namespace (WylFactGraph")
        end = text.index("\n}\n", start)
        return text[:start] + text[start:end].replace(old, new, 1) + text[end:]
    return transform


def locator_published_replace(name: str, old: str, new: str):
    """Replace ``old`` once inside the definition of ``name`` only, so a
    mutant applies the same way to the fixture and to the whole file, where
    darwin_post_publish_inventory holds the same text."""
    def transform(text: str) -> str:
        start = re.search(r"\n" + re.escape(name) + r"\s*\(", text).start()
        end = text.index("\n}\n", start)
        return text[:start] + text[start:end].replace(old, new, 1) + text[end:]
    return transform


PUBLISHED_ENTRY_DEFINITION = (
    "wyrelog_error_t\nwyl_fact_graph_restore_darwin_published_terminal_prove\n"
)
PUBLISHED_INVENTORY_DEFINITION = (
    "static wyrelog_error_t\ndarwin_published_inventory ("
)
PUBLISHED_FSTAT = (
    "  if (rc == WYRELOG_E_OK && fstat (fd, &held) != 0)\n"
    "    rc = WYRELOG_E_IO;\n"
)
PUBLISHED_COMPARE = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = wyl_fact_graph_darwin_evidence_compare (directory->graph_fd, fd,"
    "\n            replacement_uuid, &decoded);\n"
)
PUBLISHED_LISTING = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_published_inventory (directory, &held,"
    " expected_old_main);\n"
)
PUBLISHED_LAST_AUTHORITY = (
    "  if (rc == WYRELOG_E_OK)\n"
    "    rc = darwin_post_publish_authority (resolver, directory, lease);\n"
    "  if (fd >= 0)"
)


def published_entry(old: str, new: str):
    return locator_published_replace(
        "wyl_fact_graph_restore_darwin_published_terminal_prove", old, new)


def published_inventory(old: str, new: str):
    return locator_published_replace("darwin_published_inventory", old, new)


PUBLISHED_MUTANTS = (
    ("published: entry outside the Apple arm", replace(
        PUBLISHED_ENTRY_DEFINITION, "#else\n" + PUBLISHED_ENTRY_DEFINITION,
        1), "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: inventory outside the Apple arm", lambda text: replace(
        PUBLISHED_ENTRY_DEFINITION, "#endif\n#ifdef __APPLE__\n"
        + PUBLISHED_ENTRY_DEFINITION, 1)(replace(
            PUBLISHED_INVENTORY_DEFINITION, "#else\n"
            + PUBLISHED_INVENTORY_DEFINITION, 1)(text)),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: size-pinned inventory beside", published_entry(
        PUBLISHED_LISTING, PUBLISHED_LISTING + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = darwin_post_publish_inventory (directory, NULL, NULL, NULL,"
        " 0, FALSE);\n"), "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: byte compare beside", published_entry(
        PUBLISHED_COMPARE, PUBLISHED_COMPARE + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_directory_compare_darwin_replacement_evidence"
        " (directory,\n        replacement_uuid, NULL, 0, NULL, NULL);\n"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: namespace core beside", published_entry(
        PUBLISHED_COMPARE, PUBLISHED_COMPARE + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = darwin_post_publish_namespace (resolver, directory,\n"
        "        lease, NULL, NULL, NULL, NULL, NULL, NULL, 0);\n"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: witness opener beside", published_entry(
        PUBLISHED_COMPARE, PUBLISHED_COMPARE + "  if (rc == WYRELOG_E_OK)\n"
        "    rc ="
        " wyl_fact_graph_provisioned_restore_witness_open_with_evidence\n"
        "        (directory, NULL, NULL, NULL, NULL, 0, NULL);\n"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: graph DUAL shape beside", published_entry(
        PUBLISHED_COMPARE, PUBLISHED_COMPARE + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_restore_darwin_post_publish_shape_open\n"
        "        (resolver, directory, lease, NULL, NULL, NULL, NULL, NULL,\n"
        "        NULL, 0);\n"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: unreserved DUAL shape beside", published_entry(
        PUBLISHED_COMPARE, PUBLISHED_COMPARE + "  if (rc == WYRELOG_E_OK)\n"
        "    rc =\n"
        "      wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open"
        "\n        (resolver, directory, lease, NULL, NULL, NULL, NULL, NULL,"
        " 0);\n"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: selected-cleanup shape beside", published_entry(
        PUBLISHED_COMPARE, PUBLISHED_COMPARE + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_restore_darwin_selected_cleanup_shape_open\n"
        "        (resolver, directory, lease, NULL, NULL, NULL, NULL, NULL,\n"
        "        NULL, 0, NULL);\n"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: evidence compare dropped", published_entry(
        PUBLISHED_COMPARE, ""), "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: inventory dropped", published_entry(
        PUBLISHED_LISTING, ""), "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: second authority dropped", published_entry(
        PUBLISHED_LAST_AUTHORITY, "  if (fd >= 0)"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: inventory before the compare", published_entry(
        PUBLISHED_COMPARE + "  if (rc == WYRELOG_E_OK && directory->checkpoint"
        " != NULL)\n", PUBLISHED_LISTING + PUBLISHED_COMPARE
        + "  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)\n"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: INVALID after the authority", published_entry(
        PUBLISHED_FSTAT, PUBLISHED_FSTAT + "  if (rc == WYRELOG_E_OK"
        " && expected_old_main->object_width != 0)\n"
        "    rc = WYRELOG_E_INVALID;\n"), "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: size pinned", published_entry(
        PUBLISHED_FSTAT, PUBLISHED_FSTAT + "  static off_t pinned = -1;\n"
        "  if (rc == WYRELOG_E_OK && pinned < 0)\n"
        "    pinned = held.st_size;\n"
        "  if (rc == WYRELOG_E_OK && held.st_size != pinned)\n"
        "    rc = WYRELOG_E_POLICY;\n"), "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: journal device compared", published_entry(
        PUBLISHED_FSTAT, PUBLISHED_FSTAT + "  if (rc == WYRELOG_E_OK\n"
        "      && expected_old_main->domain != (guint64) held.st_dev)\n"
        "    rc = WYRELOG_E_POLICY;\n"), "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: lock by device and inode", published_inventory(
        "(slot == 1 && (guint64) named.st_ino == old_identity->object)",
        "(slot == 1 && (guint64) named.st_dev == old_identity->domain\n"
        "        && (guint64) named.st_ino == old_identity->object)"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: rollback name listed", published_inventory(
        "WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME };",
        "WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME, \"facts.duckdb.wal\" };"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: stray name skipped", published_inventory(
        "    if (slot == G_N_ELEMENTS (allowed) || seen[slot]) {",
        "    if (slot == G_N_ELEMENTS (allowed))\n      continue;\n"
        "    if (seen[slot]) {"), "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: link count dropped", published_inventory(
        " || named.st_nlink != 1", ""), "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: mode dropped", published_inventory(
        "\n        || (named.st_mode & 07777) != 0600", ""),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: owner dropped", published_inventory(
        "\n        || named.st_uid != geteuid ()", ""),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: main not tied to the held descriptor", published_inventory(
        "\n        || (slot == 0 && (named.st_dev != held_main->st_dev"
        "\n        || named.st_ino != held_main->st_ino))", ""),
     "E_DARWIN_PUBLISHED_TERMINAL"),
    ("published: old main admitted as the lock", published_inventory(
        "\n        || (slot == 1 && (guint64) named.st_ino"
        " == old_identity->object)) {", ") {"),
     "E_DARWIN_PUBLISHED_TERMINAL"),
)


LOCATOR_MUTANTS = (
    ("unreserved: forked inventory with FALSE", replace(
        LOCATOR_UNRESERVED_CALL, LOCATOR_FORKED_INVENTORY, 1),
     "E_DARWIN_UNRESERVED_SHAPE"),
    ("unreserved: inventory beside the core", replace(
        LOCATOR_UNRESERVED_CALL, "  (void) darwin_post_publish_inventory"
        " (directory, restore_uuid,\n      expected_old_main,"
        " expected_new_main, logical_bytes, FALSE);\n"
        + LOCATOR_UNRESERVED_CALL, 1), "E_DARWIN_UNRESERVED_SHAPE"),
    ("unreserved: old UUID as the replacement", replace(
        "restore_uuid, NULL,\n", "restore_uuid, old_provisioning_uuid,\n",
        1), "E_DARWIN_UNRESERVED_SHAPE"),
    ("unreserved: defined outside the Apple arm", replace(
        LOCATOR_UNRESERVED_DEFINITION, "#else\n"
        + LOCATOR_UNRESERVED_DEFINITION, 1), "E_DARWIN_UNRESERVED_SHAPE"),
    ("graph: NULL replacement refusal dropped", replace(
        LOCATOR_GRAPH_REFUSAL, "", 1), "E_DARWIN_UNRESERVED_SHAPE"),
    ("graph: NULL passed to the core", replace(
        LOCATOR_GRAPH_CALL, LOCATOR_GRAPH_CALL.replace(
            "             replacement_uuid, expected_old_main,",
            "             NULL, expected_old_main,", 1), 1),
     "E_DARWIN_UNRESERVED_SHAPE"),
    ("graph: through the unreserved entry", replace(
        LOCATOR_GRAPH_CALL, "  return"
        " wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open\n"
        "           (resolver, directory, lease, old_provisioning_uuid,\n"
        "             old_evidence, restore_uuid, expected_old_main,\n"
        "             expected_new_main, logical_bytes);\n", 1),
     "E_DARWIN_UNRESERVED_SHAPE"),
    ("core: inventory without the rollback", replace(
        LOCATOR_INVENTORY_LAST, "expected_new_main, logical_bytes, FALSE);",
        1), "E_DARWIN_UNRESERVED_SHAPE"),
    ("core: witness at READY_MAIN", replace(
        "WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness",
        "WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &witness", 1),
     "E_DARWIN_UNRESERVED_SHAPE"),
    ("core: replacement derived unguarded", replace(
        LOCATOR_GUARDED_DERIVE, "  if (rc == WYRELOG_E_OK)\n", 1),
     "E_DARWIN_UNRESERVED_SHAPE"),
    ("core: legacy comparison dropped", replace(
        "      && (g_strcmp0 (old_legacy, new_legacy) == 0\n      || ",
        "      && (", 1), "E_DARWIN_UNRESERVED_SHAPE"),
    ("core: witness revalidate dropped", locator_core_replace(
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_provisioned_restore_witness_revalidate"
        " (witness,\n            directory);\n", ""),
     "E_DARWIN_UNRESERVED_SHAPE"),
    ("core: second authority dropped", locator_core_replace(
        "  if (rc == WYRELOG_E_OK)\n" + LOCATOR_FIRST_AUTHORITY
        + "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_provisioned_restore_witness_revalidate",
        "  if (rc == WYRELOG_E_OK)\n"
        "    rc = wyl_fact_graph_provisioned_restore_witness_revalidate"),
     "E_DARWIN_UNRESERVED_SHAPE"),
    ("core: inventory given the stage name", replace(
        "darwin_post_publish_inventory (directory, names.rollback,",
        "darwin_post_publish_inventory (directory, names.stage,", 1),
     "E_DARWIN_UNRESERVED_SHAPE"),
    ("unreserved: authority before the core", replace(
        LOCATOR_UNRESERVED_CALL, "  if (darwin_post_publish_authority"
        " (resolver, directory, lease)\n      != WYRELOG_E_OK)\n"
        "    return WYRELOG_E_POLICY;\n" + LOCATOR_UNRESERVED_CALL, 1),
     "E_DARWIN_UNRESERVED_SHAPE"),
    ("core: INVALID after the authority", replace(
        LOCATOR_FIRST_AUTHORITY, LOCATOR_FIRST_AUTHORITY
        + "  if (rc == WYRELOG_E_OK && logical_bytes == 0)\n"
        "    rc = WYRELOG_E_INVALID;\n", 1), "E_DARWIN_UNRESERVED_SHAPE"),
) + PUBLISHED_MUTANTS


def expect_failure(label: str, expected: str, check, source: str) -> None:
    try:
        check(source)
    except ContractError as error:
        if not str(error).startswith(expected + ":"):
            raise ContractError(
                f"self-test mutant failed for another reason: {label}:"
                f" {error}"
            ) from error
        return
    raise ContractError(f"self-test mutant survived: {label}")


TSEL_COMMENT = "    /* returns i == 0; break; goto out; i.e. (i) */\n"


def tenant_select_commented(text: str) -> str:
    """Comments full of the loop rules' trap words inside both helper loops
    and both effect row loops: correct code, which must still pass."""
    for anchor in (TSEL_ROW_CHECK_LINES, TSEL_COMPARE_LINES,
                   TSEL_EQUAL_LINES,
                   "      wyrelog_error_t rc = WYRELOG_E_OK;\n"):
        assert text.count(anchor) >= 1
        text = text.replace(anchor, TSEL_COMMENT + anchor, 1)
    return text


def self_test() -> None:
    check_source("".join(POSITIVE.values()))
    # Comments are not code: the select loop rules ignore them.
    check_source("".join(tenant_select_commented(text) if name == SE
                         else text for name, text in POSITIVE.items()))
    for label, target, transform, expected in MUTANTS:
        mutated = transform(POSITIVE[target])
        if mutated == POSITIVE[target]:
            raise ContractError(f"self-test mutant did not apply: {label}")
        source = "".join(
            mutated if name == target else text
            for name, text in POSITIVE.items()
        )
        try:
            check_source(source)
        except ContractError as error:
            if not str(error).startswith(expected + ":"):
                raise ContractError(
                    f"self-test mutant failed for another reason: {label}:"
                    f" {error}"
                ) from error
            continue
        raise ContractError(f"self-test mutant survived: {label}")
    # The stale twin: RETAIN ported but for a non-tenant helper that still
    # names the name-only execute is not stale, so refusing it passes.
    sneaky = tenant_admitted("SYNC_ROLLBACK_FILE", "SYNC_RETAIN_DIR",
                             "PUBLISH", "SYNC_PUBLISH_DIR")(
        TENANT_RETAIN_SNEAKY(TENANT_INTERIM_FIXTURE))
    check_source("".join(sneaky if name == TENANT_STEP_RUN else text
                         for name, text in POSITIVE.items()))
    # Forward declarations ahead of the definitions are skipped: the real
    # bodies still pass, and a compare dropped from the real body still
    # fails.
    declared = TERMINAL_DECLARATIONS + "".join(POSITIVE.values())
    check_source(declared)
    dropped = TERMINAL_DECLARATIONS + "".join(
        text.replace(TERMINAL_COMPARE_LINES, "") if name == DT else text
        for name, text in POSITIVE.items()
    )
    if dropped == declared:
        raise ContractError("self-test mutant did not apply: declared compare")
    try:
        check_source(dropped)
    except ContractError as error:
        if not str(error).startswith("E_TERMINAL_CALLS:"):
            raise ContractError(
                "self-test mutant failed for another reason: declared"
                f" compare: {error}"
            ) from error
    else:
        raise ContractError("self-test mutant survived: declared compare")
    # The Darwin promotion's forward declaration is skipped as well: the
    # real bodies still pass, and the effect's compare dropped still fails.
    declared = PROMOTE_DECLARATIONS + "".join(POSITIVE.values())
    check_source(declared)
    dropped = PROMOTE_DECLARATIONS + "".join(
        text.replace(PROMOTE_EFFECT_COMPARE_LINES, "") if name == PE else text
        for name, text in POSITIVE.items()
    )
    if dropped == declared:
        raise ContractError(
            "self-test mutant did not apply: declared promote compare"
        )
    try:
        check_source(dropped)
    except ContractError as error:
        if not str(error).startswith("E_ROUTE_HELPER:"):
            raise ContractError(
                "self-test mutant failed for another reason: declared"
                f" promote compare: {error}"
            ) from error
    else:
        raise ContractError(
            "self-test mutant survived: declared promote compare"
        )
    # The Darwin published proof's forward declaration is skipped too: the
    # real bodies still pass, and the unseal dropped from its real body
    # still fails.
    declared = PUBLISHED_DECLARATIONS + "".join(POSITIVE.values())
    check_source(declared)
    dropped = PUBLISHED_DECLARATIONS + "".join(
        text.replace("restore_unseal_graph (", "restore_keep_sealed (")
        if name == DB else text
        for name, text in POSITIVE.items()
    )
    if dropped == declared:
        raise ContractError(
            "self-test mutant did not apply: declared published unseal"
        )
    try:
        check_source(dropped)
    except ContractError as error:
        if not str(error).startswith("E_ROUTE_HELPER:"):
            raise ContractError(
                "self-test mutant failed for another reason: declared"
                f" published unseal: {error}"
            ) from error
    else:
        raise ContractError(
            "self-test mutant survived: declared published unseal"
        )
    # The Darwin selected prove's forward declaration is skipped too: the
    # real bodies still pass, and the compare dropped from its real body
    # still fails.
    declared = SELECTED_PROVE_DECLARATIONS + "".join(POSITIVE.values())
    check_source(declared)
    dropped = SELECTED_PROVE_DECLARATIONS + "".join(
        text.replace(SELECTED_PROVE_COMPARE_LINES, "") if name == SP else text
        for name, text in POSITIVE.items()
    )
    if dropped == declared:
        raise ContractError(
            "self-test mutant did not apply: declared selected compare"
        )
    try:
        check_source(dropped)
    except ContractError as error:
        if not str(error).startswith("E_SELECTED_PROVE_CALLS:"):
            raise ContractError(
                "self-test mutant failed for another reason: declared"
                f" selected compare: {error}"
            ) from error
    else:
        raise ContractError(
            "self-test mutant survived: declared selected compare"
        )
    # The resume dispatchers, from RESUME_SOURCE.  The refusing arm is
    # compared without whitespace: each file's spelling of the cast passes
    # in either function, and a comment there is stripped first.
    check_resume_source("".join(RESUME_POSITIVE.values()))
    for label, target, transform, expected in RESUME_MUTANTS:
        mutated = transform(RESUME_POSITIVE[target])
        if mutated == RESUME_POSITIVE[target]:
            raise ContractError(f"self-test mutant did not apply: {label}")
        expect_failure(label, expected, check_resume_source, "".join(
            mutated if name == target else text
            for name, text in RESUME_POSITIVE.items()
        ))
    spelled = {
        FR: FINALIZE_RESUME_RUN_FIXTURE.replace(
            "(void)drain_timeout_us;", "(void) drain_timeout_us;"),
        PRR: PROMOTE_RESUME_RUN_FIXTURE.replace(
            "  return WYRELOG_E_POLICY;\n#else\n",
            "  /* U5-15 */ return WYRELOG_E_POLICY;\n#else\n", 1),
        TV5: re.sub(r"\(void\) ?drain_timeout_us;",
                    lambda match: "(void)drain_timeout_us;"
                    if " " in match.group(0) else "(void) drain_timeout_us;",
                    TENANT_RESUME_FIXTURE),
    }
    for name, text in spelled.items():
        if text == RESUME_POSITIVE[name]:
            raise ContractError(
                f"self-test spelling did not apply: {name}"
            )
    check_resume_source("".join(spelled.values()))
    check_rc_helpers()
    # A literal that reads like a write to rc is no write (#1303 U6-10 C3).
    literal = replacements_run_replaced(
        "      g_clear_pointer(&phases, g_ptr_array_unref);\n",
        "      g_debug (\"rc = 0; rc++; &rc\");\n"
        "      g_clear_pointer(&phases, g_ptr_array_unref);\n")(
        TENANT_RESUME_FIXTURE)
    check_resume_source("".join(
        literal if name == TV5 else text
        for name, text in RESUME_POSITIVE.items()))
    # Braces that add no condition move no pinned head.
    braced = replacements_run_replaced(
        "    } else\n      rc = WYRELOG_E_POLICY;\n",
        "    } else {\n      rc = WYRELOG_E_POLICY;\n    }\n")(
        replacements_run_replaced(
            "    if (rc != WYRELOG_E_OK)\n      return rc;\n",
            "    if (rc != WYRELOG_E_OK) {\n      return rc;\n    }\n")(
            TENANT_RESUME_FIXTURE))
    check_resume_source("".join(
        braced if name == TV5 else text
        for name, text in RESUME_POSITIVE.items()))
    braced = cleanup_replaced(
        "      if (finalized)\n        continue;\n",
        "      if (finalized) {\n        continue;\n      }\n")(
        TENANT_RESUME_FIXTURE)
    check_resume_source("".join(
        braced if name == TV5 else text
        for name, text in RESUME_POSITIVE.items()))
    respelled = SELECT_RESUME_RUN_FIXTURE.replace(
        SELECT_RESUME_REFUSAL_LINES,
        "  (void)drain_timeout_us;\n  return WYRELOG_E_POLICY;\n#else\n")
    if respelled == SELECT_RESUME_RUN_FIXTURE:
        raise ContractError("self-test spelling did not apply: " + SR)
    check_source("".join(
        respelled if name == SR else text for name, text in POSITIVE.items()
    ))
    # Neither rule set passes vacuously on the other file.
    expect_failure("resume rules on the authority source", "E_NO_FUNCTION",
                   check_resume_source, "".join(POSITIVE.values()))
    expect_failure("authority rules on the resume source", "E_NO_FUNCTION",
                   check_source, "".join(RESUME_POSITIVE.values()))
    # The commit handler and the admit runs (#1303 U5-16), each from its
    # own file.
    check_http_source(HTTP_COMMIT_FIXTURE)
    check_prepare_source(PREPARE_FIXTURE)
    for label, transform, expected in HTTP_MUTANTS:
        mutated = transform(HTTP_COMMIT_FIXTURE)
        if mutated == HTTP_COMMIT_FIXTURE:
            raise ContractError(f"self-test mutant did not apply: {label}")
        expect_failure(label, expected, check_http_source, mutated)
    # The forced clear's one caller across the sources (#1619).
    callers = {HTTP_SOURCE: HTTP_COMMIT_FIXTURE,
               RESUME_SOURCE: TENANT_RESUME_FIXTURE,
               PREPARE_SOURCE: PREPARE_FIXTURE}
    check_force_callers(callers)
    other = "\nstatic void\nother (void)\n{\n" + HTTP_FORCE_LINES + "}\n"
    for label, name, text in (
            ("force clear: a caller in another source",
             "wyrelog/daemon/other.c", other),
            ("force clear: a caller in the resume source", RESUME_SOURCE,
             TENANT_RESUME_FIXTURE + other),
            ("force clear: no caller in the http source", HTTP_SOURCE,
             HTTP_COMMIT_FIXTURE.replace(HTTP_FORCE_LINES, "", 1))):
        expect_failure(label, "E_TENANT_FORCE_SERIALIZED",
                       check_force_callers, {**callers, name: text})
    # A call in a comment or a literal is no caller.
    check_force_callers({**callers, "wyrelog/daemon/other.c":
                         "/* " + TENANT_FORCE_CLEAR + " (x); */\n"
                         "const char *s = \"" + TENANT_FORCE_CLEAR
                         + " (\";\n"})
    for label, transform, expected in PREPARE_MUTANTS:
        mutated = transform(PREPARE_FIXTURE)
        if mutated == PREPARE_FIXTURE:
            raise ContractError(f"self-test mutant did not apply: {label}")
        expect_failure(label, expected, check_prepare_source, mutated)
    # The literal-aware strip: a "//" literal, a literal naming __APPLE__
    # and one with an unbalanced brace in the shared arm still pass.
    literals = HTTP_COMMIT_FIXTURE.replace(
        HTTP_COMMIT_ELSE_LINE, HTTP_COMMIT_ELSE_LINE
        + '      g_debug ("otpauth://totp/{%s", "__APPLE__");\n', 1)
    if literals == HTTP_COMMIT_FIXTURE:
        raise ContractError("self-test literal did not apply: http")
    check_http_source(literals)
    expect_failure("http rules on the admit source", "E_HTTP_COMMIT_ANCHOR",
                   check_http_source, PREPARE_FIXTURE)
    expect_failure("admit rules on the http source", "E_NO_FUNCTION",
                   check_prepare_source, HTTP_COMMIT_FIXTURE)
    # The unreserved shape (#1303 U6-4a), from LOCATOR_SOURCE.
    check_locator_source(LOCATOR_FIXTURE)
    for label, transform, expected in LOCATOR_MUTANTS:
        mutated = transform(LOCATOR_FIXTURE)
        if mutated == LOCATOR_FIXTURE:
            raise ContractError(f"self-test mutant did not apply: {label}")
        expect_failure(label, expected, check_locator_source, mutated)
    expect_failure("locator rules on the admit source", "E_NO_FUNCTION",
                   check_locator_source, PREPARE_FIXTURE)


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "--self-test":
        try:
            self_test()
        except ContractError as error:
            print(f"darwin-restore-bind-wiring self-test: {error}",
                  file=sys.stderr)
            return 1
        print("darwin-restore-bind-wiring self-test: OK")
        return 0
    if len(argv) != 2:
        print(f"usage: {argv[0]} [--self-test] SOURCE_ROOT", file=sys.stderr)
        return 2
    try:
        check_tree(Path(argv[1]))
    except ContractError as error:
        print(f"darwin-restore-bind-wiring: {error}", file=sys.stderr)
        return 1
    print("darwin-restore-bind-wiring: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
