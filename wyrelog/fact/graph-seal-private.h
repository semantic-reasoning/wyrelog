/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>

#include "wyrelog/error.h"
#include "wyrelog/handle.h"
#include "wyrelog/fact/runtime-private.h"
#include "wyrelog/policy/store-private.h"
#include "wyrelog/fact/root-writer-lease-private.h"
#include "wyrelog/fact/replay-scheduler-private.h"

G_BEGIN_DECLS;

typedef struct
{
  /* TRUE once the durable transition has committed.  This is the field a
   * caller must read before deciding to retry: a seal that got this far
   * cannot be retried from the top, because the graph is already sealed and
   * the compensating reopen is no longer safe. */
  gboolean sealed_committed;
  /* TRUE if the graph is closed on return.  FALSE with a filled status
   * means an abort rolled the close back and the graph is admitting; FALSE
   * with a zeroed outcome is covered by the contract on wyl_fact_graph_seal
   * below.  S2 mints a CLOSED entry when the runtime holds none (#1569), so
   * a sealed graph is always closed: a refresh built from policy read before
   * the seal finds that entry and is refused.  When S4's write is known not
   * to have committed, the minted entry is reopened, OPEN and EMPTY, exactly
   * what a later refresh would have minted; when its outcome is unknown, it
   * stays CLOSED until the next boot. */
  gboolean runtime_barrier_established;
  gboolean engine_evicted;
  WylFactGraphRuntimeStatus status;
} WylFactGraphSealOutcome;

/*
 * Seal ordering
 * -------------
 * Deny new work, wait for admitted work, commit the durable bit, then take
 * the engine away.  The caller owns the policy write lease and the replay
 * coordinator lock; this takes neither, so it can be composed under whichever
 * the caller already holds.
 *
 * The compensation rule is one sentence: reopen admission on an abort if and
 * only if the graph is not durably sealed.  That subsumes "never after the
 * commit" and also covers a graph sealed by an earlier call, or by the
 * pre-existing seal route that writes the durable bit with no runtime
 * involvement at all -- an abort against one of those must leave it closed.
 * Reopening a graph that may be durably sealed is the one unsafe direction --
 * it produces "durably sealed and admitting", which is the state this whole
 * unit exists to make unrepresentable.  When the durable write fails
 * ambiguously and the state cannot be re-read, the graph is deliberately left
 * closed with its durable state unknown; the next boot converges it, because
 * the boot pass sets admission from whatever the durable bit turns out to be.
 *
 * What a successful seal guarantees: no new operation is admitted, every
 * operation admitted before the close has retired, the durable bit is set,
 * and no engine is published.  It does NOT revoke a snapshot pinned before
 * the close -- see the admission contract for why that is a separate
 * decision, and note that the pinned generation stays readable until its
 * holder releases it.
 *
 * drain_timeout_us is passed through to drain().  It must be finite when the
 * caller holds a process-wide lease: an indefinite drain there blocks every
 * other writer until the graph goes quiet.  A drain that times out aborts the
 * seal and reopens, so the caller may retry.
 *
 * WYRELOG_E_BUSY when the drain did not finish or the manager is shutting
 * down; WYRELOG_E_NOT_FOUND for a graph the policy store does not hold;
 * WYRELOG_E_POLICY for a lifecycle that cannot be sealed -- provisioning or
 * degraded -- which propagates from the durable write and reopens.
 *
 * out_outcome is zeroed on entry and filled on the returns where the runtime
 * state changed: a drain abort, an ambiguous durable write, and success.  The
 * early argument and lookup failures leave it zeroed, which is accurate --
 * nothing was touched -- with one exception: S2 can mint a CLOSED entry and
 * then answer BUSY because another owner, a restore quiescence or a
 * publication, claimed it first (#1569).  That entry stays CLOSED under its
 * owner and the outcome stays zeroed.  Otherwise the field that matters on a
 * failure is runtime_barrier_established: FALSE with a zeroed status means
 * the graph was never closed.  The ambiguous-write return reports the
 * barrier only when it could not re-read the durable state: the close stands
 * there until a restart or a re-replay.  When the re-read succeeds and says
 * the write never landed, the close is rolled back and the field reports
 * FALSE with the graph admitting again. */
wyrelog_error_t wyl_fact_graph_seal (wyl_policy_store_t * policy,
    const wyl_policy_fact_graph_info_t * graph_info,
    WylFactGraphRuntimeManager * manager, gint64 drain_timeout_us,
    WylFactGraphSealOutcome * out_outcome);

void wyl_fact_graph_seal_outcome_clear (WylFactGraphSealOutcome * outcome);

/* An outcome owns strings whenever the seal filled status, which the abort
 * path does before returning the failing rc.  Callers that answer several
 * error codes therefore have to clear it on every one of them; declaring the
 * cleanup makes g_auto the way to hold one, so a return added later cannot
 * miss it. */
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylFactGraphSealOutcome,
    wyl_fact_graph_seal_outcome_clear)

typedef struct
{
  /* Confirmed committed transitions only, never merely attempted SQL. */
  gboolean durable_unseal_applied;
  gboolean durable_reseal_applied;
  /* TRUE when eviction, rollback, or compensating reseal did not complete.
   * A terminal policy connection requires close/reopen before retry. */
  gboolean compensation_failed;
  /* The first non-benign compensation error, or WYRELOG_E_OK. */
  wyrelog_error_t compensation_error;
  gboolean engine_published;
  gboolean engine_evicted;
  gboolean runtime_admission_open;
  WylPolicyAuthorityMutationResult policy_result;
  WylFactGraphRuntimeStatus status;
} WylFactGraphUnsealOutcome;

void wyl_fact_graph_unseal_outcome_clear
  (WylFactGraphUnsealOutcome * outcome);

typedef struct
{
  gboolean durable_reconcile_applied;
  gboolean engine_published;
  gboolean engine_evicted;
  gboolean runtime_admission_open;
  gboolean compensation_failed;
  wyrelog_error_t compensation_error;
  WylPolicyAuthorityMutationResult policy_result;
  WylFactGraphRuntimeStatus status;
} WylFactGraphReconcileOutcome;

void wyl_fact_graph_reconcile_outcome_clear
  (WylFactGraphReconcileOutcome *outcome);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylFactGraphReconcileOutcome,
    wyl_fact_graph_reconcile_outcome_clear)

/* Verify and rebuild one degraded graph while its runtime admission remains
 * closed, then commit the sole DEGRADED -> ACTIVE authority transition before
 * reopening it.  The caller must serialize this with lifecycle writers. */
wyrelog_error_t wyl_fact_graph_reconcile_degraded
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphReconcileOutcome *out_outcome);
wyrelog_error_t wyl_fact_graph_reconcile_degraded_bounded
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactReplayJobContext *job_context,
    WylFactGraphReconcileOutcome *out_outcome);

typedef struct
{
  /* TRUE once a SEALED graph's WAL was folded into its main file by a
   * writable open and a clean close, and no WAL-family name is left. */
  gboolean absorbed;
  /* TRUE once a DEGRADED graph's files passed validation. */
  gboolean validated;
  /* TRUE when this call changed durable state: its store transaction took
   * the graph from DEGRADED to SEALED, or its absorb's writable open folded
   * a SEALED graph's WAL into the main -- either cleanly (absorbed) or
   * partly, when a WAL-family name present before the open is gone after it
   * even though the call answers an error.  Never for an unchanged replay. */
  gboolean durable_applied;
  /* TRUE when the failing step may or may not have changed durable state:
   * the absorb's close failed after a writable open, the WAL-family names
   * could not be re-read after the open was attempted, or the store
   * transaction answered an error whose commit is unknown. */
  gboolean outcome_unknown;
  /* What wyl_policy_store_reconcile_fact_graph_sealed answered, when it ran;
   * WYRELOG_E_OK and ILLEGAL_TRANSITION otherwise. */
  wyrelog_error_t store_rc;
  WylPolicyAuthorityMutationResult store_result;
  /* TRUE when the final eviction ran and evict_closed reported the entry
   * evicted. */
  gboolean engine_evicted;
} WylFactGraphReconcileForRestoreOutcome;

/* Recover a graph a forced restore clear left behind so a restore can begin
 * again (#1619).  The graph never serves: it ends SEALED with its runtime
 * evicted and admission closed.  The caller holds the policy write and the
 * handle's replay coordinator, and passes the handle's root writer lease.
 *
 * Order, each refusal before the next step:
 * 1. verify the root writer lease; read the graph authority (NOT_FOUND for
 *    an unknown graph);
 * 2. the store's admission predicate, read-only: CONFLICT while any restore
 *    journal or claim exists for the tenant, POLICY unless exactly one
 *    active provisioning row names the graph's store;
 * 3. the lifecycle: anything but DEGRADED or SEALED (ACTIVE, PROVISIONING,
 *    legacy) is POLICY;
 * 4. close (or mint CLOSED) the runtime admission, drain it, and take the
 *    graph's quiescence token: BUSY when another owner holds it or the
 *    drain times out; the authority is re-read under the token and a change
 *    is BUSY;
 * 5. the main facts.duckdb must exist in the held directory, and on Linux
 *    be hard-linked to the stage name of its active provisioning row, else
 *    POLICY before any open, and nothing is created;
 * 6. DEGRADED: any WAL-family name (.wal, .wal.checkpoint, .wal.recovery)
 *    is POLICY before any open.  Otherwise validate with the artifact
 *    lease, re-check the WAL-family names after the validation closed
 *    (POLICY if one appeared), then run the store transaction
 *    wyl_policy_store_reconcile_fact_graph_sealed;
 * 7. SEALED: no WAL-family name is OK with nothing durable.  Otherwise
 *    re-verify the root writer lease, note which WAL-family names exist,
 *    open writable without provisioning recovery and close_final, so DuckDB
 *    folds the WAL into the main file (absorbed and durable_applied).  The
 *    names are read again after the open was attempted, whether it failed
 *    or close_final succeeded: a name noted before and gone after sets
 *    durable_applied even when the call fails, a read that fails sets
 *    outcome_unknown, and a name that survives is POLICY.  An error from
 *    close_final answers as itself with outcome_unknown;
 * 8. release the token and, on success only, evict the runtime engine.  A
 *    refusal of a DEGRADED graph whose admission was OPEN at step 4 reopens
 *    it, unless durable_applied or outcome_unknown is set; a SEALED graph's
 *    admission stays closed.
 * wyrelog itself never renames or deletes a WAL-family name or the main.
 *
 * Answers: WYRELOG_E_CONFLICT only for a pending restore, from step 2 or
 * from the store transaction; a CONFLICT from validation or the absorb is
 * answered as POLICY.  The store transaction's result maps APPLIED to OK
 * with durable_applied, UNCHANGED_REPLAY to OK without it, STALE to BUSY,
 * NOT_FOUND to NOT_FOUND and ILLEGAL_TRANSITION to POLICY; its rc answers
 * as itself, with outcome_unknown unless it is CONFLICT, POLICY or BUSY.
 * Validation failures (POLICY, IO, NOT_FOUND) answer as themselves with
 * nothing durable applied; absorb failures answer as themselves with
 * durable_applied or outcome_unknown as step 7 found. */
wyrelog_error_t wyl_fact_graph_reconcile_for_restore
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphReconcileForRestoreOutcome *out_outcome);

/* Activate one authority-managed sealed graph, rebuild its engine while the
 * runtime barrier remains closed, and reopen only after publication.  The
 * caller must hold the daemon's policy write lease and serialize this call
 * with other graph lifecycle writers; handle callers use the replay
 * coordinator lock for the latter. A previously CLOSED/missing runtime can
 * reconcile ACTIVE authority without a lifecycle mutation. A retained engine
 * requires failed-publication evidence bound to the current runtime generation;
 * a healthy OPEN runtime is never made eligible by closing it in this call. */
wyrelog_error_t wyl_fact_graph_unseal
  (wyl_policy_store_t * policy, WylHandle * handle,
    WylServiceAuthWriteLease * write_lease, const gchar * fact_root,
    const wyl_policy_fact_graph_info_t * graph_info,
    WylFactGraphRuntimeManager * manager, gint64 drain_timeout_us,
    WylFactGraphUnsealOutcome * out_outcome);

#if defined(WYL_TEST_HANDLE_SEAMS)
/* Direct graph fixtures use an isolated policy store rather than a handle.
 * This test-only adapter is deliberately absent from shipped private headers;
 * production callers must use the lease-checked entrypoint above. */
wyrelog_error_t wyl_fact_graph_unseal_for_test
  (wyl_policy_store_t * policy, const gchar * fact_root,
    const wyl_policy_fact_graph_info_t * graph_info,
    WylFactGraphRuntimeManager * manager, gint64 drain_timeout_us,
    WylFactGraphUnsealOutcome * out_outcome);
#endif

/* Handle-owned variant: the root writer lease remains held for the complete
 * validate/build/publication sequence and is revalidated at each transition. */
wyrelog_error_t wyl_fact_graph_unseal_with_root_lease
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphUnsealOutcome *out_outcome);
wyrelog_error_t wyl_fact_graph_unseal_with_root_lease_bounded
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactReplayJobContext *job_context,
    WylFactGraphUnsealOutcome *out_outcome);

/* The restore tails' only unseal (#1303 U5-15a): it republishes an ACTIVE
 * graph and never writes graph authority.  A graph whose lifecycle is not
 * ACTIVE inside the publication fence (sealed, degraded, provisioning) is
 * POLICY, with the runtime left in its prior state; an ACTIVE graph whose
 * runtime is not recovery-eligible is BUSY, as for the unseal above.  The
 * caller holds the root writer lease and still serializes this call with
 * the graph lifecycle writers. */
wyrelog_error_t wyl_fact_graph_unseal_recovery_with_root_lease
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphUnsealOutcome *out_outcome);

#if defined(WYL_TEST_HANDLE_SEAMS)
/*
 * Fail one step of the seal for a test, so the ambiguous-write branch can be
 * driven at all.  Returning non-OK makes that step fail *without running*:
 * a hook that let the step run and then overwrote its result would leave the
 * durable bit set, the compensating re-read would find the graph genuinely
 * sealed, and control would take the recovery arm instead -- measuring
 * identically to the unhooked code and reading as "no difference" rather than
 * "the probe never reached the branch".
 *
 * Phases:
 *   WYL_FACT_GRAPH_SEAL_PHASE_DURABLE_WRITE  the S4 policy-store write
 *   WYL_FACT_GRAPH_SEAL_PHASE_RESEAL_PROBE   the compensating re-read
 *   WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_BEFORE_ADMISSION_OPEN is observation
 *   only: its return value is ignored. It runs after successful final authority
 *   validation and before admission opens, with the existing locks retained.
 *
 * Process-global because the seal is a free function over a policy store and
 * a runtime manager, with no object to hang the hook on.  A shipped library
 * carries neither this declaration nor any way to set the hook -- verified by
 * checking the built libwyrelog for the setter symbol -- so the fault check
 * in seal_step_fault compiles to nothing there.
 */
typedef wyrelog_error_t (*WylFactGraphSealTestHook) (const gchar * phase,
    gpointer user_data);

void wyl_fact_graph_seal_set_test_hook (WylFactGraphSealTestHook hook,
    gpointer user_data);
#endif

/* The phase names are plain string constants and are declared unconditionally,
 * because the call sites naming them are unconditional -- only the hook that
 * can act on them is test-only.  A shipped build compiles the names and no
 * way to reach them. */
#define WYL_FACT_GRAPH_SEAL_PHASE_DURABLE_WRITE "durable_write"
#define WYL_FACT_GRAPH_SEAL_PHASE_RESEAL_PROBE  "reseal_probe"
#define WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_RESEAL "unseal_reseal"
#define WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_BEFORE_ADMISSION_OPEN \
  "unseal_before_admission_open"
#define WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_BEFORE_PUBLICATION \
  "unseal_before_publication"
#define WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_AFTER_COMMIT "unseal_after_commit"
#define WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_COMPENSATION_EVICT \
  "unseal_compensation_evict"
/* The recovery for restore: with the quiescence token held, before the
 * first file check; after the validation closed, before the WAL-family
 * names are checked again; and after the absorb's close_final succeeded,
 * where an error stands for a failed close. */
#define WYL_FACT_GRAPH_SEAL_PHASE_RESTORE_RECONCILE_QUIESCED \
  "restore_reconcile_quiesced"
#define WYL_FACT_GRAPH_SEAL_PHASE_RESTORE_RECONCILE_VALIDATED \
  "restore_reconcile_validated"
#define WYL_FACT_GRAPH_SEAL_PHASE_RESTORE_RECONCILE_CLOSED \
  "restore_reconcile_closed"

G_END_DECLS;
