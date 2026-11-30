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

G_END_DECLS;
