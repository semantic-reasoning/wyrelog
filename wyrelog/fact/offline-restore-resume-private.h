/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include "fact/offline-restore-journal-private.h"
#include "fact/runtime-private.h"
#include "policy/store-private.h"

G_BEGIN_DECLS

/* Dispatch the six v5 tenant COMMIT file steps to durable post-publish.
 * Reloads the exact journal and policy claim before each step and returns
 * only after a read-only all-graph terminal proof. Does not reserve v6
 * replacements or open admission. Errors leave output empty. Linux, and
 * macOS by ADR 0006 evidence. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_v5_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Resume durable v5 post-publish through an exact, all-graph v7 selected
 * vector. Reloads policy and journal after each scoped driver result; v6
 * companion phases may advance without a journal revision change. Stops
 * before v7 cleanup, promotion, generation publication or admission. It
 * ends with the v7 proof's result, on macOS as on Linux, so a rerun at v7
 * repeats that read-only proof. */
wyrelog_error_t wyl_fact_offline_restore_tenant_replacements_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Resume a durable v7 selected vector through exact v8 publication and
 * then the normal per-graph unseal/replay lifecycle, on Linux and on macOS.
 * Each round reloads the exact journal and policy claim and runs one step:
 * FINALIZE of one graph, an UNKNOWN one first, until every graph is
 * FINALIZED, then promotion, which publishes the journal at v8, then the
 * v8 terminal proof, which proves every live graph again, unseals it and
 * terminalizes, after which no journal is stored and a later call answers
 * NOT_FOUND. On macOS each step proves the graphs by ADR 0006 evidence, and
 * the v8 proof by each graph's ACTIVE record. A FINALIZE or promotion
 * refusal is returned as is; the graphs finalized before it stay FINALIZED.
 * Once a step has succeeded the journal has advanced, so the next round's
 * own reload can answer BUSY or IO with it advanced, and a step's IO can
 * follow its durable commit: reload the journal to tell. A handoff failure
 * leaves the published stores in place, so a retry can finish without
 * republishing files. */
wyrelog_error_t wyl_fact_offline_restore_tenant_selected_cleanup_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Resume selected graph cleanup from the exact caller-owned v3 snapshot.
 * Stops at FINALIZED; retries after response loss use the same anchor. */
wyrelog_error_t wyl_fact_offline_restore_graph_selected_finalize_resume_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *expected,
    gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Promote a FINALIZED v3 graph or resolve its lost response only from exact
 * v4 R+2 journal, replacement policy tuple and TERMINAL namespace proof. */
wyrelog_error_t wyl_fact_offline_restore_graph_selected_promote_resume_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *finalized,
    gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Advances one tenant COMMIT step from v5 through v8. A v6 companion phase
 * can advance without changing the journal revision. Each driver rechecks
 * its authority under the root lease and all-graph quiescence. An error
 * leaves output empty; retry must reload durable state. At v8, prove the
 * terminal graph vector, release restore-only leases, and hand every selected
 * graph to the normal unseal/replay path before returning success. It runs
 * neither the dispatchers' step eligibility filter nor their pre-proofs: it
 * selects one step and calls its driver, which proves its own graphs, on
 * macOS by ADR 0006 evidence. Linux and macOS. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_resume_one
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Forced clear of a published v8 tenant COMMIT whose terminal proof
 * refuses (#1594).  The journal must be a tenant COMMIT at v8 (else
 * POLICY) at expected_revision (else BUSY).  It runs the v8 terminal proof
 * first: OK finishes the restore normally with *out_forced FALSE, and any
 * refusal other than POLICY is returned as is.  Only after POLICY does it
 * take the root writer lease and bind the fact root, either refusal
 * returned as is; require the record to keep the revision and journal
 * bytes of the first load (else BUSY) before it closes any graph; close
 * and drain every graph's runtime against one deadline (BUSY on timeout);
 * require the same record again; and force-terminalize it in one policy
 * transaction, which seals the graphs, writes a receipt whose terminal
 * proof is forced and records audit, who asked, in one restore_force_clear
 * audit event per graph (#1622).  An invalid audit is INVALID before the
 * proof runs, and a clear that forces nothing records none.  It then
 * reopens the admission of each graph the store
 * left ACTIVE because another operation owns it and evicts the runtime of
 * every other graph.  A refusal after it closed graphs reopens the ACTIVE
 * ones only when the journal is gone or changed, and with it gone evicts
 * the others as after the force; with the journal still at P it leaves
 * them closed, which is fail-closed.  A failed reopen is ignored: the
 * next boot sets admission from the durable state.  Beyond the proof it
 * does no file I/O and it never moves or deletes a file.  *out_forced
 * TRUE means the force committed: with OK the output is the committed
 * journal; with an error only the runtime eviction or the decode of the
 * output failed, or the store's answer was lost after it committed (the
 * journal gone and its receipt forced), the output is empty, and a reload
 * answers NOT_FOUND.  Any other error leaves *out_forced FALSE and the
 * output empty.  It holds the root writer lease it took until every graph
 * is settled.  The caller must serialize it against every other writer of
 * the restore and of graph authority, as the daemon does by calling it
 * only inside its policy write (#1619): the lease does not exclude a
 * policy writer, so between the reload and the store call, and between
 * the store call and the reopen that reads each graph's authority, a
 * concurrent writer could move a graph to another operation and have its
 * admission reopened or its runtime evicted under that operation.  Linux
 * and macOS. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_v8_force_clear
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    const WylPolicyTenantForceAudit *audit,
    gboolean *out_forced, WylFactOfflineRestoreJournal *out_committed);

#ifdef WYL_TEST_HANDLE_SEAMS
/* The forced clear's checkpoint, called at four points after the proof
 * refused: tenant-v8-force-before-lease, before the root writer lease is
 * taken; tenant-v8-force-before-reload, after every graph is drained and
 * before the record is reloaded; tenant-v8-force-before-terminalize, after
 * that reload and before the store call; and
 * tenant-v8-force-after-terminalize, once the store committed.  Non-OK
 * fails the force at that point; after the store committed, the force
 * still settles the graphs and leaves *out_forced TRUE, and returns that
 * error.  NULL clears it. */
void wyl_fact_offline_restore_force_clear_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint)(const gchar *, gpointer), gpointer data);
#endif

G_END_DECLS
