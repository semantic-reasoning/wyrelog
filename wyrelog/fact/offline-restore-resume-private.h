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

G_END_DECLS
