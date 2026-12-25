/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "fact/offline-restore-commit-authority-private.h"

#include <string.h>

#include "fact/graph-artifact-transition-platform-private.h"
#include "fact/graph-seal-private.h"
#include "fact/offline-restore-journal-store-private.h"
#include "fact/offline-restore-stage-private.h"
#include "fact/root-writer-lease-private.h"
#include "fact/store-open-private.h"

#include <glib/gstdio.h>

static wyrelog_error_t check_runtime(WylFactGraphRuntimeManager *runtime,
    const WylFactGraphKey *key);

typedef struct
{
  wyl_policy_store_t *policy;
  const gchar *graph_id;
  const gchar *fact_root;
  WylFactGraphRuntimeManager *runtime;
  WylFactRootWriterLease *root_lease;
  gint64 drain_timeout_us;
  gboolean found;
  wyl_policy_fact_graph_info_t info;
  gchar *tenant_id;
  gchar *graph_id_copy;
  gchar *storage_uri;
  gchar *storage_path;
  gchar *owner_scope;
} RestoreUnsealContext;

static wyrelog_error_t
restore_unseal_graph_info (const wyl_policy_fact_graph_info_t *info,
    gpointer user_data)
{
  RestoreUnsealContext *context = user_data;
  if (info == NULL || context == NULL || info->tenant_id == NULL
      || info->graph_id == NULL)
    return WYRELOG_E_INVALID;
  if (g_strcmp0 (info->graph_id, context->graph_id) != 0)
    return WYRELOG_E_OK;
  context->found = TRUE;
  context->tenant_id = g_strdup (info->tenant_id);
  context->graph_id_copy = g_strdup (info->graph_id);
  context->storage_uri = g_strdup (info->storage_uri);
  context->storage_path = g_strdup (info->storage_path);
  context->owner_scope = g_strdup (info->owner_scope);
  if (context->tenant_id == NULL || context->graph_id_copy == NULL
      || context->storage_uri == NULL || context->storage_path == NULL
      || context->owner_scope == NULL)
    return WYRELOG_E_NOMEM;
  context->info = (wyl_policy_fact_graph_info_t) {
    .tenant_id = context->tenant_id,
    .graph_id = context->graph_id_copy,
    .storage_uri = context->storage_uri,
    .storage_path = context->storage_path,
    .schema_version = info->schema_version,
    .owner_scope = context->owner_scope,
    .sealed = info->sealed,
  };
  return WYRELOG_E_OK;
}

/* Whether the early accept below may stand on the runtime alone (#1569): the
 * graph must be ACTIVE and unsealed in policy.  A graph sealed while its
 * runtime still admits -- by a seal written to policy alone, or by one that
 * raced a refresh -- falls through to the sequencer, which closes, drains
 * and evicts that runtime and then refuses inside the recovery fence.  A
 * legacy row reads as not ACTIVE; NOT_FOUND means the row vanished after the
 * foreach, and the fence answers for it too.  The predicate is the darwin
 * published proof's. */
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

/* Closes the graph's runtime entry, drains it and evicts it: prepare, then
 * drain, then evict.  Even if drain reports a timeout, the entry is made
 * unavailable before the preparation is released.  The caller holds the
 * root writer lease. */
static wyrelog_error_t
restore_evict_runtime (WylFactGraphRuntimeManager *runtime,
    const WylFactGraphKey *key, gint64 drain_timeout_us)
{
  WylFactGraphUnsealPreparation preparation = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_runtime_unseal_prepare (runtime, key,
          &preparation);
  WylFactGraphRuntimeStatus drained = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_drain (runtime, key,
            drain_timeout_us, &drained);
  wyl_fact_graph_runtime_status_clear (&drained);
  if (preparation.entry != NULL) {
    gboolean evicted = FALSE;
    wyrelog_error_t evict_rc =
        wyl_fact_graph_runtime_manager_evict_closed (runtime, key, &evicted);
    if (evict_rc == WYRELOG_E_NOT_FOUND)
      evict_rc = WYRELOG_E_OK;
    if (rc == WYRELOG_E_OK)
      rc = evict_rc;
  }
  wyl_fact_graph_runtime_unseal_preparation_clear (&preparation);
  return rc;
}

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
    /* The restored file supersedes any engine retained by the closed
     * runtime. Evict it before the normal unseal sequencer so an ACTIVE
     * policy row is eligible for exact recovery and replay. */
    if (rc == WYRELOG_E_OK && had_entry)
      rc = restore_evict_runtime (runtime, &key, drain_timeout_us);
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

#if defined(__linux__) || defined(__APPLE__)
#ifdef WYL_TEST_HANDLE_SEAMS
static wyrelog_error_t (*tenant_sync_staged_checkpoint)(const gchar *,
    gpointer);
static gpointer tenant_sync_staged_checkpoint_data;
static wyrelog_error_t (*tenant_retain_checkpoint) (const gchar *, gpointer);
static gpointer tenant_retain_checkpoint_data;
static wyrelog_error_t (*tenant_sync_rollback_checkpoint)
  (const gchar *, gpointer);
static gpointer tenant_sync_rollback_checkpoint_data;
static wyrelog_error_t (*tenant_sync_retain_dir_checkpoint)
  (const gchar *, gpointer);
static gpointer tenant_sync_retain_dir_checkpoint_data;
static wyrelog_error_t (*tenant_publish_checkpoint) (const gchar *, gpointer);
static gpointer tenant_publish_checkpoint_data;
static wyrelog_error_t (*tenant_sync_publish_dir_checkpoint)
  (const gchar *, gpointer);
static gpointer tenant_sync_publish_dir_checkpoint_data;
static wyrelog_error_t (*tenant_reserve_checkpoint)
  (const gchar *, const gchar *, gpointer);
static gpointer tenant_reserve_checkpoint_data;
static wyrelog_error_t (*tenant_companion_checkpoint) (const gchar *, gpointer);
static gpointer tenant_companion_checkpoint_data;
#if defined(__linux__) || defined(__APPLE__)
static wyrelog_error_t (*finalize_checkpoint) (const gchar *, gpointer);
static gpointer finalize_checkpoint_data;
#endif
#ifdef __APPLE__
static wyrelog_error_t (*tenant_select_checkpoint) (const gchar *, gpointer);
static gpointer tenant_select_checkpoint_data;
#endif

void
wyl_fact_offline_restore_tenant_commit_sync_staged_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  tenant_sync_staged_checkpoint = checkpoint;
  tenant_sync_staged_checkpoint_data = data;
}

void
wyl_fact_offline_restore_tenant_commit_retain_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  tenant_retain_checkpoint = checkpoint;
  tenant_retain_checkpoint_data = data;
}

void
wyl_fact_offline_restore_tenant_commit_sync_rollback_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  tenant_sync_rollback_checkpoint = checkpoint;
  tenant_sync_rollback_checkpoint_data = data;
}

void
wyl_fact_offline_restore_tenant_commit_sync_retain_dir_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  tenant_sync_retain_dir_checkpoint = checkpoint;
  tenant_sync_retain_dir_checkpoint_data = data;
}

void
wyl_fact_offline_restore_tenant_commit_publish_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  tenant_publish_checkpoint = checkpoint;
  tenant_publish_checkpoint_data = data;
}

void
wyl_fact_offline_restore_tenant_commit_sync_publish_dir_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  tenant_sync_publish_dir_checkpoint = checkpoint;
  tenant_sync_publish_dir_checkpoint_data = data;
}

void
wyl_fact_offline_restore_tenant_reserve_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, const gchar *, gpointer),
    gpointer data)
{
  tenant_reserve_checkpoint = checkpoint;
  tenant_reserve_checkpoint_data = data;
}

void
wyl_fact_offline_restore_tenant_companion_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  tenant_companion_checkpoint = checkpoint;
  tenant_companion_checkpoint_data = data;
}
#ifdef __APPLE__

void
wyl_fact_offline_restore_tenant_select_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  tenant_select_checkpoint = checkpoint;
  tenant_select_checkpoint_data = data;
}
#endif
#endif
#endif
#if defined(__linux__) || defined(__APPLE__)
static wyrelog_error_t check_runtime (WylFactGraphRuntimeManager *runtime,
    const WylFactGraphKey *key);

typedef struct
{
  WylFactGraphKey key;
  WylFactGraphQuiescenceToken *quiescence;
  WylFactGraphDirectory directory;
  WylFactArtifactTransitionPosix *provider;
#ifdef __APPLE__
  /* The old main's operation and its ADR 0006 evidence, read before the
   * transaction: before selection the ACTIVE record's, decoded against
   * it, by tenant_darwin_provenance_load; after selection the journal's
   * old operation and the evidence rebuilt from the restore_selected
   * record, by tenant_darwin_selected_provenance_load. */
  gchar *darwin_provisioning_uuid;
  WylFactGraphDarwinOperationEvidence darwin_evidence;
  /* After selection only: the replacement evidence, decoded against the
   * graph's replacement; from the restore_selected record, which the
   * caller compares with the new main on a fresh descriptor, or after
   * promotion from the ACTIVE record, by
   * tenant_darwin_active_provenance_load. */
  WylFactGraphDarwinOperationEvidence darwin_replacement_evidence;
#endif
} TenantBindGraph;

typedef struct
{
  WylFactRootWriterLease *lease;
  WylFactGraphResolver *resolver;
  WylFactGraphRuntimeManager *runtime;
  TenantBindGraph *graphs;
  guint graph_count;
} TenantBindEffect;

static gint
tenant_commit_v5_graph_phase (const WylFactOfflineRestoreJournalGraph *graph)
{
  if (graph == NULL || graph->expected_main_absent
      || graph->old_provisioning_uuid == NULL || !graph->replay_preflighted
      || graph->transition_terminal || graph->resume_forbidden
      || graph->durability_unprovable_acknowledged)
    return -1;
  if (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN) {
    if (graph->pending_op != graph->next_op)
      return -1;
  } else if (graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE)
    return -1;
  switch (graph->next_op) {
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED:
      return graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
             && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_NONE
             || graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN) ? 0 : -1;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN:
      return graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
             && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
             || graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN) ? 1 : -1;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE:
      return graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
             && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
             || graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN) ? 2 : -1;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR:
      return graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
             && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
             || graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN) ? 3 : -1;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH:
      return graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
             && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
             || graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN) ? 4 : -1;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR:
      return graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED
             && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
             || graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN) ? 5 : -1;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE:
      return graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
             && graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
             && !graph->transition_terminal ? 6 : -1;
    default:
      return -1;
  }
}

gboolean
wyl_fact_offline_restore_tenant_commit_step_eligible
  (const WylFactOfflineRestoreJournal *journal, const gchar *graph_id,
    WylFactArtifactMainTransitionOp operation)
{
  if (journal == NULL || journal->graphs == NULL || journal->graphs->len == 0
      || graph_id == NULL || *graph_id == '\0')
    return FALSE;
  gint operation_phase = -1;
  switch (operation) {
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED: operation_phase = 0; break;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN: operation_phase = 1; break;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE: operation_phase = 2; break;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR: operation_phase = 3; break;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH: operation_phase = 4; break;
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR: operation_phase = 5; break;
    default: return FALSE;
  }
  /* A graph may advance only after all siblings reach this phase. A valid
   * completed sibling can be farther ahead, but an UNKNOWN attempt must
   * be resolved before a different graph runs. */
  gboolean found = FALSE;
  for (guint i = 0; i < journal->graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal->graphs, i);
    gint phase = tenant_commit_v5_graph_phase (graph);
    gboolean selected = graph != NULL && g_strcmp0 (graph->graph_id, graph_id) == 0;
    if (selected) {
      if (found || phase != operation_phase)
        return FALSE;
      found = TRUE;
    } else if (phase < operation_phase
        || graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN)
      return FALSE;
  }
  return found;
}

static wyrelog_error_t
tenant_commit_v5_prove_reacquire (wyl_policy_store_t *policy,
    WylFactRootWriterLease *lease, WylFactGraphResolver *resolver,
    const WylFactOfflineRestoreJournal *journal, GBytes *canonical)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_verify (lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  WylPolicyOfflineRestoreRecord *record = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy,
            journal->operation_uuid, &record);
  if (rc == WYRELOG_E_OK && (journal->version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION
      || journal->scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || journal->decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || journal->graphs == NULL || journal->graphs->len == 0
      || record->revision != journal->revision
      || !g_bytes_equal (record->journal_blob, canonical)))
    rc = WYRELOG_E_POLICY;
  wyl_policy_offline_restore_record_free (record);
  WylPolicyFactBackupSnapshot *snapshot = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_read_fact_backup_snapshot (policy,
            journal->tenant_id, &snapshot);
  if (rc == WYRELOG_E_OK && (snapshot->tenant == NULL
      || snapshot->graphs == NULL
      || snapshot->graphs->len != journal->graphs->len
      || snapshot->tenant->lifecycle_state !=
      WYL_POLICY_TENANT_LIFECYCLE_SEALED
      || !snapshot->tenant->sealed_compatibility
      || snapshot->tenant->lifecycle_generation !=
      journal->destination_tenant_lifecycle_generation
      || snapshot->tenant->reconciliation_generation !=
      journal->destination_tenant_reconciliation_generation))
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK
      && i < journal->graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal->graphs, i);
    const WylPolicyFactBackupGraphSnapshot *entry = NULL;
    for (guint j = 0; j < snapshot->graphs->len; j++) {
      const WylPolicyFactBackupGraphSnapshot *candidate =
          g_ptr_array_index (snapshot->graphs, j);
      if (candidate->authority != NULL && g_strcmp0
            (candidate->authority->graph_id, graph->graph_id) == 0) {
        if (entry != NULL)
          rc = WYRELOG_E_POLICY;
        entry = candidate;
      }
    }
    const WylPolicyGraphAuthorityRecord *authority =
        entry != NULL ? entry->authority : NULL;
    if (authority == NULL || authority->lifecycle_state !=
        WYL_POLICY_GRAPH_LIFECYCLE_SEALED
        || !authority->sealed_compatibility
        || authority->materialization_state !=
        WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED
        || !authority->has_store_identity
        || authority->last_error_class != WYL_POLICY_GRAPH_ERROR_NONE
        || g_strcmp0 (authority->store_uuid, graph->store_uuid) != 0
        || authority->format_version != graph->format_version
        || authority->path_encoding_version != graph->path_encoding_version
        || g_strcmp0 (entry->active_schema_digest,
        (graph->old_schema_digest == NULL ? graph->schema_digest
        : graph->old_schema_digest)) != 0
        || authority->lifecycle_generation !=
        graph->destination_lifecycle_generation
        || authority->reconciliation_generation !=
        graph->destination_reconciliation_generation)
      rc = WYRELOG_E_POLICY;
    g_autoptr (GPtrArray) provisioning = NULL;
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_graph_provisioning_list_for_graph (policy,
              journal->tenant_id, graph->graph_id, &provisioning);
    if (rc == WYRELOG_E_OK && provisioning->len != 1)
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK) {
      const WylPolicyGraphProvisioningRecord *row =
          g_ptr_array_index (provisioning, 0);
      if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE
          || g_strcmp0 (row->op_uuid,
          graph->old_provisioning_uuid) != 0
          || g_strcmp0 (row->store_uuid, graph->store_uuid) != 0)
        rc = WYRELOG_E_POLICY;
    }
  }
  wyl_policy_fact_backup_snapshot_free (snapshot);
  return rc;
}

static wyrelog_error_t
tenant_commit_v5_quiesce (wyl_policy_store_t *policy,
    WylFactRootWriterLease *lease, WylFactGraphResolver *resolver,
    WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *journal, GBytes *canonical,
    const WylFactGraphKey *key, gint64 timeout_us,
    WylFactGraphQuiescenceToken **out_token)
{
  wyrelog_error_t rc = wyl_fact_graph_runtime_manager_quiesce (runtime,
          key, timeout_us, out_token);
  if (rc != WYRELOG_E_NOT_FOUND)
    return rc;
  rc = tenant_commit_v5_prove_reacquire (policy, lease, resolver, journal,
          canonical);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed (runtime,
            key, timeout_us, out_token);
  if (rc == WYRELOG_E_OK)
    rc = tenant_commit_v5_prove_reacquire (policy, lease, resolver, journal,
            canonical);
  if (rc != WYRELOG_E_OK)
    g_clear_pointer (out_token, wyl_fact_graph_quiescence_token_release);
  return rc;
}

#if defined(__linux__) || defined(__APPLE__)
static wyrelog_error_t
tenant_commit_v6_quiesce (wyl_policy_store_t *policy,
    WylFactRootWriterLease *lease, WylFactGraphResolver *resolver,
    WylFactGraphRuntimeManager *runtime,
    const WylPolicyOfflineRestoreRecord *expected,
    const WylFactGraphKey *key, gint64 timeout_us,
    WylFactGraphQuiescenceToken **out_token)
{
  wyrelog_error_t rc = wyl_fact_graph_runtime_manager_quiesce (runtime,
          key, timeout_us, out_token);
  if (rc != WYRELOG_E_NOT_FOUND)
    return rc;
  rc = wyl_fact_root_writer_lease_verify (lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v6_prove (policy,
            expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed (runtime,
            key, timeout_us, out_token);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_verify (lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v6_prove (policy,
            expected);
  if (rc != WYRELOG_E_OK)
    g_clear_pointer (out_token, wyl_fact_graph_quiescence_token_release);
  return rc;
}
#endif
#if defined(__linux__) || defined(__APPLE__)

static wyrelog_error_t
tenant_commit_v7_quiesce (wyl_policy_store_t *policy,
    WylFactRootWriterLease *lease, WylFactGraphResolver *resolver,
    WylFactGraphRuntimeManager *runtime,
    const WylPolicyOfflineRestoreRecord *expected,
    const WylFactGraphKey *key, gint64 timeout_us,
    WylFactGraphQuiescenceToken **out_token)
{
  wyrelog_error_t rc = wyl_fact_graph_runtime_manager_quiesce (runtime,
          key, timeout_us, out_token);
  if (rc != WYRELOG_E_NOT_FOUND)
    return rc;
  rc = wyl_fact_root_writer_lease_verify (lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove (policy,
            expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed (runtime,
            key, timeout_us, out_token);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_verify (lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v7_prove (policy,
            expected);
  if (rc != WYRELOG_E_OK)
    g_clear_pointer (out_token, wyl_fact_graph_quiescence_token_release);
  return rc;
}
#endif
#if defined(__linux__) || defined(__APPLE__)

static wyrelog_error_t
tenant_commit_v8_quiesce (wyl_policy_store_t *policy,
    WylFactRootWriterLease *lease, WylFactGraphResolver *resolver,
    WylFactGraphRuntimeManager *runtime,
    const WylPolicyOfflineRestoreRecord *expected,
    const WylFactGraphKey *key, gint64 timeout_us,
    WylFactGraphQuiescenceToken **out_token)
{
  wyrelog_error_t rc = wyl_fact_graph_runtime_manager_quiesce (runtime,
          key, timeout_us, out_token);
  if (rc != WYRELOG_E_NOT_FOUND)
    return rc;
  rc = wyl_fact_root_writer_lease_verify (lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v8_prove (policy,
            expected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed (runtime,
            key, timeout_us, out_token);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_verify (lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_restore_reacquire_v8_prove (policy,
            expected);
  if (rc != WYRELOG_E_OK)
    g_clear_pointer (out_token, wyl_fact_graph_quiescence_token_release);
  return rc;
}
#endif
#ifdef __APPLE__
/* The Darwin witness of each tenant graph needs its ACTIVE record's ADR
 * 0006 evidence, which the bind authority does not hand to the effect.
 * Read it before the transaction, as the graph bind does: evidence is
 * written once, while the record is reserved, and never changes
 * afterwards, so the effect only checks that the authority named the same
 * operation.  A graph the journal already binds must name that operation,
 * and the decode against op_uuid refuses evidence minted for another. */
static wyrelog_error_t
tenant_darwin_provenance_load (wyl_policy_store_t *policy,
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
      || g_strcmp0 (row->store_uuid, graph->store_uuid) != 0
      || (graph->old_provisioning_uuid != NULL
      && g_strcmp0 (row->op_uuid, graph->old_provisioning_uuid) != 0)
      || evidence_bytes == NULL
      || evidence_length != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
    return WYRELOG_E_POLICY;
  rc = wyl_fact_graph_darwin_evidence_decode (evidence_bytes,
          evidence_length, row->op_uuid, &held->darwin_evidence);
  if (rc == WYRELOG_E_OK)
    held->darwin_provisioning_uuid = g_strdup (row->op_uuid);
  return rc;
}

/* Every graph's ACTIVE record and evidence, into the held graph of the
 * same index: the read a tenant run makes before it quiesces or opens any
 * graph, and so before its transaction. */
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

/* Frees what any provenance load stored in a held graph. */
static void
tenant_darwin_graph_clear (TenantBindGraph *held)
{
  g_clear_pointer (&held->darwin_provisioning_uuid, g_free);
  memset (&held->darwin_evidence, 0, sizeof held->darwin_evidence);
  memset (&held->darwin_replacement_evidence, 0,
      sizeof held->darwin_replacement_evidence);
}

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

/* After promotion a graph's one provisioning record is ACTIVE under the
 * journal's replacement operation and carries the evidence it was selected
 * with: promotion changes only its phase, and the immutable trigger keeps
 * the evidence it was written with.  That evidence, decoded against the
 * replacement, names the live main by its volume UUID and file ID.  Both
 * survive a remount and a reboot; the device number the journal recorded
 * does not, and the lens of the anchored directory bridges it
 * (wyl_fact_offline_restore_darwin_anchor_graph).  Any other record,
 * missing or short evidence, or bytes that do not decode against the
 * replacement, are refused with no graph I/O. */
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

/* The one call through which a tenant step names the provisioned capture
 * on macOS: the held record's evidence, not a companion link, proves the
 * one-link Darwin main (ADR 0006, "Restore witness"). */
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

/* The one call through which a tenant step names the provisioned execute
 * on macOS, by the same held evidence. */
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

static wyrelog_error_t darwin_post_publish_refusal (wyrelog_error_t rc);
#endif

static wyrelog_error_t
tenant_bind_prove_graph (TenantBindEffect *context,
    const WylFactOfflineRestoreJournal *journal,
    const WylFactOfflineRestoreJournalGraph *graph,
    TenantBindGraph *held, const gchar *active_uuid)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_verify (context->lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (context->lease,
            context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (context->runtime, &held->key);
  g_autoptr (WylFactOfflineRestoreStageReader) reader = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_open (context->resolver,
            &held->directory, context->lease, journal->operation_uuid,
            &graph->staged_main_identity, &reader);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_verify_content (reader,
            graph->logical_bytes, graph->checksum);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_revalidate (reader);
  WylFactArtifactTransitionPosixLifecycle lifecycle = {
    .sealed = TRUE, .main_binding_live = FALSE,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) initial = NULL;
  WylFactArtifactMainTransitionObservation observation = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture (held->provider,
            &lifecycle, &initial, &observation);
  WylFactArtifactMainTransitionRequest request = {
    .operation_uuid = journal->operation_uuid,
    .directory_identity = observation.directory_identity,
    .lease_identity = observation.lease_identity,
    .expected_main_absent = FALSE,
    .expected_main_identity = graph->expected_main_identity,
    .staged_main_identity = graph->staged_main_identity,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation ready = { 0 };
#ifdef __APPLE__
  /* As in the graph bind: the authority names each graph's ACTIVE
   * operation inside the transaction, and a pre-transaction read it no
   * longer matches is stale, BUSY for a retry to re-read. */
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
  const WylFactArtifactMainTransitionEntryEvidence *stage =
      &ready.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE];
  if (rc == WYRELOG_E_OK
      && (!stage->present || stage->reparse || stage->link_count != 1
      || stage->owner_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || !wyl_fact_artifact_inventory_identity_equal (&stage->identity,
      &graph->staged_main_identity)))
    rc = WYRELOG_E_POLICY;
  g_autoptr (WylFactArtifactMainTransition) transition = NULL;
  WylFactArtifactMainTransitionResult result = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
            &ready, &result, &transition);
  if (rc == WYRELOG_E_OK
      && (transition == NULL || result.state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
      || result.next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED))
    rc = WYRELOG_E_POLICY;
  return rc;
}

static wyrelog_error_t
tenant_bind_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantBindEffect *context = user_data;
  g_auto (WylFactOfflineRestoreJournal) decoded = { 0 };
  if (wyl_fact_offline_restore_journal_decode (canonical_journal,
      &decoded) != WYRELOG_E_OK)
    return WYRELOG_E_POLICY;
  const WylFactOfflineRestoreJournal *journal = &decoded;
  if (journal == NULL || journal->graphs == NULL || active_uuids == NULL
      || journal->graphs->len != context->graph_count
      || active_uuids->len != context->graph_count)
    return WYRELOG_E_POLICY;
  for (guint i = 0; i < context->graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal->graphs, i);
    const gchar *uuid = g_ptr_array_index ((GPtrArray *) active_uuids, i);
    wyrelog_error_t rc = tenant_bind_prove_graph (context, journal, graph,
            &context->graphs[i], uuid);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

#endif
#if defined(__linux__) || defined(__APPLE__) || defined(G_OS_WIN32)
typedef struct
{
  WylFactRootWriterLease *lease;
  WylFactGraphResolver *resolver;
  WylFactGraphRuntimeManager *runtime;
  WylFactGraphKey *key;
  WylFactGraphDirectory *directory;
  WylFactArtifactTransition *provider;
  GBytes *expected_journal;
  const gchar *operation_uuid;
  const gchar *graph_id;
#ifdef __APPLE__
  const gchar *darwin_provisioning_uuid;
  const WylFactGraphDarwinOperationEvidence *darwin_evidence;
#endif
#ifdef G_OS_WIN32
  const gchar *windows_provisioning_uuid;
  const WylFactGraphWinOperationEvidence *windows_evidence;
#endif
} GraphProvisioningBindEffect;

#ifdef WYL_TEST_HANDLE_SEAMS
static WylFactOfflineRestoreGraphBindClaimCheckedHookForTest
    graph_bind_claim_checked_hook_for_test;
static gpointer graph_bind_claim_checked_hook_data_for_test;

void
wyl_fact_offline_restore_graph_bind_set_claim_checked_hook_for_test
  (WylFactOfflineRestoreGraphBindClaimCheckedHookForTest hook,
    gpointer user_data)
{
  graph_bind_claim_checked_hook_for_test = hook;
  graph_bind_claim_checked_hook_data_for_test = user_data;
}
#endif

static wyrelog_error_t
graph_bind_prove_effect (GBytes *canonical_journal,
    const gchar *old_uuid, gpointer user_data)
{
  GraphProvisioningBindEffect *context = user_data;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (graph_bind_claim_checked_hook_for_test != NULL)
    graph_bind_claim_checked_hook_for_test
      (graph_bind_claim_checked_hook_data_for_test);
#endif
  g_auto (WylFactOfflineRestoreJournal) journal_storage = { 0 };
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_decode
        (canonical_journal, &journal_storage);
  const WylFactOfflineRestoreJournal *journal = &journal_storage;
  if (rc != WYRELOG_E_OK)
    return rc;
  if (journal->graphs == NULL || journal->graphs->len != 1 || old_uuid == NULL
      || g_strcmp0 (journal->operation_uuid, context->operation_uuid) != 0
      || g_strcmp0 (journal->selected_graph_id, context->graph_id) != 0
      || g_strcmp0 (context->key->tenant_id, journal->tenant_id) != 0
      || g_strcmp0 (context->key->graph_id, context->graph_id) != 0)
    return WYRELOG_E_POLICY;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (journal->graphs, 0);
  if (g_strcmp0 (graph->graph_id, context->graph_id) != 0
      || (graph->old_provisioning_uuid != NULL
      && g_strcmp0 (graph->old_provisioning_uuid, old_uuid) != 0))
    return WYRELOG_E_POLICY;
  g_autoptr (GBytes) encoded = NULL;
  rc = wyl_fact_offline_restore_journal_encode (journal,
          &encoded);
  if (rc == WYRELOG_E_OK
      && !g_bytes_equal (encoded, context->expected_journal))
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_verify (context->lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (context->lease,
            context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (context->runtime, context->key);

  g_autoptr (WylFactOfflineRestoreStageReader) reader = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_open (context->resolver,
            context->directory, context->lease, journal->operation_uuid,
            &graph->staged_main_identity, &reader);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_verify_content (reader,
            graph->logical_bytes, graph->checksum);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_revalidate (reader);

  WylFactArtifactTransitionLifecycle lifecycle = {
    .sealed = TRUE, .main_binding_live = FALSE,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) initial = NULL;
  WylFactArtifactMainTransitionObservation observation = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_capture (context->provider,
            &lifecycle, &initial, &observation);
  WylFactArtifactMainTransitionRequest request = {
    .operation_uuid = journal->operation_uuid,
    .directory_identity = observation.directory_identity,
    .lease_identity = observation.lease_identity,
    .expected_main_absent = FALSE,
    .expected_main_identity = graph->expected_main_identity,
    .staged_main_identity = graph->staged_main_identity,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) ready_snapshot = NULL;
  WylFactArtifactMainTransitionObservation ready = { 0 };
#ifdef __APPLE__
  /* The pre-transaction read may be stale only if the ACTIVE row changed
   * before the authority looked, which a retry re-reads: BUSY, like the
   * journal mismatch above.  A journal already bound to another operation
   * is a POLICY refusal inside the authority, not a retry. */
  if (rc == WYRELOG_E_OK
      && g_strcmp0 (old_uuid, context->darwin_provisioning_uuid) != 0)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture_provisioned_with_evidence
          (context->provider, old_uuid, context->darwin_evidence, &request,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
            &ready_snapshot, &ready);
#else
#ifdef G_OS_WIN32
  /* As on macOS: a one-link main proved by the ACTIVE record's operation
   * evidence, read before the transaction. */
  if (rc == WYRELOG_E_OK
      && g_strcmp0 (old_uuid, context->windows_provisioning_uuid) != 0)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_windows_capture_provisioned_with_evidence
          (context->provider, old_uuid, context->windows_evidence, &request,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
            &ready_snapshot, &ready);
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture_provisioned
          (context->provider, old_uuid, &request,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
            &ready_snapshot, &ready);
#endif
#endif
  const WylFactArtifactMainTransitionEntryEvidence *stage =
      &ready.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE];
  if (rc == WYRELOG_E_OK
      && (!stage->present || stage->reparse || stage->link_count != 1
      || stage->owner_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || !wyl_fact_artifact_inventory_identity_equal (&stage->identity,
      &graph->staged_main_identity)))
    rc = WYRELOG_E_POLICY;
  g_autoptr (WylFactArtifactMainTransition) transition = NULL;
  WylFactArtifactMainTransitionResult result = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_main_transition_admit (&request, ready_snapshot,
            &ready, &result, &transition);
  if (rc == WYRELOG_E_OK
      && (transition == NULL || result.state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
      || result.next_op !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_revalidate (reader);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_verify (context->lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (context->runtime, context->key);
  return rc;
}

wyrelog_error_t
wyl_fact_offline_restore_graph_bind_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || fact_root[0] == '\0'
      || runtime == NULL || operation_uuid == NULL || graph_id == NULL
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylFactArtifactTransition *provider = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy, operation_uuid,
            &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &record);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK
      && (journal.revision != record->revision
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
      || journal.graphs == NULL || journal.graphs->len != 1
      || (journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_VERSION
      && journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION)
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_NONE
      || !g_bytes_equal (encoded, record->journal_blob)
      || record->scope != WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH
      || record->graph_count != 1
      || g_strcmp0 (record->selected_graph_id, graph_id) != 0
      || g_strcmp0 (journal.selected_graph_id, graph_id) != 0
      || (journal.revision != expected_revision
      && !(journal.version ==
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION
      && expected_revision < G_MAXINT64
      && journal.revision == expected_revision + 1))))
    rc = WYRELOG_E_BUSY;
  const WylFactOfflineRestoreJournalGraph *graph = rc == WYRELOG_E_OK ?
      g_ptr_array_index (journal.graphs, 0) : NULL;
  if (rc == WYRELOG_E_OK
      && (g_strcmp0 (graph->graph_id, graph_id) != 0
      || graph->expected_main_absent || !graph->replay_preflighted
      || graph->transition_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
      || graph->next_op !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED
      || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_NONE
      || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE))
    rc = WYRELOG_E_POLICY;
#ifdef __APPLE__
  /* The Darwin witness needs the ACTIVE provisioning evidence, which the
   * bind authority does not hand to the effect.  Read the single ACTIVE row
   * before the transaction, as tenant bind does: evidence is written once,
   * while the row is still reserved, and never changes afterwards, so the
   * effect only has to check that the authority named the same operation. */
  g_autoptr (GPtrArray) provisioning = NULL;
  g_autofree gchar *darwin_provisioning_uuid = NULL;
  WylFactGraphDarwinOperationEvidence darwin_evidence = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_provisioning_list_for_graph (policy,
            journal.tenant_id, graph_id, &provisioning);
  if (rc == WYRELOG_E_OK && provisioning->len != 1)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    const WylPolicyGraphProvisioningRecord *row =
        g_ptr_array_index (provisioning, 0);
    gsize evidence_length = 0;
    gconstpointer evidence_bytes = row->darwin_operation_evidence == NULL
      ? NULL : g_bytes_get_data (row->darwin_operation_evidence,
            &evidence_length);
    if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE
        || g_strcmp0 (row->store_uuid, graph->store_uuid) != 0
        || evidence_bytes == NULL
        || evidence_length
        != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
      rc = WYRELOG_E_POLICY;
    else
      rc = wyl_fact_graph_darwin_evidence_decode (evidence_bytes,
              evidence_length, row->op_uuid, &darwin_evidence);
    if (rc == WYRELOG_E_OK)
      darwin_provisioning_uuid = g_strdup (row->op_uuid);
  }
#endif
#ifdef G_OS_WIN32
  /* The Windows twin of the Darwin read above: the tuple is written once,
   * while the row is reserved or staged, and never changes afterwards. */
  g_autoptr (GPtrArray) provisioning = NULL;
  g_autofree gchar *windows_provisioning_uuid = NULL;
  WylFactGraphWinOperationEvidence windows_evidence = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_provisioning_list_for_graph (policy,
            journal.tenant_id, graph_id, &provisioning);
  if (rc == WYRELOG_E_OK && provisioning->len != 1)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    const WylPolicyGraphProvisioningRecord *row =
        g_ptr_array_index (provisioning, 0);
    if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE
        || g_strcmp0 (row->store_uuid, graph->store_uuid) != 0
        || !row->has_windows_evidence
        || !wyl_fact_graph_windows_operation_evidence_equal
          (&row->windows_evidence, &row->windows_evidence))
      rc = WYRELOG_E_POLICY;
    else {
      windows_evidence = row->windows_evidence;
      windows_provisioning_uuid = g_strdup (row->op_uuid);
    }
  }
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id, graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_quiesce (runtime, &key,
            drain_timeout_us, &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id, graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator, FALSE,
            &directory);
  wyl_fact_graph_locator_clear (&locator);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            darwin_provisioning_uuid, &darwin_evidence);
#endif
  WylFactArtifactTransitionCapability capability = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_probe_capability (&directory,
            operation_uuid, &capability);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            lease, operation_uuid, &capability, &provider);
  if (rc == WYRELOG_E_OK) {
    GraphProvisioningBindEffect effect = {
      .lease = lease, .resolver = &resolver, .runtime = runtime, .key = &key,
      .directory = &directory, .provider = provider,
      .expected_journal = encoded, .operation_uuid = operation_uuid,
      .graph_id = graph_id,
#ifdef __APPLE__
      .darwin_provisioning_uuid = darwin_provisioning_uuid,
      .darwin_evidence = &darwin_evidence,
#endif
#ifdef G_OS_WIN32
      .windows_provisioning_uuid = windows_provisioning_uuid,
      .windows_evidence = &windows_evidence,
#endif
    };
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    WylPolicyOfflineRestoreRecord *committed = NULL;
    rc = wyl_policy_store_graph_restore_bind_provisioned_old_with_effect(
      policy, record, graph_bind_prove_effect, &effect, &result, &committed);
    if (rc == WYRELOG_E_OK &&
        result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED &&
        result != WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_decode(committed->journal_blob,
              out_committed);
    wyl_policy_offline_restore_record_free(committed);
  }
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear(out_committed);
  wyl_policy_offline_restore_record_free(record);
  wyl_fact_artifact_transition_free(provider);
  wyl_fact_graph_directory_clear(&directory);
  g_clear_pointer(&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear(&key);
  wyl_fact_graph_resolver_clear(&resolver);
  g_clear_pointer(&lease, wyl_fact_root_writer_lease_release);
  return rc;
}
#endif
#if defined(__linux__) || defined(__APPLE__)
#ifdef __APPLE__
static wyrelog_error_t darwin_published_prove_terminal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *finalized, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);
#endif

wyrelog_error_t wyl_fact_offline_restore_graph_commit_published_prove_terminal(
  wyl_policy_store_t *policy, const gchar *fact_root,
  WylFactGraphRuntimeManager *runtime,
  const WylFactOfflineRestoreJournal *finalized, gint64 drain_timeout_us,
  WylFactOfflineRestoreJournal *out_committed) {
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear(out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0' ||
      runtime == NULL || finalized == NULL ||
      finalized->operation_uuid == NULL || finalized->tenant_id == NULL ||
      finalized->selected_graph_id == NULL || finalized->revision == 0 ||
      finalized->revision > G_MAXINT64 - 2 || out_committed == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  return darwin_published_prove_terminal (policy, fact_root, runtime,
             finalized, drain_timeout_us, out_committed);
#else
#ifndef __linux__
  (void)drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  g_autoptr(GBytes) finalized_blob = NULL;
  wyrelog_error_t rc =
      wyl_fact_offline_restore_journal_encode(finalized, &finalized_blob);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylPolicyOfflineRestoreReceipt *receipt = NULL;
  wyrelog_error_t receipt_rc = wyl_policy_store_offline_restore_receipt_lookup
        (policy, finalized->operation_uuid, &receipt);
  if (receipt_rc != WYRELOG_E_OK)
    return receipt_rc;
  if (receipt != NULL) {
    guint64 terminal_revision = receipt->final_revision;
    gboolean matches = receipt->scope ==
        WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH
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
    if (rc == WYRELOG_E_OK && terminal.revision !=
        terminal_revision)
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK) {
      *out_committed = terminal;
      memset (&terminal, 0, sizeof terminal);
      rc = restore_unseal_graph (policy, fact_root, runtime,
              finalized->tenant_id, finalized->selected_graph_id,
              drain_timeout_us);
    }
    if (rc != WYRELOG_E_OK)
      wyl_fact_offline_restore_journal_clear (out_committed);
    return rc;
  }
  WylPolicyOfflineRestoreRecord finalized_record = {
    .operation_uuid = finalized->operation_uuid,
    .tenant_id = finalized->tenant_id,
    .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
    .selected_graph_id = finalized->selected_graph_id,
    .revision = finalized->revision,
    .graph_count = 1,
    .journal_blob = finalized_blob,
  };
  memcpy(finalized_record.manifest_sha256, finalized->manifest_sha256, 32);

  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylFactGraphKey key = {0};
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylPolicyOfflineRestoreRecord *published = NULL;
  WylPolicyOfflineRestoreRecord *rechecked = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_auto(WylFactOfflineRestoreJournal) terminal = {0};
  g_autoptr(GBytes) terminal_blob = NULL;
  rc = wyl_fact_root_writer_lease_acquire(fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized(policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open(fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver(lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init(&key, finalized->tenant_id,
            finalized->selected_graph_id);
  if (rc == WYRELOG_E_OK) {
    rc = wyl_fact_graph_runtime_manager_quiesce(runtime, &key, drain_timeout_us,
            &quiescence);
    if (rc == WYRELOG_E_NOT_FOUND) {
      rc = wyl_policy_store_graph_restore_published_prove(
        policy, &finalized_record, &published);
      wyl_policy_offline_restore_record_free(published);
      published = NULL;
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_root_writer_lease_verify(lease);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_graph_resolver_revalidate(&resolver);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_root_writer_lease_authorizes_resolver(lease, &resolver);
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed(
          runtime, &key, drain_timeout_us, &quiescence);
    }
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_verify(lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate(&resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver(lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_published_prove(
      policy, &finalized_record, &published);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load(
      policy, finalized->operation_uuid, &row);
  if (rc == WYRELOG_E_OK &&
      (row == NULL || row->phase == NULL ||
      !g_str_equal(row->phase, "verified") || row->replacement_uuid == NULL))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode(published->journal_blob,
            &terminal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode(&terminal, &terminal_blob);
  if (rc == WYRELOG_E_OK &&
      !g_bytes_equal(terminal_blob, published->journal_blob))
    rc = WYRELOG_E_POLICY;
  WylFactGraphLocator locator = {0};
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init(&locator, terminal.tenant_id,
            terminal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory(&resolver, &locator, FALSE,
            &directory);
  wyl_fact_graph_locator_clear(&locator);
  const WylFactOfflineRestoreJournalGraph *graph =
      terminal.graphs != NULL && terminal.graphs->len == 1
          ? g_ptr_array_index(terminal.graphs, 0)
          : NULL;
  if (rc == WYRELOG_E_OK && graph == NULL)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = check_runtime(runtime, &key);
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open(
      &resolver, &directory, lease, graph->old_provisioning_uuid,
      terminal.operation_uuid, row->replacement_uuid,
      &graph->expected_main_identity, &graph->staged_main_identity, &shape);
  if (rc == WYRELOG_E_INVALID || rc == WYRELOG_E_NOT_FOUND)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK &&
      shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_verify(lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate(&resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver(lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_published_prove(
      policy, &finalized_record, &rechecked);
  if (rc == WYRELOG_E_OK &&
      (rechecked->revision != published->revision ||
      !g_bytes_equal(rechecked->journal_blob, published->journal_blob)))
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK) {
    *out_committed = terminal;
    memset(&terminal, 0, sizeof terminal);
  }
  wyl_policy_graph_restore_replacement_record_free(row);
  wyl_policy_offline_restore_record_free(published);
  wyl_policy_offline_restore_record_free(rechecked);
  wyl_fact_graph_directory_clear(&directory);
  g_clear_pointer(&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear(&key);
  wyl_fact_graph_resolver_clear(&resolver);
  g_clear_pointer(&lease, wyl_fact_root_writer_lease_release);
  if (rc == WYRELOG_E_OK)
    rc = restore_unseal_graph (policy, fact_root, runtime,
            finalized->tenant_id, finalized->selected_graph_id,
            drain_timeout_us);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_offline_restore_journal_clear(out_committed);
  }
  return rc;
#endif
#endif
}
#endif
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

typedef struct
{
  TenantBindEffect binding;
  const gchar *graph_id;
  gboolean sync;
  WylFactArtifactMainTransitionEffect observed_effect;
} TenantSyncEffect;

static wyrelog_error_t
tenant_sync_staged_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantSyncEffect *context = user_data;
  wyrelog_error_t rc = tenant_bind_effect (canonical_journal, active_uuids,
          &context->binding);
  if (rc != WYRELOG_E_OK || !context->sync)
    return rc;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  rc = wyl_fact_offline_restore_journal_decode (canonical_journal, &journal);
  if (rc != WYRELOG_E_OK)
    return rc;
  for (guint i = 0; i < context->binding.graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    if (g_strcmp0 (graph->graph_id, context->graph_id) != 0)
      continue;
    if (graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
        || graph->pending_op !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED)
      return WYRELOG_E_POLICY;
    TenantBindGraph *held = &context->binding.graphs[i];
    const gchar *uuid = g_ptr_array_index ((GPtrArray *) active_uuids, i);
    WylFactArtifactTransitionPosixLifecycle lifecycle = {
      .sealed = TRUE, .main_binding_live = FALSE,
    };
    g_autoptr (WylFactArtifactInventorySnapshot) initial = NULL;
    WylFactArtifactMainTransitionObservation observed = { 0 };
    rc = wyl_fact_artifact_transition_posix_capture (held->provider,
            &lifecycle, &initial, &observed);
    WylFactArtifactMainTransitionRequest request = {
      .operation_uuid = journal.operation_uuid,
      .directory_identity = observed.directory_identity,
      .lease_identity = observed.lease_identity,
      .expected_main_absent = FALSE,
      .expected_main_identity = graph->expected_main_identity,
      .staged_main_identity = graph->staged_main_identity,
    };
    g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
    WylFactArtifactMainTransitionObservation before = { 0 };
#ifdef __APPLE__
    /* tenant_bind_effect has already proved every graph by its held
     * evidence; the selected graph's ACTIVE operation is compared again
     * here so the sync's own captures and execute name the same one. */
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
    g_autoptr (WylFactArtifactMainTransition) transition = NULL;
    WylFactArtifactMainTransitionResult result = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
              &before, &result, &transition);
    if (rc == WYRELOG_E_OK
        && (transition == NULL || result.state !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
        || result.next_op !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED))
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_main_transition_authorize (transition,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED, &before,
              &result);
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
    if (rc == WYRELOG_E_OK
        && context->observed_effect ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED)
      return WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK
        && (context->observed_effect !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
        || durability.staged_file !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN))
      rc = WYRELOG_E_BUSY;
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
    if (rc == WYRELOG_E_OK) {
      after.durability = durability;
      rc = wyl_fact_artifact_main_transition_record (transition,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
              context->observed_effect, &after, &result);
    }
    if (rc == WYRELOG_E_OK
        && (result.state != WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
        || result.next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN))
      rc = WYRELOG_E_POLICY;
    return rc;
  }
  return WYRELOG_E_POLICY;
}

typedef struct
{
  TenantBindEffect binding;
  const gchar *graph_id;
  gboolean execute;
  gboolean pending;
} TenantRetainEffect;

static wyrelog_error_t
tenant_retain_prove_graph (TenantBindEffect *context,
    const WylFactOfflineRestoreJournal *journal,
    const WylFactOfflineRestoreJournalGraph *graph,
    TenantBindGraph *held, const gchar *active_uuid,
    WylFactGraphProvisionedRestoreSlot slot,
    WylFactArtifactMainTransitionRequest *out_request,
    WylFactArtifactMainTransitionObservation *out_observation,
    WylFactArtifactMainTransition **out_transition)
{
  *out_transition = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_verify (context->lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (context->lease,
            context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (context->runtime, &held->key);
  g_autoptr (WylFactOfflineRestoreStageReader) reader = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_open (context->resolver,
            &held->directory, context->lease, journal->operation_uuid,
            &graph->staged_main_identity, &reader);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_verify_content (reader,
            graph->logical_bytes, graph->checksum);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_stage_reader_revalidate (reader);
  WylFactArtifactTransitionPosixLifecycle lifecycle = {
    .sealed = TRUE, .main_binding_live = FALSE,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) preliminary = NULL;
  WylFactArtifactMainTransitionObservation observed = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture (held->provider,
            &lifecycle, &preliminary, &observed);
  WylFactArtifactMainTransitionRequest request = {
    .operation_uuid = journal->operation_uuid,
    .directory_identity = observed.directory_identity,
    .lease_identity = observed.lease_identity,
    .expected_main_absent = FALSE,
    .expected_main_identity = graph->expected_main_identity,
    .staged_main_identity = graph->staged_main_identity,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation proof = { 0 };
#ifdef __APPLE__
  /* The graph is proved at slot by its held evidence; the ACTIVE operation
   * of this transaction is compared with the one the evidence names. */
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
  const WylFactArtifactMainTransitionEntryEvidence *stage =
      &proof.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE];
  if (rc == WYRELOG_E_OK
      && (!stage->present || stage->reparse || stage->link_count != 1
      || stage->owner_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || !wyl_fact_artifact_inventory_identity_equal (&stage->identity,
      &graph->staged_main_identity)))
    rc = WYRELOG_E_POLICY;
  WylFactArtifactMainTransition *transition = NULL;
  WylFactArtifactMainTransitionResult result = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
            &proof, &result, &transition);
  if (rc == WYRELOG_E_OK
      && (transition == NULL
      || (slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
      ? result.state != WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
      : result.state != WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    *out_request = request;
    *out_observation = proof;
    *out_transition = transition;
  } else
    wyl_fact_artifact_main_transition_free (transition);
  return rc;
}

static wyrelog_error_t
tenant_retain_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantRetainEffect *context = user_data;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_decode
        (canonical_journal, &journal);
  if (rc != WYRELOG_E_OK || active_uuids == NULL
      || active_uuids->len != context->binding.graph_count
      || journal.graphs->len != context->binding.graph_count)
    return WYRELOG_E_POLICY;
  if (context->execute) {
    TenantRetainEffect preflight = *context;
    preflight.execute = FALSE;
    rc = tenant_retain_effect (canonical_journal, active_uuids, &preflight);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  for (guint i = 0; i < context->binding.graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *held = &context->binding.graphs[i];
    const gchar *uuid = g_ptr_array_index ((GPtrArray *) active_uuids, i);
    gboolean selected = g_strcmp0 (graph->graph_id, context->graph_id) == 0;
    WylFactGraphProvisionedRestoreSlot slot =
        graph->transition_state ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
        ? WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK
        : WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN;
    if (selected && context->pending) {
      if (graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
          || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN)
        return WYRELOG_E_POLICY;
      WylFactArtifactTransitionPosixLifecycle lifecycle = {
        .sealed = TRUE, .main_binding_live = FALSE,
      };
      g_autoptr (WylFactArtifactInventorySnapshot) preliminary = NULL;
      WylFactArtifactMainTransitionObservation observed = { 0 };
      rc = wyl_fact_artifact_transition_posix_capture (held->provider,
              &lifecycle, &preliminary, &observed);
      if (rc != WYRELOG_E_OK)
        return rc;
      if (!observed.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN].present)
        slot = WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK;
    }
    WylFactArtifactMainTransitionRequest request = { 0 };
    WylFactArtifactMainTransitionObservation before = { 0 };
    g_autoptr (WylFactArtifactMainTransition) transition = NULL;
    rc = tenant_retain_prove_graph (&context->binding, &journal, graph,
            held, uuid, slot, &request, &before, &transition);
    if (rc != WYRELOG_E_OK || !selected || !context->execute) {
      if (rc != WYRELOG_E_OK)
        return rc;
      continue;
    }
    if (slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN) {
      WylFactArtifactMainTransitionResult result = { 0 };
      rc = wyl_fact_artifact_main_transition_authorize (transition,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
              &before, &result);
      WylFactArtifactMainTransitionEffect sync_effect =
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
      WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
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
      if (rc != WYRELOG_E_OK || sync_effect !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
          || durability.staged_file !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
        return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
      g_autoptr (WylFactArtifactMainTransition) synced_transition = NULL;
      WylFactArtifactMainTransitionObservation synced = { 0 };
      rc = tenant_retain_prove_graph (&context->binding, &journal, graph,
              held, uuid, WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN,
              &request, &synced, &synced_transition);
      if (rc != WYRELOG_E_OK)
        return rc;
      synced.durability = durability;
      rc = wyl_fact_artifact_main_transition_record (transition,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
              sync_effect, &synced, &result);
      if (rc == WYRELOG_E_OK
          && result.next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN)
        rc = WYRELOG_E_POLICY;
      if (rc == WYRELOG_E_OK)
        rc = wyl_fact_artifact_main_transition_authorize (transition,
                WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN,
                &synced, &result);
      WylFactArtifactMainTransitionEffect retain_effect =
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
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
      if (rc != WYRELOG_E_OK || retain_effect !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED)
        return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
#ifdef WYL_TEST_HANDLE_SEAMS
      if (tenant_retain_checkpoint != NULL) {
        rc = tenant_retain_checkpoint ("restore-retain-after-rename",
                tenant_retain_checkpoint_data);
        if (rc != WYRELOG_E_OK)
          return rc;
      }
#endif
    }
    g_autoptr (WylFactArtifactMainTransition) retained_transition = NULL;
    WylFactArtifactMainTransitionObservation retained = { 0 };
    rc = tenant_retain_prove_graph (&context->binding, &journal, graph,
            held, uuid, WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
            &request, &retained, &retained_transition);
    if (rc != WYRELOG_E_OK)
      return rc;
    WylFactArtifactMainTransitionEffect sync_effect =
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
    WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
#ifdef __APPLE__
    /* The flush is not authorized: the evidence execute infers the
     * RETAINED_ROLLBACK slot from the observation just proved. */
    rc = tenant_darwin_execute_provisioned (held, &request, &retained,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
            &sync_effect, &durability);
#else
    rc = wyl_fact_artifact_transition_posix_execute_provisioned
          (held->provider, uuid, &request, &retained,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
            &sync_effect, &durability);
#endif
    if (rc != WYRELOG_E_OK || sync_effect !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
        || durability.directory_after_retain !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
      return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
    g_clear_pointer (&retained_transition,
        wyl_fact_artifact_main_transition_free);
    rc = tenant_retain_prove_graph (&context->binding, &journal, graph,
            held, uuid, WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
            &request, &retained, &retained_transition);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

typedef struct
{
  TenantBindEffect binding;
  const gchar *graph_id;
  gboolean execute;
  WylFactArtifactMainTransitionOp target;
} TenantSyncRollbackEffect;

static wyrelog_error_t
tenant_sync_rollback_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantSyncRollbackEffect *context = user_data;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_decode
        (canonical_journal, &journal);
  if (rc != WYRELOG_E_OK || active_uuids == NULL
      || active_uuids->len != context->binding.graph_count
      || journal.graphs->len != context->binding.graph_count)
    return WYRELOG_E_POLICY;
  if (context->execute) {
    TenantSyncRollbackEffect preflight = *context;
    preflight.execute = FALSE;
    rc = tenant_sync_rollback_effect (canonical_journal, active_uuids,
            &preflight);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  for (guint i = 0; i < context->binding.graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *held = &context->binding.graphs[i];
    const gchar *uuid = g_ptr_array_index ((GPtrArray *) active_uuids, i);
    gboolean selected = g_strcmp0 (graph->graph_id, context->graph_id) == 0;
    WylFactGraphProvisionedRestoreSlot slot =
        graph->transition_state ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
        ? WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK
        : WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN;
    WylFactArtifactMainTransitionRequest request = { 0 };
    WylFactArtifactMainTransitionObservation observed = { 0 };
    g_autoptr (WylFactArtifactMainTransition) transition = NULL;
    rc = tenant_retain_prove_graph (&context->binding, &journal, graph,
            held, uuid, slot, &request, &observed, &transition);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (!selected || !context->execute)
      continue;
    if (slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK
        || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
        || graph->pending_op != context->target)
      return WYRELOG_E_POLICY;
    const WylFactArtifactMainTransitionOp operations[] = {
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
    };
    const guint count = context->target ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE ? 2 : 3;
    for (guint j = 0; j < count; j++) {
      WylFactArtifactMainTransitionResult result = { 0 };
      rc = wyl_fact_artifact_main_transition_authorize (transition,
              operations[j], &observed, &result);
      WylFactArtifactMainTransitionEffect effect =
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
      WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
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
      WylFactArtifactMainTransitionDurability proven = j == 0
        ? durability.staged_file : j == 1
        ? durability.rollback_file : durability.directory_after_retain;
      if (rc != WYRELOG_E_OK || effect !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
          || proven != WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
        return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
#ifdef WYL_TEST_HANDLE_SEAMS
      if (j == 1 && context->target ==
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE
          && tenant_sync_rollback_checkpoint != NULL) {
        rc = tenant_sync_rollback_checkpoint
              ("restore-sync-rollback-after-fsync",
                tenant_sync_rollback_checkpoint_data);
        if (rc != WYRELOG_E_OK)
          return rc;
      }
      if (j == 2 && tenant_sync_retain_dir_checkpoint != NULL) {
        rc = tenant_sync_retain_dir_checkpoint
              ("restore-sync-retain-dir-after-fsync",
                tenant_sync_retain_dir_checkpoint_data);
        if (rc != WYRELOG_E_OK)
          return rc;
      }
#endif
      g_autoptr (WylFactArtifactMainTransition) recaptured = NULL;
      WylFactArtifactMainTransitionObservation after = { 0 };
      rc = tenant_retain_prove_graph (&context->binding, &journal, graph,
              held, uuid,
              WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
              &request, &after, &recaptured);
      if (rc != WYRELOG_E_OK)
        return rc;
      after.durability = durability;
      rc = wyl_fact_artifact_main_transition_record (transition,
              operations[j], effect, &after, &result);
      if (rc != WYRELOG_E_OK || result.state !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
          || result.next_op != (j == 0
          ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE
          : j == 1
          ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR
          : WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH))
        return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
      observed = after;
    }
  }
  return WYRELOG_E_OK;
}

static wyrelog_error_t
tenant_publish_prove_published (TenantBindEffect *context,
    const WylFactOfflineRestoreJournal *journal,
    const WylFactOfflineRestoreJournalGraph *graph,
    TenantBindGraph *held, const gchar *active_uuid,
    WylFactArtifactMainTransitionRequest *out_request,
    WylFactArtifactMainTransitionObservation *out_observation,
    WylFactArtifactMainTransition **out_transition)
{
  *out_transition = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_verify (context->lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (context->lease,
            context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (context->runtime, &held->key);
#ifdef __APPLE__
  /* The published namespace is proved by the held evidence, with no
   * replacement reserved yet; the ACTIVE operation of this transaction is
   * compared with the one the evidence names before any proof, so a stale
   * pre-read answers BUSY, not a mapped refusal. */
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
  WylFactArtifactTransitionPosixLifecycle lifecycle = {
    .sealed = TRUE, .main_binding_live = FALSE,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) preliminary = NULL;
  WylFactArtifactMainTransitionObservation observed = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_posix_capture (held->provider,
            &lifecycle, &preliminary, &observed);
  WylFactArtifactMainTransitionRequest request = {
    .operation_uuid = journal->operation_uuid,
    .directory_identity = observed.directory_identity,
    .lease_identity = observed.lease_identity,
    .expected_main_absent = FALSE,
    .expected_main_identity = graph->expected_main_identity,
    .staged_main_identity = graph->staged_main_identity,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation proof = { 0 };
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
  const WylFactArtifactMainTransitionEntryEvidence *main =
      &proof.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN];
  const WylFactArtifactMainTransitionEntryEvidence *stage =
      &proof.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE];
  if (rc == WYRELOG_E_OK
      && (!main->present || main->reparse || main->link_count != 1
      || main->owner_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || !wyl_fact_artifact_inventory_identity_equal (&main->identity,
      &graph->staged_main_identity) || stage->present))
    rc = WYRELOG_E_POLICY;
  WylFactArtifactMainTransition *transition = NULL;
  WylFactArtifactMainTransitionResult result = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
            &proof, &result, &transition);
  if (rc == WYRELOG_E_OK
      && (transition == NULL || result.state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED
      || result.next_op !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR))
    rc = WYRELOG_E_POLICY;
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
  if (rc == WYRELOG_E_OK) {
    *out_request = request;
    *out_observation = proof;
    *out_transition = transition;
  } else
    wyl_fact_artifact_main_transition_free (transition);
  return rc;
}

typedef struct
{
  TenantBindEffect binding;
  const gchar *graph_id;
  gboolean execute;
  gboolean pending;
  WylFactArtifactMainTransitionOp target;
} TenantPublishEffect;

static wyrelog_error_t
tenant_publish_effect (GBytes *canonical_journal,
    const GPtrArray *active_uuids, gpointer user_data)
{
  TenantPublishEffect *context = user_data;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_decode
        (canonical_journal, &journal);
  if (rc != WYRELOG_E_OK || active_uuids == NULL
      || active_uuids->len != context->binding.graph_count
      || journal.graphs->len != context->binding.graph_count)
    return WYRELOG_E_POLICY;
  if (context->execute) {
    TenantPublishEffect preflight = *context;
    preflight.execute = FALSE;
    rc = tenant_publish_effect (canonical_journal, active_uuids, &preflight);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  for (guint i = 0; i < context->binding.graph_count; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    TenantBindGraph *held = &context->binding.graphs[i];
    const gchar *uuid = g_ptr_array_index ((GPtrArray *) active_uuids, i);
    gboolean selected = g_strcmp0 (graph->graph_id, context->graph_id) == 0;
    gboolean published = graph->transition_state ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED
        || graph->transition_state ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE;
    if (selected && context->pending) {
      if (graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
          || graph->pending_op != context->target)
        return WYRELOG_E_POLICY;
      if (context->target == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH) {
        WylFactArtifactTransitionPosixLifecycle lifecycle = {
          .sealed = TRUE, .main_binding_live = FALSE,
        };
        g_autoptr (WylFactArtifactInventorySnapshot) preliminary = NULL;
        WylFactArtifactMainTransitionObservation observed = { 0 };
        rc = wyl_fact_artifact_transition_posix_capture (held->provider,
                &lifecycle, &preliminary, &observed);
        if (rc != WYRELOG_E_OK)
          return rc;
        published = observed.entries
            [WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN].present;
      }
    }
    WylFactArtifactMainTransitionRequest request = { 0 };
    WylFactArtifactMainTransitionObservation observed = { 0 };
    g_autoptr (WylFactArtifactMainTransition) transition = NULL;
    if (published)
      rc = tenant_publish_prove_published (&context->binding, &journal,
              graph, held, uuid, &request, &observed, &transition);
    else
      rc = tenant_retain_prove_graph (&context->binding, &journal, graph,
              held, uuid, graph->transition_state ==
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
              ? WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
              : WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
              &request, &observed, &transition);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (!selected || !context->execute)
      continue;
    if (!context->pending || graph->attempt !=
        WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN)
      return WYRELOG_E_POLICY;
    if (!published) {
      if (graph->transition_state !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED)
        return WYRELOG_E_POLICY;
      const WylFactArtifactMainTransitionOp prerequisites[] = {
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE,
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
      };
      for (guint j = 0; j < G_N_ELEMENTS (prerequisites); j++) {
        WylFactArtifactMainTransitionResult result = { 0 };
        rc = wyl_fact_artifact_main_transition_authorize (transition,
                prerequisites[j], &observed, &result);
        WylFactArtifactMainTransitionEffect effect =
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
        WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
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
        WylFactArtifactMainTransitionDurability proven = j == 0
          ? durability.staged_file : j == 1
          ? durability.rollback_file : durability.directory_after_retain;
        if (rc != WYRELOG_E_OK || effect !=
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
            || proven != WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
          return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
        g_autoptr (WylFactArtifactMainTransition) recaptured = NULL;
        WylFactArtifactMainTransitionObservation after = { 0 };
        rc = tenant_retain_prove_graph (&context->binding, &journal, graph,
                held, uuid,
                WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
                &request, &after, &recaptured);
        if (rc != WYRELOG_E_OK)
          return rc;
        after.durability = durability;
        rc = wyl_fact_artifact_main_transition_record (transition,
                prerequisites[j], effect, &after, &result);
        if (rc != WYRELOG_E_OK || result.next_op != (j == 0
            ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE
            : j == 1
            ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR
            : WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH))
          return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
        observed = after;
      }
      WylFactArtifactMainTransitionResult result = { 0 };
      rc = wyl_fact_artifact_main_transition_authorize (transition,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,
              &observed, &result);
      WylFactArtifactMainTransitionEffect effect =
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
      WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
#ifdef __APPLE__
      /* A no-replace rename: renameatx_np with RENAME_EXCL on Darwin. */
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
      if (rc != WYRELOG_E_OK || effect !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED)
        return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
#ifdef WYL_TEST_HANDLE_SEAMS
      if (tenant_publish_checkpoint != NULL) {
        rc = tenant_publish_checkpoint ("restore-publish-after-rename",
                tenant_publish_checkpoint_data);
        if (rc != WYRELOG_E_OK)
          return rc;
      }
#endif
      g_autoptr (WylFactArtifactMainTransition) recaptured = NULL;
      WylFactArtifactMainTransitionObservation after = { 0 };
      rc = tenant_publish_prove_published (&context->binding, &journal,
              graph, held, uuid, &request, &after, &recaptured);
      if (rc != WYRELOG_E_OK)
        return rc;
      rc = wyl_fact_artifact_main_transition_record (transition,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH, effect,
              &after, &result);
      if (rc != WYRELOG_E_OK || result.state !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED
          || result.next_op !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR)
        return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
      observed = after;
    }
    if (context->target ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR
        && (graph->transition_state !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED || !published))
      return WYRELOG_E_POLICY;
    WylFactArtifactMainTransitionResult result = { 0 };
    rc = wyl_fact_artifact_main_transition_authorize (transition,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
            &observed, &result);
    WylFactArtifactMainTransitionEffect effect =
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
    WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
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
    if (rc != WYRELOG_E_OK || effect !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
        || durability.directory_after_publish !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
      return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
#ifdef WYL_TEST_HANDLE_SEAMS
    if (context->target == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH
        && tenant_publish_checkpoint != NULL) {
      rc = tenant_publish_checkpoint ("restore-publish-after-fsync",
              tenant_publish_checkpoint_data);
      if (rc != WYRELOG_E_OK)
        return rc;
    }
    if (context->target ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR
        && tenant_sync_publish_dir_checkpoint != NULL) {
      rc = tenant_sync_publish_dir_checkpoint
            ("restore-sync-publish-dir-after-fsync",
              tenant_sync_publish_dir_checkpoint_data);
      if (rc != WYRELOG_E_OK)
        return rc;
    }
#endif
    g_autoptr (WylFactArtifactMainTransition) verified = NULL;
    WylFactArtifactMainTransitionObservation after = { 0 };
    rc = tenant_publish_prove_published (&context->binding, &journal,
            graph, held, uuid, &request, &after, &verified);
    if (rc != WYRELOG_E_OK)
      return rc;
    after.durability = durability;
    rc = wyl_fact_artifact_main_transition_record (transition,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
            effect, &after, &result);
    if (rc != WYRELOG_E_OK || result.state !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE)
      return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  }
  if (context->execute) {
    TenantPublishEffect final = *context;
    final.execute = FALSE;
    return tenant_publish_effect (canonical_journal, active_uuids, &final);
  }
  return WYRELOG_E_OK;
}
#elif !defined(__APPLE__) && !defined(G_OS_WIN32)
wyrelog_error_t
wyl_fact_offline_restore_graph_bind_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || fact_root[0] == '\0'
      || runtime == NULL || operation_uuid == NULL || graph_id == NULL
      || expected_revision == 0 || out_committed == NULL)
    return WYRELOG_E_INVALID;
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
}
#endif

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
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || graph_id == NULL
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
  WylPolicyOfflineRestoreRecord *committed = NULL;
  TenantBindGraph *held = NULL;
  guint graph_count = 0;
  g_autoptr (GBytes) canonical = NULL;
  g_autofree gchar *old_uuid = NULL;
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
      && (journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT
      || (journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_VERSION
      && journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION)
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_NONE
      || journal.graphs == NULL))
    rc = WYRELOG_E_POLICY;
  const WylFactOfflineRestoreJournalGraph *selected = NULL;
  for (guint i = 0; rc == WYRELOG_E_OK && i < journal.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    if (graph->expected_main_absent || !graph->replay_preflighted
        || graph->transition_state != WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
        || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED
        || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_NONE
        || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE)
      rc = WYRELOG_E_POLICY;
    if (g_strcmp0 (graph->graph_id, graph_id) == 0)
      selected = graph;
  }
  if (rc == WYRELOG_E_OK && (selected == NULL
      || (selected->old_provisioning_uuid != NULL && !prove_bound)
      || (selected->old_provisioning_uuid == NULL && prove_bound)))
    rc = WYRELOG_E_POLICY;
#ifndef __APPLE__
  g_autoptr (GPtrArray) provisioning = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_provisioning_list_for_graph (policy,
            journal.tenant_id, graph_id, &provisioning);
  if (rc == WYRELOG_E_OK && provisioning->len != 1)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    const WylPolicyGraphProvisioningRecord *row =
        g_ptr_array_index (provisioning, 0);
    if (row->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE
        || g_strcmp0 (row->store_uuid, selected->store_uuid) != 0)
      rc = WYRELOG_E_POLICY;
    else
      old_uuid = g_strdup (row->op_uuid);
  }
#endif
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
   * quiesced or opened and so before the transaction: a missing, malformed
   * or foreign record refuses with the journal untouched.  The selected
   * graph's operation is the one to bind. */
  if (rc == WYRELOG_E_OK)
    rc = tenant_darwin_provenance_load_all (policy, &journal, held,
            graph_count);
  for (guint i = 0; rc == WYRELOG_E_OK && i < graph_count; i++) {
    if (g_ptr_array_index (journal.graphs, i) == selected)
      old_uuid = g_strdup (held[i].darwin_provisioning_uuid);
  }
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
      rc = wyl_fact_graph_runtime_manager_quiesce (runtime, &item->key,
              remaining, &item->quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
              journal.tenant_id, graph->graph_id, FALSE, &item->directory);
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_darwin_anchor_graph (&item->directory,
              graph, item->darwin_provisioning_uuid, &item->darwin_evidence);
#endif
    WylFactArtifactTransitionPosixCapability capability = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_probe_capability
            (&item->directory, operation_uuid, &capability);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_open (&resolver,
              &item->directory, lease, operation_uuid, &capability,
              &item->provider);
  }
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  if (rc == WYRELOG_E_OK) {
    TenantBindEffect effect = {
      .lease = lease, .resolver = &resolver, .runtime = runtime,
      .graphs = held, .graph_count = graph_count,
    };
    if (prove_bound) {
      rc = wyl_policy_store_tenant_restore_prove_bound_old_with_effect
            (policy, expected, tenant_bind_effect, &effect);
    } else
      rc = wyl_policy_store_tenant_restore_bind_provisioned_old_with_effect
            (policy, expected, graph_id, old_uuid, tenant_bind_effect,
              &effect, &result, &committed);
  }
  if (rc == WYRELOG_E_OK && !prove_bound
      && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode ((prove_bound ? expected :
            committed)->journal_blob,
            out_committed);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_artifact_transition_posix_free (held[i].provider);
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

wyrelog_error_t
wyl_fact_offline_restore_tenant_bind_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  return tenant_bind_provisioned_old_run (policy, fact_root, runtime,
             operation_uuid, graph_id, expected_revision, drain_timeout_us,
             out_committed, FALSE);
}

/* Compare a reloaded journal with exactly one permitted binding transition.
 * Rebuilding the image through the journal codec also rejects unrelated
 * changes to the manifest, graph state, or already bound siblings. */
static wyrelog_error_t
tenant_bind_matches_next (const WylFactOfflineRestoreJournal *before,
    const WylFactOfflineRestoreJournal *after, const gchar *graph_id)
{
  g_autoptr (GBytes) before_bytes = NULL;
  g_autoptr (GBytes) expected_bytes = NULL;
  g_autoptr (GBytes) after_bytes = NULL;
  g_auto (WylFactOfflineRestoreJournal) expected = { 0 };
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_encode (before,
          &before_bytes);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (before_bytes, &expected);
  const gchar *old_uuid = NULL;
  if (rc == WYRELOG_E_OK) {
    if (after->graphs == NULL || before->graphs == NULL
        || after->graphs->len != before->graphs->len)
      return WYRELOG_E_BUSY;
    for (guint i = 0; i < after->graphs->len; i++) {
      const WylFactOfflineRestoreJournalGraph *graph =
          g_ptr_array_index (after->graphs, i);
      if (g_strcmp0 (graph->graph_id, graph_id) == 0)
        old_uuid = graph->old_provisioning_uuid;
    }
    if (old_uuid == NULL)
      return WYRELOG_E_BUSY;
    rc = wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
          (&expected, graph_id, old_uuid);
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&expected, &expected_bytes);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (after, &after_bytes);
  if (rc == WYRELOG_E_OK && !g_bytes_equal (expected_bytes, after_bytes))
    rc = WYRELOG_E_BUSY;
  return rc;
}

wyrelog_error_t
wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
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

wyrelog_error_t
wyl_fact_offline_restore_tenant_reserve_replacements_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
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
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_darwin_anchor_graph (&item->directory,
              graph, item->darwin_provisioning_uuid, &item->darwin_evidence);
#endif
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
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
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
      || !g_bytes_equal (canonical, expected->journal_blob)))
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK
      && (journal.version !=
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
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_darwin_anchor_graph (&item->directory,
              graph, item->darwin_provisioning_uuid, &item->darwin_evidence);
#endif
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
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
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
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_darwin_anchor_graph (&item->directory,
              graph, item->darwin_provisioning_uuid, &item->darwin_evidence);
#endif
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
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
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
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_darwin_anchor_graph (&item->directory,
              graph, item->darwin_provisioning_uuid, &item->darwin_evidence);
#endif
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

wyrelog_error_t
wyl_fact_offline_restore_tenant_promote_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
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
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_darwin_anchor_graph (&item->directory,
              graph, item->darwin_provisioning_uuid, &item->darwin_evidence);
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
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || graph_id == NULL
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL
      || (operation != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED
      && operation != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN
      && operation != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE
      && operation != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR
      && operation != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH
      && operation != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR))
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
      || journal.graphs == NULL))
    rc = WYRELOG_E_POLICY;
  const WylFactOfflineRestoreJournalGraph *selected = NULL;
  if (rc == WYRELOG_E_OK
      && !wyl_fact_offline_restore_tenant_commit_step_eligible
        (&journal, graph_id, operation))
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK && i < journal.graphs->len; i++) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    if (g_strcmp0 (graph->graph_id, graph_id) == 0)
      selected = graph;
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
   * quiesced or opened and so before either transaction, as in the bind:
   * a missing, malformed or foreign record refuses with the journal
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
#ifdef __APPLE__
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_darwin_anchor_graph (&item->directory,
              graph, item->darwin_provisioning_uuid, &item->darwin_evidence);
#endif
    WylFactArtifactTransitionPosixCapability capability = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_probe_capability
            (&item->directory, operation_uuid, &capability);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_open (&resolver,
              &item->directory, lease, operation_uuid, &capability,
              &item->provider);
  }
  TenantSyncEffect sync_effect = {
    .binding = {
      .lease = lease, .resolver = &resolver, .runtime = runtime,
      .graphs = held, .graph_count = graph_count,
    },
    .graph_id = graph_id,
  };
  TenantRetainEffect retain_effect = {
    .binding = sync_effect.binding,
    .graph_id = graph_id,
  };
  TenantSyncRollbackEffect rollback_effect = {
    .binding = sync_effect.binding,
    .graph_id = graph_id,
    .target = operation,
  };
  TenantPublishEffect publish_effect = {
    .binding = sync_effect.binding,
    .graph_id = graph_id,
    .target = operation,
  };
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  if (rc == WYRELOG_E_OK
      && selected->attempt ==
      (operation != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED
      ? WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
      : WYL_FACT_OFFLINE_RESTORE_ATTEMPT_NONE)) {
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
    if (rc == WYRELOG_E_OK && result !=
        WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK) {
      wyl_policy_offline_restore_record_free (expected);
      expected = committed;
      committed = NULL;
      wyl_fact_offline_restore_journal_clear (&journal);
      rc = wyl_fact_offline_restore_journal_decode (expected->journal_blob,
              &journal);
    }
  }
  sync_effect.sync = TRUE;
  retain_effect.execute = TRUE;
  retain_effect.pending = TRUE;
  rollback_effect.execute = TRUE;
  publish_effect.execute = TRUE;
  publish_effect.pending = TRUE;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK
      && operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED
      && tenant_sync_staged_checkpoint != NULL)
    rc = tenant_sync_staged_checkpoint ("restore-sync-staged-after-begin",
            tenant_sync_staged_checkpoint_data);
  if (rc == WYRELOG_E_OK
      && operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN
      && tenant_retain_checkpoint != NULL)
    rc = tenant_retain_checkpoint ("restore-retain-after-begin",
            tenant_retain_checkpoint_data);
  if (rc == WYRELOG_E_OK
      && operation ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE
      && tenant_sync_rollback_checkpoint != NULL)
    rc = tenant_sync_rollback_checkpoint ("restore-sync-rollback-after-begin",
            tenant_sync_rollback_checkpoint_data);
  if (rc == WYRELOG_E_OK
      && operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR
      && tenant_sync_retain_dir_checkpoint != NULL)
    rc = tenant_sync_retain_dir_checkpoint
          ("restore-sync-retain-dir-after-begin",
            tenant_sync_retain_dir_checkpoint_data);
  if (rc == WYRELOG_E_OK
      && operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH
      && tenant_publish_checkpoint != NULL)
    rc = tenant_publish_checkpoint ("restore-publish-after-begin",
            tenant_publish_checkpoint_data);
  if (rc == WYRELOG_E_OK
      && operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR
      && tenant_sync_publish_dir_checkpoint != NULL)
    rc = tenant_sync_publish_dir_checkpoint
          ("restore-sync-publish-dir-after-begin",
            tenant_sync_publish_dir_checkpoint_data);
#endif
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
  if (rc == WYRELOG_E_OK && result !=
      WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (committed->journal_blob,
            out_committed);
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  for (guint i = 0; i < graph_count; i++) {
    wyl_fact_artifact_transition_posix_free (held[i].provider);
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

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_sync_staged_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  return tenant_commit_step_run (policy, fact_root, runtime, operation_uuid,
             graph_id, expected_revision, drain_timeout_us,
             WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED, out_committed);
}

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_retain_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  return tenant_commit_step_run (policy, fact_root, runtime, operation_uuid,
             graph_id, expected_revision, drain_timeout_us,
             WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN, out_committed);
}

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_sync_rollback_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  return tenant_commit_step_run (policy, fact_root, runtime, operation_uuid,
             graph_id, expected_revision, drain_timeout_us,
             WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE,
             out_committed);
}

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_sync_retain_dir_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  return tenant_commit_step_run (policy, fact_root, runtime, operation_uuid,
             graph_id, expected_revision, drain_timeout_us,
             WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
             out_committed);
}

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_publish_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  return tenant_commit_step_run (policy, fact_root, runtime, operation_uuid,
             graph_id, expected_revision, drain_timeout_us,
             WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH, out_committed);
}

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_sync_publish_dir_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  return tenant_commit_step_run (policy, fact_root, runtime, operation_uuid,
             graph_id, expected_revision, drain_timeout_us,
             WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
             out_committed);
}

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_v5_prove_complete
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\0'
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

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_v7_prove_selected
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\0'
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

#if defined(__linux__) || defined(__APPLE__)
/* Whether any name of a graph's WAL family, as the artifact namespace
 * names it, is present.  The TERMINAL re-proof refuses all of them.  A
 * name the held directory reports absent (NOT_FOUND) is absent and one it
 * opens is present; any other answer, such as IO, or POLICY for a name
 * that is not a plain private file, is returned as itself. */
static wyrelog_error_t
tenant_v8_wal_present (WylFactGraphDirectory *directory,
    gboolean *out_present)
{
  static const gchar *const wal_names[] = {
    "facts.duckdb.wal", "facts.duckdb.wal.checkpoint",
    "facts.duckdb.wal.recovery",
  };
  *out_present = FALSE;
  for (guint i = 0; i < G_N_ELEMENTS (wal_names); i++) {
    gint fd = -1;
    wyrelog_error_t rc = wyl_fact_graph_directory_open_file (directory,
            wal_names[i], FALSE, &fd);
    if (fd >= 0)
      g_close (fd, NULL);
    if (rc == WYRELOG_E_NOT_FOUND)
      continue;
    if (rc != WYRELOG_E_OK)
      return rc;
    *out_present = TRUE;
    return WYRELOG_E_OK;
  }
  return WYRELOG_E_OK;
}

/* A restored graph written after a reopen, or before a retry, may hold a
 * WAL no engine owns: runtime engines hold no DuckDB handle, so evicting
 * one never checkpoints (#1569).  With the root writer lease and the
 * graph's quiescence held, open the store read-write without provisioning
 * recovery or quota reconciliation and close it, so DuckDB's shutdown
 * checkpoint folds the WAL into the main file.  The opener serves ACTIVE
 * and SEALED graphs only, so a DEGRADED graph with a WAL is POLICY, and a
 * full concurrent-open quota is POLICY too.  The close is the consuming
 * close_final: a checked close that cannot settle the open reservation
 * keeps the store, and with it the store's exclusive lock, so every later
 * resume would answer BUSY until restart.  Open contention and a failed
 * close answer as themselves; a WAL that survives a clean close is
 * POLICY. */
static wyrelog_error_t
tenant_v8_absorb_wal (wyl_policy_store_t *policy, const gchar *fact_root,
    const gchar *tenant_id, const gchar *graph_id,
    WylFactGraphDirectory *directory)
{
  gboolean present = FALSE;
  wyrelog_error_t rc = tenant_v8_wal_present (directory, &present);
  if (rc != WYRELOG_E_OK || !present)
    return rc;
#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
  /* Only the secure bridge opens a provisioned graph, and without it no
   * restore reaches this tail; a WAL it cannot absorb is POLICY. */
  (void) policy;
  (void) fact_root;
  (void) tenant_id;
  (void) graph_id;
  return WYRELOG_E_POLICY;
#else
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
#endif
}

/* The recovery-only unseal refuses, with POLICY, a graph that is not ACTIVE
 * inside its fence.  After publication an operator may seal a restored
 * graph, and a direct caller may degrade one (#1569); that state stands:
 * the graph is skipped and terminalize records it.  Any other state keeps
 * the POLICY; a graph that vanished (NOT_FOUND) is POLICY too, and any
 * other failed read answers as itself. */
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
#endif

wyrelog_error_t
wyl_fact_offline_restore_tenant_commit_v8_prove_terminal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\0'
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
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_darwin_anchor_graph (&item->directory,
              graph, graph->replacement_provisioning_uuid,
              &item->darwin_replacement_evidence);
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

#ifdef WYL_TEST_HANDLE_SEAMS
static wyrelog_error_t (*companion_checkpoint) (const gchar *, gpointer);
static gpointer companion_checkpoint_data;
static wyrelog_error_t (*sync_staged_checkpoint) (const gchar *, gpointer);
static gpointer sync_staged_checkpoint_data;
static wyrelog_error_t (*retain_checkpoint) (const gchar *, gpointer);
static gpointer retain_checkpoint_data;
static wyrelog_error_t (*sync_retained_checkpoint) (const gchar *, gpointer);
static gpointer sync_retained_checkpoint_data;
static wyrelog_error_t (*publish_checkpoint) (const gchar *, gpointer);
static gpointer publish_checkpoint_data;
#if !defined(__linux__) && !defined(__APPLE__)
static wyrelog_error_t (*finalize_checkpoint) (const gchar *, gpointer);
static gpointer finalize_checkpoint_data;
#endif

void
wyl_fact_offline_restore_graph_commit_companion_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  companion_checkpoint = checkpoint;
  companion_checkpoint_data = data;
}

void
wyl_fact_offline_restore_graph_commit_sync_staged_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  sync_staged_checkpoint = checkpoint;
  sync_staged_checkpoint_data = data;
}

void
wyl_fact_offline_restore_graph_commit_retain_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  retain_checkpoint = checkpoint;
  retain_checkpoint_data = data;
}

void
wyl_fact_offline_restore_graph_commit_sync_retained_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  sync_retained_checkpoint = checkpoint;
  sync_retained_checkpoint_data = data;
}

void
wyl_fact_offline_restore_graph_commit_publish_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  publish_checkpoint = checkpoint;
  publish_checkpoint_data = data;
}

void
wyl_fact_offline_restore_graph_commit_finalize_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  finalize_checkpoint = checkpoint;
  finalize_checkpoint_data = data;
}
#ifdef __APPLE__
static wyrelog_error_t (*select_checkpoint) (const gchar *, gpointer);
static gpointer select_checkpoint_data;

void
wyl_fact_offline_restore_graph_commit_select_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data)
{
  select_checkpoint = checkpoint;
  select_checkpoint_data = data;
}
#endif
#endif


/* POSIX identities carry the object in object with width zero; Windows
 * ones carry a 128-bit FileId in object_bytes with width 16 and leave
 * object zero. */
static gboolean
identity_present (const WylFactArtifactInventoryIdentity *identity)
{
  static const guint8 zero[16] = { 0 };
  if (identity == NULL || identity->domain == 0)
    return FALSE;
  if (identity->object_width == 0)
    return identity->object != 0;
  return identity->object_width == 16 && identity->object == 0
         && memcmp (identity->object_bytes, zero, sizeof zero) != 0;
}

static gboolean
commit_snapshot_valid (const WylFactOfflineRestoreJournal *journal,
    const WylPolicyGraphRestoreReplacementRecord *row,
    guint64 expected_revision)
{
  if (journal->version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION
      || journal->revision != expected_revision
      || journal->scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
      || journal->decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || journal->confirmation != WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT
      || journal->manifest_trust != WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED
      || journal->policy_generation_published || journal->lifecycle_handoff_complete
      || journal->graphs == NULL || journal->graphs->len != 1 || row == NULL
      || row->journal_revision == 0 || row->journal_revision > journal->revision
      || !(g_str_equal (row->phase, "reserved")
      || g_str_equal (row->phase, "companion_synced")))
    return FALSE;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (journal->graphs, 0);
  return graph != NULL && !graph->expected_main_absent
         && graph->copied && graph->checksum_verified
         && graph->identity_verified && graph->schema_verified
         && graph->replay_preflighted
         && graph->transition_state ==
         WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
         && graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
         && !graph->transition_terminal && !graph->resume_forbidden
         && graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
         && graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
         && !graph->durability_unprovable_acknowledged
         && identity_present (&graph->expected_main_identity)
         && identity_present (&graph->staged_main_identity)
         && g_strcmp0 (journal->operation_uuid, row->operation_uuid) == 0
         && g_strcmp0 (journal->tenant_id, row->tenant_id) == 0
         && g_strcmp0 (journal->selected_graph_id, row->graph_id) == 0
         && g_strcmp0 (graph->graph_id, row->graph_id) == 0
         && g_strcmp0 (graph->store_uuid, row->store_uuid) == 0
         && g_strcmp0 (graph->old_provisioning_uuid,
             row->old_provisioning_uuid) == 0
         && g_strcmp0 (row->old_provisioning_uuid,
             row->replacement_uuid) != 0
         && journal->destination_tenant_lifecycle_generation ==
         row->tenant_lifecycle_generation
         && journal->destination_tenant_reconciliation_generation ==
         row->tenant_reconciliation_generation
         && graph->destination_lifecycle_generation ==
         row->graph_lifecycle_generation
         && graph->destination_reconciliation_generation ==
         row->graph_reconciliation_generation;
}

/* g_bytes_equal refuses NULL; Linux and Windows rows carry none. */
static gboolean
evidence_equal (GBytes *a, GBytes *b)
{
  return a == NULL || b == NULL ? a == b : g_bytes_equal (a, b);
}

static gboolean
row_equal (const WylPolicyGraphRestoreReplacementRecord *a,
    const WylPolicyGraphRestoreReplacementRecord *b)
{
  return g_strcmp0 (a->operation_uuid, b->operation_uuid) == 0
         && g_strcmp0 (a->replacement_uuid, b->replacement_uuid) == 0
         && g_strcmp0 (a->tenant_id, b->tenant_id) == 0
         && g_strcmp0 (a->graph_id, b->graph_id) == 0
         && g_strcmp0 (a->old_provisioning_uuid, b->old_provisioning_uuid) == 0
         && g_strcmp0 (a->store_uuid, b->store_uuid) == 0
         && g_strcmp0 (a->companion_basename, b->companion_basename) == 0
         && g_strcmp0 (a->phase, b->phase) == 0
         && a->tenant_lifecycle_generation == b->tenant_lifecycle_generation
         && a->tenant_reconciliation_generation == b->tenant_reconciliation_generation
         && a->graph_lifecycle_generation == b->graph_lifecycle_generation
         && a->graph_reconciliation_generation == b->graph_reconciliation_generation
         && a->journal_revision == b->journal_revision
         && a->attempt == b->attempt
         && evidence_equal (a->darwin_operation_evidence,
             b->darwin_operation_evidence);
}

#ifdef WYL_TEST_HANDLE_SEAMS
gboolean
wyl_fact_offline_restore_graph_commit_row_equal_for_test
  (const WylPolicyGraphRestoreReplacementRecord *a,
    const WylPolicyGraphRestoreReplacementRecord *b)
{
  return row_equal (a, b);
}
#endif

static wyrelog_error_t
check_policy (wyl_policy_store_t *policy,
    const WylFactOfflineRestoreJournal *journal,
    const WylPolicyGraphRestoreReplacementRecord *row)
{
  WylPolicyFactBackupSnapshot *snapshot = NULL;
  wyrelog_error_t rc = wyl_policy_store_read_fact_graph_backup_snapshot
        (policy, journal->tenant_id, journal->selected_graph_id, &snapshot);
  if (rc == WYRELOG_E_OK) {
    const WylPolicyTenantAuthorityRecord *tenant = snapshot->tenant;
    const WylPolicyFactBackupGraphSnapshot *current =
        snapshot->graphs != NULL && snapshot->graphs->len == 1
        ? g_ptr_array_index (snapshot->graphs, 0) : NULL;
    const WylPolicyGraphAuthorityRecord *graph =
        current != NULL ? current->authority : NULL;
    const WylFactOfflineRestoreJournalGraph *expected =
        g_ptr_array_index (journal->graphs, 0);
    if (tenant == NULL || graph == NULL
        || g_strcmp0 (tenant->tenant_id, journal->tenant_id) != 0
        || tenant->lifecycle_state != WYL_POLICY_TENANT_LIFECYCLE_SEALED
        || !tenant->sealed_compatibility
        || tenant->lifecycle_generation != row->tenant_lifecycle_generation
        || tenant->reconciliation_generation != row->tenant_reconciliation_generation
        || g_strcmp0 (graph->tenant_id, journal->tenant_id) != 0
        || g_strcmp0 (graph->graph_id, row->graph_id) != 0
        || graph->lifecycle_state != WYL_POLICY_GRAPH_LIFECYCLE_SEALED
        || !graph->sealed_compatibility || !graph->has_store_identity
        || graph->materialization_state !=
        WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED
        || graph->last_error_class != WYL_POLICY_GRAPH_ERROR_NONE
        || graph->lifecycle_generation != row->graph_lifecycle_generation
        || graph->reconciliation_generation != row->graph_reconciliation_generation
        || g_strcmp0 (graph->store_uuid, row->store_uuid) != 0
        || graph->format_version != expected->format_version
        || graph->path_encoding_version != expected->path_encoding_version)
      rc = WYRELOG_E_POLICY;
  }
  g_clear_pointer (&snapshot, wyl_policy_fact_backup_snapshot_free);
  g_autoptr (GPtrArray) records = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_provisioning_list_for_graph (policy,
            journal->tenant_id, journal->selected_graph_id, &records);
  guint active = 0;
  for (guint i = 0; rc == WYRELOG_E_OK && i < records->len; i++) {
    const WylPolicyGraphProvisioningRecord *record =
        g_ptr_array_index (records, i);
    if (record->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE)
      continue;
    active++;
    if (g_strcmp0 (record->op_uuid, row->old_provisioning_uuid) != 0
        || g_strcmp0 (record->tenant_id, row->tenant_id) != 0
        || g_strcmp0 (record->graph_id, row->graph_id) != 0
        || g_strcmp0 (record->store_uuid, row->store_uuid) != 0)
      rc = WYRELOG_E_POLICY;
  }
  return rc == WYRELOG_E_OK && active != 1 ? WYRELOG_E_POLICY : rc;
}

static wyrelog_error_t
check_runtime (WylFactGraphRuntimeManager *runtime,
    const WylFactGraphKey *key)
{
  WylFactGraphRuntimeStatus status = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_runtime_manager_get_status
        (runtime, key, &status);
  if (rc == WYRELOG_E_OK && (status.state == WYL_FACT_GRAPH_RUNTIME_ABANDONED
      || status.admission != WYL_FACT_GRAPH_ADMISSION_CLOSED
      || status.operation_active || status.active_engine_calls != 0
      || status.waiting_engine_calls != 0))
    rc = WYRELOG_E_BUSY;
  wyl_fact_graph_runtime_status_clear (&status);
  return rc;
}

static wyrelog_error_t
check_persisted (wyl_policy_store_t *policy, const gchar *operation_uuid,
    GBytes *expected_journal,
    const WylPolicyGraphRestoreReplacementRecord *expected_row,
    const WylFactOfflineRestoreJournal *journal)
{
  g_auto (WylFactOfflineRestoreJournal) current = { 0 };
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_store_load
        (policy, operation_uuid, &current);
  g_autoptr (GBytes) encoded = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&current, &encoded);
  if (rc == WYRELOG_E_OK && !g_bytes_equal (encoded, expected_journal))
    rc = WYRELOG_E_BUSY;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load
          (policy, operation_uuid, &row);
  if (rc == WYRELOG_E_OK && !row_equal (row, expected_row))
    rc = WYRELOG_E_BUSY;
  wyl_policy_graph_restore_replacement_record_free (row);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, journal, expected_row);
  return rc;
}

static wyrelog_error_t
check_finalized_persisted(wyl_policy_store_t *policy,
    const gchar *operation_uuid, GBytes *expected_journal,
    const WylPolicyGraphRestoreReplacementRecord *expected_row,
    const WylFactOfflineRestoreJournal *journal) {
  g_auto(WylFactOfflineRestoreJournal) current = {0};
  WylPolicyOfflineRestoreRecord *record = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_autoptr(GBytes) canonical = NULL;
  wyrelog_error_t rc =
      wyl_fact_offline_restore_journal_store_load(policy, operation_uuid,
          &current);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load(policy, operation_uuid,
            &record);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load(policy, operation_uuid,
            &row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode(&current, &canonical);
  if (rc == WYRELOG_E_OK &&
      (record->revision != current.revision ||
      record->scope != WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH ||
      record->graph_count != 1 ||
      g_strcmp0(record->operation_uuid, operation_uuid) != 0 ||
      g_strcmp0(record->tenant_id, journal->tenant_id) != 0 ||
      g_strcmp0(record->selected_graph_id, journal->selected_graph_id) != 0 ||
      memcmp(record->manifest_sha256, journal->manifest_sha256, 32) != 0 ||
      !g_bytes_equal(canonical, expected_journal) ||
      !g_bytes_equal(record->journal_blob, expected_journal) ||
      !row_equal(row, expected_row) ||
      !g_str_equal(row->phase, "selected_pending_cleanup")))
    rc = WYRELOG_E_BUSY;
  wyl_policy_graph_restore_replacement_record_free(row);
  wyl_policy_offline_restore_record_free(record);
  return rc;
}

static wyrelog_error_t
graph_commit_quiesce (wyl_policy_store_t *policy,
    WylFactRootWriterLease *lease, WylFactGraphResolver *resolver,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    GBytes *encoded,
    const WylPolicyGraphRestoreReplacementRecord *row,
    gboolean selected, const WylFactGraphKey *key, gint64 timeout_us,
    WylFactGraphQuiescenceToken **out_token)
{
  wyrelog_error_t rc = wyl_fact_graph_runtime_manager_quiesce (runtime,
          key, timeout_us, out_token);
  if (rc != WYRELOG_E_NOT_FOUND)
    return rc;
  rc = wyl_fact_root_writer_lease_verify (lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (rc == WYRELOG_E_OK)
    rc = selected ? wyl_policy_store_graph_restore_reacquire_v3_prove(
      policy, operation_uuid, encoded, row)
                  : wyl_policy_store_graph_restore_reacquire_v2_prove(
      policy, operation_uuid, encoded, row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed(
      runtime, key, timeout_us, out_token);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_verify(lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate(resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver(lease, resolver);
  if (rc == WYRELOG_E_OK)
    rc = selected ? wyl_policy_store_graph_restore_reacquire_v3_prove(
      policy, operation_uuid, encoded, row)
                  : wyl_policy_store_graph_restore_reacquire_v2_prove(
      policy, operation_uuid, encoded, row);
  if (rc != WYRELOG_E_OK)
    g_clear_pointer(out_token, wyl_fact_graph_quiescence_token_release);
  return rc;
}

#ifdef __APPLE__
static wyrelog_error_t darwin_finalized_prove_terminal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *finalized, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);
#endif
wyrelog_error_t wyl_fact_offline_restore_graph_commit_finalized_prove_terminal(
  wyl_policy_store_t *policy, const gchar *fact_root,
  WylFactGraphRuntimeManager *runtime,
  const WylFactOfflineRestoreJournal *finalized, gint64 drain_timeout_us,
  WylFactOfflineRestoreJournal *out_committed) {
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear(out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0' ||
      runtime == NULL || finalized == NULL ||
      finalized->operation_uuid == NULL || finalized->revision == 0 ||
      out_committed == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  return darwin_finalized_prove_terminal (policy, fact_root, runtime,
             finalized, drain_timeout_us, out_committed);
#else
#ifndef __linux__
  (void)drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  g_autoptr(GBytes) expected = NULL;
  wyrelog_error_t rc =
      wyl_fact_offline_restore_journal_encode(finalized, &expected);
  if (rc == WYRELOG_E_OK &&
      (finalized->version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION ||
      finalized->scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH ||
      finalized->decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT ||
      !finalized->replacement_selected_pending_cleanup ||
      finalized->policy_generation_published ||
      finalized->lifecycle_handoff_complete || finalized->graphs == NULL ||
      finalized->graphs->len != 1))
    rc = WYRELOG_E_POLICY;
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = {0};
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_auto(WylFactOfflineRestoreJournal) journal = {0};
  g_autoptr(GBytes) encoded = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_acquire(fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized(policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load(
      policy, finalized->operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load(
      policy, finalized->operation_uuid, &row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode(&journal, &encoded);
  if (rc == WYRELOG_E_OK && (journal.revision != finalized->revision ||
      !g_bytes_equal(encoded, expected)))
    rc = WYRELOG_E_BUSY;
  const WylFactOfflineRestoreJournalGraph *graph =
      journal.graphs != NULL && journal.graphs->len == 1
          ? g_ptr_array_index(journal.graphs, 0)
          : NULL;
  if (rc == WYRELOG_E_OK &&
      (graph == NULL || row == NULL ||
      !g_str_equal(row->phase, "selected_pending_cleanup") ||
      g_strcmp0(row->operation_uuid, journal.operation_uuid) != 0 ||
      g_strcmp0(row->tenant_id, journal.tenant_id) != 0 ||
      g_strcmp0(row->graph_id, journal.selected_graph_id) != 0 ||
      g_strcmp0(graph->graph_id, row->graph_id) != 0 ||
      g_strcmp0(graph->store_uuid, row->store_uuid) != 0 ||
      g_strcmp0(graph->old_provisioning_uuid, row->old_provisioning_uuid) !=
      0 ||
      (graph->replacement_provisioning_uuid != NULL &&
      g_strcmp0(graph->replacement_provisioning_uuid, row->replacement_uuid) !=
      0) ||
      journal.destination_tenant_lifecycle_generation !=
      row->tenant_lifecycle_generation ||
      journal.destination_tenant_reconciliation_generation !=
      row->tenant_reconciliation_generation ||
      graph->destination_lifecycle_generation !=
      row->graph_lifecycle_generation ||
      graph->destination_reconciliation_generation !=
      row->graph_reconciliation_generation ||
      graph->transition_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED ||
      graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE ||
      graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE ||
      graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED ||
      !graph->transition_terminal))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open(fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver(lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init(&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_quiesce(runtime, &key,
            drain_timeout_us, &quiescence);
  if (rc == WYRELOG_E_NOT_FOUND) {
    rc = wyl_fact_root_writer_lease_verify(lease);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_resolver_revalidate(&resolver);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_root_writer_lease_authorizes_resolver(lease, &resolver);
    if (rc == WYRELOG_E_OK)
      rc = check_finalized_persisted(policy, journal.operation_uuid, encoded, row,
              &journal);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed(runtime,
              &key, drain_timeout_us, &quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_root_writer_lease_verify(lease);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_resolver_revalidate(&resolver);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_root_writer_lease_authorizes_resolver(lease, &resolver);
    if (rc == WYRELOG_E_OK)
      rc = check_finalized_persisted(policy, journal.operation_uuid, encoded, row,
              &journal);
  }
  WylFactGraphLocator locator = {0};
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init(&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory(&resolver, &locator, FALSE,
            &directory);
  wyl_fact_graph_locator_clear(&locator);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime(runtime, &key);
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open(
      &resolver, &directory, lease, row->old_provisioning_uuid,
      journal.operation_uuid, row->replacement_uuid,
      &graph->expected_main_identity, &graph->staged_main_identity, &shape);
  if (rc == WYRELOG_E_OK &&
      shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc =
        check_finalized_persisted(policy, journal.operation_uuid, encoded, row,
            &journal);
  if (rc == WYRELOG_E_OK) {
    *out_committed = journal;
    memset(&journal, 0, sizeof journal);
  }
  wyl_fact_graph_directory_clear(&directory);
  g_clear_pointer(&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear(&key);
  wyl_fact_graph_resolver_clear(&resolver);
  g_clear_pointer(&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free(row);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_offline_restore_journal_clear(out_committed);
  }
  return rc;
#endif
#endif
}

static wyrelog_error_t
open_shape(WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease,
    const WylFactOfflineRestoreJournal *journal,
    const WylPolicyGraphRestoreReplacementRecord *row,
    WylFactGraphRestorePostPublishLayout *out_layout,
    WylFactGraphProvisionedRestoreWitness **out_witness) {
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index(journal->graphs, 0);
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  *out_layout = WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  if (out_witness != NULL)
    *out_witness = NULL;
  wyrelog_error_t rc;
  if (g_str_equal(row->phase, "reserved"))
    rc = wyl_fact_graph_restore_post_publish_reserved_shape_open(
      resolver, directory, lease, row->old_provisioning_uuid,
      journal->operation_uuid, row->replacement_uuid,
      &graph->expected_main_identity, &graph->staged_main_identity,
      out_layout, &witness);
  else {
    rc = wyl_fact_graph_restore_post_publish_shape_open(
      resolver, directory, lease, row->old_provisioning_uuid,
      journal->operation_uuid, row->replacement_uuid,
      &graph->expected_main_identity, &graph->staged_main_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &witness);
    if (rc == WYRELOG_E_OK)
      *out_layout = WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION;
  }
  if (rc == WYRELOG_E_OK && out_witness != NULL)
    *out_witness = witness;
  else
    wyl_fact_graph_provisioned_restore_witness_free (witness);
  return rc;
}

wyrelog_error_t
wyl_fact_offline_restore_graph_commit_inspect
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactGraphCommitInspectionFunc callback, gpointer user_data)
{
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || callback == NULL)
    return WYRELOG_E_INVALID;
#ifndef __linux__
  (void) drain_timeout_us;
  (void) user_data;
  return WYRELOG_E_POLICY;
#else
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
    rc = wyl_fact_offline_restore_journal_store_load
          (policy, operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load
          (policy, operation_uuid, &row);
  if (rc == WYRELOG_E_OK && !commit_snapshot_valid
        (&journal, row, expected_revision))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
  WylFactGraphRestorePostPublishLayout layout =
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  if (rc == WYRELOG_E_OK)
    rc = open_shape (&resolver, &directory, lease, &journal, row, &layout,
            NULL);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  WylFactGraphRestorePostPublishLayout final_layout =
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = open_shape (&resolver, &directory, lease, &journal, row,
            &final_layout, NULL);
  if (rc == WYRELOG_E_OK && layout != final_layout)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK) {
    const WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, 0);
    WylFactGraphCommitInspection inspection = {
      .operation_uuid = g_strdup (journal.operation_uuid),
      .tenant_id = g_strdup (journal.tenant_id),
      .graph_id = g_strdup (journal.selected_graph_id),
      .store_uuid = g_strdup (row->store_uuid),
      .old_provisioning_uuid = g_strdup (row->old_provisioning_uuid),
      .replacement_uuid = g_strdup (row->replacement_uuid),
      .replacement_phase = g_strdup (row->phase),
      .journal_revision = journal.revision,
      .old_main = graph->expected_main_identity,
      .new_main = graph->staged_main_identity,
      .layout = final_layout,
    };
    rc = callback (&inspection, user_data);
    g_free (inspection.operation_uuid);
    g_free (inspection.tenant_id);
    g_free (inspection.graph_id);
    g_free (inspection.store_uuid);
    g_free (inspection.old_provisioning_uuid);
    g_free (inspection.replacement_uuid);
    g_free (inspection.replacement_phase);
  }
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
#endif
}

#ifdef __linux__
typedef struct
{
  WylFactGraphResolver *resolver;
  WylFactGraphDirectory *directory;
  WylFactRootWriterLease *lease;
  WylFactGraphRuntimeManager *runtime;
  WylFactGraphKey *key;
  const WylFactOfflineRestoreJournal *journal;
} SelectReplacementEffect;

static wyrelog_error_t
select_replacement_effect
  (const WylPolicyGraphRestoreReplacementRecord *row, gpointer user_data)
{
  SelectReplacementEffect *context = user_data;
  WylFactGraphRestorePostPublishLayout layout =
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (context->lease, context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (context->runtime, context->key);
  if (rc == WYRELOG_E_OK)
    rc = open_shape (context->resolver, context->directory, context->lease,
            context->journal, row, &layout, NULL);
  return rc == WYRELOG_E_OK
         && layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION
    ? WYRELOG_E_POLICY : rc;
}
#endif

#ifdef __APPLE__
static wyrelog_error_t darwin_select_replacement (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const gchar *operation_uuid, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);
#endif
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_select_replacement_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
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
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_auto (WylFactOfflineRestoreJournal) selected = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  g_autoptr (GBytes) selected_bytes = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  if (rc == WYRELOG_E_OK
      && (!commit_snapshot_valid (&journal, row, expected_revision)
      || !g_str_equal (row->phase, "companion_synced")))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  WylFactGraphRestorePostPublishLayout layout =
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = open_shape (&resolver, &directory, lease, &journal, row, &layout,
            NULL);
  if (rc == WYRELOG_E_OK
      && layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (encoded, &selected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_mark_replacement_selected
          (&selected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&selected,
            &selected_bytes);
  if (rc == WYRELOG_E_OK) {
    WylPolicyOfflineRestoreRecord before = {
      .operation_uuid = journal.operation_uuid,
      .tenant_id = journal.tenant_id,
      .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
      .selected_graph_id = journal.selected_graph_id,
      .revision = journal.revision,
      .graph_count = 1,
      .journal_blob = encoded,
    };
    memcpy (before.manifest_sha256, journal.manifest_sha256, 32);
    WylPolicyOfflineRestoreRecord after = before;
    after.revision = selected.revision;
    after.journal_blob = selected_bytes;
    SelectReplacementEffect effect = { &resolver, &directory, lease,
                                       runtime, &key, &journal };
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_select_with_effect (policy, row,
            &before, &after, select_replacement_effect, &effect, &result);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK) {
      *out_committed = selected;
      memset (&selected, 0, sizeof selected);
    }
  }
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
#endif
#endif
}

#ifdef __linux__
typedef struct
{
  WylFactGraphResolver *resolver;
  WylFactGraphDirectory *directory;
  WylFactRootWriterLease *lease;
  WylFactGraphRuntimeManager *runtime;
  const WylFactGraphKey *key;
  const WylFactOfflineRestoreJournal *journal;
  WylFactGraphRestorePostPublishLayout initial_layout;
} CompanionEffect;

static wyrelog_error_t
sync_companion_effect
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data)
{
  CompanionEffect *effect = user_data;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (effect->journal->graphs, 0);
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (effect->lease, effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  WylFactGraphRestorePostPublishLayout layout =
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  WylFactGraphProvisionedRestoreWitness *retained = NULL;
  if (rc == WYRELOG_E_OK)
    rc = open_shape (effect->resolver, effect->directory, effect->lease,
            effect->journal, current, &layout, &retained);
  if (rc == WYRELOG_E_OK && layout != effect->initial_layout)
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK
      && g_str_equal (current->phase, "companion_synced")
      && layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION)
    rc = WYRELOG_E_POLICY;
  WylFactGraphProvisionedRestoreWitness *dual = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_companion_link_post_publish_for_layout
          (effect->resolver, effect->directory, effect->lease,
            layout == WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK
            ? retained : NULL, current->old_provisioning_uuid,
            effect->journal->operation_uuid, current->replacement_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            layout, &dual);
  wyl_fact_graph_provisioned_restore_witness_free (retained);
  wyl_fact_graph_provisioned_restore_witness_free (dual);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (effect->lease,
            effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  WylFactGraphProvisionedRestoreWitness *final = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_post_publish_shape_open (effect->resolver,
            effect->directory, effect->lease, current->old_provisioning_uuid,
            effect->journal->operation_uuid, current->replacement_uuid,
            &graph->expected_main_identity, &graph->staged_main_identity,
            WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &final);
  wyl_fact_graph_provisioned_restore_witness_free (final);
  return rc;
}
#endif
#ifdef __APPLE__
static wyrelog_error_t darwin_companion_recover (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const gchar *operation_uuid, guint64 expected_revision,
    gint64 drain_timeout_us,
    WylPolicyGraphRestoreReplacementRecord **out_committed);
#endif

wyrelog_error_t
wyl_fact_offline_restore_graph_commit_companion_recover
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylPolicyGraphRestoreReplacementRecord **out_committed)
{
  if (out_committed != NULL)
    *out_committed = NULL;
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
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
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  WylPolicyOfflineRestoreRecord *raw_journal = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load
          (policy, operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load
          (policy, operation_uuid, &row);
  if (rc == WYRELOG_E_OK && !commit_snapshot_valid
        (&journal, row, expected_revision))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK) {
    directory.checkpoint = companion_checkpoint;
    directory.checkpoint_data = companion_checkpoint_data;
  }
#endif
  WylFactGraphRestorePostPublishLayout layout =
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  if (rc == WYRELOG_E_OK)
    rc = open_shape (&resolver, &directory, lease, &journal, row,
            &layout, NULL);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &raw_journal);
  if (rc == WYRELOG_E_OK
      && (raw_journal->revision != journal.revision
      || !g_bytes_equal (raw_journal->journal_blob, encoded)))
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK) {
    CompanionEffect effect = {
      .resolver = &resolver, .directory = &directory, .lease = lease,
      .runtime = runtime, .key = &key, .journal = &journal,
      .initial_layout = layout,
    };
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_replacement_sync_with_effect
          (policy, row, raw_journal, sync_companion_effect, &effect,
            &result, out_committed);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY)
      rc = WYRELOG_E_BUSY;
  }
  if (rc != WYRELOG_E_OK) {
    wyl_policy_graph_restore_replacement_record_free (*out_committed);
    *out_committed = NULL;
  }
  wyl_policy_offline_restore_record_free (raw_journal);
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
#endif
#endif
}

static gboolean
selected_replacement_snapshot_valid
  (const WylFactOfflineRestoreJournal *journal,
    const WylPolicyGraphRestoreReplacementRecord *row,
    guint64 expected_revision)
{
  const WylFactOfflineRestoreJournalGraph *graph =
      journal != NULL && journal->graphs != NULL && journal->graphs->len == 1
      ? g_ptr_array_index (journal->graphs, 0) : NULL;
  return journal != NULL && journal->revision == expected_revision
         && journal->version == WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION
         && journal->scope == WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
         && journal->decision == WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
         && journal->confirmation ==
         WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT
         && journal->manifest_trust ==
         WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED
         && journal->replacement_selected_pending_cleanup
         && !journal->policy_generation_published
         && !journal->lifecycle_handoff_complete
         && row != NULL && g_str_equal (row->phase, "selected_pending_cleanup")
         && graph != NULL && !graph->expected_main_absent
         && graph->copied && graph->checksum_verified
         && graph->identity_verified && graph->schema_verified
         && graph->replay_preflighted && !graph->transition_terminal
         && !graph->resume_forbidden
         && !graph->durability_unprovable_acknowledged
         && graph->transition_state ==
         WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
         && graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
         && graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
         && graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
         && g_strcmp0 (journal->operation_uuid, row->operation_uuid) == 0
         && g_strcmp0 (journal->tenant_id, row->tenant_id) == 0
         && g_strcmp0 (journal->selected_graph_id, row->graph_id) == 0
         && g_strcmp0 (graph->graph_id, row->graph_id) == 0
         && g_strcmp0 (graph->store_uuid, row->store_uuid) == 0
         && g_strcmp0 (graph->old_provisioning_uuid,
             row->old_provisioning_uuid) == 0
         && g_strcmp0 (row->old_provisioning_uuid, row->replacement_uuid) != 0
         && graph->old_provisioning_uuid != NULL
         && identity_present (&graph->expected_main_identity)
         && identity_present (&graph->staged_main_identity)
         && journal->destination_tenant_lifecycle_generation ==
         row->tenant_lifecycle_generation
         && journal->destination_tenant_reconciliation_generation ==
         row->tenant_reconciliation_generation
         && graph->destination_lifecycle_generation ==
         row->graph_lifecycle_generation
         && graph->destination_reconciliation_generation ==
         row->graph_reconciliation_generation;
}

#ifdef __linux__
static wyrelog_error_t
selected_replacement_namespace_prove
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 timeout_us,
    GBytes *expected_journal,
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
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  const WylFactOfflineRestoreJournalGraph *graph = journal.graphs != NULL
      && journal.graphs->len == 1 ? g_ptr_array_index (journal.graphs, 0)
      : NULL;
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  if (rc == WYRELOG_E_OK && graph == NULL)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open (&resolver,
            &directory, lease, row->old_provisioning_uuid, operation_uuid,
            row->replacement_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity, &shape);
  if (rc == WYRELOG_E_OK
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)
    rc = WYRELOG_E_POLICY;
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
}
#endif
#ifdef __APPLE__
static wyrelog_error_t darwin_selected_namespace_prove
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 timeout_us,
    GBytes *expected_journal,
    const WylPolicyGraphRestoreReplacementRecord *expected_row);
#endif

wyrelog_error_t
wyl_fact_offline_restore_graph_commit_select_resume_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\0'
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

#if defined(__linux__) || defined(__APPLE__) || defined(G_OS_WIN32)
/* What proves the old provisioned main to a commit step: its provisioning
 * operation, which on Linux names the companion link, and on Windows also
 * the operation evidence its ACTIVE record carries. */
typedef struct
{
  const gchar *uuid;
#ifdef __APPLE__
  /* The ACTIVE record's ADR 0006 evidence, decoded against its
   * operation. */
  WylFactGraphDarwinOperationEvidence evidence;
#endif
#ifdef G_OS_WIN32
  WylFactGraphWinOperationEvidence evidence;
#endif
} GraphProvenance;

/* Borrows the uuid from row.  Run after check_policy, which proves the
 * ACTIVE record is the row's old provisioning operation; on Windows its
 * tuple is written once, while the record is reserved or staged, so a later
 * check_persisted keeps it current. */
static wyrelog_error_t
graph_provenance_load (wyl_policy_store_t *policy,
    const WylFactOfflineRestoreJournal *journal,
    const WylPolicyGraphRestoreReplacementRecord *row,
    GraphProvenance *out_provenance)
{
  memset (out_provenance, 0, sizeof *out_provenance);
#ifdef __APPLE__
  /* As the bind reads it: the evidence is written once, while the record is
   * reserved, and binds to the record's own operation, so a decode against
   * op_uuid refuses evidence minted for another one. */
  g_autoptr (GPtrArray) records = NULL;
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list_for_graph
        (policy, journal->tenant_id, journal->selected_graph_id, &records);
  guint found = 0;
  for (guint i = 0; rc == WYRELOG_E_OK && i < records->len; i++) {
    const WylPolicyGraphProvisioningRecord *record =
        g_ptr_array_index (records, i);
    if (record->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE)
      continue;
    found++;
    gsize evidence_length = 0;
    gconstpointer evidence_bytes = record->darwin_operation_evidence == NULL
      ? NULL : g_bytes_get_data (record->darwin_operation_evidence,
            &evidence_length);
    if (g_strcmp0 (record->op_uuid, row->old_provisioning_uuid) != 0
        || g_strcmp0 (record->store_uuid, row->store_uuid) != 0
        || evidence_bytes == NULL
        || evidence_length
        != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
      rc = WYRELOG_E_POLICY;
    else
      rc = wyl_fact_graph_darwin_evidence_decode (evidence_bytes,
              evidence_length, record->op_uuid, &out_provenance->evidence);
  }
  if (rc == WYRELOG_E_OK && found != 1)
    rc = WYRELOG_E_POLICY;
  if (rc != WYRELOG_E_OK)
    return rc;
#else
#ifdef G_OS_WIN32
  g_autoptr (GPtrArray) records = NULL;
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list_for_graph
        (policy, journal->tenant_id, journal->selected_graph_id, &records);
  guint found = 0;
  for (guint i = 0; rc == WYRELOG_E_OK && i < records->len; i++) {
    const WylPolicyGraphProvisioningRecord *record =
        g_ptr_array_index (records, i);
    if (record->phase != WYL_POLICY_GRAPH_PROVISIONING_ACTIVE)
      continue;
    found++;
    if (g_strcmp0 (record->op_uuid, row->old_provisioning_uuid) != 0
        || g_strcmp0 (record->store_uuid, row->store_uuid) != 0
        || !record->has_windows_evidence
        || !wyl_fact_graph_windows_operation_evidence_equal
          (&record->windows_evidence, &record->windows_evidence))
      rc = WYRELOG_E_POLICY;
    else
      out_provenance->evidence = record->windows_evidence;
  }
  if (rc == WYRELOG_E_OK && found != 1)
    rc = WYRELOG_E_POLICY;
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

static wyrelog_error_t
graph_capture_provisioned (WylFactArtifactTransition *provider,
    const GraphProvenance *provenance,
    const WylFactArtifactMainTransitionRequest *request,
    WylFactGraphProvisionedRestoreSlot slot,
    const WylFactArtifactTransitionLifecycle *lifecycle,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionObservation *out_observation)
{
#ifdef __APPLE__
  /* The record's evidence, not a companion link, proves the one-link
   * Darwin main (ADR 0006, "Restore witness"). */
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

/* The Windows execute infers the slot from which entry holds the evidenced
 * FileId, so neither form takes one. */
static wyrelog_error_t
graph_execute_provisioned (WylFactArtifactTransition *provider,
    const GraphProvenance *provenance,
    const WylFactArtifactMainTransitionRequest *request,
    const WylFactArtifactMainTransitionObservation *authorized,
    WylFactArtifactMainTransitionOp op,
    WylFactArtifactMainTransitionEffect *out_effect,
    WylFactArtifactMainTransitionDurabilityEvidence *out_durability)
{
#ifdef __APPLE__
  /* As on Windows the Darwin execute infers the slot; it also reopens the
   * evidence witness for it before the public execute. */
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
#ifdef __APPLE__

/* After SYNC_PUBLISH_DIR no locator refusal is a retry (#1303 U5-6): an
 * absent, busy or malformed observation of the published namespace is an
 * operator wedge.  IO and NOMEM pass through. */
static wyrelog_error_t
darwin_post_publish_refusal (wyrelog_error_t rc)
{
  return rc == WYRELOG_E_INVALID || rc == WYRELOG_E_NOT_FOUND
         || rc == WYRELOG_E_BUSY ? WYRELOG_E_POLICY : rc;
}

/* The published namespace by the old ACTIVE evidence and the journal pins
 * (ADR 0006, "Restore replacement evidence").  No layout: one link and no
 * companion by construction, and the row's evidence carries what the Linux
 * dual companion link does. */
static wyrelog_error_t
darwin_post_publish_shape (WylFactGraphResolver *resolver,
    WylFactGraphDirectory *directory, WylFactRootWriterLease *lease,
    const WylFactOfflineRestoreJournal *journal,
    const WylPolicyGraphRestoreReplacementRecord *row,
    const GraphProvenance *provenance)
{
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (journal->graphs, 0);
  return darwin_post_publish_refusal
           (wyl_fact_graph_restore_darwin_post_publish_shape_open (resolver,
             directory, lease, provenance->uuid, &provenance->evidence,
             journal->operation_uuid, row->replacement_uuid,
             &graph->expected_main_identity, &graph->staged_main_identity,
             graph->logical_bytes));
}

typedef struct
{
  WylFactGraphResolver *resolver;
  WylFactGraphDirectory *directory;
  WylFactRootWriterLease *lease;
  WylFactGraphRuntimeManager *runtime;
  const WylFactGraphKey *key;
  const WylFactOfflineRestoreJournal *journal;
  const GraphProvenance *provenance;
  GBytes *evidence;
} DarwinCompanionEffect;

/* Inside the policy writer transaction: the row being advanced carries the
 * bytes compared before it, and the namespace and pins still hold.  Nothing
 * on disk changes.  The companion step and selection both run it; for
 * selection it is the last proof of the old main by the old ACTIVE evidence
 * before that record is deleted. */
static wyrelog_error_t
darwin_companion_effect
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data)
{
  DarwinCompanionEffect *effect = user_data;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (effect->lease, effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  if (rc == WYRELOG_E_OK && (current->darwin_operation_evidence == NULL
      || !evidence_equal (current->darwin_operation_evidence,
      effect->evidence)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_shape (effect->resolver, effect->directory,
            effect->lease, effect->journal, current, effect->provenance);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (effect->lease,
            effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  return rc;
}

#ifdef WYL_TEST_HANDLE_SEAMS
static wyrelog_error_t
darwin_companion_checkpoint (const gchar *point)
{
  return companion_checkpoint == NULL ? WYRELOG_E_OK
         : companion_checkpoint (point, companion_checkpoint_data);
}
#endif

/* The macOS companion step (ADR 0006, "Restore replacement evidence").  The
 * prologue copies the Linux one, authority check for authority check.  As
 * the two may drift, the bind-wiring guard requires a call of each
 * authority helper here, though not their order or the use of each result.
 * The replacement evidence is captured only while the reserved row has
 * none, decoded against the replacement, persisted write-once and re-read;
 * then, on both paths, the stored bytes are compared on a fresh descriptor
 * and the row advances in a transaction whose effect requires those
 * bytes. */
static wyrelog_error_t
darwin_companion_recover (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const gchar *operation_uuid, guint64 expected_revision,
    gint64 drain_timeout_us,
    WylPolicyGraphRestoreReplacementRecord **out_committed)
{
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  WylPolicyOfflineRestoreRecord *raw_journal = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load
          (policy, operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load
          (policy, operation_uuid, &row);
  if (rc == WYRELOG_E_OK && !commit_snapshot_valid
        (&journal, row, expected_revision))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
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
    directory.checkpoint = companion_checkpoint;
    directory.checkpoint_data = companion_checkpoint_data;
  }
#endif
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  /* ADR 0006: a row that advanced without evidence is never recaptured and
   * its main never read. */
  if (rc == WYRELOG_E_OK && row->darwin_operation_evidence == NULL
      && !g_str_equal (row->phase, "reserved"))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  GraphProvenance provenance = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
  const WylFactOfflineRestoreJournalGraph *graph = rc == WYRELOG_E_OK
      ? g_ptr_array_index (journal.graphs, 0) : NULL;
  /* commit_snapshot_valid proved it equal to the row's, and the journal
   * outlives the row swap below. */
  if (rc == WYRELOG_E_OK)
    provenance.uuid = graph->old_provisioning_uuid;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            provenance.uuid, &provenance.evidence));
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_offline_restore_load (policy, operation_uuid,
            &raw_journal);
  if (rc == WYRELOG_E_OK
      && (raw_journal->revision != journal.revision
      || !g_bytes_equal (raw_journal->journal_blob, encoded)))
    rc = WYRELOG_E_BUSY;
  /* The pins only; the capture or compare below proves the bytes. */
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_shape (&resolver, &directory, lease, &journal,
            row, &provenance);
  if (rc == WYRELOG_E_OK && row->darwin_operation_evidence == NULL) {
    WylFactGraphDarwinOperationEvidence captured = { 0 };
#ifdef WYL_TEST_HANDLE_SEAMS
    rc = darwin_companion_checkpoint ("companion-darwin-before-capture");
#endif
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal
            (wyl_fact_graph_directory_capture_darwin_replacement_evidence
                (&directory, row->replacement_uuid,
              &graph->staged_main_identity, graph->logical_bytes,
              graph->checksum, &captured));
    /* The store keeps the envelope opaque; decode it against the
     * replacement here, before it is persisted. */
    WylFactGraphDarwinOperationEvidence decoded = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_refusal (wyl_fact_graph_darwin_evidence_decode
                (captured.bytes, sizeof captured.bytes, row->replacement_uuid,
              &decoded));
    g_autoptr (GBytes) bytes = rc == WYRELOG_E_OK
        ? g_bytes_new (captured.bytes, sizeof captured.bytes) : NULL;
    WylPolicyOfflineRestoreStoreResult stored_result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    WylPolicyGraphRestoreReplacementRecord *stored = NULL;
    if (rc == WYRELOG_E_OK) {
      rc = wyl_policy_store_graph_restore_replacement_set_darwin_evidence
            (policy, row, raw_journal, bytes, &stored_result, &stored);
      if (rc == WYRELOG_E_INVALID || rc == WYRELOG_E_NOT_FOUND
          || (rc == WYRELOG_E_OK
          && stored_result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED
          && stored_result !=
          WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY))
        rc = WYRELOG_E_POLICY;
    }
    if (rc == WYRELOG_E_OK) {
      wyl_policy_graph_restore_replacement_record_free (row);
      row = g_steal_pointer (&stored);
    }
    wyl_policy_graph_restore_replacement_record_free (stored);
    /* The durable re-read: row_equal compares the evidence too. */
    if (rc == WYRELOG_E_OK)
      rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK)
      rc = darwin_companion_checkpoint ("companion-darwin-evidence-stored");
#endif
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_companion_checkpoint ("companion-darwin-before-compare");
#endif
  WylFactGraphDarwinOperationEvidence expected = { 0 };
  if (rc == WYRELOG_E_OK
      && g_bytes_get_size (row->darwin_operation_evidence)
      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    memcpy (expected.bytes, g_bytes_get_data (row->darwin_operation_evidence,
        NULL), sizeof expected.bytes);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &expected));
  if (rc == WYRELOG_E_OK) {
    DarwinCompanionEffect effect = {
      .resolver = &resolver, .directory = &directory, .lease = lease,
      .runtime = runtime, .key = &key, .journal = &journal,
      .provenance = &provenance, .evidence = row->darwin_operation_evidence,
    };
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_replacement_sync_with_effect
          (policy, row, raw_journal, darwin_companion_effect, &effect,
            &result, out_committed);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK
        && (!g_str_equal ((*out_committed)->phase, "companion_synced")
        || (*out_committed)->darwin_operation_evidence == NULL
        || !evidence_equal ((*out_committed)->darwin_operation_evidence,
        effect.evidence)))
      rc = WYRELOG_E_POLICY;
  }
  if (rc != WYRELOG_E_OK) {
    wyl_policy_graph_restore_replacement_record_free (*out_committed);
    *out_committed = NULL;
  }
  wyl_policy_offline_restore_record_free (raw_journal);
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
}

#ifdef WYL_TEST_HANDLE_SEAMS
static wyrelog_error_t
darwin_select_checkpoint (const gchar *point)
{
  return select_checkpoint == NULL ? WYRELOG_E_OK
         : select_checkpoint (point, select_checkpoint_data);
}
#endif

/* The macOS selection step (ADR 0006, "Restore replacement evidence").  The
 * prologue copies the Linux one, authority check for authority check, as
 * the companion step's does.  A row without evidence is refused before
 * anything is read.  Selection deletes the old ACTIVE record, the only one
 * holding the old main's evidence, so FINALIZE will rebuild that evidence
 * from the replacement evidence, the journal's old provisioning operation
 * and old main; here, while the record still exists, the rebuilt bytes
 * must be its bytes.  The old evidence is write-once (the provisioning
 * immutable trigger), so the copy loaded under the lease is its value at
 * commit.  Then the published namespace, the replacement evidence on a
 * fresh descriptor, and one policy transaction whose effect proves the
 * namespace and the old main by evidence again and requires the row's
 * evidence to be the bytes compared. */
static wyrelog_error_t
darwin_select_replacement (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const gchar *operation_uuid, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_auto (WylFactOfflineRestoreJournal) selected = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  g_autoptr (GBytes) selected_bytes = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load
          (policy, operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load
          (policy, operation_uuid, &row);
  if (rc == WYRELOG_E_OK
      && (!commit_snapshot_valid (&journal, row, expected_revision)
      || !g_str_equal (row->phase, "companion_synced")))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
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
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  /* ADR 0006: a selection whose row carries no evidence is refused, and
   * nothing is recaptured or read. */
  if (rc == WYRELOG_E_OK && (row->darwin_operation_evidence == NULL
      || g_bytes_get_size (row->darwin_operation_evidence)
      != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  GraphProvenance provenance = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
  const WylFactOfflineRestoreJournalGraph *graph = rc == WYRELOG_E_OK
      ? g_ptr_array_index (journal.graphs, 0) : NULL;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            provenance.uuid, &provenance.evidence));
  WylFactGraphDarwinOperationEvidence expected = { 0 };
  if (rc == WYRELOG_E_OK)
    memcpy (expected.bytes, g_bytes_get_data (row->darwin_operation_evidence,
        NULL), sizeof expected.bytes);
  /* What FINALIZE will rebuild, rebuilt now and compared with the record
   * selection deletes.  commit_snapshot_valid proved the journal's old
   * provisioning operation equal to the row's. */
  WylFactGraphDarwinOperationEvidence rebuilt = { 0 };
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
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_select_checkpoint ("select-darwin-before-compare");
#endif
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &expected));
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (encoded, &selected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_mark_replacement_selected
          (&selected);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&selected,
            &selected_bytes);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_select_checkpoint ("select-darwin-before-commit");
#endif
  if (rc == WYRELOG_E_OK) {
    WylPolicyOfflineRestoreRecord before = {
      .operation_uuid = journal.operation_uuid,
      .tenant_id = journal.tenant_id,
      .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
      .selected_graph_id = journal.selected_graph_id,
      .revision = journal.revision,
      .graph_count = 1,
      .journal_blob = encoded,
    };
    memcpy (before.manifest_sha256, journal.manifest_sha256, 32);
    WylPolicyOfflineRestoreRecord after = before;
    after.revision = selected.revision;
    after.journal_blob = selected_bytes;
    DarwinCompanionEffect effect = {
      .resolver = &resolver, .directory = &directory, .lease = lease,
      .runtime = runtime, .key = &key, .journal = &journal,
      .provenance = &provenance, .evidence = row->darwin_operation_evidence,
    };
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_select_with_effect (policy, row,
            &before, &after, darwin_companion_effect, &effect, &result);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK) {
      *out_committed = selected;
      memset (&selected, 0, sizeof selected);
    }
  }
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
}

/* After selection the old ACTIVE record is gone; the restore_selected
 * record carries the replacement evidence, which the row carries too (the
 * store's selection postcondition, rechecked inside each FINALIZE
 * transaction, requires them equal).  Its volume and graph directory file
 * IDs, with the journal's old provisioning operation and old main file ID,
 * rebuild the old main's evidence (ADR 0006, "Restore replacement
 * evidence"), which selection proved equal to the deleted record's.  Any
 * other record, or evidence the row does not carry, is refused.  Borrows
 * the uuid from row. */
static wyrelog_error_t
graph_selected_provenance_load (wyl_policy_store_t *policy,
    const WylFactOfflineRestoreJournal *journal,
    const WylPolicyGraphRestoreReplacementRecord *row,
    GraphProvenance *out_provenance)
{
  memset (out_provenance, 0, sizeof *out_provenance);
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (journal->graphs, 0);
  g_autoptr (GPtrArray) records = NULL;
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list_for_graph
        (policy, journal->tenant_id, journal->selected_graph_id, &records);
  WylFactGraphDarwinOperationEvidence selected = { 0 };
  if (rc == WYRELOG_E_OK && records->len != 1)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    const WylPolicyGraphProvisioningRecord *record =
        g_ptr_array_index (records, 0);
    if (record->phase != WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED
        || g_strcmp0 (record->op_uuid, row->replacement_uuid) != 0
        || g_strcmp0 (record->store_uuid, row->store_uuid) != 0
        || record->darwin_operation_evidence == NULL
        || g_bytes_get_size (record->darwin_operation_evidence)
        != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE
        || !evidence_equal (record->darwin_operation_evidence,
        row->darwin_operation_evidence))
      rc = WYRELOG_E_POLICY;
    else
      memcpy (selected.bytes,
          g_bytes_get_data (record->darwin_operation_evidence, NULL),
          sizeof selected.bytes);
  }
  if (rc == WYRELOG_E_OK
      && wyl_fact_graph_darwin_evidence_rebind (&selected,
      row->replacement_uuid, row->old_provisioning_uuid,
      graph->expected_main_identity.object, &out_provenance->evidence)
      != WYRELOG_E_OK)
    rc = WYRELOG_E_POLICY;
  if (rc != WYRELOG_E_OK) {
    memset (out_provenance, 0, sizeof *out_provenance);
    return rc;
  }
  out_provenance->uuid = row->old_provisioning_uuid;
  return WYRELOG_E_OK;
}

typedef struct
{
  WylFactGraphResolver *resolver;
  WylFactGraphDirectory *directory;
  WylFactRootWriterLease *lease;
  WylFactGraphRuntimeManager *runtime;
  const WylFactGraphKey *key;
  const WylFactOfflineRestoreJournal *journal;
  const GraphProvenance *provenance;
  GBytes *evidence;
} DarwinFinalizeEffect;

/* Inside the completing policy transaction: the row carries the bytes
 * compared before it, and the Darwin cleanup proves the old main at the
 * rollback name by the rebuilt evidence before it unlinks that name.  The
 * transaction rolls back on any failure, the unlink does not, so a failure
 * after it leaves TERMINAL with FINALIZE pending. */
static wyrelog_error_t
darwin_finalize_effect
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data)
{
  DarwinFinalizeEffect *effect = user_data;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (effect->journal->graphs, 0);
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
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (effect->lease,
            effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  return rc;
}

#ifdef WYL_TEST_HANDLE_SEAMS
static wyrelog_error_t
darwin_finalize_checkpoint (const gchar *point)
{
  return finalize_checkpoint == NULL ? WYRELOG_E_OK
         : finalize_checkpoint (point, finalize_checkpoint_data);
}
#endif

/* The macOS FINALIZE step (ADR 0006, "Restore replacement evidence").  The
 * prologue and the journal predicate copy the Linux ones; the unifdef views
 * of this file keep the Linux body unchanged, so the copy may drift, and
 * the bind-wiring guard requires a call of each authority helper here.  A
 * row without evidence is refused before anything is read.  The old main's
 * evidence is rebuilt from the restore_selected record.  A fresh call
 * requires DUAL; a pending one, which only a durable begin from DUAL
 * produces, also accepts TERMINAL.  The replacement evidence is compared on
 * a fresh descriptor on both shapes, the attempt is journaled, and one
 * policy transaction runs the cleanup and CASes FINALIZED. */
static wyrelog_error_t
darwin_finalize_selected (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const gchar *operation_uuid, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed)
{
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_auto (WylFactOfflineRestoreJournal) pending = { 0 };
  g_auto (WylFactOfflineRestoreJournal) completed = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  g_autoptr (GBytes) pending_bytes = NULL;
  g_autoptr (GBytes) completed_bytes = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  const WylFactOfflineRestoreJournalGraph *graph =
      journal.graphs != NULL && journal.graphs->len == 1
      ? g_ptr_array_index (journal.graphs, 0) : NULL;
  gboolean fresh = graph != NULL
      && graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
  if (rc == WYRELOG_E_OK
      && (journal.revision != expected_revision
      || journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION
      || !journal.replacement_selected_pending_cleanup
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || journal.policy_generation_published
      || journal.lifecycle_handoff_complete
      || graph == NULL || row == NULL
      || !g_str_equal (row->phase, "selected_pending_cleanup")
      || graph->transition_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
      || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
      || (fresh
      ? graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      : graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
      || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE)
      || g_strcmp0 (journal.operation_uuid, row->operation_uuid) != 0
      || g_strcmp0 (journal.tenant_id, row->tenant_id) != 0
      || g_strcmp0 (journal.selected_graph_id, row->graph_id) != 0
      || g_strcmp0 (graph->graph_id, row->graph_id) != 0
      || g_strcmp0 (graph->store_uuid, row->store_uuid) != 0
      || g_strcmp0 (graph->old_provisioning_uuid,
      row->old_provisioning_uuid) != 0
      || journal.destination_tenant_lifecycle_generation !=
      row->tenant_lifecycle_generation
      || journal.destination_tenant_reconciliation_generation !=
      row->tenant_reconciliation_generation
      || graph->destination_lifecycle_generation !=
      row->graph_lifecycle_generation
      || graph->destination_reconciliation_generation !=
      row->graph_reconciliation_generation))
    rc = WYRELOG_E_POLICY;
  /* ADR 0006: a row without evidence is refused before the old evidence,
   * the namespace or the main is read. */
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
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, TRUE, &key, drain_timeout_us,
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
    directory.checkpoint = finalize_checkpoint;
    directory.checkpoint_data = finalize_checkpoint_data;
  }
#endif
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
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
  if (rc == WYRELOG_E_OK && fresh
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)
    rc = WYRELOG_E_POLICY;
  WylFactGraphDarwinOperationEvidence expected = { 0 };
  if (rc == WYRELOG_E_OK)
    memcpy (expected.bytes, g_bytes_get_data (row->darwin_operation_evidence,
        NULL), sizeof expected.bytes);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_finalize_checkpoint ("finalize-darwin-before-compare");
#endif
  /* On TERMINAL this is the only proof of the new main's bytes and
   * evidence. */
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &expected));
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (encoded, &pending);
  if (rc == WYRELOG_E_OK && fresh)
    rc = wyl_fact_offline_restore_journal_begin_attempt (&pending,
            pending.selected_graph_id,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&pending,
            &pending_bytes);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK && fresh)
    rc = darwin_finalize_checkpoint ("finalize-darwin-before-begin");
#endif
  if (rc == WYRELOG_E_OK && fresh) {
    WylPolicyOfflineRestoreRecord before = {
      .operation_uuid = journal.operation_uuid,
      .tenant_id = journal.tenant_id,
      .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
      .selected_graph_id = journal.selected_graph_id,
      .revision = journal.revision,
      .graph_count = 1,
      .journal_blob = encoded,
    };
    memcpy (before.manifest_sha256, journal.manifest_sha256, 32);
    WylPolicyOfflineRestoreRecord after = before;
    after.revision = pending.revision;
    after.journal_blob = pending_bytes;
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_selected_finalize_begin (policy,
            row, &before, &after, &result);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (pending_bytes, &completed);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_complete_attempt (&completed,
            completed.selected_graph_id,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE, TRUE);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&completed,
            &completed_bytes);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_finalize_checkpoint ("finalize-darwin-before-commit");
#endif
  if (rc == WYRELOG_E_OK) {
    WylPolicyOfflineRestoreRecord before = {
      .operation_uuid = pending.operation_uuid,
      .tenant_id = pending.tenant_id,
      .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
      .selected_graph_id = pending.selected_graph_id,
      .revision = pending.revision,
      .graph_count = 1,
      .journal_blob = pending_bytes,
    };
    memcpy (before.manifest_sha256, pending.manifest_sha256, 32);
    WylPolicyOfflineRestoreRecord after = before;
    after.revision = completed.revision;
    after.journal_blob = completed_bytes;
    DarwinFinalizeEffect effect = {
      .resolver = &resolver, .directory = &directory, .lease = lease,
      .runtime = runtime, .key = &key, .journal = &pending,
      .provenance = &provenance, .evidence = row->darwin_operation_evidence,
    };
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_selected_finalize_with_effect
          (policy, row, &before, &after, darwin_finalize_effect, &effect,
            &result);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK) {
      *out_committed = completed;
      memset (&completed, 0, sizeof completed);
    }
  }
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
}

/* The macOS terminal proof of a FINALIZED selected graph restore (ADR 0006,
 * "Restore replacement evidence").  Read-only under the root writer lease
 * and quiescence.  The caller predicate, the journal and row predicate and
 * the quiescence copy the Linux ones; the unifdef views of this file keep
 * the Linux body unchanged, so the copy may drift, and the bind-wiring
 * guard requires a call of each authority helper here.  A caller journal
 * other than the stored one byte for byte, and a change between the reads,
 * is stale (BUSY); a row that disagrees with the journal is a POLICY
 * refusal, and a row without evidence is refused before the graph is
 * opened.  The old main's evidence is rebuilt from the restore_selected
 * record, whose rc passes through (its mismatches are POLICY).  Only
 * TERMINAL is accepted: DUAL, the old main proved back at the rollback
 * name, is an operator wedge.  TERMINAL proves the new main by device,
 * inode and size only, so the replacement evidence is compared on a fresh
 * descriptor.  Every locator refusal is POLICY; IO and NOMEM pass. */
static wyrelog_error_t
darwin_finalized_prove_terminal (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *finalized, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  g_autoptr (GBytes) expected_bytes = NULL;
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_encode (finalized,
          &expected_bytes);
  if (rc == WYRELOG_E_OK
      && (finalized->version !=
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION
      || finalized->scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
      || finalized->decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || !finalized->replacement_selected_pending_cleanup
      || finalized->policy_generation_published
      || finalized->lifecycle_handoff_complete || finalized->graphs == NULL
      || finalized->graphs->len != 1))
    rc = WYRELOG_E_POLICY;
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) encoded = NULL;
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
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK && (journal.revision != finalized->revision
      || !g_bytes_equal (encoded, expected_bytes)))
    rc = WYRELOG_E_BUSY;
  const WylFactOfflineRestoreJournalGraph *graph =
      journal.graphs != NULL && journal.graphs->len == 1
      ? g_ptr_array_index (journal.graphs, 0) : NULL;
  if (rc == WYRELOG_E_OK
      && (graph == NULL || row == NULL
      || !g_str_equal (row->phase, "selected_pending_cleanup")
      || g_strcmp0 (row->operation_uuid, journal.operation_uuid) != 0
      || g_strcmp0 (row->tenant_id, journal.tenant_id) != 0
      || g_strcmp0 (row->graph_id, journal.selected_graph_id) != 0
      || g_strcmp0 (graph->graph_id, row->graph_id) != 0
      || g_strcmp0 (graph->store_uuid, row->store_uuid) != 0
      || g_strcmp0 (graph->old_provisioning_uuid,
      row->old_provisioning_uuid) != 0
      || (graph->replacement_provisioning_uuid != NULL
      && g_strcmp0 (graph->replacement_provisioning_uuid,
      row->replacement_uuid) != 0)
      || journal.destination_tenant_lifecycle_generation !=
      row->tenant_lifecycle_generation
      || journal.destination_tenant_reconciliation_generation !=
      row->tenant_reconciliation_generation
      || graph->destination_lifecycle_generation !=
      row->graph_lifecycle_generation
      || graph->destination_reconciliation_generation !=
      row->graph_reconciliation_generation
      || graph->transition_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED
      || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
      || !graph->transition_terminal))
    rc = WYRELOG_E_POLICY;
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
    rc = wyl_fact_graph_runtime_manager_quiesce (runtime, &key,
            drain_timeout_us, &quiescence);
  if (rc == WYRELOG_E_NOT_FOUND) {
    rc = wyl_fact_root_writer_lease_verify (lease);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_resolver_revalidate (&resolver);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
    if (rc == WYRELOG_E_OK)
      rc = check_finalized_persisted (policy, journal.operation_uuid,
              encoded, row, &journal);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_runtime_manager_quiesce_missing_closed (runtime,
              &key, drain_timeout_us, &quiescence);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_root_writer_lease_verify (lease);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_resolver_revalidate (&resolver);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
    if (rc == WYRELOG_E_OK)
      rc = check_finalized_persisted (policy, journal.operation_uuid,
              encoded, row, &journal);
  }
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
    directory.checkpoint = finalize_checkpoint;
    directory.checkpoint_data = finalize_checkpoint_data;
  }
#endif
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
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
            &provenance.evidence, journal.operation_uuid,
            row->replacement_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity, graph->logical_bytes, &shape));
  if (rc == WYRELOG_E_OK
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  WylFactGraphDarwinOperationEvidence expected = { 0 };
  if (rc == WYRELOG_E_OK)
    memcpy (expected.bytes, g_bytes_get_data (row->darwin_operation_evidence,
        NULL), sizeof expected.bytes);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_finalize_checkpoint
          ("finalize-darwin-terminal-before-compare");
#endif
  /* The only proof of the new main's bytes and evidence. */
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_graph_directory_compare_darwin_replacement_evidence
              (&directory, row->replacement_uuid, &graph->staged_main_identity,
            graph->logical_bytes, graph->checksum, &expected));
  if (rc == WYRELOG_E_OK)
    rc = check_finalized_persisted (policy, journal.operation_uuid, encoded,
            row, &journal);
  if (rc == WYRELOG_E_OK) {
    *out_committed = journal;
    memset (&journal, 0, sizeof journal);
  }
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
}

/* The macOS replay of a SELECTED graph restore, which the select resume
 * dispatcher, shared with Linux, calls in place of
 * selected_replacement_namespace_prove (ADR 0006, "Restore replacement
 * evidence").  Read-only under the root writer lease and quiescence.  The
 * prologue copies the Linux one, authority check for authority check: a
 * journal or row other than the caller's, byte for byte, is stale (BUSY).
 * A row without evidence is refused before the graph is opened.  The old
 * main's evidence is rebuilt from the restore_selected record, whose rc
 * passes through (its mismatches are POLICY).  Only DUAL is accepted:
 * TERMINAL with a fresh SELECTED journal is an operator wedge, since only
 * FINALIZE leaves it.  DUAL proves the new main by device, inode and size
 * only, so the replacement evidence is compared on a fresh descriptor, and
 * the journal and row are re-read after the compare.  Every locator
 * refusal is POLICY; IO and NOMEM pass. */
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

typedef struct
{
  WylFactGraphResolver *resolver;
  WylFactGraphDirectory *directory;
  WylFactRootWriterLease *lease;
  WylFactGraphRuntimeManager *runtime;
  const WylFactGraphKey *key;
  const WylFactOfflineRestoreJournal *journal;
  const GraphProvenance *provenance;
  GBytes *evidence;
  const WylFactGraphDarwinOperationEvidence *expected;
} DarwinPromoteEffect;

/* Inside the fenced promote transaction, after the store's selection
 * postcondition and schema check: the row carries the bytes the call loaded,
 * the namespace is still TERMINAL, and the replacement evidence is compared
 * on a fresh descriptor.  This is the only read of the main, so nothing up
 * to the commit is accepted by device and inode alone.  The compare holds
 * the graph authority and store connection mutexes for a full SHA-256 read
 * of the main, which every store call in the process waits for; unlike the
 * earlier steps, which compare before their transaction, promotion makes
 * the evidence ACTIVE and cannot be undone, so no byte may change between
 * the compare and the commit.  Nothing on disk changes, and nothing here
 * reenters the store. */
static wyrelog_error_t
darwin_promote_effect
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data)
{
  DarwinPromoteEffect *effect = user_data;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (effect->journal->graphs, 0);
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (effect->lease, effect->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (effect->runtime, effect->key);
  if (rc == WYRELOG_E_OK && (current->darwin_operation_evidence == NULL
      || !evidence_equal (current->darwin_operation_evidence,
      effect->evidence)))
    rc = WYRELOG_E_POLICY;
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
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
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_finalize_checkpoint ("finalize-darwin-promote-before-compare");
#endif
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

/* The macOS promotion of a FINALIZED selected graph restore (ADR 0006,
 * "Restore replacement evidence").  The prologue, the journal predicate
 * (a revision mismatch is POLICY), the quiescence and the unseal tail copy
 * the Linux ones; the unifdef views of this file keep the Linux body
 * unchanged, so the copy may drift, and the bind-wiring guard requires a
 * call of each authority helper here.  A row without evidence is refused
 * before the graph is opened.  The old main's evidence is rebuilt from the
 * restore_selected record under this call's lease, and the namespace must
 * be TERMINAL: DUAL is an operator wedge.  A journal or row changed since
 * it was loaded is BUSY, at the recheck or by the store's STALE.  The
 * transaction's effect proves TERMINAL again and compares the replacement
 * evidence; the store then promotes the restore_selected record to ACTIVE
 * with its evidence and terminalizes.  No file changes.  Every locator
 * refusal is POLICY; IO and NOMEM pass. */
static wyrelog_error_t
darwin_promote_selected (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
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
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  const WylFactOfflineRestoreJournalGraph *graph =
      journal.graphs != NULL && journal.graphs->len == 1
      ? g_ptr_array_index (journal.graphs, 0) : NULL;
  if (rc == WYRELOG_E_OK
      && (journal.revision != expected_revision
      || journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || !journal.replacement_selected_pending_cleanup
      || journal.policy_generation_published
      || journal.lifecycle_handoff_complete || graph == NULL || row == NULL
      || !g_str_equal (row->phase, "selected_pending_cleanup")
      || graph->transition_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED
      || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
      || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      || !graph->transition_terminal || !graph->replay_preflighted
      || g_strcmp0 (journal.operation_uuid, row->operation_uuid) != 0
      || g_strcmp0 (journal.tenant_id, row->tenant_id) != 0
      || g_strcmp0 (journal.selected_graph_id, row->graph_id) != 0
      || g_strcmp0 (graph->graph_id, row->graph_id) != 0
      || g_strcmp0 (graph->store_uuid, row->store_uuid) != 0
      || g_strcmp0 (graph->old_provisioning_uuid,
      row->old_provisioning_uuid) != 0
      || journal.destination_tenant_lifecycle_generation !=
      row->tenant_lifecycle_generation
      || journal.destination_tenant_reconciliation_generation !=
      row->tenant_reconciliation_generation
      || graph->destination_lifecycle_generation !=
      row->graph_lifecycle_generation
      || graph->destination_reconciliation_generation !=
      row->graph_reconciliation_generation))
    rc = WYRELOG_E_POLICY;
  /* ADR 0006: a row without evidence is refused before the old evidence,
   * the namespace or the main is read. */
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
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, TRUE, &key, drain_timeout_us,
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
    directory.checkpoint = finalize_checkpoint;
    directory.checkpoint_data = finalize_checkpoint_data;
  }
#endif
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  GraphProvenance provenance = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = graph_selected_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_refusal
          (wyl_fact_offline_restore_darwin_anchor_graph (&directory, graph,
            provenance.uuid, &provenance.evidence));
  /* Fail fast: the effect proves TERMINAL again inside the transaction. */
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
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  WylFactGraphDarwinOperationEvidence expected = { 0 };
  if (rc == WYRELOG_E_OK)
    memcpy (expected.bytes, g_bytes_get_data (row->darwin_operation_evidence,
        NULL), sizeof expected.bytes);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_finalize_checkpoint ("finalize-darwin-promote-before-recheck");
#endif
  if (rc == WYRELOG_E_OK)
    rc = check_finalized_persisted (policy, operation_uuid, encoded, row,
            &journal);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = darwin_finalize_checkpoint
          ("finalize-darwin-promote-before-transaction");
#endif
  if (rc == WYRELOG_E_OK) {
    WylPolicyOfflineRestoreRecord before = {
      .operation_uuid = journal.operation_uuid,
      .tenant_id = journal.tenant_id,
      .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
      .selected_graph_id = journal.selected_graph_id,
      .revision = journal.revision,
      .graph_count = 1,
      .journal_blob = encoded,
    };
    memcpy (before.manifest_sha256, journal.manifest_sha256, 32);
    DarwinPromoteEffect effect = {
      .resolver = &resolver, .directory = &directory, .lease = lease,
      .runtime = runtime, .key = &key, .journal = &journal,
      .provenance = &provenance, .evidence = row->darwin_operation_evidence,
      .expected = &expected,
    };
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_selected_promote_with_effect
          (policy, row, &before, darwin_promote_effect, &effect, &result);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_mark_policy_published (&journal);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_mark_lifecycle_handoff (&journal);
    if (rc == WYRELOG_E_OK) {
      *out_committed = journal;
      memset (&journal, 0, sizeof journal);
    }
  }
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  if (rc == WYRELOG_E_OK)
    rc = restore_unseal_graph (policy, fact_root, runtime,
            out_committed->tenant_id, out_committed->selected_graph_id,
            drain_timeout_us);
  else {
    WylPolicyOfflineRestoreReceipt *receipt = NULL;
    wyrelog_error_t receipt_rc =
        wyl_policy_store_offline_restore_receipt_lookup (policy,
            operation_uuid, &receipt);
    if (receipt_rc == WYRELOG_E_OK && receipt != NULL
        && receipt->scope == WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH
        && receipt->final_revision == expected_revision + 2
        && g_strcmp0 (receipt->terminal_state, "committed") == 0
        /* A forced receipt is tenant-only today; this matters only if a
         * graph-scope force is ever added. */
        && !receipt->terminal_proof_forced)
      (void) restore_unseal_graph (policy, fact_root, runtime,
          journal.tenant_id, journal.selected_graph_id,
          drain_timeout_us);
    wyl_policy_offline_restore_receipt_free (receipt);
  }
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  return rc;
}

/* A refused replay of a sealed graph: closes and evicts a live runtime
 * under the root writer lease (#1569) and unseals nothing.  A missing
 * entry, or an EMPTY entry whose admission is already closed, holds no
 * engine and admits nothing, and is left as it is.  An EMPTY entry may be
 * published open before its lazy store exists, so that one is evicted.
 * POLICY, or the lease's or the eviction's error. */
static wyrelog_error_t
darwin_published_evict_sealed (const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *finalized, gint64 drain_timeout_us)
{
  WylFactRootWriterLease *root_lease = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root,
          &root_lease);
  WylFactGraphKey key = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, finalized->tenant_id,
            finalized->selected_graph_id);
  WylFactGraphRuntimeStatus current = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_get_status (runtime, &key, &current);
  if (rc == WYRELOG_E_OK && (current.state != WYL_FACT_GRAPH_RUNTIME_EMPTY
      || current.admission != WYL_FACT_GRAPH_ADMISSION_CLOSED))
    rc = restore_evict_runtime (runtime, &key, drain_timeout_us);
  wyl_fact_graph_runtime_status_clear (&current);
  if (rc == WYRELOG_E_NOT_FOUND)
    rc = WYRELOG_E_OK;
  wyl_fact_graph_key_clear (&key);
  g_clear_pointer (&root_lease, wyl_fact_root_writer_lease_release);
  return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
}

/* The macOS published proof of a promoted graph restore (ADR 0006,
 * "Restore replacement evidence").  A direct caller must pass the current
 * FINALIZED journal: anything else is refused (POLICY) before the store is
 * read.  The receipt fast path and the journal round trip copy the Linux
 * ones; the unifdef views of this file keep the Linux body unchanged, so
 * the copy may drift.  Promotion terminalizes in its own transaction, so
 * the receipt is the only durable trace of it: the journal, the row, the
 * claim and the old ACTIVE record are gone.  No receipt is POLICY, with no
 * lease, quiescence or namespace read, since promotion takes those itself;
 * a receipt that does not match the journal is POLICY.  The receipt is
 * terminal and outlives the graph's later lifecycle, so the graph must
 * still be ACTIVE and unsealed in policy, as promotion left it: anything
 * else is a stale replay (POLICY) and nothing is unsealed, but a live
 * runtime of the sealed graph is closed and evicted (#1569).  This reads only
 * the receipt and the graph authority before the unseal; the unseal reads
 * the ACTIVE evidence and opens the main by identity.  Nothing re-proves
 * TERMINAL or the main's bytes: the graph is live, and a WAL and writes are
 * legitimate.  Store errors pass through. */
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
    rc = darwin_published_evict_sealed (fact_root, runtime, finalized,
            drain_timeout_us);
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
#endif

static gboolean
sync_staged_snapshot_valid (const WylFactOfflineRestoreJournal *journal,
    const WylPolicyGraphRestoreReplacementRecord *row,
    guint64 expected_revision)
{
  if (journal->version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION
      || journal->revision != expected_revision
      || journal->scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
      || journal->decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || journal->confirmation != WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT
      || journal->manifest_trust != WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED
      || journal->policy_generation_published
      || journal->lifecycle_handoff_complete
      || journal->graphs == NULL || journal->graphs->len != 1
      || row == NULL || !g_str_equal (row->phase, "reserved")
      || row->journal_revision == 0
      || row->journal_revision > journal->revision)
    return FALSE;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (journal->graphs, 0);
  return graph != NULL && !graph->expected_main_absent
         && graph->copied && graph->checksum_verified
         && graph->identity_verified && graph->schema_verified
         && graph->replay_preflighted && !graph->resume_forbidden
         && !graph->durability_unprovable_acknowledged
         && graph->transition_state ==
         WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
         && graph->next_op ==
         WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED
         && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
         ? graph->pending_op ==
         WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED
         : graph->pending_op ==
         WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE)
         && identity_present (&graph->expected_main_identity)
         && identity_present (&graph->staged_main_identity)
         && g_strcmp0 (journal->operation_uuid, row->operation_uuid) == 0
         && g_strcmp0 (journal->tenant_id, row->tenant_id) == 0
         && g_strcmp0 (journal->selected_graph_id, row->graph_id) == 0
         && g_strcmp0 (graph->graph_id, row->graph_id) == 0
         && g_strcmp0 (graph->store_uuid, row->store_uuid) == 0
         && g_strcmp0 (graph->old_provisioning_uuid,
             row->old_provisioning_uuid) == 0
         && journal->destination_tenant_lifecycle_generation ==
         row->tenant_lifecycle_generation
         && journal->destination_tenant_reconciliation_generation ==
         row->tenant_reconciliation_generation
         && graph->destination_lifecycle_generation ==
         row->graph_lifecycle_generation
         && graph->destination_reconciliation_generation ==
         row->graph_reconciliation_generation;
}

typedef enum
{
  SYNC_STAGED_BEGIN,
  SYNC_STAGED_NOT_APPLIED,
  SYNC_STAGED_COMPLETE,
} SyncStagedJournalChange;

static wyrelog_error_t
sync_staged_journal_cas (wyl_policy_store_t *policy,
    WylFactOfflineRestoreJournal *journal, SyncStagedJournalChange change)
{
  g_autoptr (GBytes) source = NULL;
  g_autoptr (GBytes) desired_bytes = NULL;
  g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_encode (journal,
          &source);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (source, &desired);
  if (rc == WYRELOG_E_OK) {
    switch (change) {
      case SYNC_STAGED_BEGIN:
        rc = wyl_fact_offline_restore_journal_begin_attempt (&desired,
                journal->selected_graph_id,
                WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED);
        break;
      case SYNC_STAGED_NOT_APPLIED:
        rc = wyl_fact_offline_restore_journal_record_not_applied (&desired,
                journal->selected_graph_id,
                WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED);
        break;
      case SYNC_STAGED_COMPLETE:
        rc = wyl_fact_offline_restore_journal_complete_attempt (&desired,
                journal->selected_graph_id,
                WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY,
                WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN, FALSE);
        break;
    }
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&desired, &desired_bytes);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylFactOfflineRestoreStoreResult result =
      WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT;
  rc = wyl_fact_offline_restore_journal_store_cas (policy,
          journal->revision, &desired, &result, &committed);
  if (rc != WYRELOG_E_OK
      || result != WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED) {
    wyrelog_error_t original = rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
    wyl_fact_offline_restore_journal_clear (&committed);
    wyrelog_error_t observed = wyl_fact_offline_restore_journal_store_load
          (policy, journal->operation_uuid, &committed);
    if (observed != WYRELOG_E_OK)
      return original;
    rc = WYRELOG_E_OK;
  }
  g_autoptr (GBytes) committed_bytes = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&committed,
            &committed_bytes);
  if (rc != WYRELOG_E_OK
      || !g_bytes_equal (desired_bytes, committed_bytes))
    return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
  wyl_fact_offline_restore_journal_clear (journal);
  *journal = committed;
  memset (&committed, 0, sizeof committed);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
sync_staged_capture_ready (WylFactArtifactTransition *provider,
    const WylFactOfflineRestoreJournal *journal,
    const GraphProvenance *provenance,
    WylFactArtifactMainTransitionRequest *out_request,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionObservation *out_observation)
{
  *out_snapshot = NULL;
  WylFactArtifactTransitionLifecycle lifecycle = {
    .sealed = TRUE, .main_binding_live = FALSE,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) initial = NULL;
  WylFactArtifactMainTransitionObservation observation = { 0 };
  wyrelog_error_t rc = wyl_fact_artifact_transition_capture
        (provider, &lifecycle, &initial, &observation);
  if (rc != WYRELOG_E_OK)
    return rc;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (journal->graphs, 0);
  WylFactArtifactMainTransitionRequest request = {
    .operation_uuid = journal->operation_uuid,
    .directory_identity = observation.directory_identity,
    .lease_identity = observation.lease_identity,
    .expected_main_absent = FALSE,
    .expected_main_identity = graph->expected_main_identity,
    .staged_main_identity = graph->staged_main_identity,
  };
  rc = graph_capture_provisioned (provider, provenance, &request,
          WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &lifecycle,
          out_snapshot, out_observation);
  if (rc == WYRELOG_E_OK)
    *out_request = request;
  return rc;
}
#endif

wyrelog_error_t
wyl_fact_offline_restore_graph_commit_resume_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || *operation_uuid == '\0'
      || expected_revision == 0 || expected_revision >= G_MAXINT64
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__) && !defined(G_OS_WIN32)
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
  /* A graph-scope v2 journal has at most six file-operation transitions. */
  for (guint step = 0; step < 7; step++) {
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
        || record->scope != WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH
        || !g_bytes_equal (canonical, record->journal_blob)
        || (expected_state != NULL
        && !g_bytes_equal (canonical, expected_state))))
      rc = WYRELOG_E_BUSY;
    wyl_policy_offline_restore_record_free (record);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION
        || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
        || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
        || journal.confirmation !=
        WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT
        || journal.manifest_trust !=
        WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED
        || journal.graphs == NULL || journal.graphs->len != 1
        || journal.policy_generation_published
        || journal.lifecycle_handoff_complete
        || g_strcmp0 (journal.operation_uuid, operation_uuid) != 0)
      return WYRELOG_E_POLICY;
    WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, 0);
    if (graph == NULL || graph->expected_main_absent || !graph->copied
        || !graph->checksum_verified || !graph->identity_verified
        || !graph->schema_verified || !graph->replay_preflighted
        || graph->transition_terminal || graph->resume_forbidden
        || graph->durability_unprovable_acknowledged)
      return WYRELOG_E_POLICY;
    if (graph->transition_state ==
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
        && graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
        && graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
        && graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED) {
      *out_committed = journal;
      memset (&journal, 0, sizeof journal);
      return WYRELOG_E_OK;
    }
    if (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN) {
      if (graph->pending_op != graph->next_op)
        return WYRELOG_E_POLICY;
    } else if (graph->pending_op !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE)
      return WYRELOG_E_POLICY;
    gint64 remaining = drain_timeout_us;
    if (deadline > 0) {
      remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        return WYRELOG_E_BUSY;
    }
    g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
    switch (graph->next_op) {
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED:
        rc = wyl_fact_offline_restore_graph_commit_sync_staged_run
              (policy, fact_root, runtime, operation_uuid, revision,
                remaining, &committed);
        break;
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN:
        rc = wyl_fact_offline_restore_graph_commit_retain_run
              (policy, fact_root, runtime, operation_uuid, revision,
                remaining, &committed);
        break;
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE:
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR:
        rc = wyl_fact_offline_restore_graph_commit_sync_retained_run
              (policy, fact_root, runtime, operation_uuid, revision,
                remaining, &committed);
        break;
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH:
      case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR:
        rc = wyl_fact_offline_restore_graph_commit_publish_run
              (policy, fact_root, runtime, operation_uuid, revision,
                remaining, &committed);
        break;
      default:
        return WYRELOG_E_POLICY;
    }
    if (rc != WYRELOG_E_OK)
      return rc;
    if (committed.revision <= revision || committed.revision >= G_MAXINT64)
      return WYRELOG_E_POLICY;
    g_clear_pointer (&expected_state, g_bytes_unref);
    rc = wyl_fact_offline_restore_journal_encode (&committed,
            &expected_state);
    if (rc != WYRELOG_E_OK)
      return rc;
    revision = committed.revision;
  }
  return WYRELOG_E_POLICY;
#endif
}

wyrelog_error_t
wyl_fact_offline_restore_graph_commit_sync_staged_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__) && !defined(G_OS_WIN32)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  WylFactArtifactTransition *provider = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  GraphProvenance provenance = { 0 };
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  if (rc == WYRELOG_E_OK && !sync_staged_snapshot_valid (&journal, row,
      expected_revision))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory,
            g_ptr_array_index (journal.graphs, 0), provenance.uuid,
            &provenance.evidence);
#endif
  WylFactArtifactTransitionCapability capability = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_probe_capability (&directory,
            operation_uuid, &capability);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            lease, operation_uuid, &capability, &provider);
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  if (rc == WYRELOG_E_OK
      && ((WylFactOfflineRestoreJournalGraph *)
      g_ptr_array_index (journal.graphs, 0))->attempt !=
      WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN) {
    WylFactArtifactMainTransitionRequest request = { 0 };
    g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
    WylFactArtifactMainTransitionObservation observation = { 0 };
    rc = sync_staged_capture_ready (provider, &journal, &provenance,
            &request, &snapshot, &observation);
    if (rc == WYRELOG_E_OK)
      rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
    if (rc == WYRELOG_E_OK)
      rc = sync_staged_journal_cas (policy, &journal, SYNC_STAGED_BEGIN);
    if (rc == WYRELOG_E_OK) {
      g_clear_pointer (&encoded, g_bytes_unref);
      rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
    }
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK && sync_staged_checkpoint != NULL)
      rc = sync_staged_checkpoint ("restore-sync-staged-after-begin",
              sync_staged_checkpoint_data);
#endif
  }
  WylFactArtifactMainTransitionRequest request = { 0 };
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation before = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  if (rc == WYRELOG_E_OK)
    rc = sync_staged_capture_ready (provider, &journal, &provenance,
            &request, &snapshot, &before);
  g_autoptr (WylFactArtifactMainTransition) transition = NULL;
  WylFactArtifactMainTransitionResult transition_result = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
            &before, &transition_result, &transition);
  if (rc == WYRELOG_E_OK
      && (transition == NULL || transition_result.state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
      || transition_result.next_op !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_main_transition_authorize (transition,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
            &before, &transition_result);
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  WylFactArtifactMainTransitionEffect effect =
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = graph_execute_provisioned (provider, &provenance, &request,
            &before, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
            &effect, &durability);
  if (rc == WYRELOG_E_OK
      && effect == WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED)
    rc = sync_staged_journal_cas (policy, &journal,
            SYNC_STAGED_NOT_APPLIED);
  else if (rc == WYRELOG_E_OK
      && (effect != WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
      || durability.staged_file !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN))
    rc = WYRELOG_E_BUSY;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK && effect ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
      && sync_staged_checkpoint != NULL)
    rc = sync_staged_checkpoint ("restore-sync-staged-after-fsync",
            sync_staged_checkpoint_data);
#endif
  WylFactArtifactMainTransitionObservation after = { 0 };
  g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
  if (rc == WYRELOG_E_OK && effect ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED)
    rc = sync_staged_capture_ready (provider, &journal, &provenance,
            &request, &snapshot, &after);
  if (rc == WYRELOG_E_OK && effect ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED) {
    after.durability = durability;
    rc = wyl_fact_artifact_main_transition_record (transition,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED, effect,
            &after, &transition_result);
  }
  if (rc == WYRELOG_E_OK && effect ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
      && (transition_result.state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
      || transition_result.next_op !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && effect ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED)
    rc = sync_staged_journal_cas (policy, &journal, SYNC_STAGED_COMPLETE);
  if (rc == WYRELOG_E_OK && effect ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED) {
    *out_committed = journal;
    memset (&journal, 0, sizeof journal);
  } else if (rc == WYRELOG_E_OK)
    rc = WYRELOG_E_BUSY;
  wyl_fact_artifact_transition_free (provider);
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
#endif
}

#if defined(__linux__) || defined(__APPLE__) || defined(G_OS_WIN32)
typedef struct
{
  WylFactArtifactTransition *provider;
  const WylFactOfflineRestoreJournal *journal;
  const GraphProvenance *provenance;
} RetainEffectContext;

static wyrelog_error_t
early_commit_begin (wyl_policy_store_t *policy,
    WylFactOfflineRestoreJournal *journal,
    WylFactArtifactMainTransitionOp operation)
{
  g_autoptr (GBytes) source = NULL;
  g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_encode (journal,
          &source);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (source, &desired);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_begin_attempt (&desired,
            journal->selected_graph_id, operation);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylFactOfflineRestoreStoreResult result =
      WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT;
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  rc = wyl_fact_offline_restore_journal_store_cas (policy,
          journal->revision, &desired, &result, &committed);
  if (rc != WYRELOG_E_OK || result !=
      WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED)
    return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
  wyl_fact_offline_restore_journal_clear (journal);
  *journal = committed;
  memset (&committed, 0, sizeof committed);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
retain_capture (WylFactArtifactTransition *provider,
    const WylFactOfflineRestoreJournal *journal,
    const GraphProvenance *provenance,
    WylFactGraphProvisionedRestoreSlot slot,
    WylFactArtifactMainTransitionRequest *out_request,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionObservation *out_observation)
{
  WylFactArtifactTransitionLifecycle lifecycle = {
    .sealed = TRUE, .main_binding_live = FALSE,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) preliminary = NULL;
  WylFactArtifactMainTransitionObservation observed = { 0 };
  wyrelog_error_t rc = wyl_fact_artifact_transition_capture
        (provider, &lifecycle, &preliminary, &observed);
  if (rc != WYRELOG_E_OK)
    return rc;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (journal->graphs, 0);
  WylFactArtifactMainTransitionRequest request = {
    .operation_uuid = journal->operation_uuid,
    .directory_identity = observed.directory_identity,
    .lease_identity = observed.lease_identity,
    .expected_main_absent = FALSE,
    .expected_main_identity = graph->expected_main_identity,
    .staged_main_identity = graph->staged_main_identity,
  };
  rc = graph_capture_provisioned (provider, provenance, &request, slot,
          &lifecycle, out_snapshot, out_observation);
  if (rc == WYRELOG_E_OK)
    *out_request = request;
  return rc;
}

static wyrelog_error_t
retain_effect (const WylPolicyGraphRestoreReplacementRecord *row,
    gpointer user_data)
{
  RetainEffectContext *context = user_data;
  WylFactArtifactTransition *provider = context->provider;
  const WylFactOfflineRestoreJournal *journal = context->journal;
  const GraphProvenance *provenance = context->provenance;
  /* The provenance was read before the transaction; the row is the one
   * the transaction holds. */
  if (g_strcmp0 (row->old_provisioning_uuid, provenance->uuid) != 0)
    return WYRELOG_E_BUSY;
  WylFactArtifactTransitionLifecycle lifecycle = {
    .sealed = TRUE, .main_binding_live = FALSE,
  };
  g_autoptr (WylFactArtifactInventorySnapshot) initial = NULL;
  WylFactArtifactMainTransitionObservation first = { 0 };
  wyrelog_error_t rc = wyl_fact_artifact_transition_capture
        (provider, &lifecycle, &initial, &first);
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean ready = first.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN]
      .present;
  WylFactGraphProvisionedRestoreSlot slot = ready
    ? WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
    : WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK;
  WylFactArtifactMainTransitionRequest request = { 0 };
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation before = { 0 };
  rc = retain_capture (provider, journal, provenance,
          slot, &request, &snapshot, &before);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (WylFactArtifactMainTransition) transition = NULL;
  WylFactArtifactMainTransitionResult result = { 0 };
  rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
          &before, &result, &transition);
  if (rc != WYRELOG_E_OK || transition == NULL)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  if (ready) {
    if (result.state != WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
        || result.next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED)
      return WYRELOG_E_POLICY;
    rc = wyl_fact_artifact_main_transition_authorize (transition,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
            &before, &result);
    WylFactArtifactMainTransitionEffect effect =
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
    WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = graph_execute_provisioned (provider, provenance, &request,
              &before, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
              &effect, &durability);
    if (rc != WYRELOG_E_OK || effect !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
        || durability.staged_file !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
      return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
    g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
    WylFactArtifactMainTransitionObservation synced = { 0 };
    rc = retain_capture (provider, journal, provenance,
            slot, &request, &snapshot, &synced);
    if (rc == WYRELOG_E_OK) {
      synced.durability = durability;
      rc = wyl_fact_artifact_main_transition_record (transition,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
              effect, &synced, &result);
    }
    if (rc != WYRELOG_E_OK || result.next_op !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN)
      return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
    rc = wyl_fact_artifact_main_transition_authorize (transition,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN,
            &synced, &result);
    if (rc == WYRELOG_E_OK)
      rc = graph_execute_provisioned (provider, provenance, &request,
              &synced, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN,
              &effect, &durability);
    if (rc != WYRELOG_E_OK || effect !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED)
      return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
#ifdef WYL_TEST_HANDLE_SEAMS
    if (retain_checkpoint != NULL) {
      rc = retain_checkpoint ("restore-retain-after-rename",
              retain_checkpoint_data);
      if (rc != WYRELOG_E_OK)
        return rc;
    }
#endif
  } else if (result.state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED)
    return WYRELOG_E_POLICY;

  g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
  WylFactArtifactMainTransitionObservation retained = { 0 };
  rc = retain_capture (provider, journal, provenance,
          WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
          &request, &snapshot, &retained);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylFactArtifactMainTransitionEffect sync_effect =
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  WylFactArtifactMainTransitionDurabilityEvidence sync_durability = { 0 };
  rc = graph_execute_provisioned (provider, provenance, &request,
          &retained, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
          &sync_effect, &sync_durability);
  if (rc != WYRELOG_E_OK || sync_effect !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
      || sync_durability.directory_after_retain !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
    return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (retain_checkpoint != NULL) {
    rc = retain_checkpoint ("restore-retain-after-fsync",
            retain_checkpoint_data);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
#endif
  g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
  rc = retain_capture (provider, journal, provenance,
          WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
          &request, &snapshot, &retained);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (WylFactArtifactMainTransition) verified = NULL;
  WylFactArtifactMainTransitionResult verified_result = { 0 };
  rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
          &retained, &verified_result, &verified);
  return rc == WYRELOG_E_OK
         && verified_result.state ==
         WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
    ? WYRELOG_E_OK : (rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc);
}
#endif

wyrelog_error_t
wyl_fact_offline_restore_graph_commit_retain_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__) && !defined(G_OS_WIN32)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  WylFactArtifactTransition *provider = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  GraphProvenance provenance = { 0 };
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  if (rc == WYRELOG_E_OK) {
    const WylFactOfflineRestoreJournalGraph *graph =
        journal.graphs != NULL && journal.graphs->len == 1
        ? g_ptr_array_index (journal.graphs, 0) : NULL;
    if (journal.revision != expected_revision
        || !(graph != NULL
        && journal.version == WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION
        && journal.scope == WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
        && journal.decision == WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
        && journal.confirmation == WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT
        && journal.manifest_trust == WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED
        && !journal.policy_generation_published
        && !journal.lifecycle_handoff_complete
        && row != NULL && g_str_equal (row->phase, "reserved")
        && graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY
        && graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN
        && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
        ? graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN
        : graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE)
        && graph->copied && graph->checksum_verified
        && graph->identity_verified && graph->schema_verified
        && graph->replay_preflighted && !graph->resume_forbidden
        && identity_present (&graph->expected_main_identity)
        && identity_present (&graph->staged_main_identity)
        && g_strcmp0 (graph->old_provisioning_uuid,
        row->old_provisioning_uuid) == 0
        && g_strcmp0 (graph->store_uuid, row->store_uuid) == 0))
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory,
            g_ptr_array_index (journal.graphs, 0), provenance.uuid,
            &provenance.evidence);
#endif
  WylFactArtifactTransitionCapability capability = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_probe_capability (&directory,
            operation_uuid, &capability);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            lease, operation_uuid, &capability, &provider);
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  WylFactOfflineRestoreJournalGraph *graph = rc == WYRELOG_E_OK
    ? g_ptr_array_index (journal.graphs, 0) : NULL;
  if (rc == WYRELOG_E_OK
      && graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN)
    rc = early_commit_begin (policy, &journal,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK && retain_checkpoint != NULL)
    rc = retain_checkpoint ("restore-retain-after-begin",
            retain_checkpoint_data);
#endif
  if (rc == WYRELOG_E_OK) {
    g_clear_pointer (&encoded, g_bytes_unref);
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  }
  /* The filesystem effect is authorized by the pinned policy transaction. */
  if (rc == WYRELOG_E_OK) {
    g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
    rc = wyl_fact_offline_restore_journal_decode (encoded, &desired);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_complete_attempt (&desired,
              journal.selected_graph_id,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE,
              FALSE);
    g_autoptr (GBytes) desired_bytes = NULL;
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_encode (&desired,
              &desired_bytes);
    if (rc == WYRELOG_E_OK) {
      WylPolicyOfflineRestoreRecord pending = {
        .operation_uuid = journal.operation_uuid,
        .tenant_id = journal.tenant_id,
        .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
        .selected_graph_id = journal.selected_graph_id,
        .revision = journal.revision,
        .graph_count = 1,
        .journal_blob = encoded,
      };
      memcpy (pending.manifest_sha256, journal.manifest_sha256, 32);
      WylPolicyOfflineRestoreRecord completed = pending;
      completed.revision = desired.revision;
      completed.journal_blob = desired_bytes;
      RetainEffectContext context = { provider, &journal, &provenance };
      WylPolicyOfflineRestoreStoreResult result =
          WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
      rc = wyl_policy_store_graph_restore_retain_with_effect (policy,
              row, &pending, &completed, retain_effect, &context, &result);
      if (rc == WYRELOG_E_OK
          && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
        rc = WYRELOG_E_BUSY;
      if (rc == WYRELOG_E_OK) {
        *out_committed = desired;
        memset (&desired, 0, sizeof desired);
      }
    }
  }
  wyl_fact_artifact_transition_free (provider);
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
#endif
}

#if defined(__linux__) || defined(__APPLE__) || defined(G_OS_WIN32)
typedef struct
{
  WylFactArtifactTransition *provider;
  const WylFactOfflineRestoreJournal *journal;
  const GraphProvenance *provenance;
  WylFactArtifactMainTransitionOp target;
} SyncRetainedEffectContext;

static wyrelog_error_t
sync_retained_effect (const WylPolicyGraphRestoreReplacementRecord *row,
    gpointer user_data)
{
  SyncRetainedEffectContext *context = user_data;
  /* The provenance was read before the transaction; the row is the one
   * the transaction holds. */
  if (g_strcmp0 (row->old_provisioning_uuid,
      context->provenance->uuid) != 0)
    return WYRELOG_E_BUSY;
  WylFactArtifactMainTransitionRequest request = { 0 };
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation observation = { 0 };
  wyrelog_error_t rc = retain_capture (context->provider, context->journal,
          context->provenance,
          WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
          &request, &snapshot, &observation);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (WylFactArtifactMainTransition) transition = NULL;
  WylFactArtifactMainTransitionResult result = { 0 };
  rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
          &observation, &result, &transition);
  if (rc != WYRELOG_E_OK || transition == NULL
      || result.state != WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
      || result.next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;

  const WylFactArtifactMainTransitionOp sequence[] = {
    WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
    WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE,
    WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
  };
  const guint count = context->target ==
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE ? 2 : 3;
  for (guint i = 0; i < count; i++) {
    WylFactArtifactMainTransitionOp operation = sequence[i];
    if (result.next_op != operation)
      return WYRELOG_E_POLICY;
    rc = wyl_fact_artifact_main_transition_authorize (transition,
            operation, &observation, &result);
    WylFactArtifactMainTransitionEffect effect =
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
    WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = graph_execute_provisioned (context->provider,
              context->provenance, &request, &observation, operation,
              &effect, &durability);
    WylFactArtifactMainTransitionDurability proven = i == 0
      ? durability.staged_file : i == 1
      ? durability.rollback_file : durability.directory_after_retain;
    if (rc != WYRELOG_E_OK || effect !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
        || proven != WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
      return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
#ifdef WYL_TEST_HANDLE_SEAMS
    if (operation == context->target && sync_retained_checkpoint != NULL) {
      rc = sync_retained_checkpoint ("restore-sync-retained-after-fsync",
              sync_retained_checkpoint_data);
      if (rc != WYRELOG_E_OK)
        return rc;
    }
#endif
    g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
    WylFactArtifactMainTransitionObservation after = { 0 };
    rc = retain_capture (context->provider, context->journal,
            context->provenance,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
            &request, &snapshot, &after);
    if (rc != WYRELOG_E_OK)
      return rc;
    after.durability = durability;
    rc = wyl_fact_artifact_main_transition_record (transition, operation,
            effect, &after, &result);
    if (rc != WYRELOG_E_OK
        || result.state != WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED)
      return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
    observation = after;
  }
  if (result.next_op != (count == 2
      ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR
      : WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH))
    return WYRELOG_E_POLICY;
  g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
  rc = retain_capture (context->provider, context->journal,
          context->provenance,
          WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
          &request, &snapshot, &observation);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (WylFactArtifactMainTransition) verified = NULL;
  WylFactArtifactMainTransitionResult verified_result = { 0 };
  rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
          &observation, &verified_result, &verified);
  return rc == WYRELOG_E_OK
         && verified_result.state ==
         WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
    ? WYRELOG_E_OK : (rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc);
}
#endif

wyrelog_error_t
wyl_fact_offline_restore_graph_commit_sync_retained_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__) && !defined(G_OS_WIN32)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  WylFactArtifactTransition *provider = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  GraphProvenance provenance = { 0 };
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  if (rc == WYRELOG_E_OK) {
    const WylFactOfflineRestoreJournalGraph *graph =
        journal.graphs != NULL && journal.graphs->len == 1
        ? g_ptr_array_index (journal.graphs, 0) : NULL;
    if (journal.revision != expected_revision
        || !(graph != NULL
        && journal.version == WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION
        && journal.scope == WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
        && journal.decision == WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
        && journal.confirmation == WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT
        && journal.manifest_trust == WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED
        && !journal.policy_generation_published
        && !journal.lifecycle_handoff_complete
        && row != NULL && g_str_equal (row->phase, "reserved")
        && graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
        && (graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE
        || graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR)
        && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
        ? graph->pending_op == graph->next_op
        : graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE)
        && graph->copied && graph->checksum_verified
        && graph->identity_verified && graph->schema_verified
        && graph->replay_preflighted && !graph->resume_forbidden
        && identity_present (&graph->expected_main_identity)
        && identity_present (&graph->staged_main_identity)
        && g_strcmp0 (graph->old_provisioning_uuid,
        row->old_provisioning_uuid) == 0
        && g_strcmp0 (graph->store_uuid, row->store_uuid) == 0))
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory,
            g_ptr_array_index (journal.graphs, 0), provenance.uuid,
            &provenance.evidence);
#endif
  WylFactArtifactTransitionCapability capability = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_probe_capability (&directory,
            operation_uuid, &capability);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            lease, operation_uuid, &capability, &provider);
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  WylFactOfflineRestoreJournalGraph *graph = rc == WYRELOG_E_OK
    ? g_ptr_array_index (journal.graphs, 0) : NULL;
  WylFactArtifactMainTransitionOp operation = rc == WYRELOG_E_OK
    ? graph->next_op : WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE;
  if (rc == WYRELOG_E_OK
      && graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN)
    rc = early_commit_begin (policy, &journal, operation);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK && sync_retained_checkpoint != NULL)
    rc = sync_retained_checkpoint ("restore-sync-retained-after-begin",
            sync_retained_checkpoint_data);
#endif
  if (rc == WYRELOG_E_OK) {
    g_clear_pointer (&encoded, g_bytes_unref);
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  }
  /* The filesystem effect is authorized by the pinned policy transaction. */
  if (rc == WYRELOG_E_OK) {
    g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
    rc = wyl_fact_offline_restore_journal_decode (encoded, &desired);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_complete_attempt (&desired,
              journal.selected_graph_id,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED,
              operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE
              ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR
              : WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH, FALSE);
    g_autoptr (GBytes) desired_bytes = NULL;
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_encode (&desired,
              &desired_bytes);
    if (rc == WYRELOG_E_OK) {
      WylPolicyOfflineRestoreRecord pending = {
        .operation_uuid = journal.operation_uuid,
        .tenant_id = journal.tenant_id,
        .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
        .selected_graph_id = journal.selected_graph_id,
        .revision = journal.revision,
        .graph_count = 1,
        .journal_blob = encoded,
      };
      memcpy (pending.manifest_sha256, journal.manifest_sha256, 32);
      WylPolicyOfflineRestoreRecord completed = pending;
      completed.revision = desired.revision;
      completed.journal_blob = desired_bytes;
      SyncRetainedEffectContext context = {
        provider, &journal, &provenance, operation,
      };
      WylPolicyOfflineRestoreStoreResult result =
          WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
      rc = wyl_policy_store_graph_restore_sync_retained_with_effect
            (policy, row, &pending, &completed, operation,
              sync_retained_effect, &context, &result);
      if (rc == WYRELOG_E_OK
          && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
        rc = WYRELOG_E_BUSY;
      if (rc == WYRELOG_E_OK) {
        *out_committed = desired;
        memset (&desired, 0, sizeof desired);
      }
    }
  }
  wyl_fact_artifact_transition_free (provider);
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
#endif
}

#if defined(__linux__) || defined(__APPLE__) || defined(G_OS_WIN32)
typedef struct
{
  WylFactArtifactTransition *provider;
  const WylFactOfflineRestoreJournal *journal;
  const GraphProvenance *provenance;
  WylFactArtifactMainTransitionOp target;
} PublishEffectContext;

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

static wyrelog_error_t
publish_effect (const WylPolicyGraphRestoreReplacementRecord *row,
    gpointer user_data)
{
  PublishEffectContext *context = user_data;
  /* The provenance was read before the transaction; the row is the one
   * the transaction holds. */
  if (g_strcmp0 (row->old_provisioning_uuid,
      context->provenance->uuid) != 0)
    return WYRELOG_E_BUSY;
  WylFactArtifactMainTransitionRequest request = { 0 };
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation observation = { 0 };
  wyrelog_error_t rc = publish_capture (context, &request,
          &snapshot, &observation);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (WylFactArtifactMainTransition) transition = NULL;
  WylFactArtifactMainTransitionResult result = { 0 };
  rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
          &observation, &result, &transition);
  if (rc != WYRELOG_E_OK || transition == NULL)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;

  if (context->target == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH
      && result.state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED) {
    const WylFactArtifactMainTransitionOp prerequisites[] = {
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
    };
    for (guint i = 0; i < G_N_ELEMENTS (prerequisites); i++) {
      WylFactArtifactMainTransitionOp operation = prerequisites[i];
      if (result.next_op != operation)
        return WYRELOG_E_POLICY;
      rc = wyl_fact_artifact_main_transition_authorize (transition,
              operation, &observation, &result);
      WylFactArtifactMainTransitionEffect effect =
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
      WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
      if (rc == WYRELOG_E_OK)
        rc = graph_execute_provisioned
              (context->provider, context->provenance, &request,
                &observation, operation, &effect, &durability);
      WylFactArtifactMainTransitionDurability proven = i == 0
        ? durability.staged_file : i == 1
        ? durability.rollback_file : durability.directory_after_retain;
      if (rc != WYRELOG_E_OK || effect !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
          || proven != WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
        return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
      g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
      WylFactArtifactMainTransitionObservation after = { 0 };
      rc = publish_capture (context, &request, &snapshot, &after);
      if (rc != WYRELOG_E_OK)
        return rc;
      after.durability = durability;
      rc = wyl_fact_artifact_main_transition_record (transition, operation,
              effect, &after, &result);
      if (rc != WYRELOG_E_OK || result.state !=
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED)
        return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
      observation = after;
    }
    if (result.next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH)
      return WYRELOG_E_POLICY;
    rc = wyl_fact_artifact_main_transition_authorize (transition,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,
            &observation, &result);
    WylFactArtifactMainTransitionEffect rename_effect =
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
    WylFactArtifactMainTransitionDurabilityEvidence rename_durability = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = graph_execute_provisioned
            (context->provider, context->provenance, &request,
              &observation, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,
              &rename_effect, &rename_durability);
    if (rc != WYRELOG_E_OK || rename_effect !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED)
      return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
#ifdef WYL_TEST_HANDLE_SEAMS
    if (publish_checkpoint != NULL) {
      rc = publish_checkpoint ("restore-publish-after-rename",
              publish_checkpoint_data);
      if (rc != WYRELOG_E_OK)
        return rc;
    }
#endif
    g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
    WylFactArtifactMainTransitionObservation after = { 0 };
    rc = publish_capture (context, &request, &snapshot, &after);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_main_transition_record (transition,
              WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH, rename_effect,
              &after, &result);
    if (rc != WYRELOG_E_OK || result.state !=
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED)
      return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
    observation = after;
  } else if (result.state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED)
    return WYRELOG_E_POLICY;

  if (result.next_op !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR)
    return WYRELOG_E_POLICY;
  rc = wyl_fact_artifact_main_transition_authorize (transition,
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
          &observation, &result);
  WylFactArtifactMainTransitionEffect sync_effect =
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  WylFactArtifactMainTransitionDurabilityEvidence sync_durability = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = graph_execute_provisioned
          (context->provider, context->provenance, &request,
            &observation,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
            &sync_effect, &sync_durability);
  if (rc != WYRELOG_E_OK || sync_effect !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
      || sync_durability.directory_after_publish !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN)
    return rc == WYRELOG_E_OK ? WYRELOG_E_BUSY : rc;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (publish_checkpoint != NULL) {
    rc = publish_checkpoint ("restore-publish-after-fsync",
            publish_checkpoint_data);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
#endif
  g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
  WylFactArtifactMainTransitionObservation after_sync = { 0 };
  rc = publish_capture (context, &request, &snapshot, &after_sync);
  if (rc != WYRELOG_E_OK)
    return rc;
  after_sync.durability = sync_durability;
  rc = wyl_fact_artifact_main_transition_record (transition,
          WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
          sync_effect, &after_sync, &result);
  if (rc != WYRELOG_E_OK || result.state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
  rc = publish_capture (context, &request, &snapshot, &observation);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (WylFactArtifactMainTransition) verified = NULL;
  WylFactArtifactMainTransitionResult verified_result = { 0 };
  rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
          &observation, &verified_result, &verified);
  return rc == WYRELOG_E_OK && verified_result.state ==
         WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED
    ? WYRELOG_E_OK : (rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc);
}
#endif

wyrelog_error_t
wyl_fact_offline_restore_graph_commit_publish_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__) && !defined(G_OS_WIN32)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  WylFactArtifactTransition *provider = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  GraphProvenance provenance = { 0 };
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  if (rc == WYRELOG_E_OK) {
    const WylFactOfflineRestoreJournalGraph *graph =
        journal.graphs != NULL && journal.graphs->len == 1
        ? g_ptr_array_index (journal.graphs, 0) : NULL;
    if (journal.revision != expected_revision
        || !(graph != NULL
        && journal.version == WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION
        && journal.scope == WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
        && journal.decision == WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
        && journal.confirmation == WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT
        && journal.manifest_trust == WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED
        && !journal.policy_generation_published
        && !journal.lifecycle_handoff_complete
        && row != NULL && g_str_equal (row->phase, "reserved")
        && ((graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED
        && graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH)
        || (graph->transition_state == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED
        && graph->next_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR))
        && (graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
        ? graph->pending_op == graph->next_op
        : graph->pending_op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE)
        && graph->copied && graph->checksum_verified
        && graph->identity_verified && graph->schema_verified
        && graph->replay_preflighted && !graph->resume_forbidden
        && identity_present (&graph->expected_main_identity)
        && identity_present (&graph->staged_main_identity)
        && g_strcmp0 (graph->old_provisioning_uuid,
        row->old_provisioning_uuid) == 0
        && g_strcmp0 (graph->store_uuid, row->store_uuid) == 0))
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = check_policy (policy, &journal, row);
  if (rc == WYRELOG_E_OK)
    rc = graph_provenance_load (policy, &journal, row, &provenance);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, FALSE, &key, drain_timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_darwin_anchor_graph (&directory,
            g_ptr_array_index (journal.graphs, 0), provenance.uuid,
            &provenance.evidence);
#endif
  WylFactArtifactTransitionCapability capability = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_probe_capability (&directory,
            operation_uuid, &capability);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_open (&resolver, &directory,
            lease, operation_uuid, &capability, &provider);
  if (rc == WYRELOG_E_OK)
    rc = check_persisted (policy, operation_uuid, encoded, row, &journal);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  WylFactOfflineRestoreJournalGraph *graph = rc == WYRELOG_E_OK
    ? g_ptr_array_index (journal.graphs, 0) : NULL;
  WylFactArtifactMainTransitionOp operation = rc == WYRELOG_E_OK
    ? graph->next_op : WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE;
  if (rc == WYRELOG_E_OK
      && graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN)
    rc = early_commit_begin (policy, &journal, operation);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK && publish_checkpoint != NULL)
    rc = publish_checkpoint ("restore-publish-after-begin",
            publish_checkpoint_data);
#endif
  if (rc == WYRELOG_E_OK) {
    g_clear_pointer (&encoded, g_bytes_unref);
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  }
  /* The filesystem effect is authorized by the pinned policy transaction. */
  if (rc == WYRELOG_E_OK) {
    g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
    rc = wyl_fact_offline_restore_journal_decode (encoded, &desired);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_complete_attempt (&desired,
              journal.selected_graph_id,
              operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH
              ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED
              : WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE,
              operation == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH
              ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR
              : WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE, FALSE);
    g_autoptr (GBytes) desired_bytes = NULL;
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_encode (&desired,
              &desired_bytes);
    if (rc == WYRELOG_E_OK) {
      WylPolicyOfflineRestoreRecord pending = {
        .operation_uuid = journal.operation_uuid,
        .tenant_id = journal.tenant_id,
        .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
        .selected_graph_id = journal.selected_graph_id,
        .revision = journal.revision,
        .graph_count = 1,
        .journal_blob = encoded,
      };
      memcpy (pending.manifest_sha256, journal.manifest_sha256, 32);
      WylPolicyOfflineRestoreRecord completed = pending;
      completed.revision = desired.revision;
      completed.journal_blob = desired_bytes;
      PublishEffectContext context = {
        provider, &journal, &provenance, operation,
      };
      WylPolicyOfflineRestoreStoreResult result =
          WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
      rc = wyl_policy_store_graph_restore_publish_with_effect
            (policy, row, &pending, &completed, operation,
              publish_effect, &context, &result);
      if (rc == WYRELOG_E_OK
          && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
        rc = WYRELOG_E_BUSY;
      if (rc == WYRELOG_E_OK) {
        *out_committed = desired;
        memset (&desired, 0, sizeof desired);
      }
    }
  }
  wyl_fact_artifact_transition_free (provider);
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
#endif
}

#ifdef __linux__
typedef struct
{
  WylFactGraphResolver *resolver;
  WylFactGraphDirectory *directory;
  WylFactRootWriterLease *lease;
  WylFactGraphRuntimeManager *runtime;
  WylFactGraphKey *key;
  const WylFactOfflineRestoreJournal *journal;
} FinalizeEffectContext;

static wyrelog_error_t
finalize_selected_effect
  (const WylPolicyGraphRestoreReplacementRecord *row, gpointer user_data)
{
  FinalizeEffectContext *context = user_data;
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (context->journal->graphs, 0);
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (context->lease, context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (context->runtime, context->key);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_execute
          (context->resolver, context->directory, context->lease,
            row->old_provisioning_uuid, row->operation_uuid,
            row->replacement_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity);
  return rc;
}
#endif

#ifdef __APPLE__
static wyrelog_error_t darwin_finalize_selected (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const gchar *operation_uuid, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);
#endif
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_finalize_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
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
  WylFactRootWriterLease *lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphKey key = { 0 };
  WylFactGraphQuiescenceToken *quiescence = NULL;
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_auto (WylFactOfflineRestoreJournal) pending = { 0 };
  g_auto (WylFactOfflineRestoreJournal) completed = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  g_autoptr (GBytes) pending_bytes = NULL;
  g_autoptr (GBytes) completed_bytes = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_acquire (fact_root, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_bind_fact_root_authorized (policy, fact_root, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  const WylFactOfflineRestoreJournalGraph *graph =
      journal.graphs != NULL && journal.graphs->len == 1
      ? g_ptr_array_index (journal.graphs, 0) : NULL;
  gboolean fresh = graph != NULL
      && graph->attempt == WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
  if (rc == WYRELOG_E_OK
      && (journal.revision != expected_revision
      || journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION
      || !journal.replacement_selected_pending_cleanup
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || journal.policy_generation_published
      || journal.lifecycle_handoff_complete
      || graph == NULL || row == NULL
      || !g_str_equal (row->phase, "selected_pending_cleanup")
      || graph->transition_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE
      || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE
      || (fresh
      ? graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      : graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN
      || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE)
      || g_strcmp0 (journal.operation_uuid, row->operation_uuid) != 0
      || g_strcmp0 (journal.tenant_id, row->tenant_id) != 0
      || g_strcmp0 (journal.selected_graph_id, row->graph_id) != 0
      || g_strcmp0 (graph->graph_id, row->graph_id) != 0
      || g_strcmp0 (graph->store_uuid, row->store_uuid) != 0
      || g_strcmp0 (graph->old_provisioning_uuid,
      row->old_provisioning_uuid) != 0
      || journal.destination_tenant_lifecycle_generation !=
      row->tenant_lifecycle_generation
      || journal.destination_tenant_reconciliation_generation !=
      row->tenant_reconciliation_generation
      || graph->destination_lifecycle_generation !=
      row->graph_lifecycle_generation
      || graph->destination_reconciliation_generation !=
      row->graph_reconciliation_generation))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, TRUE, &key, drain_timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK) {
    directory.checkpoint = finalize_checkpoint;
    directory.checkpoint_data = finalize_checkpoint_data;
  }
#endif
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open (&resolver,
            &directory, lease, row->old_provisioning_uuid, operation_uuid,
            row->replacement_uuid, &graph->expected_main_identity,
            &graph->staged_main_identity, &shape);
  if (rc == WYRELOG_E_OK && fresh
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (encoded, &pending);
  if (rc == WYRELOG_E_OK && fresh)
    rc = wyl_fact_offline_restore_journal_begin_attempt (&pending,
            pending.selected_graph_id,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&pending,
            &pending_bytes);
  if (rc == WYRELOG_E_OK && fresh) {
    WylPolicyOfflineRestoreRecord before = {
      .operation_uuid = journal.operation_uuid,
      .tenant_id = journal.tenant_id,
      .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
      .selected_graph_id = journal.selected_graph_id,
      .revision = journal.revision,
      .graph_count = 1,
      .journal_blob = encoded,
    };
    memcpy (before.manifest_sha256, journal.manifest_sha256, 32);
    WylPolicyOfflineRestoreRecord after = before;
    after.revision = pending.revision;
    after.journal_blob = pending_bytes;
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_selected_finalize_begin (policy,
            row, &before, &after, &result);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_decode (pending_bytes, &completed);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_complete_attempt (&completed,
            completed.selected_graph_id,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED,
            WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE, TRUE);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&completed,
            &completed_bytes);
  if (rc == WYRELOG_E_OK) {
    WylPolicyOfflineRestoreRecord before = {
      .operation_uuid = pending.operation_uuid,
      .tenant_id = pending.tenant_id,
      .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
      .selected_graph_id = pending.selected_graph_id,
      .revision = pending.revision,
      .graph_count = 1,
      .journal_blob = pending_bytes,
    };
    memcpy (before.manifest_sha256, pending.manifest_sha256, 32);
    WylPolicyOfflineRestoreRecord after = before;
    after.revision = completed.revision;
    after.journal_blob = completed_bytes;
    FinalizeEffectContext effect = { &resolver, &directory, lease,
                                     runtime, &key, &pending };
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_selected_finalize_with_effect
          (policy, row, &before, &after, finalize_selected_effect,
            &effect, &result);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK) {
      *out_committed = completed;
      memset (&completed, 0, sizeof completed);
    }
  }
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
#endif
#endif
}

#ifdef __linux__
typedef struct
{
  WylFactGraphResolver *resolver;
  WylFactGraphDirectory *directory;
  WylFactRootWriterLease *lease;
  WylFactGraphRuntimeManager *runtime;
  WylFactGraphKey *key;
  const WylFactOfflineRestoreJournalGraph *graph;
} PromoteEffectContext;

static wyrelog_error_t
promote_selected_terminal_effect
  (const WylPolicyGraphRestoreReplacementRecord *row, gpointer user_data)
{
  PromoteEffectContext *context = user_data;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (context->lease, context->resolver);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (context->runtime, context->key);
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open
          (context->resolver, context->directory, context->lease,
            row->old_provisioning_uuid, row->operation_uuid,
            row->replacement_uuid, &context->graph->expected_main_identity,
            &context->graph->staged_main_identity, &shape);
  if (rc == WYRELOG_E_OK
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  return rc;
}
#endif

#ifdef __APPLE__
static wyrelog_error_t darwin_promote_selected (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactGraphRuntimeManager *runtime,
    const gchar *operation_uuid, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);
#endif
wyrelog_error_t
wyl_fact_offline_restore_graph_commit_promote_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed)
{
  if (out_committed != NULL)
    wyl_fact_offline_restore_journal_clear (out_committed);
  if (policy == NULL || fact_root == NULL || *fact_root == '\0'
      || runtime == NULL || operation_uuid == NULL || expected_revision == 0
      || out_committed == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  return darwin_promote_selected (policy, fact_root, runtime, operation_uuid,
             expected_revision, drain_timeout_us, out_committed);
#else
#ifndef __linux__
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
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
    rc = wyl_fact_offline_restore_journal_store_load (policy,
            operation_uuid, &journal);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_restore_replacement_load (policy,
            operation_uuid, &row);
  const WylFactOfflineRestoreJournalGraph *graph =
      journal.graphs != NULL && journal.graphs->len == 1
      ? g_ptr_array_index (journal.graphs, 0) : NULL;
  if (rc == WYRELOG_E_OK
      && (journal.revision != expected_revision
      || journal.version != WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION
      || journal.scope != WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
      || journal.decision != WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
      || !journal.replacement_selected_pending_cleanup
      || journal.policy_generation_published
      || journal.lifecycle_handoff_complete || graph == NULL || row == NULL
      || !g_str_equal (row->phase, "selected_pending_cleanup")
      || graph->transition_state !=
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED
      || graph->attempt != WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED
      || graph->next_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      || graph->pending_op != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE
      || !graph->transition_terminal || !graph->replay_preflighted
      || g_strcmp0 (journal.operation_uuid, row->operation_uuid) != 0
      || g_strcmp0 (journal.tenant_id, row->tenant_id) != 0
      || g_strcmp0 (journal.selected_graph_id, row->graph_id) != 0
      || g_strcmp0 (graph->graph_id, row->graph_id) != 0
      || g_strcmp0 (graph->store_uuid, row->store_uuid) != 0
      || g_strcmp0 (graph->old_provisioning_uuid,
      row->old_provisioning_uuid) != 0
      || journal.destination_tenant_lifecycle_generation !=
      row->tenant_lifecycle_generation
      || journal.destination_tenant_reconciliation_generation !=
      row->tenant_reconciliation_generation
      || graph->destination_lifecycle_generation !=
      row->graph_lifecycle_generation
      || graph->destination_reconciliation_generation !=
      row->graph_reconciliation_generation))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_offline_restore_journal_encode (&journal, &encoded);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, &resolver);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = graph_commit_quiesce (policy, lease, &resolver, runtime,
            operation_uuid, encoded, row, TRUE, &key, drain_timeout_us,
            &quiescence);
  WylFactGraphLocator locator = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_locator_init (&locator, journal.tenant_id,
            journal.selected_graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_directory (&resolver, &locator,
            FALSE, &directory);
  wyl_fact_graph_locator_clear (&locator);
  if (rc == WYRELOG_E_OK)
    rc = check_runtime (runtime, &key);
  PromoteEffectContext effect = { &resolver, &directory, lease,
                                  runtime, &key, graph };
  if (rc == WYRELOG_E_OK)
    rc = promote_selected_terminal_effect (row, &effect);
  if (rc == WYRELOG_E_OK) {
    WylPolicyOfflineRestoreRecord before = {
      .operation_uuid = journal.operation_uuid,
      .tenant_id = journal.tenant_id,
      .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
      .selected_graph_id = journal.selected_graph_id,
      .revision = journal.revision,
      .graph_count = 1,
      .journal_blob = encoded,
    };
    memcpy (before.manifest_sha256, journal.manifest_sha256, 32);
    WylPolicyOfflineRestoreStoreResult result =
        WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
    rc = wyl_policy_store_graph_restore_selected_promote_with_effect
          (policy, row, &before, promote_selected_terminal_effect,
            &effect, &result);
    if (rc == WYRELOG_E_OK
        && result != WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_mark_policy_published (&journal);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_mark_lifecycle_handoff (&journal);
    if (rc == WYRELOG_E_OK) {
      *out_committed = journal;
      memset (&journal, 0, sizeof journal);
    }
  }
  wyl_fact_graph_directory_clear (&directory);
  g_clear_pointer (&quiescence, wyl_fact_graph_quiescence_token_release);
  wyl_fact_graph_key_clear (&key);
  wyl_fact_graph_resolver_clear (&resolver);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  wyl_policy_graph_restore_replacement_record_free (row);
  if (rc == WYRELOG_E_OK)
    rc = restore_unseal_graph (policy, fact_root, runtime,
            out_committed->tenant_id, out_committed->selected_graph_id,
            drain_timeout_us);
  else {
    WylPolicyOfflineRestoreReceipt *receipt = NULL;
    wyrelog_error_t receipt_rc =
        wyl_policy_store_offline_restore_receipt_lookup (policy,
            operation_uuid, &receipt);
    if (receipt_rc == WYRELOG_E_OK && receipt != NULL
        && receipt->scope == WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH
        && receipt->final_revision == expected_revision + 2
        && g_strcmp0 (receipt->terminal_state, "committed") == 0
        /* A forced receipt is tenant-only today; this matters only if a
         * graph-scope force is ever added. */
        && !receipt->terminal_proof_forced)
      (void) restore_unseal_graph (policy, fact_root, runtime,
          journal.tenant_id, journal.selected_graph_id,
          drain_timeout_us);
    wyl_policy_offline_restore_receipt_free (receipt);
  }
  if (rc != WYRELOG_E_OK)
    wyl_fact_offline_restore_journal_clear (out_committed);
  return rc;
#endif
#endif
}
