/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "graph-seal-private.h"

#include <string.h>
#include <glib/gstdio.h>

#include "replay-private.h"
#include "../wyl-handle-private.h"
#include "graph-artifact-namespace-private.h"
#include "graph-locator-private.h"
#include "store-open-private.h"

G_GNUC_INTERNAL wyrelog_error_t
wyl_fact_artifact_namespace_open_provisioned_pair_internal
  (WylFactGraphProvisionedPair *, WylFactArtifactNamespace **);
#ifdef G_OS_WIN32
#include "graph-artifact-windows-namespace-private.h"
#endif

void
wyl_fact_graph_seal_outcome_clear (WylFactGraphSealOutcome *outcome)
{
  if (outcome == NULL)
    return;
  wyl_fact_graph_runtime_status_clear (&outcome->status);
  memset (outcome, 0, sizeof *outcome);
}

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  gboolean found;
  gboolean sealed;
} SealGraphProbe;

static wyrelog_error_t
capture_seal_state_cb (const wyl_policy_fact_graph_info_t *info,
    gpointer user_data)
{
  SealGraphProbe *probe = user_data;
  if (g_strcmp0 (probe->tenant_id, info->tenant_id) == 0
      && g_strcmp0 (probe->graph_id, info->graph_id) == 0) {
    probe->found = TRUE;
    probe->sealed = info->sealed;
  }
  return WYRELOG_E_OK;
}

/* The graph's own existence and seal bit, never wyl_policy_store_fact_graph_
 * is_active.  That helper folds three conditions into one boolean -- the
 * graph does not exist, its tenant is sealed, or it is sealed -- and both
 * reads in this file need them apart. */
#if defined(WYL_TEST_HANDLE_SEAMS)
static WylFactGraphSealTestHook seal_test_hook;
static gpointer seal_test_hook_data;

void
wyl_fact_graph_seal_set_test_hook (WylFactGraphSealTestHook hook,
    gpointer user_data)
{
  seal_test_hook = hook;
  seal_test_hook_data = user_data;
}
#endif

/* Non-OK from the hook means the step fails *without running*.  See the
 * header: a hook that ran the step and then replaced its result would not
 * reach the branch it claims to test. */
static wyrelog_error_t
seal_step_fault (const gchar *phase)
{
#if defined(WYL_TEST_HANDLE_SEAMS)
  if (seal_test_hook != NULL)
    return seal_test_hook (phase, seal_test_hook_data);
#else
  (void) phase;
#endif
  return WYRELOG_E_OK;
}

static wyrelog_error_t
read_seal_state (wyl_policy_store_t *policy, const gchar *tenant_id,
    const gchar *graph_id, gboolean *out_found, gboolean *out_sealed)
{
  SealGraphProbe probe = { tenant_id, graph_id, FALSE, FALSE };
  wyrelog_error_t rc = wyl_policy_store_foreach_fact_graph (policy, tenant_id,
          capture_seal_state_cb, &probe);
  if (rc != WYRELOG_E_OK)
    return rc;
  *out_found = probe.found;
  *out_sealed = probe.sealed;
  return WYRELOG_E_OK;
}

/* Reopen after an abort, and only when the graph is not durably sealed.  The
 * rc is discarded on purpose: the seal is already failing and its own rc is
 * what the caller acts on, while a failed reopen leaves the graph closed but
 * unsealed -- which the next boot corrects, because the boot pass writes
 * admission from the durable bit in both directions. */
static void
reopen_after_abort (WylFactGraphRuntimeManager *manager,
    const WylFactGraphKey *key)
{
  (void) wyl_fact_graph_runtime_manager_open_admission (manager, key);
}

wyrelog_error_t
wyl_fact_graph_seal (wyl_policy_store_t *policy,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphSealOutcome *out_outcome)
{
  if (out_outcome != NULL)
    memset (out_outcome, 0, sizeof *out_outcome);
  if (policy == NULL || graph_info == NULL || manager == NULL)
    return WYRELOG_E_INVALID;
  if (graph_info->tenant_id == NULL || graph_info->graph_id == NULL)
    return WYRELOG_E_INVALID;

  WylFactGraphKey key = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_key_init (&key, graph_info->tenant_id,
          graph_info->graph_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  /* S1.  Read the graph's OWN durable seal, and its existence, separately.
   *
   * wyl_policy_store_fact_graph_is_active collapses three different
   * conditions into one boolean -- the graph does not exist, the tenant is
   * sealed, or the graph is sealed -- and skipping the durable write on any
   * of them is wrong in a different way each time.  A sealed tenant would
   * make this report success while never writing the graph's bit, so the seal
   * would evaporate at the next boot; a nonexistent graph would be reported
   * as sealed rather than NOT_FOUND.  Reading the graph's own flag is also
   * what the boot hook reads, so the two halves of this unit cannot disagree
   * about what "sealed" means. */
  gboolean found = FALSE, already_sealed = FALSE;
  rc = read_seal_state (policy, graph_info->tenant_id, graph_info->graph_id,
          &found, &already_sealed);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_graph_key_clear (&key);
    return rc;
  }
  if (!found) {
    wyl_fact_graph_key_clear (&key);
    return WYRELOG_E_NOT_FOUND;
  }

  /* S2.  Deny new work.  When the runtime holds no entry the close mints
   * one CLOSED (#1569).  The durable bit alone is not a barrier: a refresh
   * builds from the policy it read before this seal and nothing re-reads the
   * seal at publication, so a refresh that reached the runtime after S2
   * used to mint an OPEN entry on a durably sealed graph.  Refresh never
   * overrides an existing entry's admission, so the minted entry refuses it.
   *
   * BUSY with an entry minted means another owner -- a restore quiescence
   * or a publication -- claimed the fresh entry between the mint and the
   * close.  That owner expects it CLOSED and manages its admission, so the
   * entry is left as it is and the seal answers BUSY without reopening.
   * Argued, not proved: only a second thread reaches this window. */
  rc = wyl_fact_graph_runtime_manager_close_admission_or_mint (manager, &key,
          NULL);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_graph_key_clear (&key);
    return rc;
  }
  /* S2 now always leaves an entry it closed, so S3 drains it and S5 evicts
   * it, minted or not; an evicted entry stays CLOSED in the map, which is
   * what keeps refusing a later refresh. */
  gboolean barrier = TRUE;

  /* S3.  Wait for work admitted before the close.  A timeout aborts and
   * reopens, so the caller may retry from the top; the drain's filled status
   * names what was still running. */
  if (barrier) {
    WylFactGraphRuntimeStatus drained = { 0 };
    rc = wyl_fact_graph_runtime_manager_drain (manager, &key, drain_timeout_us,
            &drained);
    if (rc != WYRELOG_E_OK) {
      /* Gated on already_sealed, not merely on "before S4 in this call".  A
       * graph sealed by an earlier call -- or by the pre-existing endpoint,
       * which writes the durable bit with no runtime involvement at all --
       * must not be reopened by an aborted seal, or the abort produces the
       * one state this unit exists to make unrepresentable.
       *
       * That is the whole predicate.  An earlier draft also excluded the
       * ABANDONED case, which reads like a second rule but is not one:
       * open_admission refuses an abandoned entry anyway, so both sides of
       * that branch behaved identically.  A rule worth stating in one
       * sentence is worth keeping checkable. */
      if (!already_sealed)
        reopen_after_abort (manager, &key);
      if (out_outcome != NULL) {
        out_outcome->status = drained;
        /* An abort against an already-sealed graph leaves it closed, so
         * reporting FALSE here would tell a caller the graph is untouched
         * when it is in fact offline -- the same inaccuracy the ambiguous
         * write path carries a note about. */
        out_outcome->runtime_barrier_established = already_sealed;
      } else {
        wyl_fact_graph_runtime_status_clear (&drained);
      }
      wyl_fact_graph_key_clear (&key);
      return rc;
    }
    wyl_fact_graph_runtime_status_clear (&drained);
  }

  /* S4.  The linearization point.  Everything above is reversible and
   * everything below is not. */
  if (!already_sealed) {
    rc = seal_step_fault (WYL_FACT_GRAPH_SEAL_PHASE_DURABLE_WRITE);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_seal_fact_graph (policy, graph_info->tenant_id,
              graph_info->graph_id);
    if (rc != WYRELOG_E_OK) {
      /* A write that failed after committing is indistinguishable from one
       * that never committed, and the two need opposite compensations, so the
       * store is asked which it was.
       *
       * Asking whether the graph's own bit is set -- rather than whether it is
       * "active" -- is what keeps a sealed TENANT from making a failed write
       * look committed, the same conflation the read at the top of this
       * function exists to avoid.
       *
       * The probe guard below stays because the unknown case must fail
       * closed: reopening a possibly-sealed graph is the one direction that
       * produces "durably sealed and admitting".  Both the branch and that
       * guard are now driven -- see
       * /fact-graph-seal/ambiguous-write-{rolls-back,stands}, which fail when
       * the guard is dropped. */
      gboolean recheck_found = FALSE, recheck_sealed = FALSE;
      wyrelog_error_t probe_rc =
          seal_step_fault (WYL_FACT_GRAPH_SEAL_PHASE_RESEAL_PROBE);
      if (probe_rc == WYRELOG_E_OK)
        probe_rc = read_seal_state (policy, graph_info->tenant_id,
                graph_info->graph_id, &recheck_found, &recheck_sealed);
      if (probe_rc == WYRELOG_E_OK && recheck_found && recheck_sealed) {
        rc = WYRELOG_E_OK;              /* it committed after all */
      } else {
        /* Two sub-cases reach here, and they compensate and report
         * differently.  When the re-read succeeded, the graph is found and
         * unsealed: the write genuinely never committed, so the close is
         * rolled back and there is no barrier left to report.
         *
         * When the re-read itself failed the durable state is unknown, and
         * the close deliberately stands -- leaving a possibly-sealed graph
         * admitting is the one unsafe direction, and the next boot converges
         * whichever it turns out to be.  Reporting FALSE there would read as
         * "nothing happened" to a caller whose graph is in fact offline. */
        gboolean reopened = probe_rc == WYRELOG_E_OK && barrier;
        if (reopened)
          reopen_after_abort (manager, &key);
        if (out_outcome != NULL) {
          (void) wyl_fact_graph_runtime_manager_get_status (manager, &key,
              &out_outcome->status);
          /* Read the barrier off the admission actually observed after the
           * compensation rather than off the intent to reopen.
           * reopen_after_abort discards its rc and open_admission refuses a
           * shut-down or abandoned entry, so an intended reopen can leave the
           * graph closed; deriving the field makes both outcomes right
           * without a second rule to keep in step.
           *
           * Argued, not proved, and it is worth recording why this one keeps
           * that marker while the branch around it lost it.  Intent and
           * outcome agree whenever the reopen takes effect, and the only way
           * to make an intended reopen fail is to shut the manager down --
           * which also makes the status read fail, so the derived form
           * degrades to FALSE and the case proves nothing either way.  No
           * reachable test separates the two forms today. */
          out_outcome->runtime_barrier_established =
              out_outcome->status.admission == WYL_FACT_GRAPH_ADMISSION_CLOSED;
        }
        wyl_fact_graph_key_clear (&key);
        return rc;
      }
    }
  }

  if (out_outcome != NULL)
    out_outcome->sealed_committed = TRUE;

  /* S5.  Take the engine away.  Only reached with the drain done, which is
   * what makes evict_closed's blocking writer_lock wait bounded here -- it has
   * no timeout, so it must never follow a drain that did not finish. */
  if (barrier) {
    gboolean evicted = FALSE;
    wyrelog_error_t evict_rc = wyl_fact_graph_runtime_manager_evict_closed
          (manager, &key, &evicted);
    if (out_outcome != NULL)
      out_outcome->engine_evicted = evicted;
    /* A shutdown racing the eviction is not a seal failure: the durable bit
     * is set and the manager is tearing the engine down anyway. */
    /* INVALID means admission was reopened between S4 and S5, which leaves a
     * durably sealed graph admitting with its engine still published -- the
     * unrepresentable state, arrived at from the one direction the
     * compensation rule cannot cover.  Only a caller that violated the
     * documented locking can produce it, so re-close and retry once rather
     * than returning an argument-shaped error for a barrier failure. */
    if (evict_rc == WYRELOG_E_INVALID) {
      if (wyl_fact_graph_runtime_manager_close_admission (manager, &key)
          == WYRELOG_E_OK)
        evict_rc = wyl_fact_graph_runtime_manager_evict_closed (manager, &key,
                &evicted);
      if (out_outcome != NULL)
        out_outcome->engine_evicted = evicted;
    }
    if (evict_rc != WYRELOG_E_OK && evict_rc != WYRELOG_E_BUSY
        && evict_rc != WYRELOG_E_NOT_FOUND) {
      wyl_fact_graph_key_clear (&key);
      return evict_rc;
    }
  }

  if (out_outcome != NULL) {
    out_outcome->runtime_barrier_established = barrier;
    (void) wyl_fact_graph_runtime_manager_get_status (manager, &key,
        &out_outcome->status);
  }
  wyl_fact_graph_key_clear (&key);
  return WYRELOG_E_OK;
}

void
wyl_fact_graph_unseal_outcome_clear (WylFactGraphUnsealOutcome *outcome)
{
  if (outcome == NULL)
    return;
  wyl_fact_graph_runtime_status_clear (&outcome->status);
  memset (outcome, 0, sizeof *outcome);
}

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  wyl_policy_fact_graph_info_t info;
  gboolean found;
} UnsealGraphProbe;

static void
clear_unseal_graph_info (wyl_policy_fact_graph_info_t *info)
{
  g_free ((gchar *) info->tenant_id);
  g_free ((gchar *) info->graph_id);
  g_free ((gchar *) info->storage_uri);
  g_free ((gchar *) info->storage_path);
  g_free ((gchar *) info->owner_scope);
  memset (info, 0, sizeof *info);
}

static wyrelog_error_t
capture_unseal_graph_info_cb (const wyl_policy_fact_graph_info_t *info,
    gpointer user_data)
{
  UnsealGraphProbe *probe = user_data;
  if (g_strcmp0 (probe->tenant_id, info->tenant_id) != 0
      || g_strcmp0 (probe->graph_id, info->graph_id) != 0)
    return WYRELOG_E_OK;
  probe->info.tenant_id = g_strdup (info->tenant_id);
  probe->info.graph_id = g_strdup (info->graph_id);
  probe->info.storage_uri = g_strdup (info->storage_uri);
  probe->info.storage_path = g_strdup (info->storage_path);
  probe->info.schema_version = info->schema_version;
  probe->info.owner_scope = g_strdup (info->owner_scope);
  probe->info.sealed = info->sealed;
  probe->found = TRUE;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
read_unsealed_graph_info (wyl_policy_store_t *policy, const gchar *tenant_id,
    const gchar *graph_id, wyl_policy_fact_graph_info_t *out_info)
{
  UnsealGraphProbe probe = { .tenant_id = tenant_id, .graph_id = graph_id };
  wyrelog_error_t rc = wyl_policy_store_foreach_fact_graph (policy, tenant_id,
          capture_unseal_graph_info_cb, &probe);
  if (rc != WYRELOG_E_OK) {
    clear_unseal_graph_info (&probe.info);
    return rc;
  }
  if (!probe.found)
    return WYRELOG_E_NOT_FOUND;
  if (probe.info.sealed) {
    clear_unseal_graph_info (&probe.info);
    return WYRELOG_E_POLICY;
  }
  *out_info = probe.info;
  return WYRELOG_E_OK;
}

/* Compensation is part of the unseal transition, not best-effort cleanup.
 * Once the durable bit has been cleared, a failed eviction or reseal must be
 * visible to the caller: silently returning the triggering build/open error
 * strands an active graph behind a closed barrier and makes a retry look
 * stale.  NOT_FOUND from eviction is benign because there was no publication
 * to remove; every other failure is retained while the durable reseal is
 * still attempted. */
static wyrelog_error_t
reseal_committed_unseal (WylPolicyGraphPublicationFence *original,
    gboolean *resealed)
{
  *resealed = FALSE;
  if (original->mode == WYL_POLICY_GRAPH_PUBLICATION_RECOVERY)
    return WYRELOG_E_OK;
  if (original->initial_generation > G_MAXINT64 - 2)
    return WYRELOG_E_POLICY;
  WylPolicyGraphPublicationFence cleanup =
      WYL_POLICY_GRAPH_PUBLICATION_FENCE_INIT;
  wyrelog_error_t rc = wyl_policy_store_graph_publication_fence_begin
        (original->store, original->tenant_id, original->graph_id, &cleanup);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylPolicyGraphAuthorityRecord *record = NULL;
  /* Compare inside the NEW transaction, never overwrite a rival generation.
   * The original fence still describes exactly our committed unseal. */
  rc = wyl_policy_store_graph_publication_fence_validate (original,
          original->tenant_id, original->graph_id, &record);
  wyl_policy_graph_authority_record_free (record);
  if (rc == WYRELOG_E_OK)
    rc = seal_step_fault (WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_RESEAL);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_seal_fact_graph (original->store,
            original->tenant_id, original->graph_id);
  record = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_read_graph_authority (original->store,
            original->tenant_id, original->graph_id, &record);
  if (rc == WYRELOG_E_OK && (record == NULL
      || record->lifecycle_state != WYL_POLICY_GRAPH_LIFECYCLE_SEALED
      || !record->sealed_compatibility || !record->has_store_identity
      || record->lifecycle_generation != original->initial_generation + 2
      || record->reconciliation_generation
      != original->initial_reconciliation_generation
      || g_strcmp0 (record->store_uuid, original->initial_store_uuid) != 0
      || record->format_version != original->initial_format_version
      || record->path_encoding_version != original->initial_path_encoding_version))
    rc = WYRELOG_E_POLICY;
  wyl_policy_graph_authority_record_free (record);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_graph_publication_fence_commit (&cleanup);
  if (rc == WYRELOG_E_OK)
    *resealed = TRUE;
  else {
    wyrelog_error_t abort_rc =
        wyl_policy_store_graph_publication_fence_abort (&cleanup);
    if (abort_rc != WYRELOG_E_OK)
      rc = abort_rc;
  }
  wyl_policy_store_graph_publication_fence_clear (&cleanup);
  return rc;
}

static wyrelog_error_t
compensate_unseal (WylPolicyGraphPublicationFence *original,
    WylFactGraphRuntimeManager *manager, const WylFactGraphKey *key,
    WylFactGraphUnsealOutcome *outcome)
{
  gboolean evicted = FALSE;
  wyrelog_error_t evict_rc = seal_step_fault
        (WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_COMPENSATION_EVICT);
  if (evict_rc == WYRELOG_E_OK)
    evict_rc = wyl_fact_graph_runtime_manager_evict_closed (manager, key,
            &evicted);
  gboolean resealed = FALSE;
  wyrelog_error_t reseal_rc = reseal_committed_unseal (original, &resealed);

  wyrelog_error_t compensation_rc = WYRELOG_E_OK;
  if (evict_rc != WYRELOG_E_OK && evict_rc != WYRELOG_E_NOT_FOUND)
    compensation_rc = evict_rc;
  if (reseal_rc != WYRELOG_E_OK && compensation_rc == WYRELOG_E_OK)
    compensation_rc = reseal_rc;
  wyrelog_error_t terminal_rc =
      wyl_policy_store_terminal_result (original->store);
  if (terminal_rc != WYRELOG_E_OK)
    compensation_rc = terminal_rc;

  if (outcome != NULL) {
    outcome->engine_evicted = evict_rc == WYRELOG_E_OK && evicted;
    outcome->durable_reseal_applied = resealed;
    outcome->compensation_failed = compensation_rc != WYRELOG_E_OK;
    outcome->compensation_error = compensation_rc;
    if (evict_rc == WYRELOG_E_OK || evict_rc == WYRELOG_E_NOT_FOUND)
      outcome->engine_published = FALSE;
    outcome->runtime_admission_open = FALSE;
  }
  return compensation_rc;
}

/* The policy row and physical graph artifact are separate authorities. Keep
 * the artifact mutation lease alive for the complete unseal sequence so a
 * cooperative publisher cannot replace facts.duckdb between validation and
 * engine publication. Legacy graphs retain their path-only behavior because
 * they have no provisioned artifact namespace to fence. */
static wyrelog_error_t
acquire_graph_artifact_lease (wyl_policy_store_t *policy,
    const gchar *fact_root, const wyl_policy_fact_graph_info_t *graph_info,
    WylFactArtifactNamespace **out_namespace,
    WylFactArtifactMutationLease **out_lease)
{
  *out_namespace = NULL;
  *out_lease = NULL;
  WylPolicyGraphAuthorityRecord *authority = NULL;
  g_autofree gchar *operation_uuid = NULL;
#ifdef __APPLE__
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
#endif
  wyrelog_error_t rc = wyl_policy_store_read_graph_authority (policy,
          graph_info->tenant_id, graph_info->graph_id, &authority);
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean provisioned = authority != NULL
      && authority->lifecycle_state
      != WYL_POLICY_GRAPH_LIFECYCLE_LEGACY_UNCLASSIFIED
      && authority->has_store_identity;
  if (provisioned) {
    GPtrArray *records = NULL;
    rc = wyl_policy_store_graph_provisioning_list (policy,
            graph_info->tenant_id, &records);
    if (rc != WYRELOG_E_OK) {
      wyl_policy_graph_authority_record_free (authority);
      return rc;
    }
    provisioned = FALSE;
    for (guint i = 0; i < records->len; i++) {
      WylPolicyGraphProvisioningRecord *record =
          g_ptr_array_index (records, i);
      if (g_strcmp0 (record->graph_id, graph_info->graph_id) == 0
          && record->phase == WYL_POLICY_GRAPH_PROVISIONING_ACTIVE) {
        if (g_strcmp0 (record->tenant_id, authority->tenant_id) != 0
            || g_strcmp0 (record->store_uuid, authority->store_uuid) != 0) {
          rc = WYRELOG_E_POLICY;
          break;
        }
        provisioned = TRUE;
        operation_uuid = g_strdup (record->op_uuid);
#ifdef __APPLE__
        gsize length = 0;
        const guint8 *bytes = record->darwin_operation_evidence == NULL
            ? NULL : g_bytes_get_data (record->darwin_operation_evidence,
                &length);
        if (bytes == NULL
            || length != WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE)
          rc = WYRELOG_E_POLICY;
        else
          rc = wyl_fact_graph_darwin_evidence_decode (bytes, length,
                  record->op_uuid, &evidence);
#endif
        break;
      }
    }
    g_ptr_array_unref (records);
  }
  wyl_policy_graph_authority_record_free (authority);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!provisioned)
    return WYRELOG_E_OK;

  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
#ifndef G_OS_WIN32
  WylFactGraphProvisionedPair *pair = NULL;
#else
  WylFactGraphRegularFile main_file = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_autofree gchar *relative_dir = NULL;
  g_autofree gchar *relative_file = NULL;
#endif
  gboolean artifact_opened = FALSE;
  rc = wyl_fact_graph_locator_init (&locator, graph_info->tenant_id,
          graph_info->graph_id);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
            graph_info->tenant_id, graph_info->graph_id, FALSE, &directory);
#ifdef G_OS_WIN32
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open (fact_root, &resolver);
  if (rc == WYRELOG_E_OK && directory.tenant_component != NULL
      && directory.graph_component != NULL)
    relative_dir = g_strdup_printf ("%s/%s", directory.tenant_component,
            directory.graph_component);
  if (rc == WYRELOG_E_OK && relative_dir == NULL)
    rc = WYRELOG_E_NOMEM;
  if (rc == WYRELOG_E_OK)
    relative_file = g_strdup_printf ("%s/facts.duckdb", relative_dir);
  if (rc == WYRELOG_E_OK && relative_file == NULL)
    rc = WYRELOG_E_NOMEM;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_open_relative_regular (&resolver,
            relative_file, &main_file);
  if (rc == WYRELOG_E_OK) {
    artifact_opened = TRUE;
    rc = wyl_fact_artifact_win_namespace_new_with_main (&directory, &main_file,
            out_namespace);
  }
#else
  if (rc == WYRELOG_E_OK && operation_uuid == NULL)
    rc = WYRELOG_E_NOMEM;
  if (rc == WYRELOG_E_OK)
#ifdef __APPLE__
    rc =
        wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
          (&directory, operation_uuid, &evidence, &pair);
#else
    rc = wyl_fact_graph_directory_open_provisioned_pair_exact (&directory,
            operation_uuid, &pair);
#endif
  if (rc == WYRELOG_E_OK) {
    artifact_opened = TRUE;
    rc = wyl_fact_artifact_namespace_open_provisioned_pair_internal (pair,
            out_namespace);
  }
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_namespace_acquire_mutation_lease (*out_namespace,
            out_lease);
  /* Some lifecycle fixtures intentionally have an authority row before the
   * physical graph directory is provisioned. Preserve their existing
   * unseal/compensation path only in that absence case; a present artifact
   * with a missing/invalid namespace must remain fail-closed. */
  if (rc == WYRELOG_E_NOT_FOUND && !artifact_opened)
    rc = WYRELOG_E_OK;
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_namespace_free (*out_namespace);
    *out_namespace = NULL;
    *out_lease = NULL;
  }
#ifndef G_OS_WIN32
  wyl_fact_graph_provisioned_pair_free (pair);
#else
  wyl_fact_graph_regular_file_clear (&main_file);
#endif
  wyl_fact_graph_locator_clear (&locator);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_directory_clear (&directory);
  return rc;
}

void
wyl_fact_graph_reconcile_outcome_clear (WylFactGraphReconcileOutcome *outcome)
{
  if (outcome == NULL)
    return;
  wyl_fact_graph_runtime_status_clear (&outcome->status);
  memset (outcome, 0, sizeof *outcome);
}

static void
reconcile_discard_closed_publication
  (WylFactGraphRuntimePublication *publication,
    WylFactGraphRuntimeManager *manager, const WylFactGraphKey *key,
    WylFactGraphReconcileOutcome *outcome)
{
  if (publication == NULL || !publication->active)
    return;
  wyl_fact_graph_runtime_publication_release_writer (publication);
  gboolean evicted = FALSE;
  wyrelog_error_t rc = wyl_fact_graph_runtime_manager_evict_closed
        (manager, key, &evicted);
  if (rc == WYRELOG_E_NOT_FOUND)
    rc = WYRELOG_E_OK;
  if (outcome != NULL)
    outcome->engine_evicted = evicted;
  if (rc != WYRELOG_E_OK && outcome != NULL) {
    outcome->compensation_failed = TRUE;
    outcome->compensation_error = rc;
  }
  wyl_fact_graph_runtime_publication_abort (publication);
}

static wyrelog_error_t
replay_job_checkpoint (WylFactReplayJobContext *job_context)
{
  return job_context == NULL ? WYRELOG_E_OK
      : wyl_fact_replay_job_context_checkpoint (job_context);
}

static wyrelog_error_t
fact_graph_reconcile_degraded_internal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactReplayJobContext *job_context,
    WylFactGraphReconcileOutcome *out_outcome)
{
  if (out_outcome != NULL) {
    memset (out_outcome, 0, sizeof *out_outcome);
    out_outcome->policy_result =
        WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  }
  if (policy == NULL || graph_info == NULL || manager == NULL
      || graph_info->tenant_id == NULL || graph_info->graph_id == NULL)
    return WYRELOG_E_INVALID;
  if (root_lease != NULL) {
    wyrelog_error_t root_rc = wyl_fact_root_writer_lease_verify (root_lease);
    if (root_rc != WYRELOG_E_OK)
      return root_rc;
  }
  wyrelog_error_t rc = replay_job_checkpoint (job_context);
  if (rc != WYRELOG_E_OK)
    return rc;

  WylPolicyGraphAuthorityRecord *authority = NULL;
  rc = wyl_policy_store_read_graph_authority (policy,
          graph_info->tenant_id, graph_info->graph_id, &authority);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (authority->lifecycle_state != WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED
      || !authority->has_store_identity) {
    wyl_policy_graph_authority_record_free (authority);
    return WYRELOG_E_POLICY;
  }
  guint64 expected_lifecycle_generation = authority->lifecycle_generation;
  guint64 expected_reconciliation_generation =
      authority->reconciliation_generation;
  wyl_policy_graph_authority_record_free (authority);

  WylFactGraphKey key = { 0 };
  rc = wyl_fact_graph_key_init (&key, graph_info->tenant_id,
          graph_info->graph_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  WylFactArtifactNamespace *artifact_namespace = NULL;
  WylFactArtifactMutationLease *artifact_lease = NULL;
  rc = acquire_graph_artifact_lease (policy, fact_root, graph_info,
          &artifact_namespace, &artifact_lease);
  if (rc != WYRELOG_E_OK)
    goto finish;

  WylFactGraphUnsealPreparation preparation = { 0 };
  rc = wyl_fact_graph_runtime_unseal_prepare (manager, &key, &preparation);
  if (rc != WYRELOG_E_OK)
    goto finish;
  WylFactGraphRuntimeStatus drained = { 0 };
  rc = replay_job_checkpoint (job_context);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_drain (manager, &key,
            drain_timeout_us, &drained);
  wyl_fact_graph_runtime_status_clear (&drained);
  if (rc != WYRELOG_E_OK)
    goto preparation_finish;

  WylFactGraphRuntimePublication publication = { 0 };
  rc = wyl_fact_graph_runtime_unseal_claim (&preparation, &publication);
  if (rc != WYRELOG_E_OK)
    goto preparation_finish;

  wyl_policy_fact_graph_info_t current = { 0 };
  rc = replay_job_checkpoint (job_context);
  if (rc == WYRELOG_E_OK)
    rc = read_unsealed_graph_info (policy, graph_info->tenant_id,
            graph_info->graph_id, &current);
  if (rc == WYRELOG_E_OK && artifact_lease != NULL)
    rc = job_context == NULL
        ? wyl_fact_replay_validate_graph_with_artifact_lease (policy,
            fact_root, &current, artifact_namespace, artifact_lease)
        : wyl_fact_replay_validate_graph_with_artifact_lease_bounded (policy,
            fact_root, &current, artifact_namespace, artifact_lease,
            job_context);
  else if (rc == WYRELOG_E_OK)
    rc = job_context == NULL
        ? wyl_fact_replay_validate_graph (policy, fact_root, &current)
        : wyl_fact_replay_validate_graph_bounded (policy, fact_root,
            &current, job_context);
  if (rc == WYRELOG_E_OK)
    rc = replay_job_checkpoint (job_context);
  if (rc == WYRELOG_E_OK) {
    WylFactGraphRuntimeStatus status = { 0 };
    rc = job_context == NULL
        ? wyl_fact_replay_refresh_graph_publication (policy, fact_root,
            &current, &publication, artifact_namespace, artifact_lease,
            &status)
        : wyl_fact_replay_refresh_graph_publication_bounded (policy,
            fact_root, &current, &publication, artifact_namespace,
            artifact_lease, job_context, &status);
    if (out_outcome != NULL) {
      out_outcome->status = status;
      memset (&status, 0, sizeof status);
      out_outcome->engine_published = rc == WYRELOG_E_OK;
    }
    wyl_fact_graph_runtime_status_clear (&status);
  }
  clear_unseal_graph_info (&current);
  if (rc != WYRELOG_E_OK)
    goto publication_abort;

  WylPolicyAuthorityMutationResult result =
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  rc = replay_job_checkpoint (job_context);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_reconcile_graph_authority (policy,
            graph_info->tenant_id, graph_info->graph_id,
            expected_lifecycle_generation, expected_reconciliation_generation,
            &result);
  if (out_outcome != NULL)
    out_outcome->policy_result = result;
  if (rc != WYRELOG_E_OK)
    goto publication_discard;
  if (result != WYL_POLICY_AUTHORITY_MUTATION_APPLIED) {
    rc = result == WYL_POLICY_AUTHORITY_MUTATION_STALE
        ? WYRELOG_E_BUSY : WYRELOG_E_POLICY;
    goto publication_discard;
  }
  if (out_outcome != NULL)
    out_outcome->durable_reconcile_applied = TRUE;

  rc = wyl_fact_graph_runtime_publication_open_retaining (&publication);
  if (rc == WYRELOG_E_OK) {
    if (out_outcome != NULL)
      out_outcome->runtime_admission_open = TRUE;
    goto preparation_finish;
  }

  /* The authority CAS succeeded but the runtime could not cross its final
   * barrier.  Close the publication, remove the unpublished engine, and
   * explicitly return the authority to DEGRADED so ACTIVE never describes a
   * graph which cannot serve. */
  reconcile_discard_closed_publication (&publication, manager, &key,
      out_outcome);
  {
    WylPolicyGraphAuthorityRecord *active = NULL;
    wyrelog_error_t repair_rc = wyl_policy_store_read_graph_authority (policy,
            graph_info->tenant_id, graph_info->graph_id, &active);
    if (repair_rc == WYRELOG_E_OK && active != NULL) {
      WylPolicyAuthorityMutationResult repair_result =
          WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
      repair_rc = wyl_policy_store_transition_graph_authority (policy,
              graph_info->tenant_id, graph_info->graph_id,
              WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE,
              WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED,
              WYL_POLICY_GRAPH_ERROR_RECOVERY, active->lifecycle_generation,
              active->reconciliation_generation, &repair_result);
      if (repair_rc == WYRELOG_E_OK
          && repair_result != WYL_POLICY_AUTHORITY_MUTATION_APPLIED)
        repair_rc = WYRELOG_E_BUSY;
    }
    wyl_policy_graph_authority_record_free (active);
    if (repair_rc != WYRELOG_E_OK && out_outcome != NULL) {
      out_outcome->compensation_failed = TRUE;
      out_outcome->compensation_error = repair_rc;
    }
  }
  goto preparation_finish;

publication_discard:
  reconcile_discard_closed_publication (&publication, manager, &key,
      out_outcome);
  goto preparation_finish;

publication_abort:
  wyl_fact_graph_runtime_publication_abort (&publication);
preparation_finish:
  wyl_fact_graph_runtime_unseal_preparation_clear (&preparation);
finish:
  if (out_outcome != NULL) {
    wyl_fact_graph_runtime_status_clear (&out_outcome->status);
    (void) wyl_fact_graph_runtime_manager_get_status (manager, &key,
        &out_outcome->status);
  }
  wyl_fact_artifact_mutation_lease_free (artifact_lease);
  wyl_fact_artifact_namespace_free (artifact_namespace);
  wyl_fact_graph_key_clear (&key);
  return rc;
}

#if defined(__linux__) || defined(__APPLE__)
#define RESTORE_RECONCILE_WAL_NAMES 3

/* Which WAL-family names the held directory has, one flag per name.  This
 * is the TERMINAL re-proof's tenant_v8_wal_present, re-implemented here
 * because a guard pins that file.  A name the directory reports absent
 * (NOT_FOUND) is absent and one it opens is present; any other answer,
 * such as POLICY for a name that is not a plain private file, is returned
 * as itself. */
static wyrelog_error_t
restore_reconcile_wal_scan (WylFactGraphDirectory *directory,
    gboolean present[RESTORE_RECONCILE_WAL_NAMES])
{
  static const gchar *const wal_names[RESTORE_RECONCILE_WAL_NAMES] = {
    "facts.duckdb.wal", "facts.duckdb.wal.checkpoint",
    "facts.duckdb.wal.recovery",
  };
  for (guint i = 0; i < RESTORE_RECONCILE_WAL_NAMES; i++) {
    gint fd = -1;
    wyrelog_error_t rc = wyl_fact_graph_directory_open_file (directory,
            wal_names[i], FALSE, &fd);
    if (fd >= 0)
      g_close (fd, NULL);
    present[i] = rc == WYRELOG_E_OK;
    if (rc != WYRELOG_E_OK && rc != WYRELOG_E_NOT_FOUND)
      return rc;
  }
  return WYRELOG_E_OK;
}

/* Whether any WAL-family name is present, as restore_reconcile_wal_scan
 * reads them. */
static wyrelog_error_t
restore_reconcile_wal_present (WylFactGraphDirectory *directory,
    gboolean *out_present)
{
  gboolean present[RESTORE_RECONCILE_WAL_NAMES] = { FALSE };
  wyrelog_error_t rc = restore_reconcile_wal_scan (directory, present);
  *out_present = FALSE;
  for (guint i = 0; i < RESTORE_RECONCILE_WAL_NAMES; i++)
    *out_present = *out_present || present[i];
  return rc;
}

/* After a writable open was attempted: a name present before that is gone
 * now means DuckDB folded it, and the main changed whatever rc says.  A
 * scan that fails cannot tell, so the outcome is unknown.  Answers the
 * scan's rc, and *out_remaining whether any name is still present. */
static wyrelog_error_t
restore_reconcile_absorb_rescan (WylFactGraphDirectory *directory,
    const gboolean before[RESTORE_RECONCILE_WAL_NAMES],
    gboolean *out_remaining,
    WylFactGraphReconcileForRestoreOutcome *outcome)
{
  gboolean after[RESTORE_RECONCILE_WAL_NAMES] = { FALSE };
  wyrelog_error_t rc = restore_reconcile_wal_scan (directory, after);
  *out_remaining = FALSE;
  if (rc != WYRELOG_E_OK) {
    outcome->outcome_unknown = TRUE;
    return rc;
  }
  for (guint i = 0; i < RESTORE_RECONCILE_WAL_NAMES; i++) {
    if (before[i] && !after[i])
      outcome->durable_applied = TRUE;
    *out_remaining = *out_remaining || after[i];
  }
  return WYRELOG_E_OK;
}

/* The main, opened read-only so nothing is created; absent is POLICY.  On
 * Linux provisioning and a restore each leave the main hard-linked to the
 * stage name of their operation, which the single-link open refuses, so it
 * is opened there as the pair the graph's active provisioning row names.
 * The admission predicate already proved there is exactly one such row. */
static wyrelog_error_t
restore_reconcile_main_present (wyl_policy_store_t *policy,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphDirectory *directory)
{
#ifdef __APPLE__
  (void) policy;
  (void) graph_info;
  gint fd = -1;
  wyrelog_error_t rc = wyl_fact_graph_directory_open_file (directory,
          "facts.duckdb", FALSE, &fd);
  if (fd >= 0)
    g_close (fd, NULL);
#else
  GPtrArray *records = NULL;
  wyrelog_error_t rc = wyl_policy_store_graph_provisioning_list (policy,
          graph_info->tenant_id, &records);
  if (rc != WYRELOG_E_OK)
    return rc;
  const gchar *operation_uuid = NULL;
  for (guint i = 0; i < records->len && operation_uuid == NULL; i++) {
    const WylPolicyGraphProvisioningRecord *record =
        g_ptr_array_index (records, i);
    if (g_strcmp0 (record->graph_id, graph_info->graph_id) == 0
        && record->phase == WYL_POLICY_GRAPH_PROVISIONING_ACTIVE)
      operation_uuid = record->op_uuid;
  }
  WylFactGraphRegularFile main_file = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  rc = operation_uuid == NULL ? WYRELOG_E_POLICY
      : wyl_fact_graph_directory_open_provisioned_final_exact (directory,
          operation_uuid, &main_file);
  wyl_fact_graph_regular_file_clear (&main_file);
  g_ptr_array_unref (records);
#endif
  return rc == WYRELOG_E_NOT_FOUND ? WYRELOG_E_POLICY : rc;
}

/* DEGRADED: validate with the artifact lease, check the WAL-family names
 * again once the validation closed, then the one store transaction. */
static wyrelog_error_t
restore_reconcile_degraded (wyl_policy_store_t *policy,
    const gchar *fact_root, WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphDirectory *directory, guint64 lifecycle_generation,
    guint64 reconciliation_generation,
    WylFactGraphReconcileForRestoreOutcome *outcome)
{
  WylFactArtifactNamespace *artifact_namespace = NULL;
  WylFactArtifactMutationLease *artifact_lease = NULL;
  wyl_policy_fact_graph_info_t current = { 0 };
  gboolean present = FALSE;
  wyrelog_error_t rc = acquire_graph_artifact_lease (policy, fact_root,
          graph_info, &artifact_namespace, &artifact_lease);
  if (rc == WYRELOG_E_OK && artifact_lease == NULL)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = read_unsealed_graph_info (policy, graph_info->tenant_id,
            graph_info->graph_id, &current);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_replay_validate_graph_with_artifact_lease (policy,
            fact_root, &current, artifact_namespace, artifact_lease);
  clear_unseal_graph_info (&current);
  if (rc == WYRELOG_E_OK) {
    outcome->validated = TRUE;
    rc = seal_step_fault
          (WYL_FACT_GRAPH_SEAL_PHASE_RESTORE_RECONCILE_VALIDATED);
  }
  if (rc == WYRELOG_E_OK)
    rc = restore_reconcile_wal_present (directory, &present);
  if (rc == WYRELOG_E_OK && present)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_root_writer_lease_verify (root_lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_mutation_lease_revalidate (artifact_lease);
  if (rc == WYRELOG_E_OK) {
    WylPolicyAuthorityMutationResult result =
        WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
    rc = wyl_policy_store_reconcile_fact_graph_sealed (policy,
            graph_info->tenant_id, graph_info->graph_id, lifecycle_generation,
            reconciliation_generation, &result);
    outcome->store_rc = rc;
    outcome->store_result = result;
    if (rc != WYRELOG_E_OK)
      outcome->outcome_unknown = rc != WYRELOG_E_CONFLICT
          && rc != WYRELOG_E_POLICY && rc != WYRELOG_E_BUSY;
    else if (result == WYL_POLICY_AUTHORITY_MUTATION_APPLIED)
      outcome->durable_applied = TRUE;
    else if (result == WYL_POLICY_AUTHORITY_MUTATION_STALE)
      rc = WYRELOG_E_BUSY;
    else if (result == WYL_POLICY_AUTHORITY_MUTATION_NOT_FOUND)
      rc = WYRELOG_E_NOT_FOUND;
    else if (result != WYL_POLICY_AUTHORITY_MUTATION_UNCHANGED_REPLAY)
      rc = WYRELOG_E_POLICY;
  }
  wyl_fact_artifact_mutation_lease_free (artifact_lease);
  wyl_fact_artifact_namespace_free (artifact_namespace);
  return rc;
}

/* SEALED with a WAL-family name: a writable open without provisioning
 * recovery and a clean close let DuckDB fold the WAL into the main, as the
 * v8 absorb does; a name that survives is POLICY. */
static wyrelog_error_t
restore_reconcile_absorb (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphDirectory *directory,
    WylFactGraphReconcileForRestoreOutcome *outcome)
{
#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
  /* Only the secure bridge opens a provisioned graph. */
  (void) policy;
  (void) fact_root;
  (void) root_lease;
  (void) graph_info;
  (void) directory;
  (void) outcome;
  return WYRELOG_E_POLICY;
#else
  wyl_fact_store_t *store = NULL;
  gboolean before[RESTORE_RECONCILE_WAL_NAMES] = { FALSE };
  gboolean remaining = FALSE;
  /* As before the DEGRADED store transaction: the root is still ours. */
  wyrelog_error_t rc = wyl_fact_root_writer_lease_verify (root_lease);
  if (rc == WYRELOG_E_OK)
    rc = restore_reconcile_wal_scan (directory, before);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_fact_store_open_provisioned_graph_no_recovery (policy, fact_root,
          graph_info->tenant_id, graph_info->graph_id, TRUE, &store);
  if (rc != WYRELOG_E_OK) {
    /* A failed open may still have folded a name before it failed. */
    (void) restore_reconcile_absorb_rescan (directory, before, &remaining,
        outcome);
    return rc;
  }
  rc = wyl_fact_store_close_final (store);
  if (rc == WYRELOG_E_OK)
    rc = seal_step_fault (WYL_FACT_GRAPH_SEAL_PHASE_RESTORE_RECONCILE_CLOSED);
  if (rc != WYRELOG_E_OK) {
    outcome->outcome_unknown = TRUE;
    return rc;
  }
  rc = restore_reconcile_absorb_rescan (directory, before, &remaining,
          outcome);
  if (rc == WYRELOG_E_OK && remaining)
    rc = WYRELOG_E_POLICY;
  /* A clean fold rewrote the main's bytes: durable, whatever follows. */
  if (rc == WYRELOG_E_OK) {
    outcome->absorbed = TRUE;
    outcome->durable_applied = TRUE;
  }
  return rc;
#endif
}
#endif

wyrelog_error_t
wyl_fact_graph_reconcile_for_restore
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphReconcileForRestoreOutcome *out_outcome)
{
  WylFactGraphReconcileForRestoreOutcome scratch = { 0 };
  WylFactGraphReconcileForRestoreOutcome *outcome =
      out_outcome != NULL ? out_outcome : &scratch;
  memset (outcome, 0, sizeof *outcome);
  outcome->store_result = WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  if (policy == NULL || fact_root == NULL || root_lease == NULL
      || graph_info == NULL || manager == NULL
      || graph_info->tenant_id == NULL || graph_info->graph_id == NULL)
    return WYRELOG_E_INVALID;
#if !defined(__linux__) && !defined(__APPLE__)
  (void) drain_timeout_us;
  return WYRELOG_E_POLICY;
#else
  /* Steps 1-3 read only: a refusal here leaves even the runtime as is. */
  wyrelog_error_t rc = wyl_fact_root_writer_lease_verify (root_lease);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylPolicyGraphAuthorityRecord *authority = NULL;
  rc = wyl_policy_store_read_graph_authority (policy, graph_info->tenant_id,
          graph_info->graph_id, &authority);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylPolicyGraphLifecycleState state = authority->lifecycle_state;
  guint64 lifecycle_generation = authority->lifecycle_generation;
  guint64 reconciliation_generation = authority->reconciliation_generation;
  gboolean identity = authority->has_store_identity;
  wyl_policy_graph_authority_record_free (authority);
  rc = wyl_policy_store_reconcile_fact_graph_sealed_admit (policy,
          graph_info->tenant_id, graph_info->graph_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  if ((state != WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED
      && state != WYL_POLICY_GRAPH_LIFECYCLE_SEALED) || !identity)
    return WYRELOG_E_POLICY;

  WylFactGraphKey key = { 0 };
  rc = wyl_fact_graph_key_init (&key, graph_info->tenant_id,
          graph_info->graph_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  /* Step 4: closed, drained and quiesced, so neither a runtime build nor a
   * restore can reach the files until the token is released. */
  WylFactGraphAdmission previous = WYL_FACT_GRAPH_ADMISSION_CLOSED;
  rc = wyl_fact_graph_runtime_manager_close_admission_with_previous (manager,
          &key, &previous, NULL);
  if (rc == WYRELOG_E_NOT_FOUND)
    rc = wyl_fact_graph_runtime_manager_close_admission_or_mint (manager,
            &key, NULL);
  gboolean closed = rc == WYRELOG_E_OK;
  if (rc == WYRELOG_E_OK) {
    WylFactGraphRuntimeStatus drained = { 0 };
    rc = wyl_fact_graph_runtime_manager_drain (manager, &key,
            drain_timeout_us, &drained);
    wyl_fact_graph_runtime_status_clear (&drained);
  }
  /* The drain waited already: a graph not quiescent now is BUSY. */
  WylFactGraphQuiescenceToken *token = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_quiesce (manager, &key, 0, &token);
  if (rc == WYRELOG_E_OK)
    rc = seal_step_fault (WYL_FACT_GRAPH_SEAL_PHASE_RESTORE_RECONCILE_QUIESCED);
  if (rc == WYRELOG_E_OK) {
    WylPolicyGraphAuthorityRecord *held = NULL;
    rc = wyl_policy_store_read_graph_authority (policy,
            graph_info->tenant_id, graph_info->graph_id, &held);
    if (rc == WYRELOG_E_OK && (held->lifecycle_state != state
        || held->lifecycle_generation != lifecycle_generation
        || held->reconciliation_generation != reconciliation_generation))
      rc = WYRELOG_E_BUSY;
    wyl_policy_graph_authority_record_free (held);
  }

  /* Step 5, then 6 or 7. */
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  gboolean present = FALSE;
  if (rc == WYRELOG_E_OK) {
    rc = wyl_policy_store_open_fact_graph_directory (policy, fact_root,
            graph_info->tenant_id, graph_info->graph_id, FALSE, &directory);
    if (rc == WYRELOG_E_NOT_FOUND)
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = restore_reconcile_main_present (policy, graph_info, &directory);
  if (rc == WYRELOG_E_OK)
    rc = restore_reconcile_wal_present (&directory, &present);
  if (rc == WYRELOG_E_OK && state == WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED)
    rc = present ? WYRELOG_E_POLICY
        : restore_reconcile_degraded (policy, fact_root, root_lease,
            graph_info, &directory, lifecycle_generation,
            reconciliation_generation, outcome);
  else if (rc == WYRELOG_E_OK && present)
    rc = restore_reconcile_absorb (policy, fact_root, root_lease, graph_info,
            &directory, outcome);
  wyl_fact_graph_directory_clear (&directory);
  /* CONFLICT means a pending restore and nothing else: from the store only,
   * never from the validation or the absorb. */
  if (rc == WYRELOG_E_CONFLICT && outcome->store_rc != WYRELOG_E_CONFLICT)
    rc = WYRELOG_E_POLICY;

  /* Step 8.  evict_closed refuses while any quiescence is held, ours too,
   * so the token goes first; the admission stays CLOSED across, since the
   * token restores the CLOSED it found.  A refusal hands back an OPEN
   * admission only to a graph still DEGRADED for certain. */
  g_clear_pointer (&token, wyl_fact_graph_quiescence_token_release);
  if (closed && rc == WYRELOG_E_OK) {
    gboolean evicted = FALSE;
    wyrelog_error_t evict_rc = wyl_fact_graph_runtime_manager_evict_closed
          (manager, &key, &evicted);
    if (evict_rc == WYRELOG_E_INVALID
        && wyl_fact_graph_runtime_manager_close_admission (manager, &key)
        == WYRELOG_E_OK)
      evict_rc = wyl_fact_graph_runtime_manager_evict_closed (manager, &key,
              &evicted);
    outcome->engine_evicted = evict_rc == WYRELOG_E_OK && evicted;
    if (evict_rc != WYRELOG_E_OK && evict_rc != WYRELOG_E_BUSY
        && evict_rc != WYRELOG_E_NOT_FOUND)
      rc = evict_rc;
  } else if (closed && previous == WYL_FACT_GRAPH_ADMISSION_OPEN
      && state == WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED
      && !outcome->durable_applied && !outcome->outcome_unknown) {
    (void) wyl_fact_graph_runtime_manager_open_admission (manager, &key);
  }
  wyl_fact_graph_key_clear (&key);
  return rc;
#endif
}

wyrelog_error_t
wyl_fact_graph_reconcile_degraded
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphReconcileOutcome *out_outcome)
{
  return fact_graph_reconcile_degraded_internal (policy, fact_root,
             root_lease, graph_info, manager, drain_timeout_us, NULL,
             out_outcome);
}

wyrelog_error_t
wyl_fact_graph_reconcile_degraded_bounded
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactReplayJobContext *job_context,
    WylFactGraphReconcileOutcome *out_outcome)
{
  if (job_context == NULL)
    return WYRELOG_E_INVALID;
  return fact_graph_reconcile_degraded_internal (policy, fact_root,
             root_lease, graph_info, manager, drain_timeout_us, job_context,
             out_outcome);
}

/* recovery_only: refuse, inside the publication fence, a graph whose
 * initial lifecycle is not ACTIVE, so the call can never write graph
 * authority.  The restore tails' unseal sets it (#1303 U5-15a). */
static wyrelog_error_t
wyl_fact_graph_unseal_core (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactReplayJobContext *job_context,
    WylFactGraphUnsealOutcome *out_outcome, gboolean recovery_only)
{
  if (out_outcome != NULL) {
    memset (out_outcome, 0, sizeof *out_outcome);
    out_outcome->policy_result =
        WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  }
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (policy == NULL || graph_info == NULL || manager == NULL
      || graph_info->tenant_id == NULL || graph_info->graph_id == NULL)
    return WYRELOG_E_INVALID;
  if (root_lease != NULL) {
    rc = wyl_fact_root_writer_lease_verify (root_lease);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  rc = replay_job_checkpoint (job_context);
  if (rc != WYRELOG_E_OK)
    return rc;

  WylFactGraphKey key = { 0 };
  rc = wyl_fact_graph_key_init (&key, graph_info->tenant_id,
          graph_info->graph_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  WylFactArtifactNamespace *artifact_namespace = NULL;
  WylFactArtifactMutationLease *artifact_lease = NULL;
  /* Declared before the first jump to finish.  That label clears the
   * preparation, and a goto that skipped this initializer would leave it
   * holding an indeterminate entry pointer for the clear to follow. */
  WylFactGraphUnsealPreparation preparation = { 0 };
  rc = acquire_graph_artifact_lease (policy, fact_root, graph_info,
          &artifact_namespace, &artifact_lease);
  if (rc != WYRELOG_E_OK)
    goto finish;

  /* Close and drain before changing durable authority.  A pre-existing
   * runtime entry therefore cannot admit work while the engine is rebuilt;
   * a graph not yet held by the manager is safely minted CLOSED by the
   * refresh_closed primitive below. */
  rc = wyl_fact_graph_runtime_unseal_prepare (manager, &key, &preparation);
  if (rc != WYRELOG_E_OK)
    goto finish;
  {
    WylFactGraphRuntimeStatus drained = { 0 };
    rc = replay_job_checkpoint (job_context);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_runtime_manager_drain (manager, &key,
              drain_timeout_us, &drained);
    wyl_fact_graph_runtime_status_clear (&drained);
    if (rc != WYRELOG_E_OK)
      goto finish;
  }

  /* Take the runtime writer before the policy fence.  The token keeps the
   * entry CLOSED across the build and the durable commit, so no reader can
   * observe an engine whose authority transaction is not committed yet. */
  WylFactGraphRuntimePublication publication = { 0 };
  rc = wyl_fact_graph_runtime_unseal_claim (&preparation, &publication);
  if (rc != WYRELOG_E_OK)
    goto finish;

  WylPolicyGraphPublicationFence fence =
      WYL_POLICY_GRAPH_PUBLICATION_FENCE_INIT;
  rc = wyl_policy_store_graph_publication_fence_begin (policy,
          graph_info->tenant_id, graph_info->graph_id, &fence);
  if (rc != WYRELOG_E_OK)
    goto publication_abort;

  WylPolicyAuthorityMutationResult result =
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  gboolean recovery = preparation.recovery_eligible
      && fence.initial_lifecycle_state == WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE;
  /* The initial lifecycle was read under the graph authority mutex in the
   * fence's own transaction, so no seal can commit between this check and
   * the fence commit.  An ACTIVE graph that is not recovery-eligible keeps
   * the store's answer below: an unsealed row is STALE, which is BUSY. */
  if (recovery_only
      && fence.initial_lifecycle_state != WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE) {
    rc = WYRELOG_E_POLICY;
    goto fence_abort;
  }
  rc = replay_job_checkpoint (job_context);
  if (rc != WYRELOG_E_OK)
    goto fence_abort;
  if (recovery) {
    fence.mode = WYL_POLICY_GRAPH_PUBLICATION_RECOVERY;
    result = WYL_POLICY_AUTHORITY_MUTATION_STALE;
  } else
    rc = wyl_policy_store_unseal_fact_graph_with_result (policy,
            graph_info->tenant_id, graph_info->graph_id, &result);
  if (out_outcome != NULL)
    out_outcome->policy_result = result;
  if (rc != WYRELOG_E_OK)
    goto fence_abort;
  if (!recovery && result != WYL_POLICY_AUTHORITY_MUTATION_APPLIED) {
    rc = result == WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION
        ? WYRELOG_E_POLICY : WYRELOG_E_BUSY;
    goto fence_abort;
  }
  /* The input metadata was read while sealed.  Re-read it after the CAS so
   * replay sees the current unsealed authority and storage/schema contract. */
  wyl_policy_fact_graph_info_t current = { 0 };
  rc = read_unsealed_graph_info (policy, graph_info->tenant_id,
          graph_info->graph_id, &current);
  if (rc != WYRELOG_E_OK)
    goto compensate;
  WylPolicyGraphAuthorityRecord *authority = NULL;
  rc = wyl_policy_store_graph_publication_fence_validate (&fence,
          graph_info->tenant_id, graph_info->graph_id, &authority);
  gboolean authority_active = rc == WYRELOG_E_OK && authority != NULL
      && authority->lifecycle_state == WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE
      && authority->has_store_identity;
  wyl_policy_graph_authority_record_free (authority);
  if (rc != WYRELOG_E_OK || !authority_active) {
    rc = rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
    clear_unseal_graph_info (&current);
    goto compensate;
  }

  /* Keep the barrier closed while independently validating the physical
   * store identity/metadata schema and the policy replay schema.  The engine
   * builder repeats these checks, but making the sequencer's gate explicit
   * prevents a future publication path from treating a mere authority
   * readback as sufficient validation. */
  if (artifact_lease != NULL)
    rc = job_context == NULL
        ? wyl_fact_replay_validate_graph_with_artifact_lease (policy,
            fact_root, &current, artifact_namespace, artifact_lease)
        : wyl_fact_replay_validate_graph_with_artifact_lease_bounded (policy,
            fact_root, &current, artifact_namespace, artifact_lease,
            job_context);
  else
    rc = job_context == NULL
        ? wyl_fact_replay_validate_graph (policy, fact_root, &current)
        : wyl_fact_replay_validate_graph_bounded (policy, fact_root,
            &current, job_context);
  if (rc == WYRELOG_E_OK)
    rc = replay_job_checkpoint (job_context);
  if (rc != WYRELOG_E_OK) {
    clear_unseal_graph_info (&current);
    goto compensate;
  }
  if (root_lease != NULL) {
    rc = wyl_fact_root_writer_lease_verify (root_lease);
    if (rc != WYRELOG_E_OK) {
      clear_unseal_graph_info (&current);
      goto compensate;
    }
  }
  if (artifact_lease != NULL) {
    rc = wyl_fact_artifact_mutation_lease_revalidate (artifact_lease);
    if (rc != WYRELOG_E_OK) {
      clear_unseal_graph_info (&current);
      goto compensate;
    }
  }

  rc = seal_step_fault (WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_BEFORE_PUBLICATION);
  if (rc != WYRELOG_E_OK) {
    clear_unseal_graph_info (&current);
    goto compensate;
  }

  /* The durable state is ACTIVE while the runtime barrier remains CLOSED.
   * Every admission/acquire path rejects CLOSED, so this is the only safe
   * transient while the engine is being built. */
  WylFactGraphRuntimeStatus status = { 0 };
  rc = replay_job_checkpoint (job_context);
  if (rc == WYRELOG_E_OK)
    rc = job_context == NULL
      ? wyl_fact_replay_refresh_graph_publication (policy, fact_root,
            &current, &publication, artifact_namespace, artifact_lease,
            &status)
      : wyl_fact_replay_refresh_graph_publication_bounded (policy,
            fact_root, &current, &publication, artifact_namespace,
            artifact_lease, job_context, &status);
  clear_unseal_graph_info (&current);
  if (out_outcome != NULL) {
    out_outcome->status = status;
    memset (&status, 0, sizeof status);
    out_outcome->engine_published = rc == WYRELOG_E_OK;
  }
  wyl_fact_graph_runtime_status_clear (&status);
  if (rc != WYRELOG_E_OK)
    goto compensate;
  rc = wyl_policy_store_graph_publication_fence_commit (&fence);
  /* A failed COMMIT is not a confirmed one, so compensation is still the
   * right answer here and the compensate label's rule is not broken.  It
   * evicts and reseals, and reports through compensation_failed when the
   * cleanup itself cannot complete -- which a caller needs in order to retry.
   * The paths below this point follow a COMMIT that did succeed, and they go
   * to postcommit_compensate instead. */
  if (rc != WYRELOG_E_OK)
    goto compensate;
  if (root_lease != NULL) {
    rc = wyl_fact_root_writer_lease_verify (root_lease);
    if (rc != WYRELOG_E_OK)
      goto postcommit_compensate;
  }
  if (artifact_lease != NULL) {
    rc = wyl_fact_artifact_mutation_lease_revalidate (artifact_lease);
    if (rc != WYRELOG_E_OK)
      goto postcommit_compensate;
  }
  if (out_outcome != NULL)
    out_outcome->durable_unseal_applied = !recovery;
  rc = seal_step_fault (WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_AFTER_COMMIT);
  if (rc != WYRELOG_E_OK)
    goto postcommit_compensate;
  /* Keep the graph mutex until this post-commit read.  It closes the small
   * interval in which the transaction is durable but an independent policy
   * mutation could otherwise invalidate the runtime publication. */
  authority = NULL;
  rc = wyl_policy_store_graph_publication_fence_validate (&fence,
          graph_info->tenant_id, graph_info->graph_id, &authority);
  authority_active = rc == WYRELOG_E_OK && authority != NULL
      && authority->lifecycle_state == WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE
      && authority->has_store_identity;
  wyl_policy_graph_authority_record_free (authority);
  if (rc != WYRELOG_E_OK || !authority_active) {
    rc = rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
    goto postcommit_compensate;
  }
#if defined(WYL_TEST_HANDLE_SEAMS)
  /* Observation only: do not inject a new failure after the durable commit. */
  (void) seal_step_fault
    (WYL_FACT_GRAPH_SEAL_PHASE_UNSEAL_BEFORE_ADMISSION_OPEN);
#endif
  rc = wyl_fact_graph_runtime_publication_open_retaining (&publication);
  if (rc != WYRELOG_E_OK)
    goto postcommit_compensate;
  if (out_outcome != NULL) {
    out_outcome->runtime_admission_open = TRUE;
    out_outcome->engine_published = TRUE;
  }
  wyl_policy_store_graph_publication_fence_clear (&fence);
  goto finish;

postcommit_compensate:
  wyl_fact_graph_runtime_publication_release_writer (&publication);
  {
    wyrelog_error_t compensation_rc = compensate_unseal (&fence, manager,
            &key, out_outcome);
    if (compensation_rc != WYRELOG_E_OK)
      rc = compensation_rc;
  }
  wyl_fact_graph_runtime_publication_record_failed_cleanup (&publication);
  wyl_policy_store_graph_publication_fence_clear (&fence);
  wyl_fact_graph_runtime_publication_abort (&publication);
  goto finish;

compensate:
  /* No jump here follows a confirmed COMMIT. Abort any still-owned SQL
   * transaction; fence_commit has checked an already-ended transaction and
   * terminalized uncertain outcomes. Abort reports that terminal error too.
   * Operational failures stay CLOSED, not permanently ABANDONED. */
  wyl_fact_graph_runtime_publication_release_writer (&publication);
  gboolean rollback_evicted = FALSE;
  wyrelog_error_t evict_rc = wyl_fact_graph_runtime_manager_evict_closed
        (manager, &key, &rollback_evicted);
  if (evict_rc == WYRELOG_E_NOT_FOUND)
    evict_rc = WYRELOG_E_OK;
  wyrelog_error_t rollback_rc =
      wyl_policy_store_graph_publication_fence_abort (&fence);
  wyrelog_error_t cleanup_rc = rollback_rc != WYRELOG_E_OK
      ? rollback_rc : evict_rc;
  if (cleanup_rc != WYRELOG_E_OK)
    rc = cleanup_rc;
  if (out_outcome != NULL) {
    out_outcome->durable_unseal_applied = FALSE;
    out_outcome->durable_reseal_applied = FALSE;
    out_outcome->engine_evicted = rollback_evicted;
    if (evict_rc == WYRELOG_E_OK)
      out_outcome->engine_published = FALSE;
    out_outcome->runtime_admission_open = FALSE;
    out_outcome->compensation_failed = cleanup_rc != WYRELOG_E_OK;
    out_outcome->compensation_error = cleanup_rc;
  }
  wyl_policy_store_graph_publication_fence_clear (&fence);
  wyl_fact_graph_runtime_publication_abort (&publication);
  goto finish;

fence_abort:
  {
    wyrelog_error_t abort_rc =
        wyl_policy_store_graph_publication_fence_abort (&fence);
    if (abort_rc != WYRELOG_E_OK)
      rc = abort_rc;
  }
  wyl_policy_store_graph_publication_fence_clear (&fence);
publication_abort:
  wyl_fact_graph_runtime_publication_abort (&publication);
finish:
  wyl_fact_graph_runtime_unseal_preparation_clear (&preparation);
  if (out_outcome != NULL) {
    wyl_fact_graph_runtime_status_clear (&out_outcome->status);
    (void) wyl_fact_graph_runtime_manager_get_status (manager, &key,
        &out_outcome->status);
  }
  wyl_fact_graph_key_clear (&key);
  wyl_fact_artifact_mutation_lease_free (artifact_lease);
  wyl_fact_artifact_namespace_free (artifact_namespace);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_unseal (wyl_policy_store_t *policy, WylHandle *handle,
    WylServiceAuthWriteLease *write_lease, const gchar *fact_root,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphUnsealOutcome *out_outcome)
{
  wyl_policy_store_t *lease_policy = NULL;
  wyrelog_error_t rc = wyl_service_auth_write_lease_get_policy_store
        (write_lease, handle, &lease_policy);
  if (rc != WYRELOG_E_OK || lease_policy != policy)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  rc = wyl_service_auth_write_lease_validate_operation (write_lease, handle);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_fact_graph_unseal_core (policy, fact_root, NULL, graph_info,
             manager, drain_timeout_us, NULL, out_outcome, FALSE);
}

#if defined(WYL_TEST_HANDLE_SEAMS)
wyrelog_error_t
wyl_fact_graph_unseal_for_test (wyl_policy_store_t *policy,
    const gchar *fact_root, const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphUnsealOutcome *out_outcome)
{
  return wyl_fact_graph_unseal_core (policy, fact_root, NULL, graph_info,
             manager, drain_timeout_us, NULL, out_outcome, FALSE);
}
#endif

wyrelog_error_t
wyl_fact_graph_unseal_with_root_lease
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphUnsealOutcome *out_outcome)
{
  if (root_lease == NULL)
    return WYRELOG_E_INVALID;
  return wyl_fact_graph_unseal_core (policy, fact_root, root_lease,
             graph_info, manager, drain_timeout_us, NULL, out_outcome, FALSE);
}

wyrelog_error_t
wyl_fact_graph_unseal_recovery_with_root_lease
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactGraphUnsealOutcome *out_outcome)
{
  if (root_lease == NULL)
    return WYRELOG_E_INVALID;
  return wyl_fact_graph_unseal_core (policy, fact_root, root_lease,
             graph_info, manager, drain_timeout_us, NULL, out_outcome, TRUE);
}

wyrelog_error_t
wyl_fact_graph_unseal_with_root_lease_bounded
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactRootWriterLease *root_lease,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeManager *manager, gint64 drain_timeout_us,
    WylFactReplayJobContext *job_context,
    WylFactGraphUnsealOutcome *out_outcome)
{
  if (root_lease == NULL || job_context == NULL)
    return WYRELOG_E_INVALID;
  return wyl_fact_graph_unseal_core (policy, fact_root, root_lease,
             graph_info, manager, drain_timeout_us, job_context, out_outcome,
             FALSE);
}
