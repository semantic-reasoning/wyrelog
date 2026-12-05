/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include "fact/graph-locator-private.h"
#include "fact/offline-restore-journal-private.h"
#include "fact/runtime-private.h"
#include "policy/store-private.h"

G_BEGIN_DECLS

/* Exact v5 vector eligibility used by both dispatch and the step driver. */
gboolean wyl_fact_offline_restore_tenant_commit_step_eligible
  (const WylFactOfflineRestoreJournal *journal, const gchar *graph_id,
    WylFactArtifactMainTransitionOp operation);

/* Read-only terminal proof under the root lease and all-graph quiescence. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_v5_prove_complete
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Read-only selected-vector proof with all rollback and replacement pairs
 * present under the root lease and all-graph quiescence. On macOS each
 * graph's old main is proved by evidence rebuilt, before any graph is
 * opened, from its restore_selected record, and each replacement's
 * evidence is compared on a fresh descriptor (ADR 0006). */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_v7_prove_selected
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Read-only v8 terminal proof under the root lease and all-graph quiescence. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_v8_prove_terminal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Callback-scoped, copied observation. It grants no publication or policy
 * authority and cannot be used as evidence for a later filesystem effect. */
typedef struct
{
  gchar *operation_uuid;
  gchar *tenant_id;
  gchar *graph_id;
  gchar *store_uuid;
  gchar *old_provisioning_uuid;
  gchar *replacement_uuid;
  gchar *replacement_phase;
  guint64 journal_revision;
  WylFactArtifactInventoryIdentity old_main;
  WylFactArtifactInventoryIdentity new_main;
  WylFactGraphRestorePostPublishLayout layout;
} WylFactGraphCommitInspection;

typedef wyrelog_error_t (*WylFactGraphCommitInspectionFunc)
  (const WylFactGraphCommitInspection *inspection, gpointer user_data);

/* Bind one old ACTIVE provisioning UUID to an imported, fully preflighted
 * tenant journal. The root lease and every graph's quiescence remain held
 * through a transaction-scoped exact filesystem proof. Only the journal
 * changes; COMMIT admission and publication remain separate. */
wyrelog_error_t wyl_fact_offline_restore_tenant_bind_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

/* Bind a selected graph's exact ACTIVE provisioning UUID to an authenticated,
 * preflighted graph-scope v1 journal. Root authority and only the selected
 * graph's quiescence are retained through the scoped policy transaction and
 * exact READY main/stage proof. An exact durable v2 replay is re-proved after
 * restart and does not rewrite the journal or stage. */
wyrelog_error_t wyl_fact_offline_restore_graph_bind_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

#ifdef WYL_TEST_HANDLE_SEAMS
typedef void (*WylFactOfflineRestoreGraphBindClaimCheckedHookForTest)
  (gpointer user_data);
void wyl_fact_offline_restore_graph_bind_set_claim_checked_hook_for_test
  (WylFactOfflineRestoreGraphBindClaimCheckedHookForTest hook,
    gpointer user_data);
#endif

/* Complete the old ACTIVE provisioning vector in canonical graph order.
 * A lost CAS response is resolved from the durable journal; only unbound
 * entries are retried. A terminal policy handle returns its error and the
 * caller must reopen it before retrying. No COMMIT or artifact publication. */
wyrelog_error_t wyl_fact_offline_restore_tenant_bind_all_provisioned_old_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Drive one v5 tenant COMMIT SYNC_STAGED step while every graph retains its
 * exact READY file pair. Earlier siblings may have completed their own stage
 * sync; their journal latch is historical and is not reconstructed from a
 * fresh capture. UNKNOWN commits before file sync and retries recapture. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_sync_staged_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

/* Drive one imported v5 tenant COMMIT RETAIN transition after every stage is
 * synced. A durable UNKNOWN intent precedes the rename; retry accepts only
 * an exact READY or RETAINED provisioned shape and proves directory sync. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_retain_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

/* Drive one v5 tenant COMMIT rollback-file fsync under full tenant authority.
 * UNKNOWN retries the exact retained inode and leaves output empty on error. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_sync_rollback_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

/* Prove the full v5 retained set, then durably sync the selected directory
 * before advancing the selected journal entry to PUBLISH. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_sync_retain_dir_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

/* Crash-safe v5 tenant stage-to-main publication. An exact post-rename
 * shape is accepted on UNKNOWN retry; foreign or mixed shapes are refused. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_publish_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

/* Recheck the exact tenant post-PUBLISH shape and durably sync its directory
 * before advancing the selected journal entry to FINALIZE. */
wyrelog_error_t wyl_fact_offline_restore_tenant_commit_sync_publish_dir_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

/* Reserve every replacement UUID after all tenant graphs have durable
 * post-publish shapes. Proves each graph's post-publish namespace under the
 * root lease and all graph quiescence, on Linux with each proposed companion
 * name absent and on macOS by the old ACTIVE evidence, the closed post-publish
 * inventory admitting no provisioning name (ADR 0006), then commits one v6
 * policy image. */
wyrelog_error_t wyl_fact_offline_restore_tenant_reserve_replacements_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Prove the entire v6 tenant post-publish vector, then advance only the
 * selected graph's scoped policy phase. On Linux it durably links the
 * selected replacement companion, and a retry reopens and re-syncs an exact
 * dual pair before reporting unchanged replay. On macOS it binds the
 * replacement main by write-once evidence, captured while the row is
 * reserved and compared on a fresh descriptor on every run, replay included
 * (ADR 0006). */
wyrelog_error_t wyl_fact_offline_restore_tenant_companion_sync_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

/* Prove every tenant graph's exact dual post-publish pair under one root
 * lease and all-graph quiescence, then atomically select the full replacement
 * vector in policy. Leaves old rollback and companion files in place. On
 * macOS, before the transaction, it requires each old ACTIVE evidence
 * rebuilt from the row's replacement evidence, the journal's old operation
 * and the old main's file ID to equal the ACTIVE record's stored evidence,
 * and compares every row's replacement evidence on a fresh descriptor (ADR
 * 0006). */
wyrelog_error_t wyl_fact_offline_restore_tenant_select_replacements_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Journal selected FINALIZE intent before unlink. On retry, an UNKNOWN
 * attempt resumes from an exact DUAL, PARTIAL or TERMINAL shape. On macOS
 * each graph's old evidence is rebuilt from its restore_selected record
 * before any graph is opened; a DUAL graph's old main is proved by it and
 * a TERMINAL graph by its journaled identities. The target's replacement
 * evidence is compared on a fresh descriptor before BEGIN on a fresh
 * attempt and before COMPLETE on a pending one, and the shape is DUAL or
 * TERMINAL (ADR 0006). */
wyrelog_error_t wyl_fact_offline_restore_tenant_finalize_graph_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    const gchar *graph_id, guint64 expected_revision,
    gint64 drain_timeout_us, WylFactOfflineRestoreJournal *out_committed);

/* Publish the complete finalized tenant vector through the scoped policy
 * transaction only while every graph has exact TERMINAL file shape. On
 * macOS each graph's restore_selected record and replacement evidence are
 * read before any graph is opened, and inside the transaction's effect
 * every graph's replacement evidence is compared on a fresh descriptor
 * after the shapes, before the lease and runtimes are checked again (ADR
 * 0006). */
wyrelog_error_t wyl_fact_offline_restore_tenant_promote_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Linux-only, read-only inspection of an imported durable graph mode-A COMMIT
 * state. All lease, resolver, directory, runtime and witness handles remain
 * private and are released on return. Normal mode-A COMMIT admission and
 * recovery remain closed. The callback must not retain inspection pointers;
 * its result is a historical observation, never a mutation permit. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_inspect
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactGraphCommitInspectionFunc callback, gpointer user_data);

/* Recover the companion of an already durable imported graph mode-A
 * COMMIT/PUBLISHED_DURABLE journal. The scoped policy transaction pins the
 * checked authority while the exact A/B filesystem effect and sync run.
 * Success returns an owned companion_synced row; any failure empties output.
 * A failed policy commit may leave the exact dual filesystem shape in place,
 * so retry must reload both durable records and reobserve the full shape.
 * On macOS there is no companion link: the old ACTIVE evidence and the
 * journal pins prove the post-publish namespace, the replacement evidence
 * is captured only while the reserved row has none, persisted write-once,
 * re-read and compared on a fresh descriptor, and then the row advances.
 * NOT_FOUND, BUSY and INVALID from the shape, capture or compare become
 * WYRELOG_E_POLICY.  There the step runs only by direct call while
 * selection refuses.
 * This does not admit COMMIT, finalize, publish policy generations or unseal. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_companion_recover
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylPolicyGraphRestoreReplacementRecord **out_committed);

/* Drive one imported v2 graph COMMIT SYNC_STAGED intent. The journal begin
 * CAS is durable before the exact stage file is synced. A pending UNKNOWN
 * intent is retried only after a fresh provisioned READY capture. Completion
 * requires proven file durability and returns the owned READY/RETAIN journal.
 * Errors leave output empty; retry from a fresh policy handle if a commit
 * response was ambiguous. This neither renames files nor admits COMMIT. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_sync_staged_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Drive one imported graph COMMIT RETAIN intent. A durable begin precedes
 * rename; recovery accepts only an exact provisioned retained shape and
 * proves directory durability before completing the journal. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_retain_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Advance one imported graph COMMIT retained durability operation. Each call
 * completes SYNC_ROLLBACK_FILE or SYNC_RETAIN_DIR and returns the next journal
 * state. PUBLISH is left for a separate publication driver. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_sync_retained_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Advance one imported graph COMMIT PUBLISH or SYNC_PUBLISH_DIR operation.
 * The exact post-publish shape is proved before journal completion. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_publish_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Resume graph-scope v2 COMMIT publication through durable post-publish.
 * Each exact-revision step owns the root writer fence and selected graph
 * quiescence; the dispatcher reloads canonical durable state between steps.
 * It does not select a replacement or finalize. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_resume_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Select the imported replacement in one sealed policy transaction after
 * proving the exact dual companion shape under the root lease. Leaves both
 * file pairs in place for selected-authority cleanup. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_select_replacement_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Resume post-publish graph replacement recovery and selection. Companion
 * durability is reloaded before selection; ambiguous responses return an
 * error and a fresh invocation classifies the durable journal and row. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_select_resume_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Durable selected-authority FINALIZE: commit UNKNOWN intent before old-pair
 * cleanup, then complete the v3 journal only after exact terminal proof and
 * directory fsync. A failed response requires a fresh policy handle and
 * journal/namespace observation before retry. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_finalize_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Read-only FINALIZED v3 proof after a possibly lost FINALIZE response. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_finalized_prove_terminal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *finalized,
    gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Promote a durably FINALIZED selected graph after proving the exact terminal
 * namespace under the root lease and graph quiescence. The terminal proof is
 * repeated inside the fenced policy transaction. On an ambiguous commit
 * response the caller must reopen policy and observe the full tuple. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_promote_run
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime, const gchar *operation_uuid,
    guint64 expected_revision, gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

/* Resolve a possibly lost promotion response from an exact FINALIZED v3
 * snapshot. Returns only the exact v4 R+2 policy and TERMINAL namespace. */
wyrelog_error_t wyl_fact_offline_restore_graph_commit_published_prove_terminal
  (wyl_policy_store_t *policy, const gchar *fact_root,
    WylFactGraphRuntimeManager *runtime,
    const WylFactOfflineRestoreJournal *finalized,
    gint64 drain_timeout_us,
    WylFactOfflineRestoreJournal *out_committed);

#ifdef WYL_TEST_HANDLE_SEAMS
void wyl_fact_offline_restore_tenant_commit_sync_staged_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_tenant_commit_retain_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_tenant_commit_sync_rollback_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_tenant_commit_sync_retain_dir_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_tenant_commit_publish_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_tenant_commit_sync_publish_dir_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_tenant_reserve_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, const gchar *, gpointer),
    gpointer data);
void wyl_fact_offline_restore_tenant_companion_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_graph_commit_companion_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_graph_commit_sync_staged_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_graph_commit_retain_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_graph_commit_sync_retained_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_graph_commit_publish_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_graph_commit_finalize_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
#ifdef __APPLE__
void wyl_fact_offline_restore_graph_commit_select_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
void wyl_fact_offline_restore_tenant_select_set_checkpoint_for_test
  (wyrelog_error_t (*checkpoint) (const gchar *, gpointer), gpointer data);
#endif
/* The persisted replacement-row comparison behind check_persisted. */
gboolean wyl_fact_offline_restore_graph_commit_row_equal_for_test
  (const WylPolicyGraphRestoreReplacementRecord *a,
    const WylPolicyGraphRestoreReplacementRecord *b);
#endif

G_END_DECLS
