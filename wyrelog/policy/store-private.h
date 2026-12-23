/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>
#include <sqlite3.h>

#include "wyrelog/decide.h"
#include "wyrelog/error.h"
#include "wyrelog/fact/graph-locator-private.h"
#include "wyrelog/fact/graph-artifact-inventory-private.h"
#ifdef G_OS_WIN32
typedef struct WylFactArtifactWinNamespace WylFactArtifactNamespace;
typedef struct WylFactArtifactWinLease WylFactArtifactMutationLease;
#else
typedef struct WylFactArtifactNamespace WylFactArtifactNamespace;
typedef struct WylFactArtifactMutationLease WylFactArtifactMutationLease;
#endif
#include "wyrelog/fact/offline-backup-manifest-private.h"
#include "wyrelog/auth/service-credential-private.h"
#include "wyrelog/auth/service-exchange-audit-private.h"
#include "wyrelog/auth/service-auth-coordination-private.h"
#include "wyrelog/wyl-traits-private.h"
#include "wyrelog/wyl-id-private.h"
#include "wyrelog/wyl-request-id-private.h"
#include "wyrelog/wyl-fsm-principal-private.h"

G_BEGIN_DECLS;

#define WYL_POLICY_FACT_QUERY_DEFAULT_MAX_ROWS 1000
#define WYL_POLICY_FACT_QUERY_MAX_ROWS 1000000

typedef struct wyl_policy_store_t wyl_policy_store_t;

wyrelog_error_t wyl_policy_store_user_login_status (wyl_policy_store_t *store, const gchar *subject, gchar **out_reason);
wyrelog_error_t wyl_policy_store_user_link_session (wyl_policy_store_t *store, const gchar *subject, const gchar *session_id);
gboolean wyl_policy_human_subject_is_valid (const gchar *subject);
wyrelog_error_t wyl_policy_store_user_require (wyl_policy_store_t *store, const gchar *subject, gboolean active);
wyrelog_error_t wyl_policy_store_user_register (wyl_policy_store_t *store, const gchar *subject);

/* Same-thread coordinator frame.  It excludes same-handle SQL transactions
 * across policy/filesystem work.  publish authenticates and durably replaces
 * an encrypted canonical policy image while both locks remain held; plaintext
 * SQLite is already durable at commit. Generic commits inside this frame
 * defer encrypted publication to publish; clear never publishes. */
typedef struct
{
  wyl_policy_store_t *store;
  gpointer connection_mutex;
  GThread *owner;
  gboolean graph_locked;
} WylPolicyStoreCoordinatorFence;

#define WYL_POLICY_STORE_COORDINATOR_FENCE_INIT { 0 }

wyrelog_error_t wyl_policy_store_coordinator_fence_acquire
  (wyl_policy_store_t * store, WylPolicyStoreCoordinatorFence * out_fence);
wyrelog_error_t wyl_policy_store_coordinator_fence_publish
  (WylPolicyStoreCoordinatorFence * fence);
void wyl_policy_store_coordinator_fence_clear
  (WylPolicyStoreCoordinatorFence * fence);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylPolicyStoreCoordinatorFence,
    wyl_policy_store_coordinator_fence_clear)
typedef struct _WylFactRootWriterLease WylFactRootWriterLease;

/* Non-nestable, same-thread frame holding the FULLMUTEX SQLite connection and
 * one read-only transaction. It excludes same-handle writers and pins one
 * MVCC snapshot against independent WAL writers across a multi-query engine
 * candidate build. The snapshot body may only issue direct SQLite reads; it
 * must not acquire a store coordination lock. Finish always rolls back. */
typedef struct
{
  wyl_policy_store_t *store;
  GThread *owner;
  gboolean active;
  gboolean locked;
} WylPolicyStoreReadSnapshot;

/* Called on the thread that is about to wait for another thread's policy
 * transaction, before it blocks.  Test use only: it lets a check order two
 * threads on the mutex without sleeping.  Declared unconditionally like the
 * fact-store seams; the definition exists only in the seams build. */
typedef void (*WylPolicyStoreTransactionContentionHook)
  (wyl_policy_store_t *store, gpointer data);
void wyl_policy_store_set_transaction_contention_hook_for_test
  (wyl_policy_store_t *store, WylPolicyStoreTransactionContentionHook hook,
    gpointer data);
/* After a standalone outer SQL commit, before encrypted publication, while
 * both authority and connection mutexes are held. Seams build only. */
typedef void (*WylPolicyStoreEncryptedPublicationHook)
  (wyl_policy_store_t *store, gpointer data);
void wyl_policy_store_set_encrypted_publication_hook_for_test
  (wyl_policy_store_t *store, WylPolicyStoreEncryptedPublicationHook hook,
    gpointer data);
/* Immediately before a runtime writer lease is downgraded back to shared,
 * after the last writer on a plaintext file store ends.  Seams build only. */
typedef void (*WylPolicyStoreRuntimeLeaseDowngradeHook)
  (wyl_policy_store_t *store, gpointer data);
void wyl_policy_store_set_runtime_lease_downgrade_hook_for_test
  (wyl_policy_store_t *store, WylPolicyStoreRuntimeLeaseDowngradeHook hook,
    gpointer data);
/* After a native Windows replacement failure, before retry identity/reparse
 * checks. Seams build only. */
typedef void (*WylPolicyStoreEncryptedReplacementRetryHook)
  (wyl_policy_store_t *store, guint attempt, guint32 native_error, gpointer data);
void wyl_policy_store_set_encrypted_replacement_retry_hook_for_test
  (wyl_policy_store_t *store, WylPolicyStoreEncryptedReplacementRetryHook hook,
    gpointer data);
/* Make the next logical quota settlement on this store fail with E_IO, once.
 * Test use only; declared unconditionally, defined only in the seams build. */
void wyl_policy_store_fail_next_fact_logical_settle_for_test
  (wyl_policy_store_t *store);
/* Make the next physical quota settlement on this store fail with E_IO,
 * once.  Test use only; declared unconditionally, defined only in the seams
 * build. */
void wyl_policy_store_fail_next_fact_physical_settle_for_test
  (wyl_policy_store_t *store);

#ifdef WYL_TEST_HANDLE_SEAMS
typedef enum
{
  WYL_POLICY_SNAPSHOT_FINISH_FAIL_NONE,
  WYL_POLICY_SNAPSHOT_FINISH_FAIL_ROLLBACK,
  WYL_POLICY_SNAPSHOT_FINISH_FAIL_TRANSACTION_STATE,
  WYL_POLICY_SNAPSHOT_FINISH_FAIL_AUTOCOMMIT,
} WylPolicySnapshotFinishFailStage;

void wyl_policy_store_read_snapshot_finish_fail_once_for_test
  (wyl_policy_store_t * store, WylPolicySnapshotFinishFailStage stage);

typedef void (*WylPolicyStoreImageReleaseObserver)
  (const guint8 *image, gsize capacity, gpointer data);
void wyl_policy_store_set_image_release_observer_for_test
  (wyl_policy_store_t *store, WylPolicyStoreImageReleaseObserver observer,
    gpointer data);
gboolean wyl_policy_store_deserialized_image_digest_for_test
  (wyl_policy_store_t *store, guint8 out_digest[32]);
#endif

typedef enum
{
  WYL_POLICY_PERMISSION_CLOSURE_REVOKE_DIRECT,
  WYL_POLICY_PERMISSION_CLOSURE_REMOVE_MEMBERSHIP,
} WylPolicyPermissionClosureRemovalAction;

typedef enum
{
  WYL_POLICY_PERMISSION_CLOSURE_UNSAFE_PERMISSION,
  WYL_POLICY_PERMISSION_CLOSURE_DANGLING_SUBJECT,
  WYL_POLICY_PERMISSION_CLOSURE_DANGLING_ROLE,
} WylPolicyPermissionClosureReason;

typedef struct
{
  WylPolicyPermissionClosureRemovalAction action;
  WylPolicyPermissionClosureReason reason;
  gchar *subject_id;
  gchar *right_id;
  gchar *scope;
} WylPolicyPermissionClosureRemoval;

typedef struct
{
  guint64 generation;
  guint8 digest[32];
  guint unsafe_permission_count;
  guint dangling_subject_count;
  guint dangling_role_count;
  GPtrArray *removals;
} WylPolicyPermissionClosureAnalysis;

void wyl_policy_permission_closure_removal_free
  (WylPolicyPermissionClosureRemoval * removal);
void wyl_policy_permission_closure_analysis_clear
  (WylPolicyPermissionClosureAnalysis * analysis);

/* One durable, immutable #618 remediation-apply receipt. Maps 1:1 onto a row of
 * service_permission_remediation_receipts. Heap-owned strings are populated by
 * the lookup helper and released by wyl_policy_service_permission_receipt_clear;
 * the insert helper reads the caller-owned fields without taking ownership. */
typedef struct
{
  gchar *request_id;
  gchar *actor_identity;
  gchar *audit_id;              /* Nullable. */
  gchar *manifest_fingerprint;
  guint64 operation_count;
  gint64 applied_at_us;
  guint64 pre_generation;
  gchar *pre_digest;
  guint64 post_generation;
  gchar *post_digest;
} wyl_policy_service_permission_receipt_t;

void wyl_policy_service_permission_receipt_clear
  (wyl_policy_service_permission_receipt_t * receipt);

typedef enum
{
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_NONE,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_BASE_DDL,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_FOREIGN_KEYS_OFF,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_PROVISIONING_TEMP,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_PROVISIONING_COPY,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_PROVISIONING_DROP,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_PROVISIONING_CREATE,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_PROVISIONING_ROWS,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_PROVISIONING_TRIGGERS,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_PROVISIONING_VALIDATION,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_PROVISIONING_TEMP_DROP,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_BEFORE_PROVISIONING_COMMIT,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_PROVISIONING_COMMIT,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_PROVISIONING_COMMIT,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_PROVISIONING_ROLLBACK,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_FOREIGN_KEYS_RESTORE,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_ENCRYPTED_PUBLICATION,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_ENCRYPTED_PUBLICATION,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_MAINTENANCE_PIN_REFRESH,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_ENCRYPTED_DIRECTORY_SYNC,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_FRESH_VERIFIER,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_COLUMNS,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_UUID_INDEX,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_TENANT_TRIGGERS,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_GRAPH_TRIGGERS,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_BEFORE_VALIDATION,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_BEFORE_RELEASE,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_COORDINATOR_PUBLICATION,
  WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_COUNT,
} WylPolicyGraphAuthorityMigrationFailStage;

typedef void (*WylPolicyGraphAuthorityMigrationGateFunc)
  (gpointer data, WylPolicyGraphAuthorityMigrationFailStage stage);
typedef void (*WylPolicyStoreFactRootEntryGateFunc) (gpointer data);
typedef void (*WylPolicyStoreRotationIntentEntryGateFunc) (gpointer data);

typedef enum
{
  WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_NONE,
  WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_AFTER_UPDATE,
  WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_BEFORE_FINISH,
  WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_COUNT,
} WylPolicyGraphAuthorityMutationFailStage;

#ifdef WYL_TEST_HANDLE_SEAMS
typedef enum
{
  WYL_POLICY_OFFLINE_RESTORE_FAIL_NONE,
  WYL_POLICY_OFFLINE_RESTORE_FAIL_COMMIT_RESPONSE,
  WYL_POLICY_OFFLINE_RESTORE_FAIL_ROLLBACK,
} WylPolicyOfflineRestoreFailStage;
#endif

typedef enum
{
  WYL_POLICY_DARWIN_EVIDENCE_GATE_AFTER_AUTOCOMMIT_CHECK,
  WYL_POLICY_DARWIN_EVIDENCE_GATE_AFTER_MUTATION_COMMIT,
} WylPolicyDarwinEvidenceGateStage;

typedef void (*WylPolicyDarwinEvidenceGateFunc)
  (gpointer data, WylPolicyDarwinEvidenceGateStage stage);

typedef enum
{
  WYL_POLICY_TENANT_LIFECYCLE_LEGACY_UNCLASSIFIED,
  WYL_POLICY_TENANT_LIFECYCLE_ACTIVE,
  WYL_POLICY_TENANT_LIFECYCLE_SEALING,
  WYL_POLICY_TENANT_LIFECYCLE_SEALED,
  WYL_POLICY_TENANT_LIFECYCLE_UNSEALING,
} WylPolicyTenantLifecycleState;

typedef enum
{
  WYL_POLICY_GRAPH_LIFECYCLE_LEGACY_UNCLASSIFIED,
  WYL_POLICY_GRAPH_LIFECYCLE_PROVISIONING,
  WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE,
  WYL_POLICY_GRAPH_LIFECYCLE_SEALED,
  WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED,
} WylPolicyGraphLifecycleState;

typedef enum
{
  WYL_POLICY_GRAPH_MATERIALIZATION_UNKNOWN,
  WYL_POLICY_GRAPH_MATERIALIZATION_NEVER,
  WYL_POLICY_GRAPH_MATERIALIZATION_PENDING,
  WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED,
} WylPolicyGraphMaterializationState;

typedef enum
{
  WYL_POLICY_GRAPH_ERROR_NONE,
  WYL_POLICY_GRAPH_ERROR_PATH,
  WYL_POLICY_GRAPH_ERROR_IDENTITY,
  WYL_POLICY_GRAPH_ERROR_FORMAT,
  WYL_POLICY_GRAPH_ERROR_SCHEMA,
  WYL_POLICY_GRAPH_ERROR_OPEN,
  WYL_POLICY_GRAPH_ERROR_REPLAY,
  WYL_POLICY_GRAPH_ERROR_RECOVERY,
  WYL_POLICY_GRAPH_ERROR_INTERNAL,
} WylPolicyGraphErrorClass;

const gchar *wyl_policy_graph_materialization_state_name
  (WylPolicyGraphMaterializationState state);
gboolean wyl_policy_graph_materialization_state_parse (const gchar *value,
    WylPolicyGraphMaterializationState *out_state);

typedef enum
{
  WYL_POLICY_AUTHORITY_MUTATION_APPLIED,
  WYL_POLICY_AUTHORITY_MUTATION_UNCHANGED_REPLAY,
  WYL_POLICY_AUTHORITY_MUTATION_STALE,
  WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION,
  WYL_POLICY_AUTHORITY_MUTATION_NOT_FOUND,
} WylPolicyAuthorityMutationResult;

/* Durable, policy-only state for an offline graph reconciliation operation.
 * This journal deliberately contains no filesystem or DuckDB handles. */
typedef enum
{
  WYL_POLICY_FACT_RECONCILE_PREPARED,
  WYL_POLICY_FACT_RECONCILE_MOVING,
  WYL_POLICY_FACT_RECONCILE_MOVED,
  WYL_POLICY_FACT_RECONCILE_IDENTITY_COMMITTED,
  WYL_POLICY_FACT_RECONCILE_AUTHORITY_COMMITTED,
  WYL_POLICY_FACT_RECONCILE_DONE,
  WYL_POLICY_FACT_RECONCILE_ABORTED,
  WYL_POLICY_FACT_RECONCILE_NEEDS_REVIEW,
} WylPolicyFactReconcileJournalState;

/* Immutable proof for the source artifact selected by offline
 * reconciliation.  Version 1 is deliberately a closed contract: SHA-256 of
 * the bytes read from one held file handle, plus that handle's native file
 * identity.  It is private because only the reconciler can safely collect
 * it. */
typedef enum
{
  WYL_POLICY_FACT_RECONCILE_ARTIFACT_EVIDENCE_V1 = 1,
} WylPolicyFactReconcileArtifactEvidenceVersion;

typedef enum
{
  WYL_POLICY_FACT_RECONCILE_ARTIFACT_IDENTITY_POSIX = 1,
  WYL_POLICY_FACT_RECONCILE_ARTIFACT_IDENTITY_WINDOWS = 2,
} WylPolicyFactReconcileArtifactIdentityKind;

typedef enum
{
  WYL_POLICY_FACT_RECONCILE_ARTIFACT_DIGEST_SHA256 = 1,
} WylPolicyFactReconcileArtifactDigestAlgorithm;

#define WYL_POLICY_FACT_RECONCILE_ARTIFACT_SHA256_BYTES 32u

typedef struct
{
  guint version;
  WylPolicyFactReconcileArtifactIdentityKind identity_kind;
  guint64 posix_device;
  guint64 posix_inode;
  guint64 windows_volume_serial;
  guint8 windows_file_id[16];
  guint64 size_bytes;
  WylPolicyFactReconcileArtifactDigestAlgorithm digest_algorithm;
  guint8 digest[WYL_POLICY_FACT_RECONCILE_ARTIFACT_SHA256_BYTES];
} WylPolicyFactReconcileArtifactEvidence;

typedef struct
{
  const gchar *op_uuid;
  const gchar *tenant_id;
  const gchar *graph_id;
  guint64 expected_lifecycle_generation;
  guint64 expected_reconciliation_generation;
  guint64 expected_format_version;
  guint64 expected_path_encoding_version;
  const gchar *expected_store_uuid;
  const gchar *source_relative_path;
  const gchar *canonical_relative_path;
  WylPolicyFactReconcileArtifactEvidence source_evidence;
} WylPolicyFactReconcileJournalInput;

typedef struct
{
  gchar *op_uuid;
  gchar *tenant_id;
  gchar *graph_id;
  guint64 expected_lifecycle_generation;
  guint64 expected_reconciliation_generation;
  guint64 expected_format_version;
  guint64 expected_path_encoding_version;
  gchar *expected_store_uuid;
  gchar *source_relative_path;
  gchar *canonical_relative_path;
  WylPolicyFactReconcileArtifactEvidence source_evidence;
  WylPolicyFactReconcileJournalState state;
  guint64 attempt;
  gint64 created_at;
  gint64 updated_at;
} WylPolicyFactReconcileJournalRecord;

void wyl_policy_fact_reconcile_journal_record_free
  (WylPolicyFactReconcileJournalRecord * record);
const gchar *wyl_policy_fact_reconcile_journal_state_name
  (WylPolicyFactReconcileJournalState state);

/* Pure validators for reconciliation source-artifact evidence.  They operate
 * only on the evidence struct and are shared with the reconciler's private
 * file-move phase.  |is_valid| enforces the closed V1 contract; |equal|
 * requires full identity, size and digest equality. */
gboolean wyl_policy_fact_reconcile_artifact_evidence_is_valid
  (const WylPolicyFactReconcileArtifactEvidence * evidence);
gboolean wyl_policy_fact_reconcile_artifact_evidence_equal
  (const WylPolicyFactReconcileArtifactEvidence * a,
    const WylPolicyFactReconcileArtifactEvidence * b);

wyrelog_error_t wyl_policy_store_reconcile_journal_prepare
  (wyl_policy_store_t * store,
    const WylPolicyFactReconcileJournalInput * input,
    WylPolicyFactReconcileJournalRecord ** out_record,
    WylPolicyAuthorityMutationResult * out_result);
wyrelog_error_t wyl_policy_store_reconcile_journal_read
  (wyl_policy_store_t * store, const gchar * op_uuid,
    WylPolicyFactReconcileJournalRecord ** out_record);
wyrelog_error_t wyl_policy_store_reconcile_journal_list
  (wyl_policy_store_t * store, const gchar * tenant_id,
    GPtrArray ** out_records);
wyrelog_error_t wyl_policy_store_reconcile_journal_transition
  (wyl_policy_store_t * store, const gchar * op_uuid,
    WylPolicyFactReconcileJournalState expected_state,
    WylPolicyFactReconcileJournalState target_state, guint64 expected_attempt,
    WylPolicyAuthorityMutationResult * out_result);

/* Durable ownership record for a graph provisioning attempt.  The operation
 * UUID is minted by the store with libchronoid UUIDv7; callers never select
 * it.  Recovery addresses only the canonical persisted UUID. */
typedef enum
{
  WYL_POLICY_GRAPH_PROVISIONING_RESERVED,
  WYL_POLICY_GRAPH_PROVISIONING_STAGED,
  WYL_POLICY_GRAPH_PROVISIONING_PUBLISHED,
  WYL_POLICY_GRAPH_PROVISIONING_VERIFIED,
  WYL_POLICY_GRAPH_PROVISIONING_ACTIVE,
  WYL_POLICY_GRAPH_PROVISIONING_DEGRADED,
  WYL_POLICY_GRAPH_PROVISIONING_RESTORE_SELECTED,
} WylPolicyGraphProvisioningPhase;

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  const gchar *store_uuid;
  guint64 format_version;
  guint64 path_encoding_version;
  guint64 expected_lifecycle_generation;
  guint64 expected_reconciliation_generation;
} WylPolicyGraphProvisioningInput;

typedef struct
{
  gchar *op_uuid;
  gchar *tenant_id;
  gchar *graph_id;
  gchar *store_uuid;
  gchar *stage_basename;
  guint64 expected_lifecycle_generation;
  guint64 expected_reconciliation_generation;
  WylPolicyGraphProvisioningPhase phase;
  guint64 attempt;
  gint64 created_at;
  gint64 updated_at;
#ifdef G_OS_WIN32
  gboolean has_windows_evidence;
  WylFactGraphWinOperationEvidence windows_evidence;
#endif
  /* Opaque policy-owned envelope. Locator code alone decodes its 56 bytes. */
  GBytes *darwin_operation_evidence;
} WylPolicyGraphProvisioningRecord;

void wyl_policy_graph_provisioning_record_free
  (WylPolicyGraphProvisioningRecord * record);
const gchar *wyl_policy_graph_provisioning_phase_name
  (WylPolicyGraphProvisioningPhase phase);
wyrelog_error_t wyl_policy_store_graph_provisioning_prepare
  (wyl_policy_store_t * store, const WylPolicyGraphProvisioningInput * input,
    WylPolicyGraphProvisioningRecord ** out_record,
    WylPolicyAuthorityMutationResult * out_result);
wyrelog_error_t wyl_policy_store_graph_provisioning_read
  (wyl_policy_store_t * store, const gchar * op_uuid,
    WylPolicyGraphProvisioningRecord ** out_record);
#ifdef G_OS_WIN32
wyrelog_error_t wyl_policy_store_graph_provisioning_set_windows_evidence
  (wyl_policy_store_t * store, const gchar * op_uuid,
    const WylFactGraphWinOperationEvidence * evidence);
#endif
wyrelog_error_t wyl_policy_store_graph_provisioning_set_darwin_evidence
  (wyl_policy_store_t * store, const gchar * op_uuid,
    GBytes * evidence, WylPolicyAuthorityMutationResult * out_result);
wyrelog_error_t wyl_policy_store_graph_provisioning_list
  (wyl_policy_store_t * store, const gchar * tenant_id,
    GPtrArray ** out_records);
/* Both IDs are required. Filters before decoding; returns all phases ordered
 * by op_uuid, including an empty owned array on no match. Clears output on
 * failure. Release the array with g_ptr_array_unref. */
wyrelog_error_t wyl_policy_store_graph_provisioning_list_for_graph
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    GPtrArray **out_records);
wyrelog_error_t wyl_policy_store_graph_provisioning_transition
  (wyl_policy_store_t * store, const gchar * op_uuid,
    WylPolicyGraphProvisioningPhase expected_phase,
    WylPolicyGraphProvisioningPhase target_phase, guint64 expected_attempt,
    WylPolicyGraphErrorClass degraded_error_class,
    WylPolicyAuthorityMutationResult * out_result);

typedef struct
{
  gchar *tenant_id;
  WylPolicyTenantLifecycleState lifecycle_state;
  guint64 lifecycle_generation;
  guint64 reconciliation_generation;
  gboolean sealed_compatibility;
  gchar *owner_subject_id;
  gchar *sealed_by_capacity;
} WylPolicyTenantAuthorityRecord;

typedef struct
{
  gchar *tenant_id;
  gchar *graph_id;
  WylPolicyGraphLifecycleState lifecycle_state;
  gchar *store_uuid;
  guint64 format_version;
  guint64 path_encoding_version;
  guint64 lifecycle_generation;
  guint64 reconciliation_generation;
  WylPolicyGraphErrorClass last_error_class;
  WylPolicyGraphMaterializationState materialization_state;
  gboolean has_store_identity;
  gboolean sealed_compatibility;
} WylPolicyGraphAuthorityRecord;

/* One transactionally consistent policy view for an offline fact backup.
 * Graphs are ordered bytewise by graph_id.  A schema digest covers the exact
 * active relation-schema set; registered but inactive versions are excluded. */
typedef struct
{
  gchar *namespace_id;
  gchar *relation_name;
  guint32 schema_version;
} WylPolicyFactSchemaSelection;

void wyl_policy_fact_schema_selection_free
  (WylPolicyFactSchemaSelection *selection);

typedef struct
{
  WylPolicyGraphAuthorityRecord *authority;
  gchar *active_schema_digest;
  GPtrArray *active_schema_selections;
} WylPolicyFactBackupGraphSnapshot;

typedef struct
{
  WylPolicyTenantAuthorityRecord *tenant;
  GPtrArray *graphs;
} WylPolicyFactBackupSnapshot;

void wyl_policy_tenant_authority_record_free
  (WylPolicyTenantAuthorityRecord * record);
void wyl_policy_graph_authority_record_free
  (WylPolicyGraphAuthorityRecord * record);
void wyl_policy_fact_backup_snapshot_free
  (WylPolicyFactBackupSnapshot *snapshot);
/* Reads tenant authority, the complete graph authority set, and every active
 * schema digest from one SQLite read snapshot.  It refuses an existing caller
 * transaction rather than accidentally joining a wider mutation. */
wyrelog_error_t wyl_policy_store_read_fact_backup_snapshot
  (wyl_policy_store_t *store, const gchar *tenant_id,
    WylPolicyFactBackupSnapshot **out_snapshot);
/* Same transaction and ownership contract as the full snapshot, but reads
 * exactly the selected graph authority and active digest without enumerating
 * siblings. Both IDs must be valid. Missing tenant/graph returns NOT_FOUND;
 * failures clear output, and an existing transaction returns BUSY untouched. */
wyrelog_error_t wyl_policy_store_read_fact_graph_backup_snapshot
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    WylPolicyFactBackupSnapshot **out_snapshot);
wyrelog_error_t wyl_policy_store_read_tenant_authority
  (wyl_policy_store_t * store, const gchar * tenant_id,
    WylPolicyTenantAuthorityRecord ** out_record);
wyrelog_error_t wyl_policy_store_list_tenant_authorities
  (wyl_policy_store_t * store, GPtrArray ** out_records);
wyrelog_error_t wyl_policy_store_read_graph_authority
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, WylPolicyGraphAuthorityRecord ** out_record);
wyrelog_error_t wyl_policy_store_read_fact_graph_materialization
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    WylPolicyGraphMaterializationState *out_state);
wyrelog_error_t wyl_policy_store_transition_fact_graph_materialization
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    WylPolicyGraphMaterializationState expected_state,
    WylPolicyGraphMaterializationState target_state,
    WylPolicyAuthorityMutationResult *out_result);
wyrelog_error_t wyl_policy_store_list_graph_authorities
  (wyl_policy_store_t * store, const gchar * tenant_id,
    GPtrArray ** out_records);
wyrelog_error_t wyl_policy_store_reserve_graph_authority
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, const gchar * store_uuid, guint64 format_version,
    guint64 path_encoding_version, guint64 expected_lifecycle_generation,
    guint64 expected_reconciliation_generation,
    WylPolicyAuthorityMutationResult * out_result);
wyrelog_error_t wyl_policy_store_transition_graph_authority
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, WylPolicyGraphLifecycleState expected_state,
    WylPolicyGraphLifecycleState target_state,
    WylPolicyGraphErrorClass target_error_class,
    guint64 expected_lifecycle_generation,
    guint64 expected_reconciliation_generation,
    WylPolicyAuthorityMutationResult * out_result);

/* Per-relation schema-version activation authority (issue #545): the FSM that
 * governs which registered schema version owns a relation's unversioned engine
 * name.  Backed by fact_relation_activation. */
typedef enum
{
  WYL_POLICY_RELATION_ACTIVATION_UNBOUND,
  WYL_POLICY_RELATION_ACTIVATION_ACTIVATING,
  WYL_POLICY_RELATION_ACTIVATION_ACTIVE,
  WYL_POLICY_RELATION_ACTIVATION_ROLLING_BACK,
  WYL_POLICY_RELATION_ACTIVATION_DEGRADED,
} WylPolicyRelationActivationState;

typedef struct
{
  gchar *tenant_id;
  gchar *graph_id;
  gchar *namespace_id;
  gchar *relation_name;
  WylPolicyRelationActivationState lifecycle_state;
  gboolean has_active_schema_version;
  guint64 active_schema_version;
  gboolean has_pending_schema_version;
  guint64 pending_schema_version;
  guint64 activation_generation;
  guint64 reconciliation_generation;
  gchar *last_error_class;
} WylPolicyRelationActivationRecord;

void wyl_policy_relation_activation_record_free
  (WylPolicyRelationActivationRecord * record);
wyrelog_error_t wyl_policy_store_read_relation_activation
  (wyl_policy_store_t * store, const gchar * tenant_id, const gchar * graph_id,
    const gchar * namespace_id, const gchar * relation_name,
    WylPolicyRelationActivationRecord ** out_record);
/* Enumerate the active relations of a graph (state='active').  This is the
* authoritative relation set for replay -- including zero-row relations. */
wyrelog_error_t wyl_policy_store_list_active_fact_relations
  (wyl_policy_store_t * store, const gchar * tenant_id, const gchar * graph_id,
    GPtrArray ** out_records);
/* Reserve an unbound activation row for a relation (idempotent). */
wyrelog_error_t wyl_policy_store_reserve_relation_activation
  (wyl_policy_store_t * store, const gchar * tenant_id, const gchar * graph_id,
    const gchar * namespace_id, const gchar * relation_name,
    WylPolicyAuthorityMutationResult * out_result);
/* Generation-CAS transition of one relation's activation state.  A version is
 * bound by has_active_schema_version / has_pending_schema_version. */
wyrelog_error_t wyl_policy_store_transition_relation_activation
  (wyl_policy_store_t * store, const gchar * tenant_id, const gchar * graph_id,
    const gchar * namespace_id, const gchar * relation_name,
    WylPolicyRelationActivationState expected_state,
    guint64 expected_activation_generation,
    WylPolicyRelationActivationState target_state,
    gboolean has_active_schema_version, guint64 active_schema_version,
    gboolean has_pending_schema_version, guint64 pending_schema_version,
    const gchar * target_error_class,
    WylPolicyAuthorityMutationResult * out_result);
wyrelog_error_t wyl_policy_store_reconcile_graph_authority
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, guint64 expected_lifecycle_generation,
    guint64 expected_reconciliation_generation,
    WylPolicyAuthorityMutationResult * out_result);
/* One transaction DEGRADED -> ACTIVE -> SEALED for restore recovery (#1619).
 * CONFLICT while a restore journal or claim exists for the tenant; POLICY
 * unless exactly one active provisioning row names the graph's store. */
wyrelog_error_t wyl_policy_store_reconcile_fact_graph_sealed
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, guint64 expected_lifecycle_generation,
    guint64 expected_reconciliation_generation,
    WylPolicyAuthorityMutationResult * out_result);
/* Read-only check of the same admission predicate, answering the same
 * CONFLICT or POLICY with nothing changed; the operation above re-checks. */
wyrelog_error_t wyl_policy_store_reconcile_fact_graph_sealed_admit
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id);
wyrelog_error_t wyl_policy_store_transition_tenant_authority
  (wyl_policy_store_t * store, const gchar * tenant_id,
    WylPolicyTenantLifecycleState expected_state,
    WylPolicyTenantLifecycleState target_state,
    guint64 expected_lifecycle_generation,
    guint64 expected_reconciliation_generation,
    WylPolicyAuthorityMutationResult * out_result);
wyrelog_error_t wyl_policy_store_reconcile_tenant_authority
  (wyl_policy_store_t * store, const gchar * tenant_id,
    WylPolicyTenantLifecycleState target_state,
    guint64 expected_lifecycle_generation,
    guint64 expected_reconciliation_generation,
    WylPolicyAuthorityMutationResult * out_result);

/* No pinned SQLite VFS is shipped yet. File-backed plaintext provider stores
* remain fail-closed until a platform implementation can bind SQLite's main
* database and every journal/WAL/SHM path to the retained lease authority. */
gboolean wyl_policy_store_pinned_backend_available (void);

typedef struct _WylServiceAuthorityTransaction WylServiceAuthorityTransaction;
typedef struct _WylServiceExchangeReceipt WylServiceExchangeReceipt;
typedef struct _WylServiceAuthorityCommitEvidence
    WylServiceAuthorityCommitEvidence;

typedef enum
{
  WYL_SERVICE_AUTHORITY_WRITE_INTENT_NONE,
  WYL_SERVICE_AUTHORITY_WRITE_INTENT_ACQUIRED,
  WYL_SERVICE_AUTHORITY_WRITE_INTENT_BUSY,
  WYL_SERVICE_AUTHORITY_WRITE_INTENT_LOCKED,
  WYL_SERVICE_AUTHORITY_WRITE_INTENT_BUSY_SNAPSHOT,
  WYL_SERVICE_AUTHORITY_WRITE_INTENT_CANCELLED,
  WYL_SERVICE_AUTHORITY_WRITE_INTENT_POLICY,
  WYL_SERVICE_AUTHORITY_WRITE_INTENT_IO,
} WylServiceAuthorityWriteIntentResult;

typedef struct
{
  WylServiceAuthorityWriteIntentResult result;
  int sqlite_extended_code;
} WylServiceAuthorityWriteIntentOutcome;

typedef enum
{
  WYL_SERVICE_AUTHORITY_TXN_ACTIVE,
  WYL_SERVICE_AUTHORITY_TXN_COMMITTED,
  WYL_SERVICE_AUTHORITY_TXN_ROLLED_BACK,
  WYL_SERVICE_AUTHORITY_TXN_FAILED_COMMIT,
  WYL_SERVICE_AUTHORITY_TXN_FAILED_ROLLBACK,
} WylServiceAuthorityTransactionState;

typedef enum
{
  WYL_POLICY_AUTHORITY_TXN_FAIL_NONE,
  WYL_POLICY_AUTHORITY_TXN_FAIL_RELEASE_BEFORE,
  WYL_POLICY_AUTHORITY_TXN_FAIL_RELEASE_AFTER,
  WYL_POLICY_AUTHORITY_TXN_FAIL_ROLLBACK,
  WYL_POLICY_AUTHORITY_TXN_FAIL_RELEASE_AND_ROLLBACK,
  WYL_POLICY_AUTHORITY_TXN_FAIL_RANK_AFTER,
  WYL_POLICY_AUTHORITY_TXN_FAIL_CLAIM_AFTER,
  WYL_POLICY_AUTHORITY_TXN_FAIL_RANK_AND_CLAIM_AFTER,
  WYL_POLICY_AUTHORITY_TXN_FAIL_AUTHORIZER_INSTALL,
  WYL_POLICY_AUTHORITY_TXN_FAIL_AUTHORIZER_REMOVE,
  WYL_POLICY_AUTHORITY_TXN_FAIL_RANK_BEFORE,
  WYL_POLICY_AUTHORITY_TXN_FAIL_CLAIM_BEFORE,
  WYL_POLICY_AUTHORITY_TXN_FAIL_LEASE_SERIAL_AT_FINISH,
} WylPolicyAuthorityTransactionFailStage;

typedef struct wyl_policy_store_cvk_runtime_t
{
  gpointer (*secure_alloc) (gpointer data, gsize size);
  int (*secure_lock) (gpointer data, gpointer ptr, gsize size);
  void (*secure_wipe) (gpointer data, gpointer ptr, gsize size);
  int (*secure_unlock) (gpointer data, gpointer ptr, gsize size);
  void (*secure_free) (gpointer data, gpointer ptr);
  int (*fill_random) (gpointer data, guint8 * out, gsize len);
  gint64 (*now_us) (gpointer data);
  gpointer data;
} wyl_policy_store_cvk_runtime_t;

typedef enum
{
  WYL_POLICY_ROTATION_BEFORE_CVK_CAS = 1,
  WYL_POLICY_ROTATION_BEFORE_CANONICAL_RENAME = 2,
  WYL_POLICY_ROTATION_AFTER_CANONICAL_RENAME = 3,
  /* Pre-linearization seams: a nonzero checkpoint aborts the rotation and
   * preserves the old canonical root byte-for-byte. */
  WYL_POLICY_ROTATION_AFTER_INTENT_WRITE = 4,
  WYL_POLICY_ROTATION_AFTER_SQLITE_COMMIT = 5,
  WYL_POLICY_ROTATION_AFTER_ENCRYPTED_IMAGE_PREP = 6,
  /* Post-linearization seams: the canonical rename has already committed, so a
   * nonzero checkpoint is log-only and the rotation still returns success. */
  WYL_POLICY_ROTATION_AFTER_PARENT_DIR_FSYNC = 7,
  WYL_POLICY_ROTATION_DURING_INTENT_CLEANUP = 8,
  /* Sentinel for array sizing; keep last and never persist stage values. */
  WYL_POLICY_ROTATION_STAGE_COUNT
} wyl_policy_store_rotation_stage_t;

typedef struct
{
  int (*checkpoint) (gpointer data, wyl_policy_store_rotation_stage_t stage);
  gpointer data;
} wyl_policy_store_rotation_runtime_t;

#define WYL_POLICY_ROTATION_INTENT_VERSION 1u
#define WYL_POLICY_ROTATION_INTENT_DIGEST_BYTES 32u

typedef enum
{
  WYL_POLICY_ROTATION_INTENT_PENDING = 1,
  WYL_POLICY_ROTATION_INTENT_COMMITTED = 2,
} WylPolicyRotationIntentState;

typedef struct
{
  wyl_id_t transaction_id;
  guint8 canonical_digest[WYL_POLICY_ROTATION_INTENT_DIGEST_BYTES];
  guint8 old_provider_id[WYL_POLICY_ROTATION_INTENT_DIGEST_BYTES];
  guint8 new_provider_id[WYL_POLICY_ROTATION_INTENT_DIGEST_BYTES];
  guint64 old_generation;
  guint64 expected_new_generation;
  WylPolicyRotationIntentState state;
} WylPolicyRotationIntent;

typedef enum
{
  WYL_POLICY_ROTATION_INTENT_STATUS_ABSENT = 0,
  WYL_POLICY_ROTATION_INTENT_STATUS_PENDING = 1,
  WYL_POLICY_ROTATION_INTENT_STATUS_COMMITTED = 2,
} WylPolicyRotationIntentStatusState;

typedef struct
{
  WylPolicyRotationIntentStatusState state;
  wyl_id_t transaction_id;
  guint8 old_provider_id[WYL_POLICY_ROTATION_INTENT_DIGEST_BYTES];
  guint8 new_provider_id[WYL_POLICY_ROTATION_INTENT_DIGEST_BYTES];
  guint64 old_generation;
  guint64 expected_new_generation;
  gboolean probe_required;
} WylPolicyRotationIntentStatus;

typedef enum
{
  WYL_POLICY_ROTATION_RECOVERY_OLD = 1,
  WYL_POLICY_ROTATION_RECOVERY_NEW = 2,
  WYL_POLICY_ROTATION_RECOVERY_AMBIGUOUS = 3,
} WylPolicyRotationRecoveryState;

/* Each field is set only after the corresponding retained root has been
 * independently checked for header/AEAD, generation/binding, and inner
 * credential invariants. The classifier performs no provider I/O. */
typedef struct
{
  gboolean old_root_authenticated;
  gboolean old_generation_matches;
  gboolean old_binding_matches;
  gboolean old_inner_invariants_match;
  gboolean new_root_authenticated;
  gboolean new_generation_matches;
  gboolean new_binding_matches;
  gboolean new_inner_invariants_match;
} WylPolicyRotationRecoveryProbe;

/* Result of probing both retained provider roots against the canonical
 * encrypted artifact. The provider states supplied to the probe are consumed
 * exactly once, following wyl_policy_store_open_with_options() ownership
 * rules; the result contains only non-secret fingerprints and generations. */
typedef struct
{
  WylPolicyRotationRecoveryState state;
  gboolean old_root_authenticated;
  gboolean new_root_authenticated;
  gboolean old_inner_invariants_match;
  gboolean new_inner_invariants_match;
  guint8 old_provider_id[WYL_POLICY_ROTATION_INTENT_DIGEST_BYTES];
  guint8 new_provider_id[WYL_POLICY_ROTATION_INTENT_DIGEST_BYTES];
  guint64 old_generation;
  guint64 new_generation;
  WylPolicyRotationIntentStatusState intent_state;
  wyl_id_t transaction_id;
} WylPolicyRotationRecoveryProbeResult;

typedef enum
{
  WYL_POLICY_ROTATION_RECOVERY_RESUME_OLD = 1,
  WYL_POLICY_ROTATION_RECOVERY_FINALIZE_NEW = 2,
  WYL_POLICY_ROTATION_RECOVERY_FAIL_CLOSED = 3,
  /* A clean old root with no rotation in flight: nothing to recover. */
  WYL_POLICY_ROTATION_RECOVERY_NONE = 4,
} WylPolicyRotationRecoveryAction;

typedef enum
{
  WYL_POLICY_SERVICE_ROTATE_FAIL_NONE = 0,
  WYL_POLICY_SERVICE_ROTATE_FAIL_INSERT,
  WYL_POLICY_SERVICE_ROTATE_FAIL_OLD_UPDATE,
  WYL_POLICY_SERVICE_ROTATE_FAIL_SUCCESSOR_EVENT,
  WYL_POLICY_SERVICE_ROTATE_FAIL_OLD_EVENT,
  WYL_POLICY_SERVICE_ROTATE_FAIL_AUDIT,
  WYL_POLICY_SERVICE_ROTATE_FAIL_INTENTION,
  WYL_POLICY_SERVICE_ROTATE_FAIL_VALIDATOR,
} wyl_policy_service_rotate_fail_stage_t;

/* rotation_runtime is a private, per-call fault seam. rotate_keyprovider uses
* only old_opts->rotation_runtime and the CVK runtime snapshotted while opening
* the old store. new_opts runtime pointers are neither adopted nor invoked. */

/* service_cvk_runtime is copied by value during open. Callback functions and
 * data are borrowed, not owned: their code and data context must remain valid
 * and callable until the store has successfully closed. A BUSY result from
 * wyl_policy_store_try_close() retains the store and these borrowed callbacks. */

/* KeyProvider configuration and ownership:
 *
 * When opts and out_store are both non-NULL, a non-NULL keyprovider_state is
 * transferred immediately on every return path. The caller MUST NOT invoke
 * provider operations or wipe it afterward. A successful open retains the
 * state until store close; a failed open releases it before returning. When
 * keyprovider_state_free is non-NULL, the caller also MUST NOT release it:
 * Wyrelog invokes wipe exactly once when that callback is available, then
 * invokes keyprovider_state_free exactly once.
 *
 * A providerless configuration has keyprovider_vtable, keyprovider_state, and
 * keyprovider_state_free all NULL. Any other configuration requires non-NULL
 * vtable and state plus probe, seal, unseal, derive, wipe, and
 * clear_sealed_blob callbacks; keyprovider_state_free remains optional. The
 * vtable is copied by value at adoption and may be mutated or released by its
 * caller after entry without affecting the store.
 *
 * A NULL keyprovider_state_free does not prevent transfer. Wyrelog still
 * invokes wipe exactly once when available but does not deallocate the backing
 * storage. That storage MUST outlive a successful store handle. The caller may
 * reclaim it only after store close, or after a failed open has returned; it
 * MUST NOT be reused as KeyProvider state. Invalid partial configurations are
 * also released using only their available lifecycle callbacks.
 *
 * If opts or out_store is NULL, entry validation fails without transfer or
 * lifecycle callbacks. A WYRELOG_E_BUSY return invokes none of the operational
 * callbacks (probe, seal, unseal, or derive), while still releasing the
 * transferred state before return using its available lifecycle callbacks.
 * For file-backed configured opens, lease acquisition precedes provider-shape
 * validation so BUSY retains precedence.
 * See "Policy-store provider ownership" in docs/developer-lifecycle.md.
 */
typedef struct
{
  const gchar *path;
  const wyl_keyprovider_vtable_t *keyprovider_vtable;
  gpointer keyprovider_state;
  void (*keyprovider_state_free) (gpointer state);
  gboolean require_encrypted;
  /* Take the store under a maintenance-exclusive lease that also pins and
   * verifies the store file's own identity (symlink/reparse/hardlink/owner/
   * mode/stale fail closed), not just the parent directory. Used by the
   * offline remediation tool; the daemon leaves this unset. */
  gboolean maintenance_exclusive;
  const wyl_policy_store_cvk_runtime_t *service_cvk_runtime;
  const wyl_policy_store_rotation_runtime_t *rotation_runtime;
} wyl_policy_store_open_options_t;

typedef wyrelog_error_t (*wyl_policy_role_permission_cb) (const gchar * role_id,
    const gchar * perm_id, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_role_inheritance_cb) (const gchar *
    child_role_id, const gchar * parent_role_id, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_role_membership_cb) (const gchar *
    subject_id, const gchar * role_id, const gchar * scope, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_role_membership_event_cb) (const gchar *
    subject_id, const gchar * role_id, const gchar * scope,
    const gchar * operation, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_direct_permission_cb) (const gchar *
    subject_id, const gchar * perm_id, const gchar * scope, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_direct_permission_event_cb) (const gchar *
    subject_id, const gchar * perm_id, const gchar * scope,
    const gchar * operation, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_permission_state_cb) (const gchar *
    subject_id, const gchar * perm_id, const gchar * scope,
    const gchar * state, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_permission_state_event_cb) (gint64
    event_id, const gchar * subject_id, const gchar * perm_id,
    const gchar * scope, const gchar * event, const gchar * from_state,
    const gchar * to_state, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_principal_state_cb) (const gchar *
    subject_id, const gchar * state, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_principal_event_cb) (gint64 event_id,
    const gchar * subject_id, const gchar * event,
    const gchar * from_state, const gchar * to_state, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_session_state_cb) (const gchar *
    session_id, const gchar * state, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_session_event_cb) (gint64 event_id,
    const gchar * session_id, const gchar * event,
    const gchar * from_state, const gchar * to_state, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_audit_event_cb) (const gchar * id,
    gint64 created_at_us, const gchar * subject_id, const gchar * action,
    const gchar * resource_id, const gchar * deny_reason,
    const gchar * deny_origin, const gchar * request_id,
    wyl_decision_t decision, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_audit_intention_cb) (const gchar * id,
    gint64 created_at_us, const gchar * subject_id, const gchar * action,
    const gchar * resource_id, const gchar * deny_reason,
    const gchar * deny_origin, const gchar * request_id,
    wyl_decision_t decision, const gchar * state, gint64 attempt_count,
    const gchar * last_error, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_tenant_cb) (const gchar * tenant_id,
    gboolean sealed, gpointer user_data);

typedef struct
{
  const gchar *column_name;
  const gchar *column_type;
} wyl_policy_fact_graph_column_t;

typedef struct
{
  const gchar *relation_name;
  const wyl_policy_fact_graph_column_t *columns;
  gsize n_columns;
} wyl_policy_fact_graph_relation_t;

typedef struct
{
  const gchar *query_name;
  const gchar *relation_name;
  const gchar *required_permission_id;
  guint max_rows;
} wyl_policy_fact_graph_query_t;

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  const gchar *fact_root;
  guint32 schema_version;
  const gchar *owner_scope;
  const wyl_policy_fact_graph_relation_t *relations;
  gsize n_relations;
  const wyl_policy_fact_graph_query_t *queries;
  gsize n_queries;
} wyl_policy_fact_graph_create_options_t;

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  const gchar *storage_uri;
  const gchar *storage_path;
  guint32 schema_version;
  const gchar *owner_scope;
  gboolean sealed;
} wyl_policy_fact_graph_info_t;

typedef wyrelog_error_t (*wyl_policy_fact_graph_cb) (const
    wyl_policy_fact_graph_info_t * info, gpointer user_data);

typedef struct
{
  const gchar *column_name;
  const gchar *column_type;
  gboolean nullable;
  gboolean visible;
} wyl_policy_fact_relation_schema_column_t;

typedef struct
{
  const gchar *query_name;
  const gchar *required_permission_id;
  guint max_rows;
} wyl_policy_fact_relation_schema_query_t;

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  const gchar *namespace_id;
  const gchar *relation_name;
  guint32 schema_version;
  gboolean relation_visible;
  const wyl_policy_fact_relation_schema_column_t *columns;
  gsize n_columns;
  const wyl_policy_fact_relation_schema_query_t *queries;
  gsize n_queries;
} wyl_policy_fact_relation_schema_options_t;

typedef struct
{
  gchar *column_name;
  gchar *column_type;
  gboolean nullable;
  gboolean visible;
} wyl_policy_fact_relation_schema_column_info_t;

typedef struct
{
  gchar *namespace_id;
  gchar *relation_name;
  guint32 schema_version;
  gchar *query_name;
  gchar *required_permission_id;
  guint max_rows;
} wyl_policy_fact_relation_query_info_t;

typedef enum
{
  WYL_POLICY_PRINCIPAL_KIND_UNKNOWN = 0,
  WYL_POLICY_PRINCIPAL_KIND_HUMAN,
  WYL_POLICY_PRINCIPAL_KIND_SERVICE,
} wyl_policy_principal_kind_t;

typedef struct
{
  gchar *subject_id;
  gchar *display_name;
  gchar *state;
  guint64 generation;
  gchar *created_by;
  gint64 created_at_us;
  gint64 updated_at_us;
  gchar *disabled_by;
  gint64 disabled_at_us;
} wyl_policy_service_principal_info_t;

typedef struct
{
  gchar *credential_id;
  guint32 credential_format_version;
  gchar *subject_id;
  gchar *tenant_id;
  guint64 generation;
  gchar *state;
  guint32 verifier_version;
  guint8 salt[16];
  guint8 verifier[32];
  gchar *created_by;
  gint64 created_at_us;
  gint64 updated_at_us;
  gint64 expires_at_us;
  gint64 last_used_at_us;
  gchar *revoked_by;
  gint64 revoked_at_us;
  gchar *rotated_from_id;
} wyl_policy_service_credential_info_t;

typedef enum
{
  WYL_POLICY_SERVICE_RETIREMENT_FRESH_TRANSITION = 1,
  WYL_POLICY_SERVICE_RETIREMENT_FRESH_ALREADY_TERMINAL = 2,
  WYL_POLICY_SERVICE_RETIREMENT_EXACT_REPLAY = 3,
  WYL_POLICY_SERVICE_RETIREMENT_KEY_CONFLICT = 4,
  WYL_POLICY_SERVICE_RETIREMENT_SUPERSEDED = 5,
  WYL_POLICY_SERVICE_RETIREMENT_LIFECYCLE_COORDINATION_REQUIRED = 6,
} WylPolicyServiceRetirementDisposition;

typedef enum
{
  WYL_POLICY_SERVICE_RETIREMENT_PRINCIPAL_DISABLE = 1,
  WYL_POLICY_SERVICE_RETIREMENT_CREDENTIAL_REVOKE = 2,
  WYL_POLICY_SERVICE_RETIREMENT_TENANT_SEAL = 3,
} WylPolicyServiceRetirementOperation;

#define WYL_SERVICE_RETIREMENT_RECEIPT_VERSION 1u
#define WYL_POLICY_TENANT_SELECTOR_BYTES 256u

typedef struct
{
  WylPolicyServiceRetirementDisposition disposition;
  WylPolicyServiceRetirementOperation operation;
  gboolean transitioned_now;
  gboolean recorded_transitioned;
  gboolean replayed;
  guint32 receipt_version;
  guint64 recorded_authority_generation;
  guint64 recorded_tenant_lifecycle_generation;
  guint64 recorded_tenant_sealed_generation;
  guint64 current_authority_generation;
  guint64 current_tenant_lifecycle_generation;
  guint64 current_tenant_sealed_generation;
  gint64 event_id;
  gchar audit_id[WYL_ID_STRING_BUF];
  gint64 created_at_us;
  gchar acting_capacity[16];
} WylPolicyServiceRetirementOutcome;

#define WYL_SERVICE_RETIREMENT_FINGERPRINT_BYTES 32u

/* Immutable proof re-read from the durable keyed tenant-seal receipt. The
 * read succeeds only while that receipt is still the exact current closed
 * tenant lifecycle state; superseded lifecycles fail closed. */
typedef struct
{
  guint32 receipt_version;
  gchar request_id[WYL_REQUEST_ID_STRING_BUF];
  gchar tenant_id[WYL_POLICY_TENANT_SELECTOR_BYTES];
  gchar actor_subject_id[129];
  guint8 input_fingerprint[WYL_SERVICE_RETIREMENT_FINGERPRINT_BYTES];
  guint64 tenant_lifecycle_generation;
  guint64 tenant_sealed_generation;
  gchar audit_id[WYL_ID_STRING_BUF];
  gint64 created_at_us;
  gchar acting_capacity[16];
} WylPolicyTenantSealReceiptProof;

wyrelog_error_t wyl_policy_store_read_exact_tenant_seal_receipt_proof
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * actor_subject_id, const gchar * request_id,
    guint32 receipt_version, WylPolicyTenantSealReceiptProof * out_proof);

typedef struct
{
  gchar credential_id[WYL_SERVICE_CREDENTIAL_ID_BUF];
  guint64 generation;
} WylPolicyServiceCredentialPredecessor;

typedef struct
{
  guint64 generation;
  guint32 envelope_format_version;
  guint8 provider_binding[32];
  guint8 *sealed_cvk;
  gsize sealed_cvk_len;
  gint64 created_at_us;
  gint64 updated_at_us;
} wyl_policy_service_cvk_info_t;

/* Private, provider-sealed material retained between a committed credential
 * mutation and its owner-only delivery.  The caller supplies only a
 * non-secret binding digest; the store independently seals the secret and
 * verifies every persisted identity again before unsealing it. */
#define WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES 32u

typedef struct
{
  const wyl_id_t *escrow_id;
  const gchar *operation;
  const gchar *request_id;
  const gchar *actor_subject_id;
  const guint8 *target_digest;
  const gchar *credential_id;
  guint64 credential_generation;
  gint64 deadline_at_us;
  const guint8 *binding_digest;
  const guint8 *secret;
  gsize secret_len;
} wyl_policy_service_handoff_escrow_input_t;

typedef struct
{
  wyl_id_t escrow_id;
  gchar *operation;
  gchar *request_id;
  gchar *actor_subject_id;
  guint8 target_digest[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
  gchar *credential_id;
  guint64 credential_generation;
  gint64 deadline_at_us;
  guint8 binding_digest[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
} wyl_policy_service_handoff_escrow_info_t;

typedef struct
{
  const wyl_id_t *escrow_id;
  const guint8 *target_digest;
  gint64 deadline_at_us;
} wyl_policy_service_handoff_request_t;

typedef struct wyl_policy_service_handoff_secret_t
    wyl_policy_service_handoff_secret_t;

void wyl_policy_service_handoff_escrow_info_clear
  (wyl_policy_service_handoff_escrow_info_t * info);
void wyl_policy_service_handoff_secret_clear
  (wyl_policy_service_handoff_secret_t ** secret);
const guint8 *wyl_policy_service_handoff_secret_peek
  (const wyl_policy_service_handoff_secret_t * secret, gsize * out_len);

typedef struct
{
  gint64 event_id;
  gchar *subject_id;
  gchar *event;
  gchar *from_state;
  gchar *to_state;
  guint64 generation;
  gchar *actor_subject_id;
  gchar *request_id;
  gint64 created_at_us;
} wyl_policy_service_principal_event_info_t;

typedef struct
{
  gint64 event_id;
  gchar *credential_id;
  gchar *subject_id;
  gchar *tenant_id;
  gchar *event;
  gchar *from_state;
  gchar *to_state;
  guint64 generation;
  gchar *actor_subject_id;
  gchar *request_id;
  gchar *related_credential_id;
  gint64 created_at_us;
} wyl_policy_service_credential_event_info_t;

typedef enum
{
  WYL_POLICY_SERVICE_SUCCESSOR_ACTIVE = 1,
  WYL_POLICY_SERVICE_SUCCESSOR_EXPIRED = 2,
  WYL_POLICY_SERVICE_SUCCESSOR_REVOKED = 3,
} WylPolicyServiceSuccessorDisposition;

typedef enum
{
  WYL_POLICY_HANDOFF_DISPOSITION_NOT_COMMITTED = 1,
  WYL_POLICY_HANDOFF_DISPOSITION_OPERATION_EXPIRED = 2,
  WYL_POLICY_HANDOFF_DISPOSITION_OPERATION_CANCELLED = 3,
  WYL_POLICY_HANDOFF_DISPOSITION_SUCCESSOR_EXPIRED = 4,
  WYL_POLICY_HANDOFF_DISPOSITION_SUCCESSOR_REVOKED = 5,
  WYL_POLICY_HANDOFF_DISPOSITION_DELIVERED = 6,
} WylPolicyServiceHandoffDispositionReason;

typedef enum
{
  WYL_POLICY_HANDOFF_OUTCOME_TERMINAL_NOT_COMMITTED = 1,
  WYL_POLICY_HANDOFF_OUTCOME_ATTENTION_REQUIRED = 2,
  WYL_POLICY_HANDOFF_OUTCOME_OPERATOR_ACTION_REQUIRED = 3,
  WYL_POLICY_HANDOFF_OUTCOME_ESCROW_DELETED = 4,
} WylPolicyServiceHandoffDispositionOutcome;

typedef struct
{
  /* Exactly 32 bytes. A committed tuple (non-NULL successor) must not use the
   * all-zero digest.  successor_credential_id is NULL iff generation is 0. */
  const gchar *original_request_id;
  const wyl_id_t *escrow_id;
  guint8 binding_digest[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
  const gchar *successor_credential_id;
  guint64 successor_issuance_generation;
  const gchar *original_actor_subject_id;
} WylPolicyServiceHandoffExactTuple;

typedef enum
{
  WYL_POLICY_HANDOFF_CANCELLATION_OBSERVATION_PREPARED = 1,
  WYL_POLICY_HANDOFF_CANCELLATION_OBSERVATION_COMMITTED = 2,
  WYL_POLICY_HANDOFF_CANCELLATION_OBSERVATION_TERMINAL_NOT_COMMITTED = 3,
} WylPolicyServiceHandoffCancellationObservation;

typedef enum
{
  WYL_POLICY_HANDOFF_CANCELLATION_COMMITTED_ATTENTION = 1,
  WYL_POLICY_HANDOFF_CANCELLATION_TERMINAL_NOT_COMMITTED = 2,
} WylPolicyServiceHandoffCancellationOutcome;

typedef enum
{
  WYL_POLICY_HANDOFF_FENCE_ISSUE = 1,
  WYL_POLICY_HANDOFF_FENCE_ROTATE = 2,
} WylPolicyServiceHandoffFenceOperation;

/* Typed proof used only for a fresh NOT_COMMITTED disposition.  The store
 * re-derives the frozen #384 operation fingerprint from these exact target
 * fields and requires the matching terminal fence in the active WRITE txn. */
typedef struct
{
  WylPolicyServiceHandoffFenceOperation operation;
  const gchar *target_a;
  const gchar *target_b;
  /* Optional full automatic-maintenance proof identity.  All-zero preserves
   * the legacy/generic fence-only semantic key. */
  guint8 maintenance_proof_digest[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
} WylPolicyServiceHandoffNoCommitEvidence;

typedef struct
{
  const gchar *disposition_id;
  const gchar *audit_id;
  WylPolicyServiceHandoffExactTuple tuple;
  const gchar *actor_subject_id;
  WylPolicyServiceHandoffDispositionReason reason;
  WylPolicyServiceHandoffDispositionOutcome outcome;
  const WylPolicyServiceHandoffNoCommitEvidence *no_commit_evidence;
} WylPolicyServiceHandoffDispositionInput;

typedef struct
{
  gboolean replayed;
  gchar *disposition_id;
  gchar *audit_id;
  /* Authoritative store timestamp. Stable across exact replay. */
  gint64 created_at_us;
} WylPolicyServiceHandoffDispositionResult;

typedef struct
{
  const gchar *cancellation_request_id;
  const gchar *decision_request_id;
  const gchar *current_actor_subject_id;
  const gchar *disposition_id;
  const gchar *audit_id;
  WylPolicyServiceHandoffExactTuple tuple;
  WylPolicyServiceHandoffCancellationObservation observation;
  WylPolicyServiceHandoffFenceOperation operation;
  const gchar *target_a;
  const gchar *target_b;
  guint8 target_digest[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
  gint64 deadline_at_us;
} WylPolicyServiceHandoffCancellationInput;

typedef struct
{
  gboolean replayed;
  WylPolicyServiceHandoffCancellationOutcome outcome;
  gchar *disposition_id;
  gchar *audit_id;
  gint64 created_at_us;
  gchar successor_credential_id[WYL_SERVICE_CREDENTIAL_ID_BUF];
  guint64 successor_issuance_generation;
  guint8 binding_digest[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
} WylPolicyServiceHandoffCancellationResult;

typedef enum
{
  WYL_POLICY_HANDOFF_REMEDIATION_RESUME = 1,
  WYL_POLICY_HANDOFF_REMEDIATION_REVOKE_AND_WIPE = 2,
} WylPolicyServiceHandoffRemediationAction;

typedef enum
{
  WYL_POLICY_HANDOFF_REMEDIATION_RECORDED = 1,
  WYL_POLICY_HANDOFF_REMEDIATION_REVOKED_AND_WIPED = 2,
  WYL_POLICY_HANDOFF_REMEDIATION_EXPIRED_AND_WIPED = 3,
  WYL_POLICY_HANDOFF_REMEDIATION_ALREADY_REVOKED_AND_WIPED = 4,
} WylPolicyServiceHandoffRemediationOutcome;

typedef enum
{
  WYL_POLICY_HANDOFF_REMEDIATION_SOURCE_COMMITTED_ATTENTION = 1,
  WYL_POLICY_HANDOFF_REMEDIATION_SOURCE_OPERATOR_ACTION_REQUIRED = 2,
} WylPolicyServiceHandoffRemediationSourceKind;

typedef enum
{
  WYL_POLICY_HANDOFF_REMEDIATION_STATE_PREPARED = 1,
  WYL_POLICY_HANDOFF_REMEDIATION_STATE_SERVER_COMMITTED = 2,
  WYL_POLICY_HANDOFF_REMEDIATION_STATE_PUBLICATION_PREPARED = 3,
  WYL_POLICY_HANDOFF_REMEDIATION_STATE_FILE_PUBLISHED = 4,
  WYL_POLICY_HANDOFF_REMEDIATION_STATE_CLEANUP_REQUIRED = 5,
  WYL_POLICY_HANDOFF_REMEDIATION_STATE_OPERATOR_ACTION_REQUIRED = 6,
  WYL_POLICY_HANDOFF_REMEDIATION_STATE_TERMINAL = 7,
  WYL_POLICY_HANDOFF_REMEDIATION_STATE_PUBLICATION_PLANNED = 8,
} WylPolicyServiceHandoffRemediationJournalState;

typedef enum
{
  WYL_POLICY_HANDOFF_REMEDIATION_OAR_NONE = 0,
  WYL_POLICY_HANDOFF_REMEDIATION_OAR_RECEIPT_FOREIGN = 1,
  WYL_POLICY_HANDOFF_REMEDIATION_OAR_RECEIPT_UNCERTAIN = 2,
  WYL_POLICY_HANDOFF_REMEDIATION_OAR_ESCROW_FOREIGN = 3,
  WYL_POLICY_HANDOFF_REMEDIATION_OAR_ESCROW_UNCERTAIN = 4,
  WYL_POLICY_HANDOFF_REMEDIATION_OAR_SUCCESSOR_REVOKED = 5,
  WYL_POLICY_HANDOFF_REMEDIATION_OAR_SUCCESSOR_EXPIRED = 6,
  WYL_POLICY_HANDOFF_REMEDIATION_OAR_EXPLICIT_HOLD = 7,
  WYL_POLICY_HANDOFF_REMEDIATION_OAR_ESCROW_MISSING = 8,
} WylPolicyServiceHandoffRemediationOarCause;

typedef enum
{
  WYL_POLICY_HANDOFF_REMEDIATION_ESCROW_RETAINED = 1,
  WYL_POLICY_HANDOFF_REMEDIATION_ESCROW_DELETED = 2,
  WYL_POLICY_HANDOFF_REMEDIATION_ESCROW_ALREADY_ABSENT = 3,
} WylPolicyServiceHandoffRemediationEscrowOutcome;

typedef struct
{
  const gchar *remediation_request_id;
  const gchar *decision_request_id;
  const gchar *current_actor_subject_id;
  const gchar *audit_id;
  WylPolicyServiceHandoffExactTuple tuple;
  WylPolicyServiceHandoffRemediationAction action;
  guint32 confirmation_version;
  gboolean confirmed;
  WylPolicyServiceHandoffRemediationSourceKind source_kind;
  guint8 journal_snapshot_digest[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
  WylPolicyServiceHandoffRemediationJournalState observed_state;
  const gchar *source_disposition_id;
  const gchar *source_audit_id;
  WylPolicyServiceHandoffDispositionReason source_reason;
  WylPolicyServiceHandoffRemediationJournalState oar_source_state;
  WylPolicyServiceHandoffRemediationOarCause oar_cause;
  WylPolicyServiceHandoffRemediationJournalState resume_target_state;
} WylPolicyServiceHandoffRemediationInput;

typedef struct
{
  gboolean replayed;
  gboolean revoked_now;
  gchar *remediation_request_id;
  WylPolicyServiceHandoffRemediationAction action;
  guint32 confirmation_version;
  gboolean confirmed;
  gint64 created_at_us;
  WylPolicyServiceSuccessorDisposition successor_disposition;
  WylPolicyServiceHandoffRemediationOutcome outcome;
  WylPolicyServiceHandoffRemediationEscrowOutcome escrow_outcome;
  guint64 invalidation_generation;
  guint64 credential_generation_after;
  gint64 revoke_event_id;
  guint64 revoke_event_generation;
  gchar *revoke_event_request_id;
  gchar *revoke_event_actor_subject_id;
  gint64 revoke_event_created_at_us;
  WylPolicyServiceHandoffRemediationSourceKind source_kind;
  guint8 journal_snapshot_digest[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
  guint8 request_fingerprint[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
  WylPolicyServiceHandoffRemediationJournalState observed_state;
  WylPolicyServiceHandoffRemediationJournalState oar_source_state;
  WylPolicyServiceHandoffRemediationOarCause oar_cause;
  WylPolicyServiceHandoffRemediationJournalState resume_target_state;
  WylPolicyServiceHandoffDispositionReason source_reason;
  gchar *decision_request_id;
  gchar *current_actor_subject_id;
  gchar *original_request_id;
  gchar *original_actor_subject_id;
  gchar *source_disposition_id;
  gchar *source_audit_id;
  gchar escrow_id[WYL_ID_STRING_BUF];
  guint8 binding_digest[WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES];
  gchar successor_credential_id[WYL_SERVICE_CREDENTIAL_ID_BUF];
  guint64 successor_issuance_generation;
  gchar *audit_id;
} WylPolicyServiceHandoffRemediationResult;

typedef enum
{
  WYL_POLICY_HANDOFF_FAIL_NONE = 0,
  WYL_POLICY_HANDOFF_FAIL_AFTER_REQUEST_CLAIM,
  WYL_POLICY_HANDOFF_FAIL_AFTER_CLASSIFY_OR_CAS,
  WYL_POLICY_HANDOFF_FAIL_AFTER_SUCCESSOR_EVENT,
  WYL_POLICY_HANDOFF_FAIL_AFTER_AUDIT,
  WYL_POLICY_HANDOFF_FAIL_AFTER_ESCROW_DELETE,
  WYL_POLICY_HANDOFF_FAIL_AFTER_PROVENANCE,
  WYL_POLICY_HANDOFF_FAIL_SQLITE_NOMEM,
  WYL_POLICY_HANDOFF_FAIL_CLASSIFIER_LOOKUP_NOMEM,
  WYL_POLICY_HANDOFF_FAIL_CLASSIFIER_REVOKED_EVENT_NOMEM,
} WylPolicyServiceHandoffFailStage;

void wyl_policy_service_handoff_disposition_result_clear
  (WylPolicyServiceHandoffDispositionResult * result);
G_GNUC_INTERNAL void wyl_policy_service_handoff_cancellation_result_clear
  (WylPolicyServiceHandoffCancellationResult * result);
G_GNUC_INTERNAL void wyl_policy_service_handoff_remediation_result_clear
  (WylPolicyServiceHandoffRemediationResult * result);

typedef struct
{
  WylPolicyServiceSuccessorDisposition disposition;
  gchar *observed_state;
  guint64 observed_generation;
  gint64 observed_expires_at_us;
  gboolean has_revocation_event;
  gint64 revocation_event_id;
  guint64 revocation_event_generation;
  gchar *revocation_event_actor_subject_id;
  gchar *revocation_event_request_id;
  gint64 revocation_event_created_at_us;
} WylPolicyServiceSuccessorExactClassification;

/* Owned-output contract: initialize with { 0 } before first use. The classifier
 * clears an earlier result before validating its inputs, and every failure
 * leaves it cleared. Call this when releasing a successful classification. */
void wyl_policy_service_successor_exact_classification_clear
  (WylPolicyServiceSuccessorExactClassification * classification);

typedef wyrelog_error_t (*wyl_policy_service_principal_cb) (const
    wyl_policy_service_principal_info_t * info, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_service_credential_cb) (const
    wyl_policy_service_credential_info_t * info, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_service_principal_event_cb) (const
    wyl_policy_service_principal_event_info_t * info, gpointer user_data);
typedef wyrelog_error_t (*wyl_policy_service_credential_event_cb) (const
    wyl_policy_service_credential_event_info_t * info, gpointer user_data);

gboolean wyl_policy_service_subject_is_valid (const gchar * subject_id,
    gsize subject_id_len);
/* Canonical execution-actor lexical contract shared by the durable
 * coordinator and authoritative service-domain mutations. */
gboolean wyl_policy_service_actor_subject_is_valid (const gchar *
    actor_subject_id);
/* Lexical namespace reservation used by human-auth ingress.  This deliberately
 * recognizes malformed identifiers too: every lowercase `svc:` prefix belongs
 * to the service namespace and must never fall back to a human identity path. */
gboolean wyl_policy_subject_has_service_prefix (const gchar * subject_id);
void wyl_policy_service_principal_info_clear
  (wyl_policy_service_principal_info_t * info);
void wyl_policy_service_credential_info_clear
  (wyl_policy_service_credential_info_t * info);
void wyl_policy_service_cvk_info_clear (wyl_policy_service_cvk_info_t * info);
void wyl_policy_service_principal_event_info_clear
  (wyl_policy_service_principal_event_info_t * info);
void wyl_policy_service_credential_event_info_clear
  (wyl_policy_service_credential_event_info_t * info);

void wyl_policy_fact_relation_schema_columns_free
  (wyl_policy_fact_relation_schema_column_info_t * columns, gsize n_columns);
void wyl_policy_fact_relation_query_info_clear
  (wyl_policy_fact_relation_query_info_t * info);

/*
 * Policy authority store lifecycle wrapper.
 *
 * v0 uses SQLite directly so the handle owns a real ACID policy DB before
 * SQLCipher key negotiation is wired in. The private boundary keeps callers
 * out of the raw sqlite3 handle except for tests and future migrator code.
 */
wyrelog_error_t wyl_policy_store_open (const gchar * path,
    wyl_policy_store_t ** out_store);
/* Consumes opts->keyprovider_state according to the ownership contract on
 * wyl_policy_store_open_options_t above. */
wyrelog_error_t wyl_policy_store_open_with_options (const
    wyl_policy_store_open_options_t * opts, wyl_policy_store_t ** out_store);
wyrelog_error_t wyl_policy_store_bind_fact_root (wyl_policy_store_t * store,
    const gchar * fact_root);
wyrelog_error_t wyl_policy_store_bind_fact_root_authorized
  (wyl_policy_store_t * store, const gchar * fact_root,
    WylFactRootWriterLease * lease);
/* Verify root authority without binding an otherwise unbound policy handle.
 * This is for read-only offline preflight under a retained writer lease. */
wyrelog_error_t wyl_policy_store_check_fact_root_observational
  (wyl_policy_store_t *store, const gchar *fact_root,
    WylFactRootWriterLease *lease, WylFactGraphResolver *resolver);
wyrelog_error_t wyl_policy_store_open_fact_graph_directory
  (wyl_policy_store_t * store, const gchar * fact_root,
    const gchar * tenant_id, const gchar * graph_id, gboolean create,
    WylFactGraphDirectory * out_directory);
/* Basic invalid rotation arguments (empty path, NULL options, or aliased
 * non-NULL old/new state) transfer neither state. Otherwise both states are
 * consumed on every outcome and released exactly once before return. */
wyrelog_error_t wyl_policy_store_rotate_keyprovider (const gchar * path,
    const wyl_policy_store_open_options_t * old_opts,
    const wyl_policy_store_open_options_t * new_opts);
/* Derives a caller-owned, domain-separated MAC key for rotation-intent
 * metadata from the already materialized old store key. The caller must pass
 * a buffer covering out_key_len; the helper wipes that supplied range on
 * entry, rejects lengths other than the hash key size, and never retains the
 * output. Callers must still wipe the buffer on every path. */
wyrelog_error_t wyl_policy_rotation_intent_derive_auth_key
  (const wyl_policy_store_t * store, guint8 * out_key, gsize out_key_len);
wyrelog_error_t wyl_policy_rotation_intent_encode (const WylPolicyRotationIntent
    * intent, const guint8 * auth_key, gsize auth_key_len, guint8 ** out_bytes,
    gsize * out_len);
wyrelog_error_t wyl_policy_rotation_intent_decode (const guint8 * bytes,
    gsize len, const guint8 * auth_key, gsize auth_key_len,
    WylPolicyRotationIntent * out_intent);
wyrelog_error_t wyl_policy_rotation_intent_write_sidecar (wyl_policy_store_t *
    store, const WylPolicyRotationIntent * intent, const guint8 * auth_key,
    gsize auth_key_len);
wyrelog_error_t wyl_policy_rotation_intent_read_sidecar (const
    wyl_policy_store_t * store, const guint8 * auth_key, gsize auth_key_len,
    WylPolicyRotationIntent * out_intent);
wyrelog_error_t wyl_policy_rotation_intent_clear_sidecar (wyl_policy_store_t *
    store);
wyrelog_error_t wyl_policy_store_rotation_intent_status (const
    wyl_policy_store_t * store, WylPolicyRotationIntentStatus * out_status);
wyrelog_error_t wyl_policy_rotation_recovery_classify (const
    WylPolicyRotationRecoveryProbe * probe,
    WylPolicyRotationRecoveryState * out_state);
wyrelog_error_t wyl_policy_rotation_recovery_plan (const WylPolicyRotationIntent
    * intent, const WylPolicyRotationRecoveryProbe * probe,
    WylPolicyRotationRecoveryState * out_state,
    WylPolicyRotationRecoveryAction * out_action);
wyrelog_error_t wyl_policy_store_rotation_probe (const gchar * path,
    wyl_policy_store_open_options_t * old_opts,
    wyl_policy_store_open_options_t * new_opts,
    WylPolicyRotationRecoveryProbeResult * out_result);
/* Mints a fresh, single-use set of open options for one retained provider root.
 * Each callback is invoked at most once per recovery entry point and its state
 * is consumed under wyl_policy_store_open_with_options() ownership rules. */
typedef struct
{
  wyrelog_error_t (*make_old_opts) (gpointer data,
      wyl_policy_store_open_options_t * out);
  wyrelog_error_t (*make_new_opts) (gpointer data,
      wyl_policy_store_open_options_t * out);
  gpointer data;
} wyl_policy_rotation_recovery_factory_t;
/* Read-only: probes both retained roots and derives the safe next action
 * directly from (state, intent_state). A probe error (including WYRELOG_E_BUSY)
 * is returned verbatim and performs no writes. */
wyrelog_error_t wyl_policy_store_rotation_recovery_status (const gchar * path,
    const wyl_policy_rotation_recovery_factory_t * factory,
    WylPolicyRotationRecoveryProbeResult * out_probe,
    WylPolicyRotationRecoveryAction * out_action);
/* Idempotently drives an interrupted rotation to a single clean root. RESUME
 * OLD re-runs the rotation from the unchanged old root; FINALIZE_NEW clears any
 * residual intent sidecar over the new root; a clean old root with no intent is
 * a no-op; an ambiguous or contradictory state fails closed without writes. */
wyrelog_error_t wyl_policy_store_rotation_recover (const gchar * path,
    const wyl_policy_rotation_recovery_factory_t * factory);
/* Retryable close for owners that may have SQLite resources outstanding.
 * The caller must first quiesce concurrent store operations. On
 * SQLITE_BUSY/non-OK SQLite close, the store and image remain owned by the
 * caller; already-borrowed statements may be completed/released before retry,
 * and an already-open transaction may be committed or rolled back, but new
 * store operations, mutations, transactions, or SQLite resources may not be
 * acquired. The pointer is set to NULL once SQLite closes, even if encrypted
 * publication subsequently reports an error. */
wyrelog_error_t wyl_policy_store_try_close (wyl_policy_store_t **store_io);
/* Cleanup convenience for scopes whose owner guarantees no SQLite resources
 * remain. Use try_close() explicitly when a busy result must be retried. */
void wyl_policy_store_close (wyl_policy_store_t * store);

G_DEFINE_AUTOPTR_CLEANUP_FUNC (wyl_policy_store_t, wyl_policy_store_close);

sqlite3 *wyl_policy_store_get_db (wyl_policy_store_t * store);

/* Transactions begun through the store's own entry points -- the mutation
 * savepoint, the publication transaction, graph-authority mutations and the
 * write-rate admission -- are serialized across threads on the store's
 * authority mutex: a caller on another thread waits for the open transaction
 * to end instead of being refused.  WYRELOG_E_BUSY from a begin therefore
 * means the calling thread already holds a transaction on this connection
 * (a savepoint inside its own publication transaction still nests), close
 * is pending, or one of the families that keep their own locking (service
 * credential exchange, the service-authority transaction, bootstrap, the
 * provisioning migration) is open on another thread.  A commit or rollback
 * must come from the thread that began.  A savepoint commit whose RELEASE
 * is refused discards the savepoint as far as SQLite allows, marks the
 * store terminal and ends its frame either way, so a caller need not roll
 * back after a failed commit (and a rollback it does issue then finds
 * nothing to end); a publication transaction whose COMMIT is refused while
 * the transaction stays open keeps it for the caller's rollback.
 *
 * Successful standalone outer commits durably publish encrypted policy
 * images before returning. Nested savepoints and coordinator-fenced commits
 * defer publication to their owning outer frame. Publication failure makes
 * the store terminal and suppresses close-time republication. */
wyrelog_error_t wyl_policy_store_begin_mutation (wyl_policy_store_t * store);
wyrelog_error_t wyl_policy_store_commit_mutation (wyl_policy_store_t * store);
void wyl_policy_store_rollback_mutation (wyl_policy_store_t * store);
/* A snapshot of the connection's state.  From a thread that does not own
 * the open transaction it is transient and must not drive a decision; ask
 * wyl_policy_store_transaction_owned_by_caller instead. */
gboolean wyl_policy_store_is_autocommit (wyl_policy_store_t * store);
/* TRUE iff the calling thread has begun and not yet ended a serialized
 * transaction on this store.  This is the one correct way to ask "am I
 * inside a policy transaction" from another thread's point of view. */
gboolean wyl_policy_store_transaction_owned_by_caller
  (wyl_policy_store_t * store);
wyrelog_error_t wyl_policy_store_publication_transaction_begin
  (wyl_policy_store_t * store);
wyrelog_error_t wyl_policy_store_publication_transaction_commit
  (wyl_policy_store_t * store);
wyrelog_error_t wyl_policy_store_publication_transaction_rollback_checked
  (wyl_policy_store_t * store);

/* Same-thread graph publication fence.  The graph mutex and the SQLite
 * transaction are held together so an authority snapshot remains valid while
 * a closed runtime publication is built. */
typedef enum
{
  WYL_POLICY_GRAPH_PUBLICATION_FRESH,
  WYL_POLICY_GRAPH_PUBLICATION_RECOVERY,
} WylPolicyGraphPublicationMode;

typedef struct
{
  wyl_policy_store_t *store;
  GThread *owner;
  gboolean active;
  gboolean graph_locked;
  guint64 initial_generation;
  WylPolicyGraphLifecycleState initial_lifecycle_state;
  WylPolicyGraphPublicationMode mode;
  gchar *tenant_id;
  gchar *graph_id;
  gboolean initial_sealed;
  gboolean initial_has_store_identity;
  WylPolicyGraphErrorClass initial_error_class;
  guint64 initial_reconciliation_generation;
  gchar *initial_store_uuid;
  guint64 initial_format_version;
  guint64 initial_path_encoding_version;
} WylPolicyGraphPublicationFence;

#define WYL_POLICY_GRAPH_PUBLICATION_FENCE_INIT { 0 }

wyrelog_error_t wyl_policy_store_graph_publication_fence_begin
  (wyl_policy_store_t *store, const gchar *tenant_id,
    const gchar *graph_id, WylPolicyGraphPublicationFence *out_fence);
wyrelog_error_t wyl_policy_store_graph_publication_fence_validate
  (WylPolicyGraphPublicationFence *fence, const gchar *tenant_id,
    const gchar *graph_id, WylPolicyGraphAuthorityRecord **out_record);
wyrelog_error_t wyl_policy_store_graph_publication_fence_commit
  (WylPolicyGraphPublicationFence *fence);
/* Abort an owned transaction. Failed rollback terminalizes the connection;
 * the caller must close/reopen it, not retry on an unresolved transaction. */
wyrelog_error_t wyl_policy_store_graph_publication_fence_abort
  (WylPolicyGraphPublicationFence *fence);
void wyl_policy_store_graph_publication_fence_clear
  (WylPolicyGraphPublicationFence *fence);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylPolicyGraphPublicationFence,
    wyl_policy_store_graph_publication_fence_clear)

wyrelog_error_t wyl_policy_store_create_schema (wyl_policy_store_t * store);
void wyl_policy_store_graph_authority_migration_fail_once
  (wyl_policy_store_t * store,
    WylPolicyGraphAuthorityMigrationFailStage stage);
void wyl_policy_store_graph_authority_migration_gate
  (wyl_policy_store_t * store,
    WylPolicyGraphAuthorityMigrationGateFunc gate, gpointer data);
wyrelog_error_t wyl_policy_store_terminal_result
  (wyl_policy_store_t * store);
void wyl_policy_store_fact_root_entry_gate
  (wyl_policy_store_t * store, WylPolicyStoreFactRootEntryGateFunc gate,
    gpointer data);
void wyl_policy_store_rotation_intent_entry_gate
  (wyl_policy_store_t * store, WylPolicyStoreRotationIntentEntryGateFunc gate,
    gpointer data);
void wyl_policy_store_graph_authority_mutation_fail_once
  (wyl_policy_store_t * store,
    WylPolicyGraphAuthorityMutationFailStage stage);
#ifdef WYL_TEST_HANDLE_SEAMS
void wyl_policy_store_offline_restore_fail_once
  (wyl_policy_store_t * store, WylPolicyOfflineRestoreFailStage stage);
#endif
void wyl_policy_store_darwin_evidence_gate
  (wyl_policy_store_t * store, WylPolicyDarwinEvidenceGateFunc gate,
    gpointer data);
wyrelog_error_t wyl_policy_store_validate_service_schema
  (wyl_policy_store_t * store);
wyrelog_error_t wyl_policy_store_validate_snapshot (wyl_policy_store_t * store);

/* Built-in privileged roles remain incompatible even in a store snapshot
 * that has not yet materialized template role_permission rows. */
#define WYL_AUDIT_INCOMPATIBLE_ROLE_IDS \
  "wr.system_admin", "wr.service_admin", "wr.break_glass", \
  "wr.security_officer", "wr.operator", "wr.system_agent", "wr.svc_agent"

#define WYL_PROFILE_WIDE_AUDIT_PERMISSION_IDS \
  "wr.audit.read", "wr.audit.explain"
wyrelog_error_t wyl_policy_store_validate_principal_domain
  (wyl_policy_store_t * store);
wyrelog_error_t wyl_policy_store_validate_audit_publication
  (wyl_policy_store_t * store, const gchar * id, gint64 created_at_us,
    const gchar * subject_id, const gchar * action,
    const gchar * resource_id, const gchar * deny_reason,
    const gchar * deny_origin, const gchar * request_id,
    wyl_decision_t decision);
wyrelog_error_t wyl_policy_store_read_snapshot_begin
  (wyl_policy_store_t * store, WylPolicyStoreReadSnapshot * snapshot);
wyrelog_error_t wyl_policy_store_read_snapshot_finish
  (WylPolicyStoreReadSnapshot * snapshot);

/*
 * Starts a non-nestable SQLite savepoint while claiming |write_lease| and
 * owning the store's service-domain gate and lifecycle lock. The lease, store,
 * and handle must all belong to the same live handle. Terminal transactions
 * retain their result metadata until freed, but own no locks or lease claim.
 */
wyrelog_error_t wyl_policy_store_service_authority_transaction_begin
  (wyl_policy_store_t * store, WylHandle * handle,
    WylServiceAuthWriteLease * write_lease,
    WylServiceAuthorityTransaction ** out_transaction);
/* Handle-owned retained-engine entry; direct consumers must not call this. */
wyrelog_error_t
wyl_policy_store_service_authority_transaction_begin_retained_engine_parent
  (wyl_policy_store_t * store, WylHandle * handle,
    WylServiceAuthWriteLease * write_lease,
    WylServiceAuthorityTransaction ** out_transaction);
gboolean wyl_policy_store_service_authority_transaction_is_active
  (wyl_policy_store_t * store);
wyrelog_error_t wyl_policy_store_service_authority_transaction_commit
  (WylServiceAuthorityTransaction * transaction);
wyrelog_error_t wyl_policy_store_service_authority_transaction_rollback
  (WylServiceAuthorityTransaction * transaction);
wyrelog_error_t wyl_policy_store_service_authority_transaction_abort
  (WylServiceAuthorityTransaction * transaction);
WylServiceAuthorityTransactionState
wyl_policy_store_service_authority_transaction_get_state
  (const WylServiceAuthorityTransaction * transaction);
wyrelog_error_t
wyl_policy_store_service_authority_transaction_get_primary_result (const
    WylServiceAuthorityTransaction * transaction);
wyrelog_error_t
wyl_policy_store_service_authority_transaction_get_cleanup_result (const
    WylServiceAuthorityTransaction * transaction);
int
wyl_policy_store_service_authority_transaction_get_primary_sqlite_extended_error
  (const WylServiceAuthorityTransaction * transaction);
int
wyl_policy_store_service_authority_transaction_get_recovery_sqlite_extended_error
  (const WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_abort_barrier_arm
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_abort_barrier_wait
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_abort_barrier_release
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_cleanup_barrier_arm
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_cleanup_barrier_wait
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_cleanup_barrier_release
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_free
  (WylServiceAuthorityTransaction * transaction);

wyrelog_error_t wyl_policy_store_service_authority_prepare_commit_evidence
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store,
    WylServiceAuthorityCommitEvidence ** out_evidence);
WylServiceAuthorityCommitEvidence
* wyl_policy_store_service_authority_commit_evidence_ref
  (WylServiceAuthorityCommitEvidence * evidence);
void wyl_policy_store_service_authority_commit_evidence_unref
  (WylServiceAuthorityCommitEvidence * evidence);
wyrelog_error_t
wyl_policy_store_service_authority_commit_evidence_validate_pending
  (WylServiceAuthorityCommitEvidence * evidence,
    WylServiceAuthorityTransaction * transaction, WylHandle * handle,
    wyl_policy_store_t * store);
wyrelog_error_t
wyl_policy_store_service_authority_commit_evidence_validate_committed_diagnostic
  (WylServiceAuthorityCommitEvidence * evidence, WylHandle * handle,
    wyl_policy_store_t * store);

wyrelog_error_t
wyl_policy_store_service_authority_commit_evidence_validate_for_active_write
  (WylServiceAuthorityCommitEvidence * evidence,
    WylServiceAuthWriteLease * write_lease, WylHandle * handle,
    wyl_policy_store_t * expected_store, guint64 expected_transaction_serial);
guint64 wyl_policy_store_service_authority_transaction_get_serial
  (const WylServiceAuthorityTransaction * transaction);
/* Enter a store-owned participant in the existing authority transaction.
 * This validates the ACTIVE owner-thread transaction, exact current store,
 * locks/pin/claim and operational WRITE lease, then latches that durable work
 * has begun. It returns no database handle, token, reference or commit result;
 * participants must execute directly in this transaction's existing savepoint
 * and must not open a nested transaction or expose raw database access.
 */
wyrelog_error_t
wyl_policy_store_service_authority_transaction_enter_participant
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * expected_store);
wyrelog_error_t
wyl_policy_store_service_authority_transaction_acquire_write_intent
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * expected_store, GCancellable * cancellable,
    WylServiceAuthorityWriteIntentOutcome * out_outcome);
wyrelog_error_t
wyl_policy_store_service_authority_transaction_record_credential_last_used
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * credential_id,
    guint64 generation, const gchar * subject_id, const gchar * tenant_id,
    gint64 used_at_us);

/*
 * Service credential operation fences (issue #384).
 *
 * A durable terminal fence lets recovery prove that one canonical
 * issue/rotate request identity either committed a credential or can never
 * do so later, even if the original caller was disconnected or delayed.
 *
 * Canonical request identity (v1): version 1, an operation
 * (issue or rotate), and an exact target -- issue: validated service
 * subject plus exact tenant; rotate: exact old credential_id. request_id is
 * the separate join key and is never part of the fingerprint: reuse of one
 * request_id is only idempotent when the stored operation and target
 * fingerprint also match, otherwise it is a conflict.
 *
 * Frozen v1 transcript, hashed with unkeyed BLAKE2b-256
 * (crypto_generichash, outlen = crypto_generichash_BYTES):
 *   u32be(45) || ASCII("wyrelog.service-credential-operation-fence.v1") ||
 *   u8(1) || u8(operation_tag) || target
 * where operation_tag is 1 for issue, 2 for rotate, and
 *   target(issue)  = u32be(len(subject)) || subject ||
 *                     u32be(len(tenant))  || tenant
 *   target(rotate) = u32be(len(old_credential_id)) || old_credential_id
 * Every u32be is an unsigned 32-bit big-endian byte length over the raw
 * validated UTF-8 bytes returned by the field's existing canonical
 * validator. No Unicode, case, whitespace, locale, or delimiter
 * normalization is performed, and request_id is never hashed.
 */
#define WYL_POLICY_STORE_OPERATION_FINGERPRINT_BYTES 32u

typedef enum
{
  WYL_SERVICE_CREDENTIAL_FENCE_OP_ISSUE = 1,
  WYL_SERVICE_CREDENTIAL_FENCE_OP_ROTATE = 2,
} WylServiceCredentialFenceOperation;

typedef enum
{
  WYL_SERVICE_CREDENTIAL_FENCE_RESULT_COMMITTED = 1,
  WYL_SERVICE_CREDENTIAL_FENCE_RESULT_NOT_COMMITTED_TERMINAL = 2,
  WYL_SERVICE_CREDENTIAL_FENCE_RESULT_CONFLICT = 3,
} WylServiceCredentialFenceResultState;

typedef struct
{
  WylServiceCredentialFenceResultState state;
  /* COMMITTED only; NOT_COMMITTED_TERMINAL and CONFLICT leave these zeroed. */
  gchar successor_credential_id[WYL_SERVICE_CREDENTIAL_ID_BUF];
  guint64 successor_generation;
} WylServiceCredentialFenceResult;

/* Test/shared-helper seam for the frozen transcript above: every persistence,
 * lookup, reconciliation, and conflict-detection path calls this exact
 * function rather than reimplementing the transcript. */
wyrelog_error_t
wyl_policy_store_service_credential_operation_fence_fingerprint
  (WylServiceCredentialFenceOperation operation, const gchar * field_a,
    gsize field_a_len, const gchar * field_b, gsize field_b_len,
    guint8 out[WYL_POLICY_STORE_OPERATION_FINGERPRINT_BYTES]);

/*
 * Reconciles one canonical issue/rotate request identity against the
 * durable committed-request and fence namespaces under the #371 WRITE
 * lease, appending a new terminal fence when neither already exists.
 * |txn| must be an ACTIVE authority transaction owned by the calling
 * thread; this call enters it as a participant and acquires its
 * cross-process write intent, so SQLITE_BUSY/LOCKED/BUSY_SNAPSHOT during
 * that acquisition surface as WYRELOG_E_BUSY -- a retryable uncertainty,
 * never a terminal *out_result. Exactly one of subject_id+tenant_id (issue)
 * or old_credential_id (rotate) must be supplied, matching |operation|.
 */
wyrelog_error_t
wyl_policy_store_reconcile_service_credential_operation_fence
  (WylServiceAuthorityTransaction * transaction, wyl_policy_store_t * store,
    GCancellable * cancellable, WylServiceCredentialFenceOperation operation,
    const gchar * request_id, const gchar * subject_id,
    const gchar * tenant_id, const gchar * old_credential_id,
    WylServiceCredentialFenceResult * out_result);

/*
 * Reads only the durable terminal-fence namespace through a separate
 * read-only connection and classifies the existing fence state without
 * inserting anything. Returns WYRELOG_E_NOT_FOUND when no durable fence
 * exists, WYRELOG_E_OK with NOT_COMMITTED_TERMINAL or CONFLICT when one
 * does, and a retryable/terminal error for storage failures.
 */
wyrelog_error_t
wyl_policy_store_precheck_service_credential_operation_fence
  (wyl_policy_store_t * store, GCancellable * cancellable,
    WylServiceCredentialFenceOperation operation, const gchar * request_id,
    const gchar * subject_id, const gchar * tenant_id,
    const gchar * old_credential_id,
    WylServiceCredentialFenceResult * out_result);

/* Read-only recovery precheck for a journaled credential operation.  It uses
 * one SQLite snapshot to first re-derive committed issue/rotate evidence from
 * service_domain_requests plus its successor event, then falls back to the
 * terminal-only fence namespace only when no committed request exists.
 * Matching committed evidence returns COMMITTED; a reused request id with a
 * different operation or frozen target returns CONFLICT.  Missing or malformed
 * committed successor evidence is WYRELOG_E_POLICY.  This never writes. */
wyrelog_error_t
wyl_policy_store_precheck_service_credential_operation_fence_with_committed
  (wyl_policy_store_t * store, GCancellable * cancellable,
    WylServiceCredentialFenceOperation operation, const gchar * request_id,
    const gchar * subject_id, const gchar * tenant_id,
    const gchar * old_credential_id,
    WylServiceCredentialFenceResult * out_result);

typedef enum
{
  WYL_SERVICE_EXCHANGE_INTENTION_NONE,
  WYL_SERVICE_EXCHANGE_INTENTION_CREATED,
  WYL_SERVICE_EXCHANGE_INTENTION_REPLAY,
} WylServiceExchangeIntentionClassification;

typedef struct
{
  WylServiceExchangeIntentionClassification classification;
  guint64 transaction_serial;
  guint64 store_generation;
  guint64 write_lease_serial;
} WylServiceExchangeReceiptIdentity;

typedef struct WylServiceExchangeIntentionRecord
{
  wyl_service_exchange_audit_material_t material;
  gchar credential_id[WYL_SERVICE_CREDENTIAL_ID_BUF];
  guint64 credential_generation;
  gchar *service_principal;
  gchar *tenant_id;
  gint64 created_at_us;
} WylServiceExchangeIntentionRecord;

void wyl_service_exchange_intention_record_free
  (WylServiceExchangeIntentionRecord * record);
wyrelog_error_t wyl_policy_store_service_exchange_intention_append
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store,
    const wyl_service_exchange_audit_input_t * input,
    WylServiceExchangeIntentionClassification * out_classification,
    WylServiceExchangeIntentionRecord ** out_record);
wyrelog_error_t wyl_policy_store_service_exchange_intention_load
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const wyl_id_t * intention_id,
    const gchar * payload_digest,
    WylServiceExchangeIntentionRecord ** out_record);
wyrelog_error_t wyl_policy_store_service_exchange_intention_enumerate
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, GPtrArray ** out_records);
void wyl_policy_store_service_exchange_intention_fail_preallocation_once
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_exchange_intention_fail_readback_once
  (WylServiceAuthorityTransaction * transaction);
/* Typed recovery read fault seams. Array creation uses GLib's fatal allocator;
 * the recoverable allocation seam targets decoded owned records. */
void wyl_policy_store_service_exchange_intention_fail_typed_read_prepare_once
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_exchange_intention_fail_typed_read_step_once
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_exchange_intention_fail_typed_read_allocation_once
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_exchange_intention_typed_read_state_for_test
  (const WylServiceAuthorityTransaction * transaction,
    gboolean * out_has_evidence, gboolean * out_has_write_intent);

G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylServiceAuthorityTransaction,
    wyl_policy_store_service_authority_transaction_free);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylServiceAuthorityCommitEvidence,
    wyl_policy_store_service_authority_commit_evidence_unref);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylServiceExchangeIntentionRecord,
    wyl_service_exchange_intention_record_free);
WylServiceExchangeReceipt *wyl_service_exchange_receipt_ref
  (WylServiceExchangeReceipt * receipt);
void wyl_service_exchange_receipt_unref (WylServiceExchangeReceipt * receipt);
void wyl_service_exchange_receipt_test_set_refcount_max
  (WylServiceExchangeReceipt * receipt);
void wyl_service_exchange_receipt_test_restore_refcount_one
  (WylServiceExchangeReceipt * receipt);
wyrelog_error_t wyl_service_exchange_receipt_dup_record
  (const WylServiceExchangeReceipt * receipt,
    WylServiceExchangeIntentionRecord ** out_record);
WylServiceExchangeIntentionClassification
wyl_service_exchange_receipt_get_classification (const
    WylServiceExchangeReceipt * receipt);
wyrelog_error_t wyl_service_exchange_receipt_validate_handle
  (const WylServiceExchangeReceipt * receipt, WylHandle * handle,
    wyl_policy_store_t * store);
wyrelog_error_t wyl_service_exchange_receipt_validate_for_active_write
  (const WylServiceExchangeReceipt * receipt,
    WylServiceAuthWriteLease * write_lease, WylHandle * handle,
    wyl_policy_store_t * store);
wyrelog_error_t wyl_service_exchange_receipt_snapshot_for_active_write
  (const WylServiceExchangeReceipt * receipt,
    WylServiceAuthWriteLease * write_lease, WylHandle * handle,
    wyl_policy_store_t * store, WylServiceExchangeReceiptIdentity * out);
wyrelog_error_t wyl_policy_store_service_exchange_receipt_take
  (WylServiceAuthorityTransaction * transaction,
    WylServiceAuthorityCommitEvidence * evidence, WylHandle * handle,
    wyl_policy_store_t * store, WylServiceExchangeReceipt ** out_receipt);
void wyl_policy_store_service_exchange_receipt_fail_allocation
  (WylServiceAuthorityTransaction * transaction, guint allocation_index);
guint wyl_policy_store_service_exchange_receipt_get_allocation_count
  (const WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_exchange_receipt_fail_evidence_ref_once
  (WylServiceAuthorityTransaction * transaction);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylServiceExchangeReceipt,
    wyl_service_exchange_receipt_unref);

/* Deterministic private fault and observation seams for transaction tests. */
void wyl_policy_store_service_authority_transaction_fail_once
  (wyl_policy_store_t * store, WylPolicyAuthorityTransactionFailStage stage);
void
wyl_policy_store_service_authority_transaction_fail_evidence_allocation_once
  (WylServiceAuthorityTransaction * transaction);
guint
wyl_policy_store_service_authority_transaction_get_evidence_allocation_count
  (const WylServiceAuthorityTransaction * transaction);
gboolean
wyl_policy_store_service_authority_commit_evidence_test_ref_overflow_rejected
  (WylServiceAuthorityCommitEvidence * evidence);
void wyl_policy_store_service_authority_transaction_fail_last_used_sql_once
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_test_arm_intent_barrier
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_test_wait_intent_barrier
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_test_release_intent_barrier
  (WylServiceAuthorityTransaction * transaction);
void wyl_policy_store_service_authority_transaction_test_fail_intent_once
  (WylServiceAuthorityTransaction * transaction, int sqlite_extended_code);
gboolean
wyl_policy_store_service_authority_transaction_is_poisoned
  (wyl_policy_store_t * store);
void wyl_policy_store_service_authority_transaction_test_set_poison_identity
  (WylServiceAuthorityTransaction * transaction, gboolean owner_exact,
    gboolean serial_exact);
gboolean
wyl_policy_store_service_authority_transaction_test_poison_identity_is_clear
  (WylServiceAuthorityTransaction * transaction);

/* Owned-output contract for the service lookup/load APIs below:
 * - On first use, the caller MUST pass an output initialized to { 0 }.
 * - A later call may reuse an object previously populated by the matching API;
 *   the API clears its owned fields before validating any other argument.
 * - Input strings MUST NOT alias strings owned by the output object.
 * - Success transfers ownership of output fields to the caller. Every failure
 *   leaves the output cleared, including fixed and dynamically sized secrets.
 * Foreach callback rows are borrowed and remain valid only during the callback.
 */
wyrelog_error_t wyl_policy_store_get_principal_kind (wyl_policy_store_t * store,
    const gchar * subject_id, wyl_policy_principal_kind_t * out_kind);
/* Service lifecycle mutations are serialized against other service-domain
 * calls. Issuance additionally holds the domain gate across CVK initialization
 * and lifecycle-mutex acquisition so there is no cross-operation DB handoff
 * race. Concurrent entry by another policy
 * writer or reconciler on the same store violates the daemon single-writer /
 * caller-serialization contract. External mirrors must run only after the
 * domain mutation has returned successfully; they are not part of its local
 * SQLite savepoint.
 */
wyrelog_error_t wyl_policy_store_create_service_principal
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * display_name, const gchar * actor_subject_id,
    const gchar * request_id, wyl_policy_service_principal_info_t * out);
wyrelog_error_t wyl_policy_store_create_service_principal_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * display_name, const gchar * actor_subject_id,
    const gchar * request_id, wyl_policy_service_principal_info_t * out);
wyrelog_error_t wyl_policy_store_disable_service_principal
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * actor_subject_id, const gchar * request_id,
    wyl_policy_service_principal_info_t * out);
wyrelog_error_t wyl_policy_store_disable_service_principal_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * actor_subject_id, const gchar * request_id,
    wyl_policy_service_principal_info_t * out);
wyrelog_error_t wyl_policy_store_disable_service_principal_keyed_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * actor_subject_id, const gchar * request_id,
    guint32 receipt_version, WylPolicyServiceRetirementOutcome * retirement,
    wyl_policy_service_principal_info_t * out);
wyrelog_error_t wyl_policy_store_disable_service_principal_keyed_precheck_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * actor_subject_id, const gchar * request_id,
    guint32 receipt_version, gboolean * out_found,
    WylPolicyServiceRetirementOutcome * retirement,
    wyl_policy_service_principal_info_t * out);
/* Test seam: fail the next service lifecycle operation after validation but
 * before savepoint release. The operation must roll all local rows back. */
void wyl_policy_store_service_lifecycle_fail_commit_once
  (wyl_policy_store_t * store);
void wyl_policy_store_service_handoff_fail_once (wyl_policy_store_t * store,
    WylPolicyServiceHandoffFailStage stage);
wyrelog_error_t wyl_policy_store_service_handoff_sqlite_error_for_test
  (int sqlite_rc);
void wyl_policy_store_service_rotate_fail_once (wyl_policy_store_t * store,
    wyl_policy_service_rotate_fail_stage_t stage);
wyrelog_error_t wyl_policy_store_lookup_service_principal (wyl_policy_store_t *
    store, const gchar * subject_id, wyl_policy_service_principal_info_t * out);
wyrelog_error_t wyl_policy_store_foreach_service_principal (wyl_policy_store_t *
    store, wyl_policy_service_principal_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_lookup_service_credential (wyl_policy_store_t *
    store, const gchar * credential_id, const gchar * subject_id,
    const gchar * tenant_id, wyl_policy_service_credential_info_t * out);
wyrelog_error_t wyl_policy_store_lookup_service_credential_by_id
  (wyl_policy_store_t * store, const gchar * credential_id,
    wyl_policy_service_credential_info_t * out);
wyrelog_error_t wyl_policy_store_foreach_service_credential (wyl_policy_store_t
    * store, const gchar * subject_id, const gchar * tenant_id,
    wyl_policy_service_credential_cb cb, gpointer user_data);
/* True only when this open store owns an initialized key provider. */
gboolean wyl_policy_store_has_service_credential_provider
  (const wyl_policy_store_t *store);
wyrelog_error_t wyl_policy_store_load_service_cvk (wyl_policy_store_t * store,
    wyl_policy_service_cvk_info_t * out);
wyrelog_error_t wyl_policy_store_materialize_service_cvk_existing
  (wyl_policy_store_t * store, const guint8 ** out_cvk, gsize * out_len);
wyrelog_error_t wyl_policy_store_ensure_service_cvk_for_issuance
  (wyl_policy_store_t * store, const guint8 ** out_cvk, gsize * out_len);

/* Private service-authority escrow. Sealed bytes never leave this module;
 * unseal returns a store-runtime locked secret object only. Insert is safe to
 * call while the caller's SQLite authority transaction is active. */
wyrelog_error_t wyl_policy_store_service_handoff_escrow_insert
  (wyl_policy_store_t * store,
    const wyl_policy_service_handoff_escrow_input_t * input);
wyrelog_error_t wyl_policy_store_service_handoff_escrow_load
  (wyl_policy_store_t * store, const wyl_id_t * escrow_id,
    wyl_policy_service_handoff_escrow_info_t * out_info);
wyrelog_error_t wyl_policy_store_service_handoff_escrow_load_by_request
  (wyl_policy_store_t * store, const gchar * request_id,
    wyl_policy_service_handoff_escrow_info_t * out_info);
typedef wyrelog_error_t (*wyl_policy_store_service_handoff_unseal_gate_fn)
  (gpointer data);
/* Test-only gate immediately before the escrow KeyProvider unseal call. */
void wyl_policy_store_service_handoff_set_unseal_gate_for_test
  (wyl_policy_store_t * store,
    wyl_policy_store_service_handoff_unseal_gate_fn gate, gpointer data);
wyrelog_error_t wyl_policy_store_service_handoff_escrow_unseal
  (wyl_policy_store_t * store,
    const wyl_policy_service_handoff_escrow_info_t * expected,
    wyl_policy_service_handoff_secret_t ** out_secret);
wyrelog_error_t
wyl_policy_store_classify_service_credential_successor_exact_core
  (WylServiceAuthorityTransaction * transaction, wyl_policy_store_t * store,
    const WylPolicyServiceHandoffExactTuple * tuple, gint64 now_us,
    WylPolicyServiceSuccessorExactClassification * out_classification);
wyrelog_error_t wyl_policy_store_record_service_handoff_disposition_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store,
    const WylPolicyServiceHandoffDispositionInput * input,
    WylPolicyServiceHandoffDispositionResult * out_result);
wyrelog_error_t wyl_policy_store_record_service_handoff_not_committed_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store,
    const WylPolicyServiceHandoffDispositionInput * input,
    WylPolicyServiceHandoffDispositionResult * out_result);
G_GNUC_INTERNAL wyrelog_error_t
wyl_policy_store_handoff_claim_cancellation_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store,
    const WylPolicyServiceHandoffCancellationInput * input,
    WylPolicyServiceHandoffCancellationResult * out_result);
G_GNUC_INTERNAL wyrelog_error_t
wyl_policy_store_remediate_service_handoff_exact_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store,
    const WylPolicyServiceHandoffRemediationInput * input,
    WylPolicyServiceHandoffRemediationResult * out_result);
G_GNUC_INTERNAL wyrelog_error_t
wyl_policy_store_resolve_service_handoff_remediation_core
  (WylServiceAuthorityTransaction * transaction, wyl_policy_store_t * store,
    const gchar * remediation_request_id,
    const gchar * current_actor_subject_id,
    WylPolicyServiceHandoffRemediationResult * out_result);
G_GNUC_INTERNAL wyrelog_error_t
wyl_policy_store_resolve_service_handoff_remediation_incident_core
  (WylServiceAuthorityTransaction * transaction, wyl_policy_store_t * store,
    const gchar * original_request_id,
    const guint8 journal_snapshot_digest
    [WYL_POLICY_SERVICE_HANDOFF_DIGEST_BYTES],
    WylPolicyServiceHandoffRemediationResult * out_result);
/* Issuance initializes/materializes the CVK before its lifecycle savepoint.
 * A later domain failure may therefore leave only the idempotent CVK row;
 * credential, event, ledger and audit rows still roll back together. */
wyrelog_error_t wyl_policy_store_issue_service_credential
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * tenant_id, const gchar * actor_subject_id,
    const gchar * request_id, gint64 expires_at_us,
    wyl_policy_service_credential_info_t * out,
    wyl_service_credential_secret_t ** out_secret);
/* Deterministic private seam for collision/wipe and fault tests.
 *
 * runtime itself is borrowed only for this call; its callback table is copied
 * by value before use. The callback code and targets, plus runtime->data, MUST
 * remain valid until any successfully returned opaque secret has been fully
 * released with wyl_service_credential_secret_clear(). On failure, or when no
 * secret is returned, all generated secrets are synchronously cleared, so
 * these lifetimes need not extend past this function's return.
 *
 * Runtime callbacks may execute while the service-domain gate and lifecycle
 * mutex are held. They MUST be non-reentrant and MUST NOT call APIs on the same
 * store or service domain; doing so can deadlock.
 */
wyrelog_error_t wyl_policy_store_issue_service_credential_with_runtime
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * tenant_id, const gchar * actor_subject_id,
    const gchar * request_id, gint64 expires_at_us,
    const wyl_service_credential_runtime_t * runtime,
    wyl_policy_service_credential_info_t * out,
    wyl_service_credential_secret_t ** out_secret);
wyrelog_error_t wyl_policy_store_issue_service_credential_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * tenant_id, const gchar * actor_subject_id,
    const gchar * request_id, gint64 expires_at_us,
    const wyl_service_credential_runtime_t * runtime, const guint8 * cvk,
    gsize cvk_len, wyl_policy_service_credential_info_t * out,
    wyl_service_credential_secret_t ** out_secret);
wyrelog_error_t wyl_policy_store_issue_service_credential_handoff_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * tenant_id, const gchar * actor_subject_id,
    const gchar * request_id, gint64 expires_at_us,
    const wyl_service_credential_runtime_t * runtime, const guint8 * cvk,
    gsize cvk_len, const wyl_policy_service_handoff_request_t * handoff,
    wyl_policy_service_credential_info_t * out,
    wyl_policy_service_handoff_escrow_info_t * out_escrow);
/* Verification runtimes and their callback data are borrowed only for this
 * call. before_gate is a deterministic test checkpoint immediately before
 * gate acquisition. The clock and credential callbacks run under the
 * service-domain gate. All callbacks MUST be non-reentrant: calling the same
 * store or service-domain APIs from a callback can deadlock. */
wyrelog_error_t wyl_policy_store_verify_service_credential_by_id
  (wyl_policy_store_t * store, const gchar * credential_id,
    const gchar * presented_secret, gsize presented_secret_len,
    void (*before_gate) (gpointer data),
    gint64 (*now_us) (gpointer data), gpointer now_data,
    const wyl_service_credential_runtime_t * runtime,
    gboolean * out_authenticated);
wyrelog_error_t wyl_policy_store_revoke_service_credential
  (wyl_policy_store_t * store, const gchar * credential_id,
    const gchar * actor_subject_id, const gchar * request_id,
    wyl_policy_service_credential_info_t * out);
wyrelog_error_t wyl_policy_store_revoke_service_credential_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * credential_id,
    const gchar * actor_subject_id, const gchar * request_id,
    wyl_policy_service_credential_info_t * out);
wyrelog_error_t wyl_policy_store_revoke_service_credential_keyed_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * credential_id,
    const gchar * actor_subject_id, const gchar * request_id,
    guint32 receipt_version, WylPolicyServiceRetirementOutcome * retirement,
    wyl_policy_service_credential_info_t * out);
wyrelog_error_t wyl_policy_store_revoke_service_credential_keyed_precheck_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * credential_id,
    const gchar * actor_subject_id, const gchar * request_id,
    guint32 receipt_version, gboolean * out_found,
    WylPolicyServiceRetirementOutcome * retirement,
    wyl_policy_service_credential_info_t * out);
/* now_us and now_data are borrowed and need remain valid only until this call
* returns. runtime itself is likewise borrowed only for the call. Its callback
* table, including the runtime->data pointer value, is copied into a
* successfully returned secret, so that callback code, targets and data MUST
* remain valid until wyl_service_credential_secret_clear() releases the
* secret. On failure or when no secret is returned, those lifetimes need only
* extend through this call. The store-scoped rotate fault seam owns no callback
* or data lifetime.
*
* Clock and credential callbacks execute under the service-domain gate;
* credential generation also holds the lifecycle mutex. They MUST be
* non-reentrant and MUST NOT call APIs on the same store or service domain. */
wyrelog_error_t wyl_policy_store_rotate_service_credential
  (wyl_policy_store_t * store, const gchar * old_credential_id,
    const gchar * actor_subject_id, const gchar * request_id,
    gint64 new_expires_at_us, gint64 (*now_us) (gpointer data),
    gpointer now_data, const wyl_service_credential_runtime_t * runtime,
    wyl_policy_service_credential_info_t * out,
    wyl_service_credential_secret_t ** out_secret);
wyrelog_error_t wyl_policy_store_rotate_service_credential_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * old_credential_id,
    const gchar * actor_subject_id, const gchar * request_id,
    gint64 new_expires_at_us, gint64 (*now_us) (gpointer data),
    gpointer now_data, const wyl_service_credential_runtime_t * runtime,
    guint64 expected_generation, const guint8 * cvk, gsize cvk_len,
    wyl_policy_service_credential_info_t * out,
    wyl_service_credential_secret_t ** out_secret,
    WylPolicyServiceCredentialPredecessor * out_predecessor);
wyrelog_error_t wyl_policy_store_rotate_service_credential_handoff_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * old_credential_id,
    const gchar * actor_subject_id, const gchar * request_id,
    gint64 new_expires_at_us, gint64 (*now_us) (gpointer data),
    gpointer now_data, const wyl_service_credential_runtime_t * runtime,
    guint64 expected_generation, const guint8 * cvk, gsize cvk_len,
    const wyl_policy_service_handoff_request_t * handoff,
    wyl_policy_service_credential_info_t * out,
    wyl_policy_service_handoff_escrow_info_t * out_escrow,
    WylPolicyServiceCredentialPredecessor * out_predecessor);
wyrelog_error_t wyl_policy_store_verify_service_credential_secret
  (wyl_policy_store_t * store,
    const wyl_policy_service_credential_info_t * credential,
    const gchar * presented_secret, gsize presented_secret_len,
    gboolean * out_match);
wyrelog_error_t wyl_policy_store_foreach_service_principal_event
  (wyl_policy_store_t * store, const gchar * subject_id,
    wyl_policy_service_principal_event_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_foreach_service_credential_event
  (wyl_policy_store_t * store, const gchar * credential_id,
    const gchar * subject_id, const gchar * tenant_id,
    wyl_policy_service_credential_event_cb cb, gpointer user_data);
/* Owner-issued data credentials (#1341, #1473).  The boundary they implement
 * is docs/service-credential-threat-model.md, "Owner-issued data credentials".
 *
 * A data credential is bound at issuance to its tenant, its issuer (the
 * tenant's owner), an operation set and an optional graph scope, and has a
 * mandatory expiry.  The store keeps a salted verifier and never the secret.
 *
 * Every mutation, and verify (which records last use), is a transaction body:
 * the caller holds wyl_policy_store_begin_mutation and commits or rolls back.
 * A call outside such a transaction returns WYRELOG_E_INVALID.  Issue, rotate
 * and verify read the store's credential verification key, which must already
 * be materialized: call wyl_policy_store_ensure_service_cvk_for_issuance (or,
 * for verify, wyl_policy_store_materialize_service_cvk_existing) before
 * beginning the transaction, or they return WYRELOG_E_BUSY.
 *
 * Revoke, the bulk revokes and settings_set do not authorize: actor_subject_id
 * is recorded, not checked.  The caller decides who may revoke (the owner or
 * a SYSTEM administrator, even while the tenant is sealed) and who may change
 * settings.
 *
 * now_us is the caller's clock, and it may step back.  Judgments such as
 * expiry and the caps are made at now_us itself, so a step back can change
 * their answer, but no write is refused because of it: where now_us is
 * earlier than a credential's created_at_us, the revocations below
 * (wyl_policy_store_data_credential_revoke, the predecessor of a rotation and
 * the lifecycle revocations) and the last use verify records are written at
 * created_at_us instead.  Verify never moves last use backwards.
 *
 * Every WylDataCredentialInfo *out must be zero-initialized or previously
 * cleared: it is cleared before it is filled.
 *
 * Results:
 *   WYRELOG_E_INVALID   malformed argument, an expiry that is not positive or
 *                       exceeds the configured maximum, settings out of bounds,
 *                       or no caller-owned transaction
 *   WYRELOG_E_NOT_FOUND unknown tenant, graph or credential
 *   WYRELOG_E_AUTH      for issue and rotate, the issuer or actor is not the
 *                       tenant's owner (and, for rotate, the credential's
 *                       issuer); verify of an unknown, revoked, expired or
 *                       mismatching credential
 *   WYRELOG_E_SUBJECT_NOT_REGISTERED the issuer is not an active human user
 *   WYRELOG_E_POLICY    the tenant is the built-in tenant or is sealed, sealing
 *                       or unsealing; no key provider; schema drift
 *   WYRELOG_E_CONFLICT  a request id reused with a different request, or a
 *                       rotation of a credential that is not active
 *   WYRELOG_E_RESOURCE_LIMIT a per-tenant cap would be exceeded
 *   WYRELOG_E_BUSY      the verification key is not materialized */
#define WYL_DATA_CREDENTIAL_OP_QUERY (1u << 0)
#define WYL_DATA_CREDENTIAL_OP_INFER (1u << 1)
#define WYL_DATA_CREDENTIAL_OP_INSERT (1u << 2)
#define WYL_DATA_CREDENTIAL_OP_DELETE (1u << 3)
#define WYL_DATA_CREDENTIAL_OP_UPDATE (1u << 4)
#define WYL_DATA_CREDENTIAL_OPS_ALL 0x1Fu
/* Holding any of these makes a credential write-capable for the caps. */
#define WYL_DATA_CREDENTIAL_OPS_WRITE 0x1Cu
#define WYL_DATA_CREDENTIAL_MAX_GRAPHS 64u
#define WYL_DATA_CREDENTIAL_DEFAULT_MAX_EXPIRY_US \
  (G_GINT64_CONSTANT (90) * 24 * 3600 * G_USEC_PER_SEC)
#define WYL_DATA_CREDENTIAL_DEFAULT_LIVE_CAP 32u
#define WYL_DATA_CREDENTIAL_DEFAULT_WRITE_CAP 8u
#define WYL_DATA_CREDENTIAL_MIN_MAX_EXPIRY_US \
  (G_GINT64_CONSTANT (3600) * G_USEC_PER_SEC)
#define WYL_DATA_CREDENTIAL_MAX_MAX_EXPIRY_US \
  (G_GINT64_CONSTANT (3650) * 24 * 3600 * G_USEC_PER_SEC)
#define WYL_DATA_CREDENTIAL_CAP_LIMIT 1024u

typedef struct
{
  gint64 max_expiry_us;
  guint32 live_cap;
  guint32 write_cap;
  gboolean is_default;
} WylDataCredentialSettings;

typedef enum
{
  WYL_DATA_CREDENTIAL_REVOKE_OWNERSHIP_TRANSFER = 1,
  WYL_DATA_CREDENTIAL_REVOKE_ISSUER_DISABLED,
  WYL_DATA_CREDENTIAL_REVOKE_ISSUER_DELETED,
  WYL_DATA_CREDENTIAL_REVOKE_TENANT_DELETED,
} WylDataCredentialLifecycleReason;

/* Carries no salt and no verifier.  graph_ids is sorted; empty means every
 * graph in the tenant.  last_used_at_us and revoked_at_us are 0 when unset. */
typedef struct
{
  gchar *credential_id;
  guint32 credential_format_version;
  gchar *tenant_id;
  gchar *issuer_subject_id;
  guint32 operations;
  GPtrArray *graph_ids;
  guint64 generation;
  gchar *state;
  gchar *request_id;
  gint64 expires_in_us;
  gint64 created_at_us;
  gint64 updated_at_us;
  gint64 expires_at_us;
  gint64 last_used_at_us;
  gchar *revoked_by;
  gint64 revoked_at_us;
  gchar *revoked_reason;
  gchar *rotated_from_id;
} WylDataCredentialInfo;

void wyl_data_credential_info_clear (WylDataCredentialInfo * info);
void wyl_data_credential_info_free (gpointer info);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylDataCredentialInfo,
    wyl_data_credential_info_clear)

/* Settings are deployment-wide.  Without a stored row the defaults apply and
 * is_default is TRUE. */
wyrelog_error_t wyl_policy_store_data_credential_settings_get
  (wyl_policy_store_t * store, WylDataCredentialSettings * out);
wyrelog_error_t wyl_policy_store_data_credential_settings_set
  (wyl_policy_store_t * store, gint64 max_expiry_us, guint32 live_cap,
    guint32 write_cap, const gchar * actor_subject_id, gint64 now_us);

/* expires_in_us is the requested lifetime; the expiry is now_us plus it.  A
 * repeated request_id with the same tenant, issuer, operations, graphs and
 * lifetime replays: *out_replayed is TRUE, out describes the credential and
 * no secret is returned.  On success with a new credential the caller owns
 * *out_secret and clears it with wyl_service_credential_secret_clear(). */
wyrelog_error_t wyl_policy_store_data_credential_issue
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * issuer_subject_id, const gchar * request_id,
    guint32 operations, const gchar * const *graph_ids, gsize n_graph_ids,
    gint64 expires_in_us, gint64 now_us, WylDataCredentialInfo * out,
    wyl_service_credential_secret_t ** out_secret, gboolean * out_replayed);
/* Revokes the active, unexpired old credential and issues its successor with
 * the same scope and original expiry.  The actor must be both the tenant's
 * owner and the credential's issuer.  The predecessor is revoked at now_us,
 * or at its created_at_us if that is later.  The successor is created at
 * now_us and keeps the predecessor's lifetime and absolute expiry, so after
 * the clock steps back it can be created before its predecessor. */
wyrelog_error_t wyl_policy_store_data_credential_rotate
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * old_credential_id, const gchar * actor_subject_id,
    const gchar * request_id, gint64 now_us, WylDataCredentialInfo * out,
    wyl_service_credential_secret_t ** out_secret, gboolean * out_replayed);
/* Revoking an already revoked credential succeeds with *out_changed FALSE.
 * The clock cannot refuse a revocation: a credential created after now_us
 * is revoked at its created_at_us, and out carries the time written. */
wyrelog_error_t wyl_policy_store_data_credential_revoke
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * credential_id, const gchar * actor_subject_id,
    gint64 now_us, WylDataCredentialInfo * out, gboolean * out_changed);
/* Bulk revocation for lifecycle events.  *out_revoked receives the
 * credentials this call revoked, as WylDataCredentialInfo ordered by id, so
 * the caller can audit each one in the same transaction.  Like the single
 * revoke, a lifecycle event cannot be refused by the clock: a credential
 * created after now_us is revoked at its created_at_us. */
wyrelog_error_t wyl_policy_store_data_credential_revoke_tenant
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * actor_subject_id, WylDataCredentialLifecycleReason reason,
    gint64 now_us, GPtrArray ** out_revoked);
/* tenant_id NULL revokes the issuer's credentials in every tenant. */
wyrelog_error_t wyl_policy_store_data_credential_revoke_issuer
  (wyl_policy_store_t * store, const gchar * issuer_subject_id,
    const gchar * tenant_id, const gchar * actor_subject_id,
    WylDataCredentialLifecycleReason reason, gint64 now_us,
    GPtrArray ** out_revoked);
/* The credential's scope as an audit summary: credential, issuer,
 * operations, graphs ("*" for all) and expiry, ';'-separated.  The route
 * audits and the lifecycle revocation audits share it. */
gchar *wyl_policy_store_data_credential_audit_scope
  (const WylDataCredentialInfo * info);
/* The lifecycle events revoke their credentials themselves (#1476):
 * ownership transfer the previous owner's in that tenant, user disable and
 * delete the issuer's in every tenant, tenant delete the tenant's.  Each
 * revoked credential gets one audit row, action
 * "data_credential_lifecycle_revoke", carrying the event's request id.
 * *out receives those rows as WylAuditEvent, ordered by credential id. */
wyrelog_error_t wyl_policy_store_data_credential_lifecycle_audits
  (wyl_policy_store_t * store, const gchar * request_id, GPtrArray ** out);
/* Verifies the credential only; the per-use checks of #1475 are the
 * caller's.  Every refusal of a well-formed presentation is WYRELOG_E_AUTH.
 * A success records last use at now_us, or at created_at_us if that is
 * later. */
wyrelog_error_t wyl_policy_store_data_credential_verify
  (wyl_policy_store_t * store, const gchar * credential_id,
    const gchar * presented_secret, gsize presented_secret_len,
    gint64 now_us, WylDataCredentialInfo * out);
wyrelog_error_t wyl_policy_store_data_credential_lookup
  (wyl_policy_store_t * store, const gchar * credential_id,
    WylDataCredentialInfo * out);
/* Ordered by creation time, then id.  After a backward clock step a
 * rotation's successor lists before its predecessor; generation and
 * rotated_from_id give the lineage. */
wyrelog_error_t wyl_policy_store_data_credential_list
  (wyl_policy_store_t * store, const gchar * tenant_id, GPtrArray ** out);

gsize wyl_policy_store_required_table_count (void);
const gchar *wyl_policy_store_required_table_name (gsize idx);
gsize wyl_policy_store_builtin_role_count (void);
const gchar *wyl_policy_store_builtin_role_id (gsize idx);
gsize wyl_policy_store_builtin_permission_count (void);
const gchar *wyl_policy_store_builtin_permission_id (gsize idx);
typedef enum
{
  WYL_PERMISSION_PLANE_CONTROL = 0,
  WYL_PERMISSION_PLANE_DATA,
  WYL_PERMISSION_PLANE_LAST_,
} wyl_permission_plane_t;

const gchar *wyl_permission_plane_name (wyl_permission_plane_t plane);
wyrelog_error_t wyl_policy_store_permission_plane (wyl_policy_store_t * store,
    const gchar * perm_id, wyl_permission_plane_t * out_plane);
gsize wyl_policy_store_approved_data_plane_permission_count (void);
const gchar *wyl_policy_store_approved_data_plane_permission_id (gsize idx);
wyrelog_error_t wyl_policy_store_role_is_service_eligible
  (wyl_policy_store_t * store, const gchar * role_id,
    gboolean * out_eligible);
wyrelog_error_t wyl_policy_store_validate_service_permission_closure
  (wyl_policy_store_t * store);
wyrelog_error_t wyl_policy_store_analyze_service_permission_closure
  (wyl_policy_store_t * store,
    WylPolicyPermissionClosureAnalysis * out_analysis);
wyrelog_error_t wyl_policy_store_service_permission_authority_snapshot
  (wyl_policy_store_t * store, guint64 * out_generation,
    guint8 out_digest[32]);
wyrelog_error_t wyl_policy_store_service_permission_remediation_generation
  (wyl_policy_store_t * store, guint64 * out_generation);
wyrelog_error_t wyl_policy_store_service_permission_receipt_lookup
  (wyl_policy_store_t * store, const gchar * request_id,
    gboolean * out_found,
    wyl_policy_service_permission_receipt_t * out_receipt);
wyrelog_error_t wyl_policy_store_service_permission_receipt_insert
  (wyl_policy_store_t * store,
    const wyl_policy_service_permission_receipt_t * receipt);
wyrelog_error_t wyl_policy_store_table_exists (wyl_policy_store_t * store,
    const gchar * table_name, gboolean * out_exists);
wyrelog_error_t wyl_policy_store_set_deployment_mode (wyl_policy_store_t *
    store, const gchar * mode);
wyrelog_error_t wyl_policy_store_get_deployment_mode (wyl_policy_store_t *
    store, gchar ** out_mode);
gboolean wyl_policy_store_tenant_id_is_valid (const gchar * tenant_id);
wyrelog_error_t wyl_policy_store_ensure_default_tenant (wyl_policy_store_t *
    store);
/* An owner is valid for a tenant when it is WYL_TENANT_SYSTEM_OWNER and the
 * tenant is built in, or when the tenant is not built in and the owner is a
 * human subject identifier: 1-128 bytes of [A-Za-z0-9._:-], not "." or "..",
 * outside the reserved "wr." and "svc:" namespaces. */
gboolean wyl_policy_tenant_owner_is_valid (const gchar * tenant_id,
    const gchar * owner_subject_id);
/* Operator remedy for predecessor stores (#1338).  Before
 * wyl_policy_store_create_schema, name owners for tenants the owner backfill
 * cannot resolve from a creator grant.  An assignment applies only while
 * that tenant is still unowned during migration, wins over the inferred
 * creator there, and never changes a tenant that already has an owner.
 * Built-in tenants, invalid owners and duplicate tenants are INVALID; the
 * call replaces any earlier set.  _applied reports whether the last
 * migration assigned a tenant from this set; it is meaningful only after
 * wyl_policy_store_create_schema returned OK, since a failed migration
 * rolls every assignment back. */
wyrelog_error_t wyl_policy_store_set_tenant_owner_assignments
  (wyl_policy_store_t * store, const gchar * const *tenant_ids,
    const gchar * const *owner_subject_ids, gsize n_assignments);
gboolean wyl_policy_store_tenant_owner_assignment_applied
  (wyl_policy_store_t * store, const gchar * tenant_id);
/* Creates a tenant owned by owner_subject_id.  An existing tenant is left
 * untouched, its owner included, and reports *out_created FALSE. */
wyrelog_error_t wyl_policy_store_create_tenant (wyl_policy_store_t * store,
    const gchar * tenant_id, const gchar * owner_subject_id,
    gboolean * out_created);
typedef struct _WylAuditEvent WylAuditEvent;
wyrelog_error_t wyl_policy_store_read_tenant_transfer_audit (wyl_policy_store_t *store,
    const gchar *request_id, WylAuditEvent **out_event);
/* Requires caller-owned policy transaction and authority WRITE lease. */
wyrelog_error_t wyl_policy_store_transfer_tenant_owner (wyl_policy_store_t *store,
    const gchar *tenant, const gchar *actor, const gchar *target,
    const gchar *request_id, gboolean system_admin, gboolean *changed);
/* Compatibility/test setup mutator. Production tenant sealing must use the
 * keyed authority core below; non-test callers use this only to unseal. */
wyrelog_error_t wyl_policy_store_set_tenant_sealed (wyl_policy_store_t * store,
    const gchar * tenant_id, gboolean sealed);
wyrelog_error_t wyl_policy_store_set_tenant_sealed_full
  (wyl_policy_store_t * store, const gchar * tenant_id, gboolean sealed,
    gboolean * out_changed);
wyrelog_error_t
wyl_policy_store_tenant_lifecycle_coordinated (wyl_policy_store_t *store,
    WylServiceAuthorityTransaction *transaction, const WylPolicyTenantAuthorityRecord *expected, gboolean sealed,
    gboolean *changed);
wyrelog_error_t
wyl_policy_store_seal_tenant_request_classify
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * actor_subject_id, const gchar * request_id,
    guint32 receipt_version, gboolean classify_empty, gboolean coordinated_mode, gboolean * out_found,
    WylPolicyServiceRetirementOutcome * retirement,
    gchar out_tenant[WYL_POLICY_TENANT_SELECTOR_BYTES]);
wyrelog_error_t
wyl_policy_store_seal_tenant_coordinated_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * actor_subject_id, const gchar * request_id,
    guint32 receipt_version, const gchar *acting_capacity,
    const WylPolicyTenantAuthorityRecord *coordinated, WylPolicyServiceRetirementOutcome * retirement,
    gchar out_tenant[WYL_POLICY_TENANT_SELECTOR_BYTES]);
wyrelog_error_t wyl_policy_store_seal_tenant_keyed_capacity_core
  (WylServiceAuthorityTransaction *transaction, wyl_policy_store_t *store,
    const gchar *tenant_id, const gchar *actor_subject_id, const gchar *request_id,
    guint32 receipt_version, const gchar *acting_capacity,
    WylPolicyServiceRetirementOutcome *retirement,
    gchar out_tenant[WYL_POLICY_TENANT_SELECTOR_BYTES]);
wyrelog_error_t wyl_policy_store_seal_tenant_keyed_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * actor_subject_id, const gchar * request_id,
    guint32 receipt_version, WylPolicyServiceRetirementOutcome * retirement,
    gchar out_tenant[WYL_POLICY_TENANT_SELECTOR_BYTES]);
wyrelog_error_t wyl_policy_store_seal_tenant_keyed_precheck_core
  (WylServiceAuthorityTransaction * transaction,
    wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * actor_subject_id, const gchar * request_id,
    guint32 receipt_version, gboolean classify_empty, gboolean * out_found,
    WylPolicyServiceRetirementOutcome * retirement,
    gchar out_tenant[WYL_POLICY_TENANT_SELECTOR_BYTES]);
wyrelog_error_t wyl_policy_store_tenant_exists (wyl_policy_store_t * store,
    const gchar * tenant_id, gboolean * out_exists);
wyrelog_error_t wyl_policy_store_tenant_is_active (wyl_policy_store_t * store,
    const gchar * tenant_id, gboolean * out_active);
typedef enum
{
  WYL_POLICY_TENANT_CREATE_BUNDLE_UNKNOWN = 0,
  WYL_POLICY_TENANT_CREATE_BUNDLE_ALL_ABSENT,
  WYL_POLICY_TENANT_CREATE_BUNDLE_ALL_PRESENT,
} WylPolicyTenantCreateBundleState;
typedef struct
{
  const gchar *tenant_id;
  const gchar *creator_subject_id;
  const gchar *audit_id;
  gint64 audit_created_at_us;
  const gchar *audit_subject_id;
  const gchar *audit_action;
  const gchar *audit_resource_id;
  const gchar *audit_deny_reason;
  const gchar *audit_deny_origin;
  const gchar *audit_request_id;
  wyl_decision_t audit_decision;
} WylPolicyTenantCreateBundle;
/* Exact durable readback classifier for an ambiguous tenant CREATE commit.
 * The caller retains the daemon WRITE lease that owns @store. */
wyrelog_error_t wyl_policy_store_classify_tenant_create_bundle
  (wyl_policy_store_t * store, const WylPolicyTenantCreateBundle * bundle,
    WylPolicyTenantCreateBundleState * out_state);
wyrelog_error_t wyl_policy_store_foreach_tenant (wyl_policy_store_t * store,
    wyl_policy_tenant_cb cb, gpointer user_data);
typedef struct
{
  gboolean has_limit;
  guint64 hard_limit;
  guint64 committed;
  guint64 pending;
} WylPolicyGraphQuotaStatus;
typedef struct
{
  gboolean has_limit;
  guint64 rate_per_second;
  guint64 burst;
} WylPolicyFactWriteRateQuotaStatus;
typedef struct
{
  gboolean configured;
  gboolean admitted;
  guint64 remaining_tokens;
  guint64 retry_after_us;
} WylPolicyFactWriteRateAdmission;
typedef enum
{
  WYL_POLICY_FACT_QUOTA_GRAPH_COUNT = 0,
  WYL_POLICY_FACT_QUOTA_WRITE_RATE,
  WYL_POLICY_FACT_QUOTA_CONCURRENT_OPENS,
  WYL_POLICY_FACT_QUOTA_SCHEMA_COUNT,
  WYL_POLICY_FACT_QUOTA_PHYSICAL_BYTES,
} WylPolicyFactQuotaDimension;
typedef struct
{
  gboolean has_limit;
  guint64 hard_limit;
  guint64 rate_per_second;
  guint64 burst;
} WylPolicyFactQuotaConfig;

typedef struct
{
  gboolean has_limit;
  guint64 hard_limit;
  guint64 registered;
} WylPolicyFactSchemaQuotaStatus;
typedef struct
{
  gboolean has_limit;
  guint64 hard_limit;
  guint64 committed_bytes;
  guint64 pending_bytes;
  guint64 reconciling_bytes;
} WylPolicyFactPhysicalQuotaStatus;

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  const gchar *request_id;
  const gchar *inventory_generation;
  const gchar *inventory_digest;
} WylPolicyFactPhysicalQuotaOperation;

typedef enum
{
  WYL_POLICY_FACT_PHYSICAL_OPERATION_INVALID = -1,
  WYL_POLICY_FACT_PHYSICAL_OPERATION_PENDING = 0,
  WYL_POLICY_FACT_PHYSICAL_OPERATION_SETTLED,
  WYL_POLICY_FACT_PHYSICAL_OPERATION_RECONCILING,
  WYL_POLICY_FACT_PHYSICAL_OPERATION_CANCELLED,
} WylPolicyFactPhysicalOperationState;

typedef struct
{
  WylPolicyFactPhysicalOperationState state;
  gboolean replay;
  guint64 requested_bytes;
  guint64 applied_bytes;
} WylPolicyFactPhysicalOperationStatus;
typedef struct
{
  gboolean has_limit;
  guint64 hard_limit;
  guint64 pending;
  guint64 active;
  guint64 acquiring;
  guint64 cleanup_pending;
  guint64 charged;
} WylPolicyFactConcurrentOpenQuotaStatus;

typedef enum
{
  WYL_POLICY_FACT_OPEN_PENDING = 0,
  WYL_POLICY_FACT_OPEN_ACQUIRING,
  WYL_POLICY_FACT_OPEN_ACTIVE,
  WYL_POLICY_FACT_OPEN_CLEANUP_PENDING,
} WylPolicyFactOpenReservationState;
typedef enum
{
  WYL_POLICY_FACT_OPEN_PUBLICATION_FAIL_NONE = 0,
  /* Fail the next fact-open SQL statement before sqlite3_step().  This keeps
   * statement execution failure distinct from commit/rollback cleanup faults
   * so callers can prove the publication transaction is rolled back. */
  WYL_POLICY_FACT_OPEN_PUBLICATION_FAIL_STATEMENT,
  WYL_POLICY_FACT_OPEN_PUBLICATION_FAIL_COMMIT,
  WYL_POLICY_FACT_OPEN_PUBLICATION_FAIL_AUTOROLLBACK,
  WYL_POLICY_FACT_OPEN_PUBLICATION_FAIL_ROLLBACK,
  WYL_POLICY_FACT_OPEN_PUBLICATION_FAIL_LEASE_RELEASE,
  WYL_POLICY_FACT_OPEN_PUBLICATION_FAIL_COUNT,
} WylPolicyFactOpenPublicationFailStage;
/* The logical budget is cumulative: committed rows and bytes are never
 * removed by a later fact forget. The two limits are one paired dimension;
 * callers must configure both or neither. A settlement byte delta of -1 is
 * deliberately retained as unknown by the operation journal and never
 * treated as zero. */
typedef struct
{
  gboolean has_limit;
  guint64 logical_row_limit;
  guint64 logical_byte_limit;
} WylPolicyFactLogicalQuotaConfig;

typedef struct
{
  guint64 committed_rows;
  guint64 committed_bytes;
  guint64 pending_rows;
  guint64 pending_bytes;
  gboolean has_limit;
  guint64 logical_row_limit;
  guint64 logical_byte_limit;
} WylPolicyFactLogicalQuotaStatus;

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  const gchar *batch_id;
  const gchar *request_id;
  const gchar *payload_digest;
} WylPolicyFactLogicalQuotaOperation;

typedef enum
{
  WYL_POLICY_FACT_LOGICAL_OPERATION_PENDING = 0,
  WYL_POLICY_FACT_LOGICAL_OPERATION_SETTLED,
  WYL_POLICY_FACT_LOGICAL_OPERATION_RECONCILING,
  WYL_POLICY_FACT_LOGICAL_OPERATION_CANCELLED,
} WylPolicyFactLogicalOperationState;

typedef struct
{
  WylPolicyFactLogicalOperationState state;
  gboolean replay;
  guint64 requested_rows;
  guint64 requested_bytes;
  guint64 applied_rows;
  gint64 applied_bytes;
} WylPolicyFactLogicalOperationStatus;

wyrelog_error_t wyl_policy_store_set_fact_logical_quota
  (wyl_policy_store_t *store, const gchar *tenant_id,
    const WylPolicyFactLogicalQuotaConfig *config);
wyrelog_error_t wyl_policy_store_get_fact_logical_quota
  (wyl_policy_store_t *store, const gchar *tenant_id,
    WylPolicyFactLogicalQuotaConfig *out_config);
wyrelog_error_t wyl_policy_store_get_fact_logical_quota_status
  (wyl_policy_store_t *store, const gchar *tenant_id,
    WylPolicyFactLogicalQuotaStatus *out_status);
wyrelog_error_t wyl_policy_store_reserve_fact_logical_quota
  (wyl_policy_store_t *store,
    const WylPolicyFactLogicalQuotaOperation *operation,
    guint64 requested_rows, guint64 requested_bytes,
    WylPolicyFactLogicalOperationStatus *out_status);
/* Read one durable logical-quota operation without changing its state.  The
 * request key is scoped to tenant and graph. Batch and payload identify the
 * intent within that scope; mismatches conflict without disclosing status. */
wyrelog_error_t wyl_policy_store_get_fact_logical_quota_operation_status
  (wyl_policy_store_t *store,
    const WylPolicyFactLogicalQuotaOperation *operation,
    WylPolicyFactLogicalOperationStatus *out_status);
wyrelog_error_t wyl_policy_store_settle_fact_logical_quota
  (wyl_policy_store_t *store,
    const WylPolicyFactLogicalQuotaOperation *operation,
    guint64 applied_rows, gint64 applied_bytes,
    WylPolicyFactLogicalOperationStatus *out_status);
wyrelog_error_t wyl_policy_store_cancel_fact_logical_quota
  (wyl_policy_store_t *store,
    const WylPolicyFactLogicalQuotaOperation *operation,
    gboolean definite_noncommit,
    WylPolicyFactLogicalOperationStatus *out_status);
typedef struct
{
  guint64 old_charged_bytes;
  guint64 new_charged_bytes;
  guint64 old_committed_bytes;
  guint64 new_committed_bytes;
  gboolean committed;
  gboolean outcome_unknown;
} WylPolicyFactPhysicalQuotaRecomputeResult;

/* Preflight only. Recompute repeats these checks in its transaction. */
wyrelog_error_t wyl_policy_store_prepare_fact_physical_quota_recompute
  (wyl_policy_store_t *store, const gchar *tenant, const gchar *graph,
    WylPolicyGraphAuthorityRecord **out_authority);
/* Requires the exact live exclusive namespace lease through return. Captures
 * fresh evidence itself; historical evidence/byte counts are never inputs.
 * Records an authoritative audit row and intention atomically with the reset. */
wyrelog_error_t wyl_policy_store_recompute_fact_physical_quota
  (wyl_policy_store_t *store, const WylPolicyGraphAuthorityRecord *expected,
    WylFactArtifactNamespace *namespace_, WylFactArtifactMutationLease *lease,
    const gchar *actor, const gchar *request_id,
    WylPolicyFactPhysicalQuotaRecomputeResult *out_result);

wyrelog_error_t wyl_policy_store_get_fact_physical_quota_status
  (wyl_policy_store_t *store, const gchar *tenant_id,
    WylPolicyFactPhysicalQuotaStatus *out_status);
/* Physical reservation keys are scoped to tenant and graph. Inventory
 * evidence and requested bytes must still match for a same-scope replay.
 * A replay is reported whatever the matching row's state, so a fact store
 * reserving for a mutation must use the _attempt form below, which never
 * replays (#1523). */
wyrelog_error_t wyl_policy_store_reserve_fact_physical_quota
  (wyl_policy_store_t *store,
    const WylPolicyFactPhysicalQuotaOperation *operation,
    guint64 requested_bytes,
    WylPolicyFactPhysicalOperationStatus *out_status);
wyrelog_error_t wyl_policy_store_reserve_fact_physical_quota_evidence
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    const gchar *request_id,
    const WylFactArtifactPhysicalQuotaEvidence *evidence,
    guint64 requested_bytes,
    WylPolicyFactPhysicalOperationStatus *out_status);
/* #1523: reserve for a new attempt at a request.  Precondition: the caller
 * has shown, under the graph's exclusive mutation lease, that no stored batch
 * matches the batch or batches being written (by batch_id or
 * idempotency_key).  A settled or cancelled reservation under
 * the key is then reopened as pending under the same admission rule as a
 * fresh one and never reported as a replay; a pending or reconciling one
 * conflicts.  If the precondition is violated, the only effect is that the
 * earlier attempt's informational evidence and applied_bytes are overwritten:
 * charges are per-graph high-water marks, so there is no double charge and no
 * admission bypass. */
wyrelog_error_t wyl_policy_store_reserve_fact_physical_quota_attempt
  (wyl_policy_store_t *store,
    const WylPolicyFactPhysicalQuotaOperation *operation,
    guint64 requested_bytes,
    WylPolicyFactPhysicalOperationStatus *out_status);
wyrelog_error_t wyl_policy_store_reserve_fact_physical_quota_attempt_evidence
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    const gchar *request_id,
    const WylFactArtifactPhysicalQuotaEvidence *evidence,
    guint64 requested_bytes,
    WylPolicyFactPhysicalOperationStatus *out_status);
/* Recover preexisting holds before publishing a newly opened writable store.
 * Caller holds the exact exclusive graph lease through return and guarantees
 * no live attempt/finalizer uses it. Captures fresh evidence itself, preserves
 * the graph high-water charge, and settles all graph holds atomically. */
wyrelog_error_t wyl_policy_store_reconcile_fact_physical_quota
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    WylFactArtifactNamespace *namespace_, WylFactArtifactMutationLease *lease);
wyrelog_error_t wyl_policy_store_settle_fact_physical_quota
  (wyl_policy_store_t *store,
    const WylPolicyFactPhysicalQuotaOperation *operation,
    guint64 observed_bytes, gboolean stable_evidence,
    WylPolicyFactPhysicalOperationStatus *out_status);
wyrelog_error_t wyl_policy_store_settle_fact_physical_quota_evidence
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    const gchar *request_id,
    const WylFactArtifactPhysicalQuotaEvidence *evidence,
    WylPolicyFactPhysicalOperationStatus *out_status);
wyrelog_error_t wyl_policy_store_settle_fact_physical_quota_observation
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    const gchar *request_id,
    const WylFactArtifactPhysicalQuotaEvidence *reservation_evidence,
    const WylFactArtifactPhysicalQuotaEvidence *observed_evidence,
    WylPolicyFactPhysicalOperationStatus *out_status);
wyrelog_error_t wyl_policy_store_cancel_fact_physical_quota
  (wyl_policy_store_t *store,
    const WylPolicyFactPhysicalQuotaOperation *operation,
    gboolean definite_noncommit,
    WylPolicyFactPhysicalOperationStatus *out_status);
wyrelog_error_t wyl_policy_store_create_fact_graph (wyl_policy_store_t * store,
    const wyl_policy_fact_graph_create_options_t * opts,
    gchar ** out_storage_uri);
/* The quota-aware forms set @out_quota_exceeded only for the graph-count
 * admission refusal (which also returns WYRELOG_E_POLICY). They check and
 * admit under one SQLite write transaction, before creating graph artifacts. */
wyrelog_error_t wyl_policy_store_create_fact_graph_with_quota_result
  (wyl_policy_store_t * store,
    const wyl_policy_fact_graph_create_options_t * opts,
    gchar ** out_storage_uri, gboolean * out_quota_exceeded,
    WylPolicyGraphQuotaStatus * out_quota_status);
/* An absent graph-count limit means unlimited. A configured limit of zero
 * denies all new graph admissions. Pending includes secure provisioning rows
 * and fallback create reservations; committed excludes both populations. */
wyrelog_error_t wyl_policy_store_set_graph_quota_limit
  (wyl_policy_store_t * store, const gchar * tenant_id, guint64 hard_limit);
wyrelog_error_t wyl_policy_store_get_graph_quota_status
  (wyl_policy_store_t * store, const gchar * tenant_id,
    WylPolicyGraphQuotaStatus * out_status);
wyrelog_error_t wyl_policy_store_set_fact_write_rate_quota
  (wyl_policy_store_t * store, const gchar * tenant_id,
    guint64 rate_per_second, guint64 burst);
wyrelog_error_t wyl_policy_store_get_fact_write_rate_quota
  (wyl_policy_store_t * store, const gchar * tenant_id,
    WylPolicyFactWriteRateQuotaStatus * out_status);
/* Atomically refill and consume one token for an authenticated tenant. The
 * policy-store write transaction serializes admissions across handles and
 * processes. An absent write-rate limit is unlimited and returns admitted. */
wyrelog_error_t wyl_policy_store_admit_fact_write_rate
  (wyl_policy_store_t * store, const gchar * authenticated_tenant_id,
    WylPolicyFactWriteRateAdmission * out_admission);
/* The generic dimension API is the shared quota boundary. The graph-specific
 * functions above remain compatibility wrappers for existing callers. The
 * caller must resolve and authorize tenant_id from the authenticated server
 * context before invoking these private APIs; tenant_id is never an
 * authorization mechanism by itself. */
wyrelog_error_t wyl_policy_store_set_fact_quota_config
  (wyl_policy_store_t * store, const gchar * tenant_id,
    WylPolicyFactQuotaDimension dimension,
    const WylPolicyFactQuotaConfig * config);
wyrelog_error_t wyl_policy_store_get_fact_quota_config
  (wyl_policy_store_t * store, const gchar * tenant_id,
    WylPolicyFactQuotaDimension dimension,
    WylPolicyFactQuotaConfig * out_config);
wyrelog_error_t wyl_policy_store_get_fact_schema_quota_status
  (wyl_policy_store_t * store, const gchar * tenant_id,
    WylPolicyFactSchemaQuotaStatus * out_status);
wyrelog_error_t wyl_policy_store_set_fact_concurrent_open_quota
  (wyl_policy_store_t * store, const gchar * tenant_id, guint64 hard_limit);
wyrelog_error_t wyl_policy_store_get_fact_concurrent_open_quota
  (wyl_policy_store_t * store, const gchar * tenant_id,
    WylPolicyFactConcurrentOpenQuotaStatus * out_status);
void wyl_policy_store_fact_open_publication_fail_once
  (wyl_policy_store_t *store, WylPolicyFactOpenPublicationFailStage stage);
wyrelog_error_t wyl_policy_store_register_fact_open_owner
  (wyl_policy_store_t * store, const gchar * owner_incarnation);
wyrelog_error_t wyl_policy_store_retire_fact_open_owner
  (wyl_policy_store_t * store, const gchar * owner_incarnation);
wyrelog_error_t wyl_policy_store_reserve_fact_open
  (wyl_policy_store_t * store, const gchar * reservation_id,
    const gchar * owner_incarnation,
    const gchar * tenant_id, const gchar * graph_id,
    const gchar * root_identity, const gchar * token_identity,
    gchar ** out_reservation_id);
wyrelog_error_t wyl_policy_store_reserve_fact_open_classified
  (wyl_policy_store_t * store, const gchar * reservation_id,
    const gchar * owner_incarnation,
    const gchar * tenant_id, const gchar * graph_id,
    const gchar * root_identity, const gchar * token_identity,
    gboolean * out_quota_rejected, gchar ** out_reservation_id);
wyrelog_error_t wyl_policy_store_transition_fact_open
  (wyl_policy_store_t * store, const gchar * reservation_id,
    const gchar * owner_incarnation,
    const gchar * recovery_claim,
    WylPolicyFactOpenReservationState expected_state,
    WylPolicyFactOpenReservationState next_state);
wyrelog_error_t wyl_policy_store_claim_fact_open_recovery
  (wyl_policy_store_t * store, const gchar * reservation_id,
    const gchar * expected_owner, const gchar * expected_claim,
    const gchar * recovery_owner, const gchar * recovery_claim);
wyrelog_error_t wyl_policy_store_settle_fact_open
  (wyl_policy_store_t * store, const gchar * reservation_id,
    const gchar * settlement_owner, const gchar * recovery_claim,
    gboolean cleanup_succeeded);
/* Create a graph as a crash-safe provisioning operation: inserts the metadata
 * and reserves the graph authority (moving it to provisioning) in one atomic
 * mutation, then returns the reservation's operation UUID so the caller can
 * drive the filesystem construction to ACTIVE (via the fact-layer coordinator).
 * A graph already under provisioning is resumed idempotently: its in-flight
 * operation UUID is returned without a second reservation.  out_op_uuid must
 * point to at least WYL_ID_STRING_BUF bytes.  Any other existing lifecycle
 * (legacy, active, sealed) is a create conflict (WYRELOG_E_POLICY). */
wyrelog_error_t wyl_policy_store_create_fact_graph_provisioning
  (wyl_policy_store_t * store,
    const wyl_policy_fact_graph_create_options_t * opts,
    gchar ** out_storage_uri, gchar * out_op_uuid);
wyrelog_error_t wyl_policy_store_create_fact_graph_provisioning_with_quota_result
  (wyl_policy_store_t * store,
    const wyl_policy_fact_graph_create_options_t * opts,
    gchar ** out_storage_uri, gchar * out_op_uuid,
    gboolean * out_quota_exceeded,
    WylPolicyGraphQuotaStatus * out_quota_status);
wyrelog_error_t wyl_policy_store_foreach_fact_graph (wyl_policy_store_t *
    store, const gchar * tenant_id, wyl_policy_fact_graph_cb cb,
    gpointer user_data);
wyrelog_error_t wyl_policy_store_seal_fact_graph (wyl_policy_store_t * store,
    const gchar * tenant_id, const gchar * graph_id);
/* Clear an authority-managed graph's durable seal: sealed -> active, clearing
 * sealed_at with the flag and advancing the lifecycle generation.
 *
 * WYRELOG_E_OK for an already-unsealed graph and for a successful transition.
 * The result-bearing form below reports a zero-row compare-and-swap as STALE;
 * a miss is never treated as proof of this caller's success.  Read the row
 * back if the outcome matters.  Not-durably-sealed covers the first case, which
 * by the schema's state/flag rule includes every provisioning and degraded
 * one -- sealed = 1 is permitted only for 'sealed' and 'legacy_unclassified',
 * so those two states are the whole sealed population and this returns early
 * for the rest.  NOT_FOUND for a graph that does not exist.
 *
 * WYRELOG_E_POLICY for one case in this function's own dispatch -- the
 * classification is a single read, so the state it reports is the state the
 * flag came from: a sealed LEGACY_UNCLASSIFIED graph, which the schema
 * refuses to unseal at all.  The seal above accepts that population and this
 * does not, and the asymmetry is deliberate -- see the definition for why.
 * The read it dispatches on can raise POLICY for a second reason -- an
 * authority row that fails its own invariants -- which reaches the caller
 * unchanged, so POLICY alone does not identify a legacy graph.
 *
 * WYRELOG_E_INVALID for a NULL store or a malformed tenant or graph name, and
 * WYRELOG_E_POLICY if a sealed graph is at the maximum representable lifecycle
 * generation or is an irreversible legacy graph, and WYRELOG_E_IO if the
 * store refuses the read or write.  The list above is the whole of it.
 *
 * This does not gate on lifecycle beyond that.  A caller that must refuse to
 * reopen a graph for a lifecycle reason reads the authority record itself; do
 * not infer from an OK here that the graph was fit to reopen, or even that it
 * is no longer durably sealed -- a lost race reports OK too, and can leave the
 * row sealed at a generation this call never saw.  Read the row back. */
wyrelog_error_t wyl_policy_store_unseal_fact_graph (wyl_policy_store_t * store,
    const gchar * tenant_id, const gchar * graph_id);
/* The result-bearing form is used by lifecycle sequencers.  An OK return
 * alone is insufficient: a compare-and-swap can complete with SQLITE_DONE
 * while matching no row after a competing lifecycle write. */
wyrelog_error_t wyl_policy_store_unseal_fact_graph_with_result
  (wyl_policy_store_t * store, const gchar * tenant_id, const gchar * graph_id,
    WylPolicyAuthorityMutationResult * out_result);
wyrelog_error_t wyl_policy_store_fact_graph_is_active (wyl_policy_store_t *
    store, const gchar * tenant_id, const gchar * graph_id,
    gboolean * out_active);
wyrelog_error_t wyl_policy_store_register_fact_relation_schema
  (wyl_policy_store_t * store,
    const wyl_policy_fact_relation_schema_options_t * opts);
wyrelog_error_t wyl_policy_store_register_fact_relation_schema_with_quota_result
  (wyl_policy_store_t * store,
    const wyl_policy_fact_relation_schema_options_t * opts,
    gboolean * out_quota_exceeded);
/* Checks whether schema metadata exists for a relation. A zero version checks
 * any version; a nonzero version checks only that exact version. */
wyrelog_error_t wyl_policy_store_fact_relation_schema_exists
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, const gchar * namespace_id,
    const gchar * relation_name, guint32 schema_version,
    gboolean * out_exists);
wyrelog_error_t wyl_policy_store_load_fact_relation_schema_columns
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, const gchar * namespace_id,
    const gchar * relation_name, guint32 schema_version,
    gboolean * out_relation_visible,
    wyl_policy_fact_relation_schema_column_info_t ** out_columns,
    gsize * out_n_columns);
/* Reads the row limit of one query registered with a relation schema
 * version.  WYRELOG_E_NOT_FOUND when the version has no query by that name;
 * *out_max_rows is then 0. */
wyrelog_error_t wyl_policy_store_load_fact_relation_query_max_rows
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, const gchar * namespace_id,
    const gchar * relation_name, guint32 schema_version,
    const gchar * query_name, guint * out_max_rows);

#define WYL_POLICY_FACT_RULE_PACK_DIGEST_SIZE 32

/* One stored version of a graph's rule pack.  rules[i] is the text of
 * rule_index i + 1, the index the rule-pack compiler reports in a rejection;
 * registration stores the compiler's canonical text.  rules is
 * NULL-terminated. The v1 representation also holds recursive rules without
 * a format marker or migration; load success is integrity evidence, not
 * language acceptance. Use the mode-aware stored rule-pack compiler against
 * selected schemas before evaluation. Production remains acyclic. */
typedef struct
{
  guint32 pack_version;
  guint8 digest[WYL_POLICY_FACT_RULE_PACK_DIGEST_SIZE];
  gchar **rules;
  gsize n_rules;
} wyl_policy_fact_rule_pack_info_t;

void wyl_policy_fact_rule_pack_info_clear (wyl_policy_fact_rule_pack_info_t *
    info);
/* SHA-256 over u32be-length-prefixed "wyrelog.fact.rule-pack.v1", the u32be
 * rule count, then per rule in order its u32be rule_index and its
 * u32be-length-prefixed text.  The stored digest is this value. */
wyrelog_error_t wyl_policy_fact_rule_pack_digest (const gchar * const *rules,
    gsize n_rules, guint8 out_digest[WYL_POLICY_FACT_RULE_PACK_DIGEST_SIZE]);
/* Stores rules as the next version of the graph's pack; earlier versions
 * stay stored and are never modified.  Checks only what storage needs: 1 to
 * WYL_FACT_RULE_PACK_MAX_RULES non-empty single-line UTF-8 rules totalling
 * at most WYL_FACT_RULE_PACK_MAX_BYTES including newline separators
 * (WYRELOG_E_POLICY otherwise).  It does
 * not parse or check the rules against the graph; the caller compiles them
 * first.  WYRELOG_E_NOT_FOUND when the graph is not active. */
wyrelog_error_t wyl_policy_store_register_fact_rule_pack
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, const gchar * const *rules, gsize n_rules,
    guint32 * out_pack_version);
/* Loads the graph's latest pack version in rule_index order.
 * WYRELOG_E_NOT_FOUND when the graph has none; WYRELOG_E_INTERNAL when the
 * stored rows disagree with their header's count or digest, have malformed
 * indices/types/NUL text, or exceed the compiler's joined byte limit. Such
 * corruption leaves out_info empty; never fall back to an earlier version.
 * Bounds are checked before copying row text. The caller must report the
 * affected graph and restore its matching policy backup rather than treating
 * an integrity failure as unsupported language or an absent pack. */
wyrelog_error_t wyl_policy_store_load_fact_rule_pack (wyl_policy_store_t *
    store, const gchar * tenant_id, const gchar * graph_id,
    wyl_policy_fact_rule_pack_info_t * out_info);
typedef wyrelog_error_t (*WylPolicyFactRelationSchemaKeyCb)
  (const gchar *namespace_id, const gchar *relation_name,
    guint32 schema_version, gpointer user_data);
wyrelog_error_t wyl_policy_store_foreach_fact_relation_schema_key
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    WylPolicyFactRelationSchemaKeyCb cb, gpointer user_data);
/* Visit all versions of up to limit distinct relations, ordered by namespace,
 * relation and version. The optional name pair is exclusive. Hold a read
 * snapshot across this call and any related version lookups in the callback.
 * A missing graph returns WYRELOG_E_NOT_FOUND. */
wyrelog_error_t wyl_policy_store_foreach_fact_relation_schema_page
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    const gchar *after_namespace, const gchar *after_relation, guint limit,
    WylPolicyFactRelationSchemaKeyCb cb, gpointer user_data, gboolean *out_more);
wyrelog_error_t wyl_policy_store_fact_replay_snapshot_begin
  (wyl_policy_store_t *store);
wyrelog_error_t wyl_policy_store_fact_replay_snapshot_end
  (wyl_policy_store_t *store);
gboolean wyl_policy_store_fact_replay_snapshot_is_current
  (wyl_policy_store_t *store);
/* Compute the active-schema digest using the caller's currently held replay
 * snapshot. This does not begin or end a transaction; callers must keep the
 * snapshot open until all related policy evidence has been copied. */
wyrelog_error_t
wyl_policy_store_fact_graph_active_schema_digest_in_replay_snapshot
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    gchar **out_digest);
wyrelog_error_t
wyl_policy_store_fact_graph_selected_schema_digest_in_replay_snapshot
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    const GPtrArray *selections, gchar **out_digest);
wyrelog_error_t wyl_policy_store_fact_graph_selected_schema_digest
  (wyl_policy_store_t *store, const gchar *tenant_id, const gchar *graph_id,
    const GPtrArray *selections, gchar **out_digest);
wyrelog_error_t wyl_policy_store_load_fact_relation_query
  (wyl_policy_store_t * store, const gchar * tenant_id,
    const gchar * graph_id, const gchar * query_name,
    wyl_policy_fact_relation_query_info_t * out_info);
wyrelog_error_t wyl_policy_store_upsert_role (wyl_policy_store_t * store,
    const gchar * role_id, const gchar * role_name);
wyrelog_error_t wyl_policy_store_upsert_permission (wyl_policy_store_t * store,
    const gchar * perm_id, const gchar * perm_name, const gchar * klass);
wyrelog_error_t wyl_policy_store_role_exists (wyl_policy_store_t * store,
    const gchar * role_id, gboolean * out_exists);
wyrelog_error_t wyl_policy_store_permission_exists (wyl_policy_store_t * store,
    const gchar * perm_id, gboolean * out_exists);
wyrelog_error_t wyl_policy_store_grant_role_permission (wyl_policy_store_t *
    store, const gchar * role_id, const gchar * perm_id);
wyrelog_error_t wyl_policy_store_foreach_role_permission (wyl_policy_store_t *
    store, wyl_policy_role_permission_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_grant_role_inheritance (wyl_policy_store_t *
    store, const gchar * child_role_id, const gchar * parent_role_id);
wyrelog_error_t wyl_policy_store_foreach_role_inheritance (wyl_policy_store_t *
    store, wyl_policy_role_inheritance_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_grant_role_membership (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * role_id,
    const gchar * scope);
wyrelog_error_t wyl_policy_store_revoke_role_membership (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * role_id,
    const gchar * scope);
wyrelog_error_t
wyl_policy_store_apply_role_membership_mutation (wyl_policy_store_t * store,
    const gchar * subject_id, const gchar * role_id, const gchar * scope,
    gboolean insert);
wyrelog_error_t
wyl_policy_store_apply_role_membership_mutation_with_audit
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * role_id, const gchar * scope, gboolean insert,
    const gchar * audit_id, gint64 audit_created_at_us,
    const gchar * audit_subject_id, const gchar * audit_action,
    const gchar * audit_resource_id, const gchar * audit_deny_reason,
    const gchar * audit_deny_origin, const gchar * audit_request_id,
    wyl_decision_t audit_decision);
wyrelog_error_t wyl_policy_store_role_membership_exists (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * role_id,
    const gchar * scope, gboolean * out_exists);
/*
 * Whether @subject_id is a human principal the store already knows: it has
 * a role membership or a direct permission, at any scope.  A principal
 * state alone does not count, because an unauthenticated login writes one
 * for any name (#1316).  A service principal (svc: prefix) never counts,
 * whatever it holds.  This is the identity MFA enrollment requires.
 */
wyrelog_error_t
wyl_policy_store_subject_has_human_identity (wyl_policy_store_t * store,
    const gchar * subject_id, gboolean * out_found);
wyrelog_error_t wyl_policy_store_foreach_role_membership (wyl_policy_store_t *
    store, wyl_policy_role_membership_cb cb, gpointer user_data);
wyrelog_error_t
wyl_policy_store_append_role_membership_event (wyl_policy_store_t * store,
    const gchar * subject_id, const gchar * role_id, const gchar * scope,
    const gchar * operation);
wyrelog_error_t
wyl_policy_store_foreach_role_membership_event (wyl_policy_store_t * store,
    wyl_policy_role_membership_event_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_grant_direct_permission (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * perm_id,
    const gchar * scope);
wyrelog_error_t wyl_policy_store_revoke_direct_permission (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * perm_id,
    const gchar * scope);
wyrelog_error_t
wyl_policy_store_apply_direct_permission_mutation (wyl_policy_store_t * store,
    const gchar * subject_id, const gchar * perm_id, const gchar * scope,
    gboolean insert);
wyrelog_error_t
wyl_policy_store_apply_direct_permission_mutation_with_audit
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * perm_id, const gchar * scope, gboolean insert,
    const gchar * audit_id, gint64 audit_created_at_us,
    const gchar * audit_subject_id, const gchar * audit_action,
    const gchar * audit_resource_id, const gchar * audit_deny_reason,
    const gchar * audit_deny_origin, const gchar * audit_request_id,
    wyl_decision_t audit_decision);
wyrelog_error_t wyl_policy_store_direct_permission_exists (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * perm_id, const gchar * scope,
    gboolean * out_exists);
wyrelog_error_t wyl_policy_store_subject_has_permission (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * perm_id, const gchar * scope,
    gboolean * out_has_permission);
wyrelog_error_t wyl_policy_store_foreach_direct_permission (wyl_policy_store_t *
    store, wyl_policy_direct_permission_cb cb, gpointer user_data);
wyrelog_error_t
wyl_policy_store_append_direct_permission_event (wyl_policy_store_t * store,
    const gchar * subject_id, const gchar * perm_id, const gchar * scope,
    const gchar * operation);
wyrelog_error_t
wyl_policy_store_foreach_direct_permission_event (wyl_policy_store_t * store,
    wyl_policy_direct_permission_event_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_set_permission_state (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * perm_id,
    const gchar * scope, const gchar * state);
wyrelog_error_t wyl_policy_store_permission_state_exists (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * perm_id, const gchar * scope,
    gboolean * out_exists);
wyrelog_error_t wyl_policy_store_permission_state_is (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * perm_id, const gchar * scope,
    const gchar * state, gboolean * out_matches);
wyrelog_error_t wyl_policy_store_get_permission_state_for_publication
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * perm_id, const gchar * scope, gchar ** out_state);
wyrelog_error_t wyl_policy_store_foreach_permission_state (wyl_policy_store_t *
    store, wyl_policy_permission_state_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_append_permission_state_event
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * perm_id, const gchar * scope, const gchar * event,
    const gchar * from_state, const gchar * to_state, gint64 * out_event_id);
wyrelog_error_t wyl_policy_store_apply_permission_state_transition
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * perm_id, const gchar * scope, const gchar * event,
    gint64 * out_event_id);
/* Transaction-body variant for committed-publication runners.  The caller
 * owns the surrounding transaction and snapshot validation. */
wyrelog_error_t wyl_policy_store_apply_permission_state_transition_body
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * perm_id, const gchar * scope, const gchar * event,
    gint64 * out_event_id);
wyrelog_error_t
wyl_policy_store_apply_permission_state_transition_with_audit
  (wyl_policy_store_t * store, const gchar * subject_id,
    const gchar * perm_id, const gchar * scope, const gchar * event,
    gint64 * out_event_id, const gchar * audit_id,
    gint64 audit_created_at_us, const gchar * audit_subject_id,
    const gchar * audit_action, const gchar * audit_resource_id,
    const gchar * audit_deny_reason, const gchar * audit_deny_origin,
    const gchar * audit_request_id, wyl_decision_t audit_decision);
wyrelog_error_t wyl_policy_store_foreach_permission_state_event
  (wyl_policy_store_t * store, wyl_policy_permission_state_event_cb cb,
    gpointer user_data);
wyrelog_error_t wyl_policy_store_set_principal_state (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * state);
wyrelog_error_t wyl_policy_store_foreach_principal_state (wyl_policy_store_t *
    store, wyl_policy_principal_state_cb cb, gpointer user_data);
/* Look up the current principal_state for |subject_id|. On a row match,
 * *out_state is set to a g_strdup'd copy (caller frees with g_free) and
 * *out_found is set to TRUE. When no row exists, *out_state is set to
 * NULL and *out_found is set to FALSE; the return value is still
 * WYRELOG_E_OK. Returns WYRELOG_E_IO on an iteration error so callers
 * can distinguish "no row" from "store fault" without re-binding the
 * historical foreach-based two-step lookup (issue #331 commit-5). */
wyrelog_error_t wyl_policy_store_get_principal_state (wyl_policy_store_t *
    store, const gchar * subject_id, gchar ** out_state, gboolean * out_found);
/* Atomic single-row read of the principal_states row including the
 * lockout columns (failed_attempt_count, locked_at). out_state is
 * g_strdup'd; out_locked_at is INT64_MIN when the column is NULL.
 * out_found follows the same semantics as get_principal_state. */
wyrelog_error_t wyl_policy_store_get_principal_lock_info
  (wyl_policy_store_t * store, const gchar * subject_id,
    gchar ** out_state, gint64 * out_failed_count, gint64 * out_locked_at,
    gboolean * out_found);
/* Atomic mutation for a FAILED_ATTEMPT.  Inside a single savepoint:
 *   - reads the current row (state + counter)
 *   - refuses (WYRELOG_E_POLICY, clean rollback) unless the observed state
 *     is exactly mfa_required - the only state with a legal failed_attempt
 *     self-loop (#752); a missing row, authenticated, locked, or revoked
 *     principal is rejected without any write or event
 *   - else increments the counter
 *   - if the resulting counter is >= |threshold|, transitions the row
 *     to LOCKED with locked_at = |now_secs| and appends a `lock`
 *     principal_event
 * Returns the resulting state name in *out_state (g_strdup'd; caller
 * frees), counter in *out_count, and locked_at in *out_locked_at
 * (INT64_MIN when the row is not locked). The atomicity guarantee
 * defeats the read-modify-write race on parallel verify attempts
 * (commit-5 footgun).
 *
 * When the counter crosses |threshold| and the `lock` event row is
 * appended, its rowid is surfaced through *out_event_id (guarded for
 * NULL). On non-crossing attempts *out_event_id is left untouched, so
 * callers must only read it when *out_state is "locked". The rowid lets
 * the auth layer publish the exact immutable principal_fired event row
 * to the live engine pair (#746). */
wyrelog_error_t wyl_policy_store_apply_principal_failure
  (wyl_policy_store_t * store, const gchar * subject_id,
    gint64 threshold, gint64 now_secs, gchar ** out_state,
    gint64 * out_count, gint64 * out_locked_at, gint64 * out_event_id);
/* Reset the failed_attempt_count to 0 and clear locked_at.  Called on a
 * successful TOTP verify and on auto-unlock. */
wyrelog_error_t wyl_policy_store_reset_principal_failure_counter
  (wyl_policy_store_t * store, const gchar * subject_id);
/* Atomic LOCKED -> UNVERIFIED transition: clears locked_at and the
 * counter, sets state='unverified', and appends an `unlock`
 * principal_event row in one savepoint.  The UPDATE is guarded by
 * state='locked' so only a genuinely-locked row transitions; whether a
 * row actually moved is surfaced through *out_unlocked (guarded for
 * NULL), and the `unlock` event rowid through *out_event_id (set only
 * when a real transition occurred).  When no locked row matched, no
 * unlock event is appended and *out_unlocked is FALSE. */
wyrelog_error_t wyl_policy_store_apply_principal_unlock
  (wyl_policy_store_t * store, const gchar * subject_id,
    gboolean * out_unlocked, gint64 * out_event_id);
/* Subject-global principal FSM transition with an expected-from-state CAS
 * (issue #752).  Generalises apply_principal_unlock: in one savepoint it
 * reads the current durable (state, failed_attempt_count) - a missing row
 * is observed as UNVERIFIED - drives wyl_fsm_principal_step(observed,
 * |event|), and, only for a legal edge, applies the transition guarded by
 * WHERE state=<observed>.  When sqlite3_changes()>0 (the row actually
 * moved) it appends exactly one principal_fired event and reports
 * *out_transitioned=TRUE with the new rowid in *out_event_id.  An illegal
 * edge or a raced-away row is *out_transitioned=FALSE with a clean
 * rollback and WYRELOG_E_OK - illegal/idempotent is a caller precedence
 * decision, not an IO error.  |event| must not be FAILED_ATTEMPT (its
 * counter/threshold semantics live in apply_principal_failure); passing it
 * returns WYRELOG_E_INVALID.  |now_secs| stamps locked_at on a LOCK edge;
 * a resulting LOCKED row always keeps failed_attempt_count>=1 and a
 * non-NULL locked_at (issue #753 invariant).  |lock_threshold| is reserved
 * for signature symmetry with apply_principal_failure and is unused here.
 * LOGIN_OK and LOGOUT preserve the observed failed_attempt_count because
 * neither proves possession of the TOTP seed; MFA_OK, UNLOCK, and
 * LOGIN_SKIP_MFA reset it.  LOCK preserves (or floors) the count, and REVOKE
 * preserves the observed count.
 * *out_from / *out_to (guarded for NULL) report the observed and resulting
 * FSM states. */
wyrelog_error_t wyl_policy_store_apply_principal_transition
  (wyl_policy_store_t * store, const gchar * subject_id,
    wyl_principal_event_t event, gint64 lock_threshold, gint64 now_secs,
    wyl_principal_state_t * out_from, wyl_principal_state_t * out_to,
    gboolean * out_transitioned, gint64 * out_event_id);
/* Ratified single-active login precedence outcome (issue #752).  Reported by
 * wyl_policy_store_apply_principal_login so the session layer can act on the
 * durable observed precedence without re-reading the row. */
typedef enum
{
  /* Fresh login from unverified: one authenticating transition (login_ok ->
   * mfa_required, or login_skip_mfa -> authenticated).  One event. */
  WYL_PRINCIPAL_LOGIN_STARTED = 0,
  /* Time-based auto-unlock folded into the login: locked --unlock-->
   * unverified --login_ok/login_skip_mfa--> next, atomically.  Two events. */
  WYL_PRINCIPAL_LOGIN_UNLOCKED_STARTED,
  /* Observed mfa_required: an in-flight ceremony already exists, so this
   * login attaches to it with no durable write.  Zero events. */
  WYL_PRINCIPAL_LOGIN_ATTACHED_MFA_PENDING,
  /* Observed authenticated (single-active): idempotent success, no durable
   * write; the new session is non-authoritative.  Zero events. */
  WYL_PRINCIPAL_LOGIN_ALREADY_AUTHENTICATED,
  /* Observed locked and the auto-unlock window has not elapsed: typed reject.
   * Zero events. */
  WYL_PRINCIPAL_LOGIN_LOCKED,
  /* Observed revoked (terminal): typed reject.  Zero events. */
  WYL_PRINCIPAL_LOGIN_REVOKED,
} wyl_principal_login_outcome_t;
/* Subject-global login precedence + folded auto-unlock CAS (issue #752).  In
 * one savepoint it observes the durable (state, failed_attempt_count,
 * locked_at) - a missing row is UNVERIFIED - and resolves the ratified
 * single-active precedence:
 *   unverified   -> STARTED (login_ok/login_skip_mfa per |skip_mfa|), 1 event
 *   mfa_required -> ATTACHED_MFA_PENDING, 0 events
 *   authenticated-> ALREADY_AUTHENTICATED, 0 events
 *   locked       -> if locked_at + |auto_unlock_seconds| <= |now_secs|,
 *                   UNLOCKED_STARTED (unlock then login, 2 events); else LOCKED
 *   revoked      -> REVOKED, 0 events
 * Each transition reuses wyl_policy_store_apply_principal_transition, so the
 * CAS phantom-guard, the #753 lock invariant, and exact one-event-per-edge
 * appends all hold; the folded unlock is atomic (both events or neither).  A
 * login CAS that races away from unverified re-observes the winner's state
 * and reports the corresponding attach/idempotent/reject outcome with zero
 * events (the loser appends nothing).  |out_event_ids| (caller-provided
 * length-2) receives the appended rowids in order and |out_event_count| their
 * number (0, 1, or 2).  |out_from| is the originally observed state; |out_to|
 * the final durable state.  All out-params are NULL-guarded.  Illegal/
 * idempotent/reject is WYRELOG_E_OK with the outcome; only a real store fault
 * fails closed. */
wyrelog_error_t wyl_policy_store_apply_principal_login
  (wyl_policy_store_t * store, const gchar * subject_id, gboolean skip_mfa,
    gint64 auto_unlock_seconds, gint64 now_secs,
    wyl_principal_login_outcome_t * out_outcome,
    wyl_principal_state_t * out_from, wyl_principal_state_t * out_to,
    gint64 out_event_ids[2], gint * out_event_count);
/* Derived subject-global authentication epoch (issue #752): the greatest
 * principal_events.event_id whose to_state='authenticated'.  This is the
 * monotonic supersession watermark - a token minted against an older epoch
 * is stale once a newer authenticating transition lands.  *out_found is
 * FALSE (and *out_epoch is 0) when the subject has never authenticated. */
wyrelog_error_t wyl_policy_store_get_principal_authn_epoch
  (wyl_policy_store_t * store, const gchar * subject_id,
    gint64 * out_epoch, gboolean * out_found);
wyrelog_error_t wyl_policy_store_append_principal_event (wyl_policy_store_t *
    store, const gchar * subject_id, const gchar * event,
    const gchar * from_state, const gchar * to_state, gint64 * out_event_id);
wyrelog_error_t wyl_policy_store_foreach_principal_event (wyl_policy_store_t *
    store, wyl_policy_principal_event_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_set_session_state (wyl_policy_store_t * store,
    const gchar * session_id, const gchar * state);
wyrelog_error_t wyl_policy_store_foreach_session_state (wyl_policy_store_t *
    store, wyl_policy_session_state_cb cb, gpointer user_data);
/* Iterates the engine decision-scope projection. Tenant registry rows take
 * precedence over colliding human session rows without mutating either
 * durable source. */
wyrelog_error_t wyl_policy_store_foreach_effective_scope_state
  (wyl_policy_store_t * store, wyl_policy_session_state_cb cb,
    gpointer user_data);
wyrelog_error_t wyl_policy_store_append_session_event (wyl_policy_store_t *
    store, const gchar * session_id, const gchar * event,
    const gchar * from_state, const gchar * to_state, gint64 * out_event_id);
wyrelog_error_t wyl_policy_store_foreach_session_event (wyl_policy_store_t *
    store, wyl_policy_session_event_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_append_audit_event (wyl_policy_store_t *
    store, const gchar * id, gint64 created_at_us, const gchar * subject_id,
    const gchar * action, const gchar * resource_id, const gchar * deny_reason,
    const gchar * deny_origin, wyl_decision_t decision);
wyrelog_error_t wyl_policy_store_append_audit_event_full (wyl_policy_store_t *
    store, const gchar * id, gint64 created_at_us, const gchar * subject_id,
    const gchar * action, const gchar * resource_id,
    const gchar * deny_reason, const gchar * deny_origin,
    const gchar * request_id, wyl_decision_t decision, gboolean * out_inserted);
wyrelog_error_t wyl_policy_store_record_audit_intention_full
  (wyl_policy_store_t * store, const gchar * id, gint64 created_at_us,
    const gchar * subject_id, const gchar * action,
    const gchar * resource_id, const gchar * deny_reason,
    const gchar * deny_origin, const gchar * request_id,
    wyl_decision_t decision, gboolean * out_inserted);
wyrelog_error_t wyl_policy_store_mark_audit_intention_committed
  (wyl_policy_store_t * store, const gchar * id);
wyrelog_error_t wyl_policy_store_mark_audit_intention_failed
  (wyl_policy_store_t * store, const gchar * id, const gchar * last_error);
wyrelog_error_t wyl_policy_store_foreach_audit_intention
  (wyl_policy_store_t * store, const gchar * state,
    wyl_policy_audit_intention_cb cb, gpointer user_data);
wyrelog_error_t wyl_policy_store_delete_audit_event (wyl_policy_store_t *
    store, const gchar * id);
wyrelog_error_t wyl_policy_store_foreach_audit_event (wyl_policy_store_t *
    store, wyl_policy_audit_event_cb cb, gpointer user_data);

/* Bootstrap admin seal: a one-shot record that names which subject was
 * granted the initial wr.system_admin role membership on a fresh store.
 *
 * The marker lives in wyrelog_config under three keys:
 *   bootstrap_admin_subject       - subject id, or 'legacy-skip' sentinel
 *   bootstrap_admin_sealed_at_us  - wallclock microseconds at seal time
 *   bootstrap_admin_allow_skip_mfa - "0" or "1"
 *
 * The 'legacy-skip' sentinel exists so a dev/pre-#305 store that already
 * carries a wr.system_admin role membership is not silently re-bootstrapped
 * on upgrade. See the migration block in wyl_policy_store_create_schema. */

/* Returns the current bootstrap-admin marker state.
 *
 * On success *out_subject is either NULL (no marker yet) or a freshly
 * g_strdup'd subject id that the caller must free. *out_sealed_at_us is
 * 0 when no marker exists or when the marker is the 'legacy-skip'
 * sentinel. */
wyrelog_error_t wyl_policy_store_get_bootstrap_admin (wyl_policy_store_t *
    store, gchar ** out_subject, gint64 * out_sealed_at_us);

/* TRUE iff (a) no bootstrap_admin_subject row exists, AND
 * (b) role_memberships has no row for role_id='wr.system_admin'. */
wyrelog_error_t wyl_policy_store_bootstrap_admin_eligible (wyl_policy_store_t *
    store, gboolean * out_eligible);

/* Performs the bootstrap. Inside a BEGIN IMMEDIATE transaction:
 *  - re-checks eligibility (race-safe second read)
 *  - grants role membership: subject -> 'wr.system_admin' on WYL_TENANT_DEFAULT
 *  - marks WYL_TENANT_DEFAULT active for policy decisions on the bootstrap
 *    scope
 *  - if allow_login_skip_mfa: grants and arms direct permission
 *    subject + 'wr.login.skip_mfa' + 'login'
 *  - writes wyrelog_config rows:
 *      bootstrap_admin_subject       = <subject>
 *      bootstrap_admin_sealed_at_us  = <wallclock us>
 *      bootstrap_admin_allow_skip_mfa = "1" or "0"
 *  - COMMITs
 *
 * Idempotent: same subject already sealed -> WYRELOG_E_OK with
 *   *out_applied = FALSE, no writes.
 * Mismatch: different subject already sealed -> WYRELOG_E_POLICY with
 *   *out_existing_subject set to the existing string (caller frees).
 * Audit event row emission is the caller's responsibility (daemon
 * startup path). */
wyrelog_error_t wyl_policy_store_apply_bootstrap_admin (wyl_policy_store_t *
    store, const gchar * subject_id, gboolean allow_login_skip_mfa,
    gboolean * out_applied, gchar ** out_existing_subject);
wyrelog_error_t wyl_policy_store_apply_bootstrap_admin_body
  (wyl_policy_store_t * store, const gchar * subject_id,
    gboolean allow_login_skip_mfa, gboolean * out_applied,
    gchar ** out_existing_subject, gint64 * out_session_event_id,
    gint64 * out_permission_state_event_id);

/*
 * TOTP enrollment fact schema (issue #331).
 *
 * Per-subject row stored in the policy authority store carrying the
 * RFC 6238 seed plus the replay watermark and provenance:
 *   subject_id          - principal that owns the enrollment (PK)
 *   secret_blob         - raw 20-byte SHA-1 seed (BLOB)
 *   last_verified_step  - replay watermark; the integer step T that
 *                         was last accepted. Stored as INTEGER (gint64)
 *                         because SQLite has no native u64; callers
 *                         that need the u64 semantics cast at the
 *                         boundary.  The sentinel INT64_MIN means
 *                         "never verified" and is the value any fresh
 *                         enrollment is seeded with.
 *   enrolled_at         - unix seconds at enrollment time
 *   id_uuidv7           - libchronoid UUIDv7 minted via wyl_id_new;
 *                         this is the ONLY new persistent identifier
 *                         the TOTP feature introduces and is the
 *                         single fact provenance handle for the
 *                         enrollment row.
 *
 * Secret material lifecycle: callers MUST treat WylTotpEnrollment.secret
 * as sensitive.  wyl_totp_enrollment_clear zeroes the seed and frees
 * any owned strings; every helper below zeroes the secret buffer on
 * any error path that touched it.  No helper emits secret bytes to
 * the log or audit subsystems.
 */
#define WYL_TOTP_ENROLLMENT_SECRET_BYTES 20

typedef struct
{
  gchar *subject_id;
  guint8 secret[WYL_TOTP_ENROLLMENT_SECRET_BYTES];
  gint64 last_verified_step;    /* INT64_MIN sentinel = never verified */
  gint64 enrolled_at;
  gchar *id_uuidv7;
} WylTotpEnrollment;

/* Zero the secret buffer and free the owned string fields.  NULL-safe.
 * Always zeroes the secret bytes regardless of caller state, so it is
 * safe to call against a partially-populated stack struct from an
 * error path before bailing out. */
void wyl_totp_enrollment_clear (WylTotpEnrollment * enr);

/*
 * Insert (or replace, keyed on subject_id) a TOTP enrollment row.
 *
 * On entry enr->id_uuidv7 is ignored; the helper mints a fresh
 * UUIDv7 via wyl_id_new and writes it back into the caller's struct
 * on success so the audit/event layer in commit 3 can reference the
 * row by its persistent id without a follow-up SELECT.  enr->secret
 * is treated as the 20-byte SHA-1 seed and is bound as a BLOB; the
 * caller retains ownership and is responsible for zeroing its copy.
 *
 * Replacing an existing row resets last_verified_step and
 * enrolled_at from the supplied struct, so a re-enroll path naturally
 * starts the replay watermark over from INT64_MIN.
 *
 * Returns WYRELOG_E_INVALID for NULL inputs, empty subject_id, or
 * a NULL enr.
 */
wyrelog_error_t wyl_policy_store_totp_enrollment_insert (wyl_policy_store_t *
    store, WylTotpEnrollment * enr);

/*
 * Look up the TOTP enrollment for subject_id.  On hit, *out is
 * populated with a freshly owned copy (caller frees via
 * wyl_totp_enrollment_clear) and *out_found is set TRUE.  On miss,
 * *out_found is set FALSE and *out is left as a zero-initialised
 * shell that wyl_totp_enrollment_clear remains safe to call against.
 *
 * Missing rows are NOT an error.  Returns WYRELOG_E_INVALID for NULL
 * inputs.  The secret buffer in *out is zeroed before any error
 * return.
 */
wyrelog_error_t wyl_policy_store_totp_enrollment_lookup (wyl_policy_store_t *
    store, const gchar * subject_id, WylTotpEnrollment * out,
    gboolean * out_found);

/*
 * Atomically update the replay watermark for subject_id.  Intended as
 * the persistence primitive that the commit-3 verify path layers an
 * outer transaction on top of (mirroring the apply_login_state shape
 * in wyl-session.c).  No-op (returns WYRELOG_E_OK) if subject_id has
 * no enrollment row; callers that need a strict precondition should
 * combine with a prior lookup.
 */
wyrelog_error_t wyl_policy_store_totp_enrollment_update_step
  (wyl_policy_store_t * store, const gchar * subject_id, gint64 new_step);

/*
 * Compare-and-advance the replay watermark for subject_id.  The UPDATE
 * only fires when new_step is strictly greater than the persisted
 * last_verified_step, so two concurrent verifiers presenting the same
 * matched step can never both succeed.  On success *out_advanced is
 * TRUE iff a row was actually advanced (sqlite3_changes > 0); an equal
 * or lesser new_step is a clean no-op with *out_advanced FALSE.  The
 * statement carries no internal transaction: it is meant to compose
 * inside a caller-owned committed-publication transaction alongside the
 * principal-state mutation (issue #751).
 */
wyrelog_error_t wyl_policy_store_totp_enrollment_advance_step
  (wyl_policy_store_t * store, const gchar * subject_id, gint64 new_step,
    gboolean * out_advanced);

/*
 * Remove the TOTP enrollment row for subject_id.  Idempotent: deleting
 * an absent row returns WYRELOG_E_OK.  Returns WYRELOG_E_INVALID for
 * NULL inputs.
 */
wyrelog_error_t wyl_policy_store_totp_enrollment_delete (wyl_policy_store_t *
    store, const gchar * subject_id);

/* Opaque durable storage for #552 restore journals.  The policy layer owns
 * row/claim atomicity and encrypted-image publication; it deliberately does
 * not decode the journal blob. */
#define WYL_POLICY_OFFLINE_RESTORE_LIST_MAX 1024u

typedef enum
{
  WYL_POLICY_OFFLINE_RESTORE_SCOPE_TENANT = 1,
  WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
} WylPolicyOfflineRestoreScope;

typedef enum
{
  WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED = 1,
  WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY,
  WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT,
  WYL_POLICY_OFFLINE_RESTORE_STORE_STALE,
  WYL_POLICY_OFFLINE_RESTORE_STORE_NOT_FOUND,
} WylPolicyOfflineRestoreStoreResult;

typedef struct
{
  gchar *operation_uuid;
  gchar *tenant_id;
  WylPolicyOfflineRestoreScope scope;
  gchar *selected_graph_id;
  guint64 revision;
  guint8 manifest_sha256[32];
  guint graph_count;
  GBytes *journal_blob;
} WylPolicyOfflineRestoreRecord;

/* Durable terminal identity for a released restore operation. */
typedef struct
{
  gchar *operation_uuid;
  gchar *tenant_id;
  WylPolicyOfflineRestoreScope scope;
  gchar *selected_graph_id;
  guint8 manifest_sha256[32];
  guint64 final_revision;
  guint graph_count;
  gchar *terminal_state;
  gboolean terminal_proof_forced;
} WylPolicyOfflineRestoreReceipt;
void wyl_policy_offline_restore_receipt_free
  (WylPolicyOfflineRestoreReceipt *receipt);
wyrelog_error_t wyl_policy_store_offline_restore_receipt_lookup
  (wyl_policy_store_t *store, const gchar *operation_uuid,
    WylPolicyOfflineRestoreReceipt **out_receipt);
wyrelog_error_t wyl_policy_store_offline_restore_commit_terminalize
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_terminal);

void wyl_policy_offline_restore_record_free
  (WylPolicyOfflineRestoreRecord *record);
wyrelog_error_t wyl_policy_store_offline_restore_create
  (wyl_policy_store_t *store, const WylPolicyOfflineRestoreRecord *record,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);
/* Called inside the fenced create transaction with copied authority values.
 * The callback may inspect held filesystem/source handles but must not call
 * policy APIs or retain either array. A failure rolls back without a claim. */
typedef wyrelog_error_t (*WylPolicyOfflineRestoreBeginProofFunc)
  (const WylPolicyFactBackupSnapshot *snapshot,
    const GPtrArray *provisioning_records, gpointer user_data);
wyrelog_error_t wyl_policy_store_offline_restore_create_guarded
  (wyl_policy_store_t *store, const WylPolicyOfflineRestoreRecord *record,
    WylPolicyOfflineRestoreBeginProofFunc proof, gpointer proof_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);
wyrelog_error_t wyl_policy_store_offline_restore_load
  (wyl_policy_store_t *store, const gchar *operation_uuid,
    WylPolicyOfflineRestoreRecord **out_record);
wyrelog_error_t wyl_policy_store_offline_restore_cas
  (wyl_policy_store_t *store, guint64 expected_revision,
    const WylPolicyOfflineRestoreRecord *desired,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);
/* Fenced tenant COMMIT admission. The exact expected record and its legal
 * COMMIT successor are rechecked with tenant and old provisioning authority
 * in the same writer transaction. */
wyrelog_error_t wyl_policy_store_offline_restore_tenant_decide_guarded
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected,
    const WylPolicyOfflineRestoreRecord *desired,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);
/* Fenced tenant ROLLBACK of a journal bound to its old provisioning
 * operations (#1575).  Only a ROLLBACK successor of the exact stored
 * TENANT_BOUND record, with no replacement row for the operation, is
 * written. */
wyrelog_error_t wyl_policy_store_offline_restore_tenant_bound_rollback_guarded
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected,
    const WylPolicyOfflineRestoreRecord *desired,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);
/* Graph COMMIT admission has already replayed the selected stage while
 * holding publication authority. This callback runs inside the scoped writer
 * transaction and may only revalidate held filesystem/runtime authority; it
 * must not call policy APIs, perform filesystem mutations or retain inputs. */
typedef wyrelog_error_t (*WylPolicyOfflineRestoreGraphCommitProofFunc)
  (gpointer user_data);
wyrelog_error_t wyl_policy_store_offline_restore_graph_decide_guarded
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected,
    const WylPolicyOfflineRestoreRecord *desired,
    WylPolicyOfflineRestoreGraphCommitProofFunc proof, gpointer proof_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);
wyrelog_error_t wyl_policy_store_offline_restore_release
  (wyl_policy_store_t *store, const WylPolicyOfflineRestoreRecord *expected,
    WylPolicyOfflineRestoreStoreResult *out_result);
wyrelog_error_t wyl_policy_store_offline_restore_list
  (wyl_policy_store_t *store, const gchar *tenant_id, guint limit,
    GPtrArray **out_records);
typedef wyrelog_error_t (*WylPolicyOfflineRestoreRecordFunc)
  (const WylPolicyOfflineRestoreRecord *record, gpointer user_data);
wyrelog_error_t wyl_policy_store_offline_restore_foreach
  (wyl_policy_store_t *store, WylPolicyOfflineRestoreRecordFunc func,
    gpointer user_data);

/* The store decodes this v2 mode-A journal snapshot, then checks its exact
 * bytes and current policy authority again in one transaction. */
typedef struct
{
  const gchar *operation_uuid;
  const gchar *tenant_id;
  const gchar *graph_id;
  const gchar *old_provisioning_uuid;
  const gchar *store_uuid;
  guint64 tenant_lifecycle_generation;
  guint64 tenant_reconciliation_generation;
  guint64 graph_lifecycle_generation;
  guint64 graph_reconciliation_generation;
  guint64 journal_revision;
  GBytes *journal_blob;
} WylPolicyGraphRestoreReplacementReservation;

typedef struct
{
  gchar *operation_uuid;
  gchar *replacement_uuid;
  gchar *tenant_id;
  gchar *graph_id;
  gchar *old_provisioning_uuid;
  gchar *store_uuid;
  gchar *companion_basename;
  guint64 tenant_lifecycle_generation;
  guint64 tenant_reconciliation_generation;
  guint64 graph_lifecycle_generation;
  guint64 graph_reconciliation_generation;
  guint64 journal_revision;
  guint64 attempt;
  gchar *phase;
  /* Opaque macOS envelope for the replacement main; NULL when absent. */
  GBytes *darwin_operation_evidence;
} WylPolicyGraphRestoreReplacementRecord;

void wyl_policy_graph_restore_replacement_record_free
  (WylPolicyGraphRestoreReplacementRecord *record);
wyrelog_error_t wyl_policy_store_graph_restore_replacement_reserve
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementReservation *reservation,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyGraphRestoreReplacementRecord **out_record);
wyrelog_error_t wyl_policy_store_graph_restore_replacement_load
  (wyl_policy_store_t *store, const gchar *operation_uuid,
    WylPolicyGraphRestoreReplacementRecord **out_record);

/* Prove exact graph v2 COMMIT journal/claim, replacement row, sealed target
 * graph and its old ACTIVE provisioning in one read-only transaction. */
wyrelog_error_t wyl_policy_store_graph_restore_reacquire_v2_prove
  (wyl_policy_store_t *store, const gchar *operation_uuid,
    GBytes *expected_journal,
    const WylPolicyGraphRestoreReplacementRecord *expected_row);
wyrelog_error_t wyl_policy_store_graph_restore_reacquire_v3_prove
  (wyl_policy_store_t *store, const gchar *operation_uuid,
    GBytes *expected_journal,
    const WylPolicyGraphRestoreReplacementRecord *expected_row);
/* Storage primitive behind sync_with_effect. The caller must separately
 * prove a durable post-PUBLISH dual filesystem witness (on macOS the Darwin
 * post-publish shape and the compared replacement evidence) under the root
 * lease and quiescence before invoking this CAS. On macOS a matched row
 * without darwin_operation_evidence, reserved or already companion_synced,
 * is refused with WYRELOG_E_POLICY before any effect or write; the caller
 * sets the evidence first. out_result is unspecified when the return is not
 * WYRELOG_E_OK. */
wyrelog_error_t wyl_policy_store_graph_restore_replacement_mark_companion_synced
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyGraphRestoreReplacementRecord **out_committed);
/* Persist the replacement main's opaque Darwin operation evidence, write
 * once, while the row is reserved and the exact post-PUBLISH durable v2
 * COMMIT journal is pinned. Policy never decodes the envelope; the caller
 * decodes it against replacement_uuid first. Results:
 * - APPLIED: reserved row without evidence now carries these bytes;
 * - UNCHANGED_REPLAY: reserved or companion_synced row already carries
 *   exactly these bytes;
 * - CONFLICT: other bytes, a companion_synced row without evidence, or an
 *   expected record that differs from the row;
 * - INVALID: wrong length, an expected record that is not reserved or
 *   already carries other bytes, or a journal that is not post-PUBLISH;
 * - STALE or NOT_FOUND: as for mark_companion_synced.
 * On macOS the row must not advance to companion_synced before this
 * commits and is re-read; mark_companion_synced and sync_with_effect refuse
 * that on macOS. */
wyrelog_error_t wyl_policy_store_graph_restore_replacement_set_darwin_evidence
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *expected_journal, GBytes *evidence,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyGraphRestoreReplacementRecord **out_committed);
/* Runs one caller-owned filesystem effect while the exact journal, claim,
 * sealed graph and old ACTIVE provisioning are pinned by this store's writer
 * transaction. The callback must not reenter this policy store or acquire a
 * root lease/runtime quiescence; it must already hold those authorities and
 * prove the exact post-PUBLISH shape before and after any effect. An effect
 * may survive a failed/ambiguous policy commit and must be retried by fresh
 * observation, never undone by this API. The macOS evidence refusal of
 * mark_companion_synced runs before the effect. */
typedef wyrelog_error_t (*WylPolicyGraphRestoreCompanionEffectFunc)
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data);
wyrelog_error_t wyl_policy_store_graph_restore_replacement_sync_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    WylPolicyGraphRestoreCompanionEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyGraphRestoreReplacementRecord **out_committed);

/* Persist one tenant v1/v5 old-provisioning binding while the exact tenant
 * journal, claim, sealed graph set and ACTIVE rows are pinned. The callback
 * proves the filesystem under caller-held root lease and graph quiescence;
 * it must not reenter this store or mutate files. */
typedef wyrelog_error_t (*WylPolicyTenantRestoreBindEffectFunc)
  (GBytes *canonical_journal,
    const GPtrArray *active_provisioning_uuids, gpointer user_data);
wyrelog_error_t wyl_policy_store_tenant_restore_bind_provisioned_old_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, const gchar *old_provisioning_uuid,
    WylPolicyTenantRestoreBindEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* Persist the graph v1->imported mode-A v2 old-provisioning binding. The
 * callback runs inside the exact journal/claim and selected-graph authority
 * transaction; callers must already hold root and selected-graph authority.
 * It may only prove through retained handles and must not reenter this store,
 * acquire authority, or mutate files. Exact v2 replays are proved without a
 * second journal write. */
typedef wyrelog_error_t (*WylPolicyGraphRestoreBindEffectFunc)
  (GBytes *canonical_journal,
    const gchar *old_provisioning_uuid, gpointer user_data);
wyrelog_error_t wyl_policy_store_graph_restore_bind_provisioned_old_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    WylPolicyGraphRestoreBindEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* Reprove an already complete v5 old-provisioning vector without changing
 * the journal. The callback runs with the claim, graph set, and ACTIVE rows
 * pinned by the same coordinator fence and policy transaction as binding. */
wyrelog_error_t wyl_policy_store_tenant_restore_prove_bound_old_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    WylPolicyTenantRestoreBindEffectFunc effect, gpointer effect_data);

/* Atomically bind the complete tenant replacement UUID vector and its
 * reservation rows. The callback proves every post-publish filesystem shape
 * while the caller holds the root lease and all graph quiescence tokens. */
typedef wyrelog_error_t (*WylPolicyTenantRestoreReservationEffectFunc)
  (GBytes *canonical_journal, const GPtrArray *active_provisioning_uuids,
    const GPtrArray *replacement_uuids, gpointer user_data);
wyrelog_error_t wyl_policy_store_tenant_restore_reserve_replacements_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    WylPolicyTenantRestoreReservationEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* Prove exact v6 COMMIT journal/claim, sealed old ACTIVE authority, and the
 * complete replacement-row vector in one read-only transaction. */
wyrelog_error_t wyl_policy_store_tenant_restore_reacquire_v6_prove
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal);

/* Prove exact selected v7 COMMIT authority, including the selected
 * replacement/provisioning vector and sealed graph policy snapshot. */
wyrelog_error_t wyl_policy_store_tenant_restore_reacquire_v7_prove
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal);

/* Read-only proof of the published v8 tenant vector after promotion.
 * Requires the restore claim to be absent, the tenant exactly as published,
 * no successor, and every replacement still backing its graph through its
 * own ACTIVE provisioning row; the graph may have moved forward since
 * (sealed, degraded, or ACTIVE again) but only by legal lifecycle steps
 * (#1569). */
wyrelog_error_t wyl_policy_store_tenant_restore_reacquire_v8_prove
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal);

/* Who forced a tenant restore clear.  Both are required: a force nobody can
 * be named for is refused (#1622). */
typedef struct
{
  const gchar *actor_subject_id;
  const gchar *request_id;
} WylPolicyTenantForceAudit;

/* A non-empty actor and a canonical request id. */
gboolean wyl_policy_tenant_force_audit_valid
  (const WylPolicyTenantForceAudit *audit);

/* Forced terminal of a published v8 tenant COMMIT whose proof refused
 * (#1594).  In one publication transaction it requires the record to be
 * current (else BUSY), the published journal shape, no restore claim, no
 * other unfinished journal of the tenant and one replacement row per graph,
 * each graph ACTIVE, SEALED or DEGRADED (else POLICY).  It deliberately does
 * not check the tenant row's state or generations, only that no tenant claim
 * remains: the causes being forced may have moved tenant-level state, and
 * the force does not modify the tenant.  It seals each ACTIVE graph whose
 * sole provisioning row still belongs to its replacement, whatever that
 * row's phase, leaves a graph another operation has taken over as it is,
 * records each graph's lifecycle in the terminal history, and writes a
 * committed receipt whose terminal_proof is 'forced'.  In the same
 * transaction it records one restore_force_clear audit event per journal
 * graph, naming audit's actor and request, as a pending audit intention and
 * its audit event: the rows wyl_audit_emit writes first, which the handle's
 * audit replay delivers (#1622).  An invalid audit is INVALID before
 * anything is read.  It does no file I/O. */
wyrelog_error_t wyl_policy_store_tenant_restore_v8_force_terminalize
  (wyl_policy_store_t *store, const WylPolicyOfflineRestoreRecord *expected,
    const WylPolicyTenantForceAudit *audit);

/* One v6 tenant replacement row as the store holds it. */
typedef struct
{
  gchar *graph_id;
  /* "reserved" or "companion_synced". */
  gchar *phase;
  /* Opaque macOS envelope for the replacement main; NULL when absent. */
  GBytes *darwin_operation_evidence;
} WylPolicyTenantRestoreReplacementRow;

void wyl_policy_tenant_restore_replacement_row_free
  (WylPolicyTenantRestoreReplacementRow *row);

/* The callback proves the complete post-publish filesystem vector under a
 * root writer lease and quiescence for every tenant graph. Its rows are
 * WylPolicyTenantRestoreReplacementRow in journal graph order, read inside
 * this transaction. A reserved selected graph may be linked and synced; an
 * already synced graph must be re-synced and proved before replay returns. */
typedef wyrelog_error_t (*WylPolicyTenantRestoreCompanionEffectFunc)
  (GBytes *canonical_journal, const GPtrArray *rows,
    guint selected_index, gpointer user_data);
wyrelog_error_t wyl_policy_store_tenant_restore_companion_sync_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, WylPolicyTenantRestoreCompanionEffectFunc effect,
    gpointer effect_data, WylPolicyOfflineRestoreStoreResult *out_result);

/* Read the exact v6 reservation phases in journal graph order from one
 * fenced policy snapshot. The caller owns the returned string array. */
wyrelog_error_t wyl_policy_store_tenant_restore_replacement_phases_load
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    GPtrArray **out_phases);

/* Read the exact v6 reservation rows, with their Darwin evidence, in journal
 * graph order from one fenced policy snapshot, under the same preconditions
 * as the phase load. The caller owns the returned
 * WylPolicyTenantRestoreReplacementRow array. */
wyrelog_error_t wyl_policy_store_tenant_restore_replacement_rows_load
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    GPtrArray **out_rows);

/* Persist one tenant replacement main's opaque Darwin operation evidence,
 * write once, while the exact post-PUBLISH v6 COMMIT journal is pinned and
 * the graph's row is reserved. Policy never decodes the envelope; callers
 * must decode it against the replacement UUID before use. Results:
 * - APPLIED: a reserved row without evidence now carries these bytes;
 * - UNCHANGED_REPLAY: a reserved or companion_synced row already carries
 *   exactly these bytes;
 * - CONFLICT: other bytes, or a companion_synced row without evidence;
 * - STALE or NOT_FOUND: the journal differs from or lacks the record.
 * A NULL argument, a graph-scope record, or a length other than 56 bytes is
 * INVALID. A journal that is not v6, or a graph outside it, is POLICY, as
 * for the other tenant v6 steps. The caller re-reads through rows_load. */
wyrelog_error_t wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, GBytes *evidence,
    WylPolicyOfflineRestoreStoreResult *out_result);

/* The finalize and promote callbacks prove file shape only. */
typedef wyrelog_error_t (*WylPolicyTenantRestoreSelectionEffectFunc)
  (GBytes *canonical_journal, gpointer user_data);

/* Select every bound replacement in one fenced policy transaction. The
 * callback proves the complete dual-companion filesystem vector under the
 * caller's root writer lease and all-graph quiescence; it must not mutate
 * files or reenter the policy store. Its rows are
 * WylPolicyTenantRestoreReplacementRow in journal graph order, read inside
 * this transaction; each selected provisioning row carries its replacement
 * row's evidence. On macOS a replacement without evidence is refused before
 * the callback. */
typedef wyrelog_error_t (*WylPolicyTenantRestoreSelectEffectFunc)
  (GBytes *canonical_journal, const GPtrArray *rows, gpointer user_data);
wyrelog_error_t wyl_policy_store_tenant_restore_select_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    WylPolicyTenantRestoreSelectEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* v7 selected tenant FINALIZE records UNKNOWN before cleanup and completes
 * only after a caller-held root lease proves the filesystem effect. */
typedef enum
{
  WYL_POLICY_TENANT_RESTORE_SELECTED_FINALIZE_BEGIN = 1,
  WYL_POLICY_TENANT_RESTORE_SELECTED_FINALIZE_COMPLETE,
} WylPolicyTenantRestoreSelectedFinalizeStep;
wyrelog_error_t wyl_policy_store_tenant_restore_selected_finalize_step
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, WylPolicyTenantRestoreSelectedFinalizeStep step,
    WylPolicyTenantRestoreSelectionEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* Publish a fully finalized selected tenant restore and release its claim in
 * one fenced policy transaction.  The effect must only prove file shape. */
wyrelog_error_t wyl_policy_store_tenant_restore_selected_promote_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    WylPolicyTenantRestoreSelectionEffectFunc terminal_shape_check,
    gpointer effect_data, WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* Typed v5 COMMIT SYNC_STAGED journal step. BEGIN durably records UNKNOWN
 * before any effect. COMPLETE runs its proof/effect callback inside a fresh
 * fenced policy transaction and advances only after proven durability. */
typedef enum
{
  WYL_POLICY_TENANT_RESTORE_SYNC_STAGED_BEGIN = 1,
  WYL_POLICY_TENANT_RESTORE_SYNC_STAGED_COMPLETE,
} WylPolicyTenantRestoreSyncStagedStep;
wyrelog_error_t wyl_policy_store_tenant_restore_sync_staged_step_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, WylPolicyTenantRestoreSyncStagedStep step,
    WylPolicyTenantRestoreBindEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* v5 COMMIT RETAIN records UNKNOWN before rename and completes only after
 * the callback proves the exact retained shape and directory durability. */
typedef enum
{
  WYL_POLICY_TENANT_RESTORE_RETAIN_BEGIN = 1,
  WYL_POLICY_TENANT_RESTORE_RETAIN_COMPLETE,
} WylPolicyTenantRestoreRetainStep;
wyrelog_error_t wyl_policy_store_tenant_restore_retain_step_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, WylPolicyTenantRestoreRetainStep step,
    WylPolicyTenantRestoreBindEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* v5 rollback-file sync records UNKNOWN before fsync and completes after
 * the exact retained shape and rollback-file durability are proved. */
typedef enum
{
  WYL_POLICY_TENANT_RESTORE_SYNC_ROLLBACK_BEGIN = 1,
  WYL_POLICY_TENANT_RESTORE_SYNC_ROLLBACK_COMPLETE,
} WylPolicyTenantRestoreSyncRollbackStep;
wyrelog_error_t wyl_policy_store_tenant_restore_sync_rollback_step_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, WylPolicyTenantRestoreSyncRollbackStep step,
    WylPolicyTenantRestoreBindEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

typedef enum
{
  WYL_POLICY_TENANT_RESTORE_SYNC_RETAIN_DIR_BEGIN = 1,
  WYL_POLICY_TENANT_RESTORE_SYNC_RETAIN_DIR_COMPLETE,
} WylPolicyTenantRestoreSyncRetainDirStep;
wyrelog_error_t wyl_policy_store_tenant_restore_sync_retain_dir_step_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, WylPolicyTenantRestoreSyncRetainDirStep step,
    WylPolicyTenantRestoreBindEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* v5 PUBLISH records UNKNOWN before stage-to-main rename. COMPLETE checks
 * the exact published shape and durable directory update under tenant scope. */
typedef enum
{
  WYL_POLICY_TENANT_RESTORE_PUBLISH_BEGIN = 1,
  WYL_POLICY_TENANT_RESTORE_PUBLISH_COMPLETE,
} WylPolicyTenantRestorePublishStep;
wyrelog_error_t wyl_policy_store_tenant_restore_publish_step_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, WylPolicyTenantRestorePublishStep step,
    WylPolicyTenantRestoreBindEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

typedef enum
{
  WYL_POLICY_TENANT_RESTORE_SYNC_PUBLISH_DIR_BEGIN = 1,
  WYL_POLICY_TENANT_RESTORE_SYNC_PUBLISH_DIR_COMPLETE,
} WylPolicyTenantRestoreSyncPublishDirStep;
wyrelog_error_t wyl_policy_store_tenant_restore_sync_publish_dir_step_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *expected_journal,
    const gchar *graph_id, WylPolicyTenantRestoreSyncPublishDirStep step,
    WylPolicyTenantRestoreBindEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed);

/* Atomically select an imported graph replacement after a caller-held root
 * lease and runtime quiescence prove the exact dual filesystem shape. The
 * callback runs inside the policy writer transaction and must not reenter the
 * store or mutate files. A commit-response error requires fresh observation
 * of the complete policy/filesystem tuple before retry. */
typedef wyrelog_error_t (*WylPolicyGraphRestoreSelectionEffectFunc)
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data);
wyrelog_error_t wyl_policy_store_graph_restore_select_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *current_journal,
    const WylPolicyOfflineRestoreRecord *selected_journal,
    WylPolicyGraphRestoreSelectionEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result);

/* Selected v3 FINALIZE has a durable begin before either old name is
 * removed. Completion runs the exact cleanup effect inside a second fenced
 * writer transaction and CASes FINALIZED only after that effect succeeds. */
wyrelog_error_t wyl_policy_store_graph_restore_selected_finalize_begin
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *current,
    const WylPolicyOfflineRestoreRecord *pending,
    WylPolicyOfflineRestoreStoreResult *out_result);
wyrelog_error_t wyl_policy_store_graph_restore_selected_finalize_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *pending,
    const WylPolicyOfflineRestoreRecord *completed,
    WylPolicyGraphRestoreSelectionEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result);

/* Publish a selected FINALIZED graph in one fenced transaction. The callback
 * must prove the terminal namespace shape while the caller holds the root
 * writer lease and graph quiescence; it must not mutate files or reenter the
 * store. The writer rechecks canonical journal, claim, sealed authority and
 * schema digest before advancing both lifecycle generations and releasing
 * the claim. A commit-response error requires fresh full-tuple observation. */
wyrelog_error_t wyl_policy_store_graph_restore_selected_promote_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *finalized,
    WylPolicyGraphRestoreSelectionEffectFunc terminal_shape_check,
    gpointer effect_data, WylPolicyOfflineRestoreStoreResult *out_result);

/* Read-only proof of the exact published successor of a finalized graph
 * restore. Requires the canonical v3 finalized record at revision R and
 * returns the verified v4 record only when policy is exactly at R+2. */
wyrelog_error_t wyl_policy_store_graph_restore_published_prove
  (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *finalized,
    WylPolicyOfflineRestoreRecord **out_published);

/* Complete a pending graph COMMIT RETAIN only after the callback proves the
 * exact retained filesystem shape. The effect runs under the policy writer
 * transaction and must not reenter the policy store. */
typedef wyrelog_error_t (*WylPolicyGraphRestoreRetainEffectFunc)
  (const WylPolicyGraphRestoreReplacementRecord *current,
    gpointer user_data);
wyrelog_error_t wyl_policy_store_graph_restore_retain_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *pending,
    const WylPolicyOfflineRestoreRecord *completed,
    WylPolicyGraphRestoreRetainEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result);

/* Complete one pending retained durability operation under pinned sealed
 * graph/old ACTIVE policy authority. The callback proves the exact effect. */
wyrelog_error_t wyl_policy_store_graph_restore_sync_retained_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *pending,
    const WylPolicyOfflineRestoreRecord *completed,
    guint operation,
    WylPolicyGraphRestoreRetainEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result);

/* Complete one pending graph COMMIT publication operation only after the
 * caller proves its exact post-PUBLISH filesystem shape under this fence. */
wyrelog_error_t wyl_policy_store_graph_restore_publish_with_effect
  (wyl_policy_store_t *store,
    const WylPolicyGraphRestoreReplacementRecord *expected,
    const WylPolicyOfflineRestoreRecord *pending,
    const WylPolicyOfflineRestoreRecord *completed,
    guint operation,
    WylPolicyGraphRestoreRetainEffectFunc effect, gpointer effect_data,
    WylPolicyOfflineRestoreStoreResult *out_result);

/* Permanent deletion receipts are also tenant-id tombstones. */
typedef struct
{
  gchar *tenant;
  gchar *actor;
  gchar *owner;
  gchar *request_id;
  gchar *manifest;
  gchar *audit_id;
  gchar *capacity;
  gchar *error_code;
  gchar *blockers;
  guint64 removed_rows;
  gint64 created_at_us;
  gboolean complete;
} WylTenantDeleteRecord;
void wyl_tenant_delete_record_clear (WylTenantDeleteRecord *record);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylTenantDeleteRecord, wyl_tenant_delete_record_clear)
wyrelog_error_t wyl_policy_store_tenant_delete_read (wyl_policy_store_t *store,
    const gchar *tenant, WylTenantDeleteRecord *record);
wyrelog_error_t wyl_policy_store_tenant_delete_precheck (wyl_policy_store_t *store,
    const gchar *tenant, const gchar *actor, gboolean system_admin, WylTenantDeleteRecord *out);
/* Caller retains WRITE and owns a policy transaction. No filesystem effects. */
wyrelog_error_t wyl_policy_store_tenant_delete_commit (wyl_policy_store_t *store,
    const gchar *tenant, const gchar *actor, const gchar *request_id,
    gboolean system_admin, const gchar *manifest, WylTenantDeleteRecord *record);
wyrelog_error_t wyl_policy_store_tenant_delete_complete (wyl_policy_store_t *store,
    const gchar *tenant, const gchar *request_id);
wyrelog_error_t wyl_policy_store_tenant_delete_pending (wyl_policy_store_t *store,
    GPtrArray **tenants);

/* Durable human lifecycle receipt; child journals share its SQL decision. */
typedef struct
{
  gchar *subject;
  gchar *state;
  gint64 generation;
  gint64 created_at_us;
  gint64 updated_at_us;
} WylHumanUser;
void wyl_human_user_free (WylHumanUser *user);
wyrelog_error_t wyl_policy_store_user_list (wyl_policy_store_t *store, GPtrArray **out);
typedef struct
{
  gchar *subject;
  gchar *fingerprint;
  GPtrArray *tenants;
  guint64 permission_count;
  guint64 data_bytes;
  gchar *unsealed;
  gchar *blockers;
} WylUserDeletePreview;
void wyl_user_delete_preview_clear (WylUserDeletePreview *preview);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylUserDeletePreview, wyl_user_delete_preview_clear)
wyrelog_error_t wyl_policy_store_user_preview (wyl_policy_store_t *store, const gchar *subject, WylUserDeletePreview *out);
typedef struct
{
  gchar *request_id;
  gchar *subject;
  gchar *actor;
  gchar *action;
  gchar *fingerprint;
  gchar *audit_id;
  gchar *summary;
  gchar *error_code;
  gint64 created_at_us;
  gboolean committed;
  gboolean complete;
} WylUserOperation;
void wyl_user_operation_clear (WylUserOperation *operation);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylUserOperation, wyl_user_operation_clear)
wyrelog_error_t wyl_policy_store_user_operation_read (wyl_policy_store_t *store, const gchar *request_id, WylUserOperation *out);
wyrelog_error_t wyl_policy_store_user_operation_commit (wyl_policy_store_t *store, const gchar *subject, const gchar *actor, const gchar *action, const gchar *request_id, const gchar *fingerprint, const GPtrArray *children, WylUserOperation *out);
wyrelog_error_t wyl_policy_store_user_operation_complete (wyl_policy_store_t *store, const gchar *request_id);
wyrelog_error_t wyl_policy_store_user_recover (wyl_policy_store_t *store);

void wyl_user_child_free (gpointer data);
wyrelog_error_t wyl_policy_store_user_children (wyl_policy_store_t *store, const gchar *request_id, GPtrArray **out);
wyrelog_error_t wyl_policy_store_user_require_admin (wyl_policy_store_t *store, const gchar *subject);
G_END_DECLS;
