/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>
#include <glib-object.h>

#include "wyrelog/audit.h"
#include "wyrelog/error.h"

G_BEGIN_DECLS;

/*
 * WylClient - HTTP client for talking to a remote wyrelog daemon.
 *
 * Owns the HTTP transport, the base URL, and the current
 * authentication state (access token, refresh token, MFA bind).
 * Created with wyl_client_new, released with g_object_unref or
 * g_autoptr.
 */
G_DECLARE_FINAL_TYPE (WylClient, wyl_client, WYL, CLIENT, GObject);
#define WYL_TYPE_CLIENT (wyl_client_get_type ())

/*
 * WylAuditIter - paginated audit query cursor.
 *
 * Issues one HTTP GET per page and yields events through
 * wyl_audit_iter_next until the server reports the end.
 */
G_DECLARE_FINAL_TYPE (WylAuditIter, wyl_audit_iter, WYL, AUDIT_ITER, GObject);
#define WYL_TYPE_AUDIT_ITER (wyl_audit_iter_get_type ())

typedef struct _WylClientDecision WylClientDecision;
typedef struct _WylClientFactAppendResult WylClientFactAppendResult;

typedef enum
{
  WYL_CLIENT_FACT_RESTORE_SCOPE_TENANT = 1,
  WYL_CLIENT_FACT_RESTORE_SCOPE_GRAPH,
} WylClientFactRestoreScope;

typedef enum
{
  WYL_CLIENT_FACT_RESTORE_STATE_UNKNOWN = 0,
  WYL_CLIENT_FACT_RESTORE_STATE_ELIGIBLE,
  WYL_CLIENT_FACT_RESTORE_STATE_PREPARING,
  WYL_CLIENT_FACT_RESTORE_STATE_PREPARED,
  WYL_CLIENT_FACT_RESTORE_STATE_COMMITTING,
  WYL_CLIENT_FACT_RESTORE_STATE_ACTIVE,
  WYL_CLIENT_FACT_RESTORE_STATE_ABORTING,
  WYL_CLIENT_FACT_RESTORE_STATE_ABORTED,
  /* The durable commit journal reached its terminal publication state. */
  WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED,
  WYL_CLIENT_FACT_RESTORE_STATE_PREPARED_RESERVED,
  /* A tenant restore's committed receipt whose terminal proof was forced
   * (#1594): its graphs were sealed rather than proved. */
  WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED_FORCED,
} WylClientFactRestoreState;

typedef enum
{
  WYL_CLIENT_FACT_RESTORE_OUTCOME_COMPLETE = 0,
  WYL_CLIENT_FACT_RESTORE_OUTCOME_REFUSED,
  WYL_CLIENT_FACT_RESTORE_OUTCOME_CONFLICT,
  WYL_CLIENT_FACT_RESTORE_OUTCOME_IN_PROGRESS,
  WYL_CLIENT_FACT_RESTORE_OUTCOME_CANCELLED,
  WYL_CLIENT_FACT_RESTORE_OUTCOME_UNKNOWN,
} WylClientFactRestoreOutcome;

/* Shared input for the typed restore calls. Bundle operations require a
 * daemon-readable owner-only bundle_path and trusted_manifest_sha256 supplied
 * separately by the caller from an independently trusted source. The daemon
 * checks the digest against the exact bundle manifest bytes. Mutations require
 * operation_uuid; all but BEGIN also require expected_revision. Confirmation
 * is required for BEGIN, COMMIT and force-clear. Query guard fields are
 * required by the daemon authorization layer. */
typedef struct
{
  WylClientFactRestoreScope scope;
  const gchar *tenant_id;
  const gchar *graph_id;
  const gchar *bundle_path;
  const gchar *trusted_manifest_sha256;
  const gchar *operation_uuid;
  guint64 expected_revision;
  gboolean confirmed;
  gint64 guard_timestamp;
  const gchar *guard_loc_class;
  gint64 guard_risk;
} WylClientFactRestoreRequest;

typedef struct
{
  WylClientFactRestoreScope scope;
  WylClientFactRestoreOutcome outcome;
  WylClientFactRestoreState state;
  gchar *tenant_id;
  gchar *graph_id;
  gchar *operation_uuid;
  guint64 revision;
  guint64 graph_count;
  gboolean publication_eligible;
  gchar *state_name;
  gchar *failure_code;
} WylClientFactRestoreResult;

typedef enum
{
  WYL_CLIENT_FACT_STATUS_UNKNOWN = 0,
  WYL_CLIENT_FACT_STATUS_READY,
  WYL_CLIENT_FACT_STATUS_DEGRADED,
  WYL_CLIENT_FACT_STATUS_DISABLED,
} WylClientFactStatusKind;

typedef enum
{
  WYL_CLIENT_FACT_GRAPH_STATE_UNKNOWN = 0,
  WYL_CLIENT_FACT_GRAPH_STATE_READY,
  WYL_CLIENT_FACT_GRAPH_STATE_DEGRADED,
  WYL_CLIENT_FACT_GRAPH_STATE_SCHEMA_MISMATCH,
  WYL_CLIENT_FACT_GRAPH_STATE_REPLAY_FAILED,
  WYL_CLIENT_FACT_GRAPH_STATE_STORE_UNAVAILABLE,
  WYL_CLIENT_FACT_GRAPH_STATE_FORGET_INCOMPLETE,
  WYL_CLIENT_FACT_GRAPH_STATE_SEALED,
  WYL_CLIENT_FACT_GRAPH_STATE_EMPTY,
} WylClientFactGraphState;

typedef enum
{
  WYL_CLIENT_FACT_REASON_NONE = 0,
  WYL_CLIENT_FACT_REASON_UNKNOWN,
  WYL_CLIENT_FACT_REASON_DEGRADED,
  WYL_CLIENT_FACT_REASON_SCHEMA_MISMATCH,
  WYL_CLIENT_FACT_REASON_REPLAY_FAILED,
  WYL_CLIENT_FACT_REASON_STORE_UNAVAILABLE,
  WYL_CLIENT_FACT_REASON_FORGET_INCOMPLETE,
} WylClientFactReasonClass;

typedef struct
{
  /* Versioned, caller-sized ABI. Pass the allocation size separately. */
  guint32 version;
  guint32 reserved;
  guint64 active;
  guint64 queued;
  guint64 active_opens;
  guint64 completed_total;
  guint64 rows_total;
  guint64 runtime_us_total;
  guint64 queue_delay_us_total;
  guint64 queue_delay_us_max;
  guint64 cancelled_total;
  guint64 timed_out_total;
  guint64 row_limit_total;
  guint64 queue_rejected_total;
  guint64 quota_rejected_total;
} WylClientFactReplayResources;

#define WYL_CLIENT_FACT_REPLAY_RESOURCES_VERSION 1u
#define WYL_CLIENT_FACT_REPLAY_RESOURCES_INIT \
  { .version = WYL_CLIENT_FACT_REPLAY_RESOURCES_VERSION }

typedef struct
{
  /* Owned strings. Unknown future states retain their bounded wire name and
   * map to WYL_CLIENT_FACT_GRAPH_STATE_UNKNOWN. */
  gchar *tenant_id;
  gchar *graph_id;
  WylClientFactGraphState state;
  gchar *state_name;
  gboolean queryable;
  guint64 operation_generation;
  guint64 engine_generation;
  gint64 last_replay_at_us;
  WylClientFactReasonClass reason_class;
  gchar *last_error_class;
} WylClientFactGraphStatus;

typedef struct
{
  /* Owned result. Unknown future aggregate states map to UNKNOWN while the
   * bounded wire name is retained. Graphs are NULL when omitted by a future
   * server; the current daemon includes all graphs. */
  WylClientFactStatusKind status;
  gchar *status_name;
  guint64 graphs_total;
  guint64 graphs_ready;
  guint64 graphs_degraded;
  guint64 graphs_provisioned;
  guint64 graphs_sealed;
  WylClientFactGraphStatus *graphs;
  gsize n_graphs;
  gboolean has_graphs;
} WylClientFactStatus;

typedef struct
{
  gchar *tenant_id;
  gchar *graph_id;
  gboolean verified;
  /* Conservative candidates for wyl_client_fact_repair_batch (#1280): rows
   * an old wrong-relation forget left in their relation's projection. */
  guint64 orphan_repair_candidate_batches;
  guint64 orphan_repair_candidate_rows;
} WylClientFactGraphVerification;

typedef struct
{
  guint64 rows_purged;
  gchar *mutation_class;
  gboolean queryable;
  gboolean reconcile;
  gchar *degraded_class;
  guint64 engine_generation;
  gboolean purged;
  gboolean audit_recorded;
} WylClientFactForgetResult;

/* Owned registration receipt. Zero-initialize and clear after use. When
 * has_outcome is false (hidden relation or older server), runtime fields
 * are absent and must not be interpreted as a readiness verdict. */
typedef struct
{
  gboolean has_outcome;
  gboolean committed;
  gchar *mutation_class;
  gboolean queryable;
  gboolean reconcile;
  gchar *degraded_class;
  guint64 engine_generation;
} WylClientFactSchemaRegisterResult;


typedef struct
{
  gchar *tenant_id;
  gchar *graph_id;
  gboolean sealed;
  guint32 schema_version;
} WylClientGraph;

typedef struct
{
  WylClientGraph *items;
  gsize len;
} WylClientGraphList;

typedef struct
{
  gchar *name;
  gchar *type;
  gboolean nullable;
  gboolean visible;
} WylClientFactSchemaColumn;

typedef struct
{
  guint32 schema_version;
  gboolean relation_visible;
  /* The row limit of the relation's own query; absent for a hidden relation
   * registered without one. */
  gboolean has_max_rows;
  guint max_rows;
  WylClientFactSchemaColumn *columns;
  gsize n_columns;
} WylClientFactSchemaVersion;

typedef struct
{
  gchar *tenant_id;
  gchar *graph_id;
  gchar *namespace_id;
  gchar *relation_name;
  WylClientFactSchemaVersion *versions;
  gsize n_versions;
} WylClientFactSchemaStatus;

/* A graph's rule pack as stored by wyl_client_fact_rule_pack_register(). */
typedef struct
{
  gchar *tenant_id;
  gchar *graph_id;
  guint32 pack_version;
  guint rule_count;
  /* SHA-256 of the stored rules, 64 lowercase hex characters. */
  gchar *pack_digest;
} WylClientFactRulePack;

/* Why the daemon refused a rule pack. */
typedef struct
{
  /* "rule_pack_<reason>", e.g. "rule_pack_cycle". */
  gchar *reason;
  /* 1-based rule ordinal, counting rules and not lines; 0 for the whole
   * pack. */
  guint rule_index;
  /* 0 for the head, n for the nth body atom. */
  guint atom_index;
  /* rule_pack_cycle only: every rule on the cycle, ascending. */
  guint *cycle_rules;
  gsize n_cycle_rules;
} WylClientFactRulePackRejection;

typedef struct
{
  gchar *tenant_id;
  gboolean sealed;
  gchar *owner;
  gchar *sealed_by_capacity;
} WylClientTenant;

typedef struct
{
  WylClientTenant *items;
  gsize len;
} WylClientTenantList;

typedef struct
{
  gchar *tenant_id;
  gboolean has_limit;
  guint64 hard_limit;
  guint64 committed;
  guint64 pending;
} WylClientFactQuotaStatus;

typedef struct
{
  gchar *tenant_id;
  gboolean has_limit;
  guint64 logical_row_limit;
  guint64 logical_byte_limit;
  guint64 committed_rows;
  guint64 committed_bytes;
  guint64 pending_rows;
  guint64 pending_bytes;
} WylClientFactLogicalQuotaStatus;

typedef enum
{
  WYL_CLIENT_FACT_LOGICAL_OPERATION_PENDING = 0,
  WYL_CLIENT_FACT_LOGICAL_OPERATION_SETTLED,
  WYL_CLIENT_FACT_LOGICAL_OPERATION_RECONCILING,
  WYL_CLIENT_FACT_LOGICAL_OPERATION_CANCELLED,
} WylClientFactLogicalOperationState;

typedef struct
{
  gchar *tenant_id;
  gchar *graph_id;
  gchar *batch_id;
  gchar *operation_id;
  WylClientFactLogicalOperationState state;
  gboolean replay;
  guint64 requested_rows;
  guint64 requested_bytes;
  guint64 applied_rows;
  gint64 applied_bytes;
} WylClientFactLogicalOperationStatus;

typedef struct
{
  gchar *tenant_id;
  gboolean has_limit;
  guint64 rate_per_second;
  guint64 burst;
} WylClientFactWriteRateQuotaStatus;

typedef struct
{
  gchar *tenant_id;
  gboolean has_limit;
  guint64 hard_limit;
  guint64 registered;
} WylClientFactSchemaQuotaStatus;

typedef struct
{
  gchar *tenant_id;
  gboolean has_limit;
  guint64 hard_limit;
  guint64 pending;
  guint64 active;
  guint64 acquiring;
  guint64 cleanup_pending;
  guint64 charged;
} WylClientFactConcurrentOpenQuotaStatus;

typedef struct
{
  gchar *tenant_id;
  gboolean has_limit;
  guint64 hard_limit;
  guint64 committed_bytes;
  guint64 pending_bytes;
  guint64 reconciling_bytes;
} WylClientFactPhysicalQuotaStatus;

typedef struct
{
  gchar *subject_id;
  gchar *display_name;
  gchar *state;
} WylClientServicePrincipal;

typedef struct
{
  WylClientServicePrincipal *items;
  gsize len;
} WylClientServicePrincipalList;

typedef struct
{
  gchar *credential_id;
  guint32 credential_format_version;
  gchar *subject_id;
  gchar *tenant_id;
  guint64 generation;
  gchar *state;
  gchar *created_by;
  gint64 created_at_us;
  gint64 updated_at_us;
  gint64 expires_at_us;
  gint64 last_used_at_us;
  gchar *revoked_by;
  gint64 revoked_at_us;
  gchar *rotated_from_id;
} WylClientServiceCredential;

typedef struct
{
  WylClientServiceCredential *items;
  gsize len;
} WylClientServiceCredentialList;

typedef struct
{
  gchar *text;
  gsize len;
} WylClientSensitiveText;

typedef struct
{
  const gchar *subject_id;
  const gchar *tenant_id;
  const gchar *request_id;
  const gchar *destination;
  /* Required: publication expiry in microseconds since the epoch, must be
   * strictly greater than 0. */
  gint64 expires_at_us;
} WylClientServiceCredentialIssueRequest;

typedef struct
{
  gchar *state;
  gchar *request_id;
  gchar *credential_id;
  guint64 generation;
  gchar *destination;
  gchar *publication_receipt_id;
  gboolean delivered;
} WylClientServiceCredentialHandoffReceipt;

typedef struct
{
  WylClientSensitiveText access_token;
} WylClientServiceTokenResult;

typedef struct
{
  const gchar *credential_id;
  const WylClientSensitiveText *credential_secret;
} WylClientServiceTokenRequest;

void wyl_client_service_principal_clear (WylClientServicePrincipal * value);
void wyl_client_service_principal_list_clear
  (WylClientServicePrincipalList * value);
wyrelog_error_t wyl_client_service_principal_create (WylClient * client,
    const gchar * subject_id, const gchar * display_name,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServicePrincipal * out_principal);
wyrelog_error_t wyl_client_service_principal_list (WylClient * client,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServicePrincipalList * out_principals);
/* Arm the service-management authority (wr.service_principal.manage and
 * wr.service_credential.manage) for the bearer's own session (#1269).
 * WYRELOG_E_OK only for a success answer carrying "ok":true. */
wyrelog_error_t wyl_client_service_management_authority_arm (WylClient *
    client, gint64 guard_timestamp, const gchar * guard_loc_class,
    gint64 guard_risk);
wyrelog_error_t wyl_client_service_principal_disable (WylClient * client,
    const gchar * subject_id, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk);
wyrelog_error_t wyl_client_service_principal_disable_with_request_id
  (WylClient * client, const gchar * subject_id, const gchar * request_id,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServicePrincipal * out_principal);
void wyl_client_service_credential_clear (WylClientServiceCredential * value);
void wyl_client_service_credential_list_clear
  (WylClientServiceCredentialList * value);
wyrelog_error_t wyl_client_service_credential_get (WylClient * client,
    const gchar * credential_id, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredential * out_credential);
wyrelog_error_t wyl_client_service_credential_get_for_tenant
  (WylClient * client, const gchar * credential_id,
    const gchar * target_tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredential * out_credential);
wyrelog_error_t wyl_client_service_credential_list (WylClient * client,
    const gchar * subject_id, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialList * out_credentials);
wyrelog_error_t wyl_client_service_credential_list_for_tenant
  (WylClient * client, const gchar * subject_id,
    const gchar * target_tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialList * out_credentials);
wyrelog_error_t wyl_client_service_credential_revoke (WylClient * client,
    const gchar * credential_id, const gchar * request_id,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredential * out_credential);
wyrelog_error_t wyl_client_service_credential_revoke_for_tenant
  (WylClient * client, const gchar * credential_id,
    const gchar * request_id, const gchar * target_tenant,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredential * out_credential);
void wyl_client_sensitive_text_clear (WylClientSensitiveText * value);
void wyl_client_service_credential_handoff_receipt_clear
  (WylClientServiceCredentialHandoffReceipt * value);
wyrelog_error_t wyl_client_service_credential_issue (WylClient * client,
    const WylClientServiceCredentialIssueRequest * request,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialHandoffReceipt * out_receipt);
wyrelog_error_t wyl_client_service_credential_rotate (WylClient * client,
    const gchar * credential_id, const gchar * request_id,
    const gchar * destination, gint64 expires_at_us, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialHandoffReceipt * out_receipt);
wyrelog_error_t wyl_client_service_credential_rotate_for_tenant
  (WylClient * client, const gchar * credential_id,
    const gchar * request_id, const gchar * destination,
    gint64 expires_at_us, const gchar * target_tenant,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialHandoffReceipt * out_receipt);
/* Dedicated data clients support data exchange, Datalog, and fact mutations.
 * Each transport relaxation is explicit and scoped to the client's URL.
 * A CA bundle is optional. TLS identity verification is on by default. */
typedef enum
{
  WYL_CLIENT_DATA_TRANSPORT_DEFAULT = 0,
  WYL_CLIENT_DATA_TRANSPORT_ALLOW_HTTP = 1 << 0,
  WYL_CLIENT_DATA_TRANSPORT_SKIP_TLS_VERIFY = 1 << 1,
} WylClientDataTransport;

wyrelog_error_t wyl_client_new_for_data (const gchar *base_url,
    WylClientDataTransport transport, const gchar *ca_file,
    WylClient **out_client);
wyrelog_error_t wyl_client_data_token_exchange (WylClient *client,
    const WylClientServiceTokenRequest *request,
    WylClientServiceTokenResult *out_result);

void wyl_client_service_token_result_clear (WylClientServiceTokenResult *
    value);
wyrelog_error_t wyl_client_service_token_exchange (WylClient * client,
    const WylClientServiceTokenRequest * request,
    WylClientServiceTokenResult * out_result);

typedef struct
{
  const gchar *name;
  const gchar *type;
  gboolean nullable;
  gboolean visible;
} WylClientFactColumn;

typedef enum
{
  WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ISSUE = 1,
  WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ROTATE = 2,
} WylClientServiceCredentialOperationReconcileOperation;

typedef enum
{
  WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_COMMITTED = 1,
  WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_NOT_COMMITTED_TERMINAL = 2,
  WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_OPERATION_REQUEST_CONFLICT =
      3,
} WylClientServiceCredentialOperationReconcileResultKind;

typedef struct
{
  /*
   * Borrowed request fields. The client duplicates them into the
   * outbound JSON body and never takes ownership of the pointers.
   */
  WylClientServiceCredentialOperationReconcileOperation operation;
  const gchar *request_id;
  const gchar *subject_id;
  const gchar *tenant_id;
  const gchar *old_credential_id;
} WylClientServiceCredentialOperationReconcileRequest;

typedef struct
{
  /* Owned response fields. Clear with the matching helper. */
  WylClientServiceCredentialOperationReconcileResultKind kind;
  gchar *credential_id;
  guint64 generation;
} WylClientServiceCredentialOperationReconcileResult;

typedef struct
{
  /*
   * One durable service-credential operation record as reported by the
   * daemon. All owned strings are cleared with the matching helper. The
   * daemon serializes a strict non-secret allow-list; fields the daemon does
   * not emit are never populated here.
   */
  gchar *request_id;
  WylClientServiceCredentialOperationReconcileOperation operation;
  gchar *state;
  gchar *destination;
  gchar *successor_credential_id;
  guint64 expected_generation;
  guint64 successor_generation;
  gint64 created_at_us;
  gint64 updated_at_us;
  gint64 expires_at_us;
  /* Set only by the recover call; NULL for status-list entries. */
  gchar *recovery;
} WylClientServiceCredentialOperationStatusEntry;

typedef struct
{
  /* Owned array of entries. Clear with the matching helper. */
  WylClientServiceCredentialOperationStatusEntry *entries;
  gsize n_entries;
} WylClientServiceCredentialOperationStatusList;

/* Lifecycle */
wyrelog_error_t wyl_client_new (const gchar * base_url,
    WylClient ** out_client);
gchar *wyl_client_dup_base_url (const WylClient * client);

/* Authentication */
wyrelog_error_t wyl_client_login (WylClient * client,
    const gchar * username, const gchar * password);
/*
 * Requests a daemon-side skip-MFA login. The daemon remains authoritative and
 * may deny this request according to its deployment mode and ingress policy.
 */
wyrelog_error_t wyl_client_login_skip_mfa (WylClient * client,
    const gchar * username);
wyrelog_error_t wyl_client_login_for_tenant (WylClient * client,
    const gchar * username, const gchar * tenant);
wyrelog_error_t wyl_client_login_skip_mfa_for_tenant (WylClient * client,
    const gchar * username, const gchar * tenant);
wyrelog_error_t wyl_client_set_bearer_credentials (WylClient * client,
    const gchar * access_token, const gchar * tenant);
wyrelog_error_t wyl_client_set_refresh_token (WylClient * client,
    const gchar * refresh_token);
gchar *wyl_client_dup_session_token (const WylClient * client);
gchar *wyl_client_dup_access_token (const WylClient * client);
gchar *wyl_client_dup_refresh_token (const WylClient * client);
gchar *wyl_client_dup_username (const WylClient * client);
/*
 * Returns a heap-allocated copy of the tenant currently bound to
 * |client|. Caller frees with g_free or g_autofree.
 */
gchar *wyl_client_dup_tenant (const WylClient * client);
gchar *wyl_client_dup_principal_state (const WylClient * client);
gchar *wyl_client_dup_session_state (const WylClient * client);
/* Diagnostics belong to the most recent request on this client, including
 * lazy audit fetches. A new affected operation clears previous diagnostics;
 * local validation/pre-response transport failures leave status zero and no
 * error code. A received HTTP status remains available if body reading fails.
 * dup_last_error_code returns an owned copy of a bounded daemon error token.
 * Iterators sharing a client also share this diagnostic state. */
guint wyl_client_get_last_http_status (const WylClient * client);
gchar *wyl_client_dup_last_error_code (const WylClient * client);
wyrelog_error_t wyl_client_token_refresh (WylClient * client);
wyrelog_error_t wyl_client_mfa_verify (WylClient * client, const gchar * otp);
wyrelog_error_t wyl_client_logout (WylClient * client);

/* Decide */
wyrelog_error_t wyl_client_decide (WylClient * client,
    const gchar * user,
    const gchar * perm, const gchar * session_token, gint * out_decision);
wyrelog_error_t wyl_client_decide_ex (WylClient * client,
    const gchar * user,
    const gchar * perm,
    const gchar * session_token, WylClientDecision ** out_result);
wyrelog_error_t wyl_client_decide_with_guard_context (WylClient * client,
    const gchar * user,
    const gchar * perm,
    const gchar * session_token,
    gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk, gint * out_decision);
wyrelog_error_t wyl_client_decide_with_guard_context_ex (WylClient * client,
    const gchar * user,
    const gchar * perm,
    const gchar * session_token,
    gint64 guard_timestamp,
    const gchar * guard_loc_class,
    gint64 guard_risk, WylClientDecision ** out_result);
void wyl_client_decision_free (WylClientDecision * result);
gint wyl_client_decision_get_decision (const WylClientDecision * result);
const gchar *wyl_client_decision_get_deny_reason (const WylClientDecision *
    result);
const gchar *wyl_client_decision_get_deny_origin (const WylClientDecision *
    result);
gchar *wyl_client_decision_dup_deny_reason (const WylClientDecision * result);
gchar *wyl_client_decision_dup_deny_origin (const WylClientDecision * result);

/* Audit query (iterator) */
wyrelog_error_t wyl_client_audit_query (WylClient * client,
    const gchar * query_filter, WylAuditIter ** out_iter);
/*
 * Builds an audit query that carries the current guarded credential and a
 * request guard context. The client prefers bearer access-token auth when
 * available and falls back to the current login session token.
 */
wyrelog_error_t wyl_client_audit_query_with_guard_context (WylClient * client,
    const gchar * query_filter,
    gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk, WylAuditIter ** out_iter);

/*
 * Policy mutation
 *
 * All five share one status mapping: 2xx -> WYRELOG_E_OK, 400 ->
 * WYRELOG_E_INVALID, 401 -> WYRELOG_E_AUTH, 403 and 409 ->
 * WYRELOG_E_POLICY, any other error status -> WYRELOG_E_IO.  A request that
 * fails outright, yielding no status at all, is also WYRELOG_E_IO.
 *
 * WYRELOG_E_INVALID is also returned without sending a request, and not
 * only for a bad argument: for client state -- no session or access token,
 * no tenant, no base URL -- and for a base URL that is present but will not
 * form a request URI.  It does not mean the caller passed something wrong.
 *
 * 403 and 409 both mean a terminal authority condition -- the caller lacks
 * the permission, or the tenant is sealed -- and neither should be retried.
 * The last-error accessors expose the current HTTP status and a validated
 * daemon error code, when the response supplies one.
 */
wyrelog_error_t wyl_client_policy_permission_grant (WylClient * client,
    const gchar * subject,
    const gchar * perm,
    const gchar * scope,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk);
wyrelog_error_t wyl_client_policy_permission_revoke (WylClient * client,
    const gchar * subject,
    const gchar * perm,
    const gchar * scope,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk);
wyrelog_error_t wyl_client_policy_permission_transition (WylClient * client,
    const gchar * subject,
    const gchar * perm,
    const gchar * scope,
    const gchar * event,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk);
wyrelog_error_t wyl_client_policy_role_grant (WylClient * client,
    const gchar * subject,
    const gchar * role,
    const gchar * scope,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk);
wyrelog_error_t wyl_client_policy_role_revoke (WylClient * client,
    const gchar * subject,
    const gchar * role,
    const gchar * scope,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk);

/* Fact graph / schema / append */
wyrelog_error_t wyl_client_graph_create (WylClient * client,
    const gchar * tenant,
    const gchar * graph,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk);
void wyl_client_fact_graph_status_clear (WylClientFactGraphStatus * status);
void wyl_client_fact_status_clear (WylClientFactStatus * status);
void wyl_client_fact_status_free (WylClientFactStatus * status);
void wyl_client_fact_graph_verification_clear
  (WylClientFactGraphVerification * verification);
/* Fetches the local daemon's sanitized GET /facts/status response, and is
 * only suitable for the daemon's local listener.
 *
 * Pass both access_token and tenant NULL to request the response
 * anonymously: the aggregate counts alone, with no per-graph rows, because
 * each row names a tenant and a graph (#1031). Pass an access token together
 * with the tenant it authenticates to receive that tenant's per-graph rows;
 * tenant must name the caller's own tenant, since the daemon otherwise
 * resolves the request tenant to __wr_default and refuses the mismatch.
 * Supplying only one of the two, or an empty string for either, is
 * WYRELOG_E_INVALID rather than a silent downgrade to the anonymous body.
 *
 * An authenticated response narrows the aggregate counts to the same tenant,
 * so they are not comparable with the anonymous or /readyz counts. The
 * status verdict is derived from those counts and narrows with them: it
 * reports ready while another tenant is degraded.
 *
 * The result is fully owned and must be cleared with
 * wyl_client_fact_status_clear(). On error, out_status is left empty. Heap
 * allocated results may be released with wyl_client_fact_status_free() or
 * g_autoptr(WylClientFactStatus). */
wyrelog_error_t wyl_client_fact_status (WylClient * client,
    const gchar * access_token, const gchar * tenant,
    WylClientFactStatus * out_status);
/* Fetches the identifier-free replay pressure snapshot from /facts/status.
 * Initialize out_resources with WYL_CLIENT_FACT_REPLAY_RESOURCES_INIT. */
wyrelog_error_t wyl_client_fact_replay_resources (WylClient * client,
    const gchar * access_token, const gchar * tenant,
    WylClientFactReplayResources * out_resources, gsize result_size);
/* Performs the daemon's non-mutating exact graph path/identity/schema
 * verification. The client must carry credentials bound to tenant. The
 * result is owned by the caller and must be cleared after use.  A verified
 * answer also carries the orphan-repair candidate counts; an answer without
 * them is WYRELOG_E_IO, not a verdict with zero candidates. */
wyrelog_error_t wyl_client_fact_graph_verify (WylClient * client,
    const gchar * tenant, const gchar * graph, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactGraphVerification * out_verification);
/* Reads back the schema registered for one relation: every version, in
 * ascending order, with its columns in order.  The client must carry
 * credentials bound to tenant, and the caller needs wr.schema.manage there.
 * out_status must be zero-initialised or cleared; it is owned by the caller
 * and must be cleared after use.  A relation with no schema answers 404
 * schema_not_found (WYRELOG_E_IO, with the code kept as the last error); an
 * answer naming another relation is WYRELOG_E_IO. */
wyrelog_error_t wyl_client_fact_schema_status (WylClient * client,
    const gchar * tenant, const gchar * graph, const gchar * namespace_id,
    const gchar * relation, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactSchemaStatus * out_status);
void wyl_client_fact_schema_status_clear (WylClientFactSchemaStatus * status);
/* Registers @pack, one rule per line, as the graph's next rule pack
 * version.  The daemon checks it against the graph's relations and stores
 * it; it is not evaluated yet (#1213).  The client must carry credentials
 * bound to tenant, and the caller needs wr.schema.manage there.  Both outputs
 * must be zero-initialised or cleared, are owned by the caller and must be
 * cleared after use.  On WYRELOG_E_OK @out_pack holds the stored version.  A
 * refused pack is WYRELOG_E_INVALID with @out_rejection filled and the last
 * error code rule_pack_rejected; any other 400 leaves @out_rejection empty.
 * An answer naming another graph is WYRELOG_E_IO. */
wyrelog_error_t wyl_client_fact_rule_pack_register (WylClient * client,
    const gchar * tenant, const gchar * graph, const gchar * pack,
    gsize pack_len, gint64 guard_timestamp, const gchar * guard_loc_class,
    gint64 guard_risk, WylClientFactRulePack * out_pack,
    WylClientFactRulePackRejection * out_rejection);
void wyl_client_fact_rule_pack_clear (WylClientFactRulePack * pack);
void wyl_client_fact_rule_pack_rejection_clear
  (WylClientFactRulePackRejection * rejection);
void wyl_client_fact_restore_result_clear (WylClientFactRestoreResult *result);
/* Typed offline restore operations. A transport failure during a mutation
 * reports OUTCOME_UNKNOWN with the same operation UUID so callers can query
 * status/resume; callers must not generate a new UUID to retry it. The result
 * must be zero-initialized or cleared before each call. */
wyrelog_error_t wyl_client_fact_restore_dry_run (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result);
wyrelog_error_t wyl_client_fact_restore_begin (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result);
wyrelog_error_t wyl_client_fact_restore_prepare (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result);
wyrelog_error_t wyl_client_fact_restore_commit (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result);
wyrelog_error_t wyl_client_fact_restore_resume (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result);
wyrelog_error_t wyl_client_fact_restore_abort (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result);
/* Finishes a published tenant restore whose terminal proof refuses by
 * sealing its graphs (#1594).  Tenant scope only; needs expected_revision
 * and confirmed, and sends no bundle.  The caller needs wr.sys.admin in
 * __wr_default. */
wyrelog_error_t wyl_client_fact_restore_force_clear (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result);
wyrelog_error_t wyl_client_fact_restore_status (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result);
void wyl_client_graph_clear (WylClientGraph * value);
void wyl_client_graph_list_clear (WylClientGraphList * value);
/* Lists the tenant's fact graphs.  The client must carry credentials bound to
 * tenant, and the caller needs wr.graph.manage there.  out_graphs must be
 * zero-initialised or cleared; it is owned by the caller and must be cleared
 * after use.  An answer naming another tenant is WYRELOG_E_IO. */
wyrelog_error_t wyl_client_graph_list (WylClient * client,
    const gchar * tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientGraphList * out_graphs);
/* Seals one graph: it stays queryable but refuses append, retract, update and
 * forget from then on.  Sealing cannot be undone.  Returns WYRELOG_E_NOT_FOUND for an
 * unknown graph, WYRELOG_E_BUSY when the daemon could not take the graph in
 * time, and WYRELOG_E_IO when a success answer does not name the requested
 * tenant and graph as sealed. */
wyrelog_error_t wyl_client_graph_seal (WylClient * client,
    const gchar * tenant, const gchar * graph, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk);
/* Reconciles one graph that a forced restore clear left degraded, or sealed
 * with leftover write-ahead state, so a restore can begin again; the graph
 * ends sealed.  The client must carry credentials bound to __wr_default, and
 * the caller needs wr.sys.admin there; tenant names the graph's own tenant.
 * Returns WYRELOG_E_NOT_FOUND for an unknown graph, WYRELOG_E_CONFLICT while
 * a restore of the graph is pending, WYRELOG_E_POLICY when the daemon will not
 * reconcile the graph, WYRELOG_E_BUSY when it could not take the graph in
 * time, and WYRELOG_E_IO on a daemon failure or when a success answer does
 * not name the requested tenant and graph as sealed. */
wyrelog_error_t wyl_client_graph_reconcile (WylClient * client,
    const gchar * tenant, const gchar * graph, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk);
void wyl_client_tenant_clear (WylClientTenant * value);
void wyl_client_tenant_list_clear (WylClientTenantList * value);
/* Tenant management.  Every call needs a client whose credentials are bound
 * to __wr_default. Listing needs wr.tenant.manage there. Creation needs
 * active wr.tenant.create or wr.tenant.manage and a live human MFA session;
 * show, transfer and seal also accept the current owner. Show, transfer, seal and
 * unseal require a live MFA session. Owners may unseal only owner-sealed tenants.
 * out_tenants must be
 * zero-initialised or cleared; it is owned by the caller and must be cleared
 * after use. */
wyrelog_error_t wyl_client_tenant_list (WylClient * client,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientTenantList * out_tenants);
/* Requires a live MFA owner or SYSTEM-admin session. On in-use refusal,
 * out_holders receives an allocated diagnostic listing subject/kind/grant.
 * Repeat the same request id after an interrupted or uncertain deletion. */
wyrelog_error_t wyl_client_tenant_delete (WylClient *client, const gchar *name,
    const gchar *request_id, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, gchar **out_holders);
wyrelog_error_t wyl_client_tenant_show (WylClient *client, const gchar *name,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientTenant *out_tenant);
wyrelog_error_t wyl_client_tenant_transfer_owner (WylClient *client,
    const gchar *name, const gchar *target, const gchar *request_id,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    gboolean *out_changed);
/* Create, seal and unseal report through out_changed whether the call
 * changed the tenant; repeating one that already took effect succeeds with
 * FALSE.  A success answer that does not name the tenant is WYRELOG_E_IO,
 * and WYRELOG_E_BUSY means the daemon could not take the tenant now. */
wyrelog_error_t wyl_client_tenant_create (WylClient * client,
    const gchar * name, gint64 guard_timestamp, const gchar * guard_loc_class,
    gint64 guard_risk, gboolean * out_changed);
wyrelog_error_t wyl_client_tenant_unseal (WylClient * client,
    const gchar * name, gint64 guard_timestamp, const gchar * guard_loc_class,
    gint64 guard_risk, gboolean * out_changed);
/* Seals a tenant under the caller's canonical request_id.  If the outcome is
 * not known, repeat the call with the same request_id: the daemon completes
 * or confirms that seal, and refuses other changes to the tenant until it
 * does. */
wyrelog_error_t wyl_client_tenant_seal (WylClient * client,
    const gchar * name, const gchar * request_id, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk, gboolean * out_changed);

/* One owner-issued data credential of a tenant.  operations and graphs are
 * NULL-terminated; graphs is empty when all_graphs is TRUE.  last_used_at_us
 * and revoked_at_us are 0 when unset; revoked_by, revoked_reason and
 * rotated_from are NULL when unset.  The credential never carries its
 * secret. */
typedef struct
{
  gchar *credential_id;
  gchar *tenant_id;
  gchar *issuer;
  gchar **operations;
  gchar **graphs;
  gboolean all_graphs;
  guint64 generation;
  gchar *state;
  gint64 created_at_us;
  gint64 expires_at_us;
  gint64 last_used_at_us;
  gint64 revoked_at_us;
  gchar *revoked_by;
  gchar *revoked_reason;
  gchar *rotated_from;
} WylClientDataCredential;

typedef struct
{
  WylClientDataCredential *items;
  gsize len;
} WylClientDataCredentialList;

/* operations is a comma-separated list of distinct names from query, infer,
 * insert, delete and update.  A tenant-wide credential is never implied:
 * all_graphs TRUE grants every graph of the tenant and needs graphs NULL or
 * empty; all_graphs FALSE needs graphs, NULL-terminated, to name 1 to 64
 * distinct graphs of 1 to 255 bytes without ',' and other than "*".
 * expires_in_seconds is the lifetime, at least 1. */
typedef struct
{
  const gchar *tenant;
  const gchar *request_id;
  const gchar *operations;
  const gchar *const *graphs;
  gboolean all_graphs;
  gint64 expires_in_seconds;
} WylClientDataCredentialIssueRequest;

/* The answer to an issue or rotate.  secret is shown once and is empty when
 * replayed is TRUE; a replay fills only credential_id, tenant_id and state of
 * credential. */
typedef struct
{
  gboolean replayed;
  WylClientDataCredential credential;
  WylClientSensitiveText secret;
} WylClientDataCredentialSecretResult;

void wyl_client_data_credential_clear (WylClientDataCredential * value);
void wyl_client_data_credential_list_clear (WylClientDataCredentialList *
    value);
void wyl_client_data_credential_secret_result_clear
  (WylClientDataCredentialSecretResult * value);
/* Data credentials of a tenant, managed by its owner as the __wr_default
 * session; a SYSTEM administrator may also list and revoke them.  tenant
 * must be a valid tenant id, request_id canonical and credential_id a
 * canonical data credential id; an invalid argument is WYRELOG_E_INVALID
 * and sends nothing.  Issue and rotate also need a canonical literal
 * loopback base URL.  Answers map 400 to WYRELOG_E_INVALID, 401 to
 * WYRELOG_E_AUTH, 403 and 409 to WYRELOG_E_POLICY, 404 to
 * WYRELOG_E_NOT_FOUND, 503 to WYRELOG_E_BUSY and any other failure to
 * WYRELOG_E_IO, keeping the daemon's error code; an error answer larger
 * than the client reads keeps its status but loses that code.  A success
 * answer that does not match the request is WYRELOG_E_IO with nothing
 * returned.  Out structures must be zero-initialised or cleared; they are
 * owned by the caller and must be cleared after use. */
wyrelog_error_t wyl_client_tenant_data_credential_list (WylClient * client,
    const gchar * tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientDataCredentialList * out_list);
/* A repeated request id is WYRELOG_E_CONFLICT with out_result->replayed
 * TRUE: the credential exists, but its secret is not returned again.
 *
 * For issue and rotate, only three results are definite: WYRELOG_E_OK, a
 * replay, and a request refused before anything was sent, which is
 * WYRELOG_E_INVALID with wyl_client_get_last_http_status() 0 (a transport
 * failure is WYRELOG_E_IO, never WYRELOG_E_INVALID).  The daemon can fail after
 * the credential is committed and still answer with an error status, so every
 * other result, WYRELOG_E_BUSY and WYRELOG_E_INVALID included, may leave a
 * committed credential whose secret was never returned.  WYRELOG_E_IO after a
 * complete 2xx response (wyl_client_last_response_is_complete() TRUE and a 2xx
 * wyl_client_get_last_http_status()) means the daemon answered but the answer
 * could not be used.  Repeating the call with the same request_id settles each
 * case: a committed credential comes back as a replay, and an uncommitted
 * request is decided again. */
wyrelog_error_t wyl_client_tenant_data_credential_issue (WylClient * client,
    const WylClientDataCredentialIssueRequest * request,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientDataCredentialSecretResult * out_result);
/* Replaces credential_id with a new credential of the same scope; a replay
 * is reported as for issue. */
wyrelog_error_t wyl_client_tenant_data_credential_rotate (WylClient * client,
    const gchar * tenant, const gchar * credential_id,
    const gchar * request_id, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientDataCredentialSecretResult * out_result);
/* out_changed is FALSE when the credential was already revoked. */
wyrelog_error_t wyl_client_tenant_data_credential_revoke (WylClient * client,
    const gchar * tenant, const gchar * credential_id,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    gboolean * out_changed);
/* Writes a fresh canonical request id into buf, which must hold at least
 * WYL_CLIENT_REQUEST_ID_BUF bytes. */
#define WYL_CLIENT_REQUEST_ID_BUF 28
wyrelog_error_t wyl_client_request_id_new (gchar * buf, gsize buf_len);
gboolean wyl_client_request_id_is_canonical (const gchar * request_id);
void wyl_client_fact_forget_result_clear (WylClientFactForgetResult * result);
/* Physically erases every row of one committed batch of a relation.  The
 * client must carry credentials bound to tenant.  batch_id, operator_id and
 * reason must be non-empty and free of control characters; batch_id may not
 * be "operator" or "reason", nor operator_id "reason" (the daemon would
 * refuse those bodies), and the encoded body must fit in 4096 bytes.  Any of
 * those returns WYRELOG_E_INVALID without a request.  operator_id and reason
 * are recorded as given; the audited actor is the authenticated caller.
 * When the daemon erased the rows but could not record the audit event,
 * returns WYRELOG_E_IO with out_result filled: purged is TRUE and
 * audit_recorded FALSE, and the batch must not be forgotten again.
 * out_result must be zero-initialised or cleared before the call, since its
 * fields are freed on entry; it is owned by the caller and must be cleared
 * after use. */
wyrelog_error_t wyl_client_fact_forget_batch (WylClient * client,
    const gchar * tenant, const gchar * graph, const gchar * namespace_id,
    const gchar * relation, guint32 schema_version, const gchar * batch_id,
    const gchar * operator_id, const gchar * reason, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactForgetResult * out_result);
/* Erases the rows an old wrong-relation forget left in batch_id's actual
 * relation projection (#1280), through the relation's :repair route.  The
 * arguments, their validation, the receipt and the ownership of out_result
 * are those of wyl_client_fact_forget_batch; the relation, namespace and
 * schema version name the rows' actual projection.  A batch that is not a
 * repair candidate, or is already repaired, is WYRELOG_E_NOT_FOUND.  When
 * the daemon erased the rows but could not record the audit event, returns
 * WYRELOG_E_IO with purged TRUE and audit_recorded FALSE. */
wyrelog_error_t wyl_client_fact_repair_batch (WylClient * client,
    const gchar * tenant, const gchar * graph, const gchar * namespace_id,
    const gchar * relation, guint32 schema_version, const gchar * batch_id,
    const gchar * operator_id, const gchar * reason, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactForgetResult * out_result);
wyrelog_error_t wyl_client_fact_quota_status (WylClient * client,
    const gchar * tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactQuotaStatus * out_status);
wyrelog_error_t wyl_client_fact_quota_configure (WylClient * client,
    const gchar * tenant, guint64 hard_limit, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactQuotaStatus * out_status);
void wyl_client_fact_quota_status_clear (WylClientFactQuotaStatus * status);
wyrelog_error_t wyl_client_fact_logical_quota_status
  (WylClient * client, const gchar * tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactLogicalQuotaStatus * out_status);
wyrelog_error_t wyl_client_fact_logical_quota_configure
  (WylClient * client, const gchar * tenant, guint64 logical_row_limit,
    guint64 logical_byte_limit, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactLogicalQuotaStatus * out_status);
void wyl_client_fact_logical_quota_status_clear
  (WylClientFactLogicalQuotaStatus * status);
wyrelog_error_t wyl_client_fact_logical_operation_status
  (WylClient * client, const gchar * tenant, const gchar * graph,
    const gchar * batch_id, const gchar * operation_id,
    const gchar * payload_digest, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactLogicalOperationStatus * out_status);
void wyl_client_fact_logical_operation_status_clear
  (WylClientFactLogicalOperationStatus * status);
wyrelog_error_t wyl_client_fact_write_rate_quota_status (WylClient * client,
    const gchar * tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactWriteRateQuotaStatus * out_status);
wyrelog_error_t wyl_client_fact_write_rate_quota_configure (WylClient * client,
    const gchar * tenant, guint64 rate_per_second, guint64 burst,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactWriteRateQuotaStatus * out_status);
void wyl_client_fact_write_rate_quota_status_clear
  (WylClientFactWriteRateQuotaStatus * status);
wyrelog_error_t wyl_client_fact_schema_quota_status (WylClient * client,
    const gchar * tenant, gint64 guard_timestamp, const gchar * guard_loc_class,
    gint64 guard_risk, WylClientFactSchemaQuotaStatus * out_status);
wyrelog_error_t wyl_client_fact_schema_quota_configure (WylClient * client,
    const gchar * tenant, guint64 hard_limit, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactSchemaQuotaStatus * out_status);
void wyl_client_fact_schema_quota_status_clear
  (WylClientFactSchemaQuotaStatus * status);
wyrelog_error_t wyl_client_fact_concurrent_open_quota_status
  (WylClient * client, const gchar * tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactConcurrentOpenQuotaStatus * out_status);
wyrelog_error_t wyl_client_fact_concurrent_open_quota_configure
  (WylClient * client, const gchar * tenant, guint64 hard_limit,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactConcurrentOpenQuotaStatus * out_status);
void wyl_client_fact_concurrent_open_quota_status_clear
  (WylClientFactConcurrentOpenQuotaStatus * status);
typedef struct
{
  gchar *tenant_id;
  gchar *graph_id;
  guint64 old_charged_bytes;
  guint64 new_charged_bytes;
  guint64 old_committed_bytes;
  guint64 new_committed_bytes;
  gboolean committed;
  gboolean outcome_unknown;
} WylClientFactPhysicalQuotaRecomputeResult;

/* On a postcommit error, retain the confirmed/uncertain outcome in out_result. */
wyrelog_error_t wyl_client_fact_physical_quota_recompute
  (WylClient *client, const gchar *tenant, const gchar *graph,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactPhysicalQuotaRecomputeResult *out_result);
void wyl_client_fact_physical_quota_recompute_result_clear
  (WylClientFactPhysicalQuotaRecomputeResult *result);

wyrelog_error_t wyl_client_fact_physical_quota_status
  (WylClient * client, const gchar * tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactPhysicalQuotaStatus * out_status);
wyrelog_error_t wyl_client_fact_physical_quota_configure
  (WylClient * client, const gchar * tenant, guint64 hard_limit,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientFactPhysicalQuotaStatus * out_status);
void wyl_client_fact_physical_quota_status_clear
  (WylClientFactPhysicalQuotaStatus * status);
wyrelog_error_t wyl_client_fact_schema_register (WylClient * client,
    const gchar * tenant,
    const gchar * graph,
    const gchar * namespace_id,
    const gchar * relation,
    guint32 schema_version,
    const WylClientFactColumn * columns,
    gsize n_columns,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk);
wyrelog_error_t wyl_client_fact_schema_register_with_max_rows
  (WylClient * client,
    const gchar * tenant,
    const gchar * graph,
    const gchar * namespace_id,
    const gchar * relation,
    guint32 schema_version,
    const WylClientFactColumn * columns,
    gsize n_columns,
    guint max_rows,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk);
/* Additive result-bearing registration. Existing registration entry points
 * keep their status-only behavior. A NULL result also requests status-only
 * behavior. Otherwise result must be zero-initialized or cleared, and is
 * empty on error. HTTP success with an unreadable receipt is WYRELOG_E_IO:
 * the registration may already have committed. Degraded/barrier receipts
 * return OK because registration committed; inspect mutation_class and
 * reconcile before relying on runtime publication. */
wyrelog_error_t wyl_client_fact_schema_register_with_max_rows_result
  (WylClient *client, const gchar *tenant, const gchar *graph,
    const gchar *namespace_id, const gchar *relation, guint32 schema_version,
    const WylClientFactColumn *columns, gsize n_columns, guint max_rows,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactSchemaRegisterResult *out_result);
void wyl_client_fact_schema_register_result_clear
  (WylClientFactSchemaRegisterResult *result);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylClientFactSchemaRegisterResult,
    wyl_client_fact_schema_register_result_clear)

wyrelog_error_t wyl_client_fact_put_batch (WylClient * client,
    const gchar * tenant,
    const gchar * graph,
    const gchar * namespace_id,
    const gchar * relation,
    guint32 schema_version,
    const gchar * batch_id,
    const gchar * idempotency_key,
    const guint8 * tsv_payload,
    gsize tsv_len,
    gint64 guard_timestamp,
    const gchar * guard_loc_class,
    gint64 guard_risk, WylClientFactAppendResult ** out_result);
/* Retracts the supplied rows through the schema-backed endpoint.  The result
 * uses the append result shape: inserted is TRUE for a new tombstone batch and
 * FALSE for an idempotent replay. */
wyrelog_error_t wyl_client_fact_retract_batch (WylClient * client,
    const gchar * tenant,
    const gchar * graph,
    const gchar * namespace_id,
    const gchar * relation,
    guint32 schema_version,
    const gchar * batch_id,
    const gchar * idempotency_key,
    const guint8 * tsv_payload,
    gsize tsv_len,
    gint64 guard_timestamp,
    const gchar * guard_loc_class,
    gint64 guard_risk, WylClientFactAppendResult ** out_result);
/* Retracts and asserts rows of one relation in one batch (#1344).  Each row
 * of |tsv_payload| starts with an op field, "retract" or "assert", before the
 * relation's columns, and an optional header names that field "op".  The
 * daemon applies every retract row before every assert row, so a row in both
 * sets is present afterwards.  The result uses the append result shape:
 * inserted is TRUE for a new batch and FALSE for an idempotent replay. */
wyrelog_error_t wyl_client_fact_update_batch (WylClient * client,
    const gchar * tenant,
    const gchar * graph,
    const gchar * namespace_id,
    const gchar * relation,
    guint32 schema_version,
    const gchar * batch_id,
    const gchar * idempotency_key,
    const guint8 * tsv_payload,
    gsize tsv_len,
    gint64 guard_timestamp,
    const gchar * guard_loc_class,
    gint64 guard_risk, WylClientFactAppendResult ** out_result);
/* Retracts and asserts rows of several relations of one graph in one commit
 * (#1393).  Each row of |tsv_payload| carries an op field, "retract" or
 * "assert", then the relation and its schema version, then that relation's
 * columns; there is no header.  The daemon applies each relation's retract
 * rows before its assert rows and commits every relation together, so a
 * reader sees all of the update or none of it.  The result uses the append
 * result shape and names |batch_id|; inserted is FALSE for a replay. */
wyrelog_error_t wyl_client_fact_update_graph (WylClient * client,
    const gchar * tenant,
    const gchar * graph,
    const gchar * namespace_id,
    const gchar * batch_id,
    const gchar * idempotency_key,
    const guint8 * tsv_payload,
    gsize tsv_len,
    gint64 guard_timestamp,
    const gchar * guard_loc_class,
    gint64 guard_risk, WylClientFactAppendResult ** out_result);
wyrelog_error_t wyl_client_datalog_query_json (WylClient * client,
    const gchar * tenant,
    const gchar * graph,
    const gchar * query,
    guint limit,
    gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk, gchar ** out_json);
void wyl_client_fact_append_result_free (WylClientFactAppendResult * result);
/* TRUE means a new batch was recorded; FALSE means an idempotent replay. This
 * reports batch state, not whether the fact relation changed. A retract is a
 * blind tombstone append, so its result cannot say whether any row matched. */
gboolean wyl_client_fact_append_result_get_inserted
  (const WylClientFactAppendResult * result);
const gchar *wyl_client_fact_append_result_get_batch_id
  (const WylClientFactAppendResult * result);
gchar *wyl_client_fact_append_result_dup_batch_id
  (const WylClientFactAppendResult * result);
gboolean wyl_client_fact_append_result_get_committed
  (const WylClientFactAppendResult * result);
gboolean wyl_client_fact_append_result_get_queryable
  (const WylClientFactAppendResult * result);
gboolean wyl_client_fact_append_result_get_reconcile
  (const WylClientFactAppendResult * result);
const gchar *wyl_client_fact_append_result_get_operation_id
  (const WylClientFactAppendResult * result);
/* The payload digest a committed-but-reconciling response discloses, or
 * NULL when the response carried none. Together with the tenant, graph,
 * batch id and operation id it identifies the operation for
 * wyl_client_fact_logical_operation_status. */
const gchar *wyl_client_fact_append_result_get_payload_digest
  (const WylClientFactAppendResult * result);
const gchar *wyl_client_fact_append_result_get_mutation_class
  (const WylClientFactAppendResult * result);
const gchar *wyl_client_fact_append_result_get_degraded_class
  (const WylClientFactAppendResult * result);
gint64 wyl_client_fact_append_result_get_committed_row_delta
  (const WylClientFactAppendResult * result);
gint64 wyl_client_fact_append_result_get_logical_byte_delta
  (const WylClientFactAppendResult * result);
guint64 wyl_client_fact_append_result_get_engine_generation
  (const WylClientFactAppendResult * result);
void wyl_client_service_credential_operation_reconcile_request_clear
  (WylClientServiceCredentialOperationReconcileRequest * request);
void wyl_client_service_credential_operation_reconcile_result_clear
  (WylClientServiceCredentialOperationReconcileResult * result);
/*
 * Reconciles one exact service credential issue/rotate request against the
 * server's terminal operation-fence contract. The request must carry the
 * canonical request id and exact target values; the result is fully owned by
 * the caller and must be cleared with the matching helper.
 */
wyrelog_error_t wyl_client_service_credential_operation_reconcile
  (WylClient * client,
    const WylClientServiceCredentialOperationReconcileRequest * request,
    WylClientServiceCredentialOperationReconcileResult * out_result);
wyrelog_error_t wyl_client_service_credential_operation_reconcile_for_tenant
  (WylClient * client, const gchar * target_tenant,
    const WylClientServiceCredentialOperationReconcileRequest * request,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialOperationReconcileResult * out_result);

void wyl_client_service_credential_operation_status_entry_clear
  (WylClientServiceCredentialOperationStatusEntry * entry);
void wyl_client_service_credential_operation_status_list_clear
  (WylClientServiceCredentialOperationStatusList * list);
/*
 * Lists the caller tenant's durable service-credential operations. The result
 * is fully owned by the caller and must be cleared with the matching helper;
 * an empty operation surface reports zero entries rather than an error. The
 * guarded-session context (guard_timestamp, guard_loc_class, guard_risk) is
 * required and is validated locally before any request is sent.
 */
wyrelog_error_t wyl_client_service_credential_operation_status_list
  (WylClient * client, gint64 guard_timestamp, const gchar * guard_loc_class,
    gint64 guard_risk,
    WylClientServiceCredentialOperationStatusList * out_list);
wyrelog_error_t
wyl_client_service_credential_operation_status_list_for_tenant
  (WylClient * client, const gchar * target_tenant,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialOperationStatusList * out_list);
/*
 * Drives server-side recovery for one durable operation identified by its
 * canonical request id and returns the resulting record, including the
 * classified recovery outcome. An unknown or cross-tenant id maps to
 * WYRELOG_E_NOT_FOUND. The entry is fully owned by the caller. The
 * guarded-session context (guard_timestamp, guard_loc_class, guard_risk) is
 * required and is validated locally before any request is sent.
 */
wyrelog_error_t wyl_client_service_credential_operation_recover
  (WylClient * client, const gchar * request_id, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialOperationStatusEntry * out_entry);
wyrelog_error_t wyl_client_service_credential_operation_recover_for_tenant
  (WylClient * client, const gchar * target_tenant,
    const gchar * request_id, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialOperationStatusEntry * out_entry);

gchar *wyl_audit_iter_dup_query_filter (const WylAuditIter * iter);
gchar *wyl_audit_iter_dup_request_uri (const WylAuditIter * iter);
WylAuditEvent *wyl_audit_iter_ref_event (const WylAuditIter * iter);
wyrelog_error_t wyl_audit_iter_next (WylAuditIter * iter,
    gboolean * out_has_next);

/* Tenant / event */
/*
 * Binds |client| to the named tenant for subsequent guarded HTTP
 * calls. The selected tenant must match the tenant already carried by
 * the authenticated client credentials; mismatches fail closed with
 * WYRELOG_E_INVALID and leave the client's tenant binding unchanged.
 */
wyrelog_error_t wyl_client_tenant_select (WylClient * client,
    const gchar * tenant);
wyrelog_error_t wyl_client_event_emit (WylClient * client,
    const gchar * event_kind, const gchar * event_payload_json);

/* Meta */
const gchar *wyrelog_client_version_string (void);

typedef struct
{
  gchar *subject;
  gchar *state;
  gint64 created_at_us;
  gint64 updated_at_us;
} WylClientUser;
typedef struct { WylClientUser *items; gsize len; } WylClientUserList;
typedef struct
{
  gchar *subject;
  gchar *fingerprint;
  gchar **tenants;
  guint64 permission_count;
  guint64 data_bytes;
  gchar *unsealed;
  gchar *blockers;
} WylClientUserDeletePreview;
void wyl_client_user_list_clear (WylClientUserList *value);
void wyl_client_user_delete_preview_clear (WylClientUserDeletePreview *value);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylClientUserList, wyl_client_user_list_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylClientUserDeletePreview, wyl_client_user_delete_preview_clear)
wyrelog_error_t wyl_client_user_list (WylClient *client, gint64 timestamp, const gchar *loc, gint64 risk, WylClientUserList *out);
wyrelog_error_t wyl_client_user_create (WylClient *client, const gchar *subject, const gchar *request_id, gint64 timestamp, const gchar *loc, gint64 risk);
wyrelog_error_t wyl_client_user_disable (WylClient *client, const gchar *subject, const gchar *request_id, gint64 timestamp, const gchar *loc, gint64 risk);
wyrelog_error_t wyl_client_user_delete_preview (WylClient *client, const gchar *subject, const gchar *request_id, gint64 timestamp, const gchar *loc, gint64 risk, WylClientUserDeletePreview *out);
wyrelog_error_t wyl_client_user_delete (WylClient *client, const gchar *subject, const gchar *request_id, const gchar *fingerprint, gint64 timestamp, const gchar *loc, gint64 risk);

G_END_DECLS;

G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylClientDecision, wyl_client_decision_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylClientFactAppendResult,
    wyl_client_fact_append_result_free)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServiceCredentialOperationReconcileRequest,
    wyl_client_service_credential_operation_reconcile_request_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServiceCredentialOperationReconcileResult,
    wyl_client_service_credential_operation_reconcile_result_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServiceCredential, wyl_client_service_credential_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServiceCredentialList, wyl_client_service_credential_list_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServiceCredentialHandoffReceipt,
    wyl_client_service_credential_handoff_receipt_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServiceTokenResult, wyl_client_service_token_result_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientDataCredential, wyl_client_data_credential_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientDataCredentialList, wyl_client_data_credential_list_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientDataCredentialSecretResult,
    wyl_client_data_credential_secret_result_clear)
G_DEFINE_AUTOPTR_CLEANUP_FUNC
  (WylClientServiceCredentialOperationReconcileRequest,
    wyl_client_service_credential_operation_reconcile_request_clear)
G_DEFINE_AUTOPTR_CLEANUP_FUNC
  (WylClientServiceCredentialOperationReconcileResult,
    wyl_client_service_credential_operation_reconcile_result_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServiceCredentialOperationStatusEntry,
    wyl_client_service_credential_operation_status_entry_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServiceCredentialOperationStatusList,
    wyl_client_service_credential_operation_status_list_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientFactGraphStatus, wyl_client_fact_graph_status_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientFactStatus, wyl_client_fact_status_clear)
G_DEFINE_AUTOPTR_CLEANUP_FUNC
  (WylClientFactStatus, wyl_client_fact_status_free)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientFactGraphVerification, wyl_client_fact_graph_verification_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientFactForgetResult, wyl_client_fact_forget_result_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientGraph, wyl_client_graph_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientGraphList, wyl_client_graph_list_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientFactSchemaStatus, wyl_client_fact_schema_status_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientFactRulePack, wyl_client_fact_rule_pack_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientFactRulePackRejection, wyl_client_fact_rule_pack_rejection_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientTenant, wyl_client_tenant_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientTenantList, wyl_client_tenant_list_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServicePrincipal, wyl_client_service_principal_clear)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC
  (WylClientServicePrincipalList, wyl_client_service_principal_list_clear)
