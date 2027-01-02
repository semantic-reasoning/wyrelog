/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "daemon/http.h"

#ifdef WYL_HAS_DAEMON_HTTP
#include <errno.h>
#include <sodium.h>
#include <string.h>
#ifdef G_OS_WIN32
#include <io.h>
#include <winsock2.h>
#else
#include <unistd.h>
#include <sys/socket.h>
#include <glib-unix.h>
#endif

#include "daemon/auth-registry-private.h"
#include "daemon/http-guards-private.h"
#include "daemon/http-ingress-private.h"
#include "daemon/http-body-limit-private.h"
#include "daemon/service-credential-handoff-private.h"
#include "daemon/delta.h"
#include "daemon/fact-status.h"
#include "wyrelog/wyrelog.h"
#include "wyrelog/auth/jwt-private.h"
#include "wyrelog/auth/mfa-enrollment-private.h"
#include "wyrelog/auth/service-exchange-limiter-private.h"
#include "wyrelog/auth/service-exchange-private.h"
#include "wyrelog/auth/service-credential-private.h"
#include "wyrelog/auth/service-auth-coordination-private.h"
#include "wyrelog/auth/totp.h"
#include "wyrelog/audit/event-private.h"
#include "wyrelog/policy/store-private.h"
#ifdef WYL_TEST_DAEMON_HTTP
#include "wyrelog/wyl-session-layout-private.h"
#endif
#ifdef WYL_HAS_FACT_STORE
#include "wyrelog/fact/graph-seal-private.h"
#include "wyrelog/fact/graph-locator-private.h"
#include "wyrelog/fact/query-private.h"
#include "wyrelog/fact/replay-private.h"
#include "wyrelog/fact/schema-private.h"
#include "wyrelog/fact/store-private.h"
#include "wyrelog/fact/store-open-private.h"
#include "wyrelog/fact/offline-backup-bundle-private.h"
#include "wyrelog/fact/offline-restore-dry-run-private.h"
#include "wyrelog/fact/offline-restore-begin-private.h"
#include "wyrelog/fact/offline-restore-prepare-private.h"
#include "wyrelog/fact/offline-restore-rollback-private.h"
#include "wyrelog/fact/offline-restore-resume-private.h"
#include "wyrelog/fact/offline-restore-commit-authority-private.h"
#include "wyrelog/fact/offline-restore-journal-store-private.h"
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
#include "wyrelog/fact/provisioning-run-private.h"
#endif
#include "wyrelog/auth/service-credential-operation-coordinator-private.h"
#include "wyrelog/auth/service-credential-operation-coordinator-recovery-private.h"
#include "wyrelog/auth/service-credential-operation-coordinator-status-private.h"
#include "wyrelog/auth/service-credential-operation-coordinator-storage-private.h"
#include "wyrelog/auth/service-credential-operation-storage-private.h"
#endif
#include "wyrelog/wyl-common-private.h"
#include "wyrelog/wyl-decide-private.h"
#include "wyrelog/wyl-handle-private.h"
#include "wyrelog/wyl-session-private.h"
#include "wyrelog/wyl-id-private.h"
#include "wyrelog/wyl-keyprovider-file-private.h"
#include "wyrelog/wyl-request-id-private.h"
#include "wyrelog/wyl-fsm-permission-scope-private.h"
#include "wyrelog/wyl-fsm-session-private.h"
#include "wyrelog/wyl-permission-scope-private.h"
#include "wyrelog/wyl-log-private.h"

#define WYL_DAEMON_JWT_ISSUER "wyrelogd"
#define WYL_DAEMON_JWT_AUDIENCE "wyrelog-client"
#define WYL_DAEMON_JWT_KEY_ID "__wr_default_hs256"
#define WYL_DAEMON_JWT_KEY_LEN 32
#define WYL_DAEMON_JWT_EPOCH_LEN 16
#define WYL_DAEMON_JWT_KEYPROVIDER_LABEL "wyrelog.jwt.hs256.root.v1"
#define WYL_DAEMON_JWT_BOOT_EPOCH_CONTEXT "wyrelog.jwt.hs256.boot_epoch.v1"
#define WYL_DAEMON_REFRESH_TTL_SECONDS 86400
#define WYL_DAEMON_REFRESH_GRACE_SECONDS 30
#define WYL_DAEMON_MFA_ENROLL_TTL_SECONDS 300
#define WYL_DAEMON_REQUEST_ID_HEADER "X-Wyrelog-Request-Id"
#define WYL_DAEMON_REQUEST_ID_DATA "wyl-daemon-request-id"
#define WYL_DAEMON_REQUEST_ID_ATTEMPTED_DATA "wyl-daemon-request-id-attempted"
#define WYL_DAEMON_POLICY_WRITE_DATA "wyl-daemon-policy-write"
/* One-shot qdata stamped on a SoupServerMessage when its policy WRITE
 * acquisition was cancelled (client disconnect or daemon shutdown) rather than
 * granted.  set_json_error() consumes it to map the abandoned request onto the
 * correct terminal disposition. */
#define WYL_DAEMON_POLICY_WRITE_CANCEL_DATA "wyl-daemon-policy-write-cancel"
#define WYL_FACT_LOGICAL_QUOTA_SETTLE_BUSY_RETRIES 8u
#define WYL_FACT_LOGICAL_QUOTA_SETTLE_BUSY_DELAY_US 1000u

/*
 * Stable HTTP wire-format error codes for the tenant gate. They are
 * emitted as the "error" field of the JSON error body produced by
 * set_json_error():
 *
 *   tenant_invalid  - 400. The request carries a tenant query
 *                     parameter (or login body field) whose value is
 *                     not a tenant this daemon recognises.
 *   tenant_sealed   - 400. The request carries a tenant that exists
 *                     but is sealed and cannot accept new work.
 *   tenant_denied   - 403. The authenticated principal's tenant does
 *                     not match the tenant declared on the request.
 *                     Distinct from tenant_invalid so callers can
 *                     distinguish "your request was malformed" from
 *                     "your credentials are not for this tenant".
 *
 * These constants are HTTP wire strings only; they intentionally do
 * NOT extend the wyrelog_error_t enum.
 */
#define WYL_DAEMON_ERR_TENANT_INVALID "tenant_invalid"
#define WYL_DAEMON_ERR_TENANT_DENIED  "tenant_denied"
#define WYL_DAEMON_ERR_TENANT_SEALED  "tenant_sealed"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_AUTH_REQUIRED \
  "service_credential_operation_reconcile_auth_required"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_INVALID \
  "invalid_service_credential_operation_reconcile_request"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_DENIED \
  "service_credential_operation_reconcile_denied"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED \
  "service_credential_operation_reconcile_failed"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_UNAVAILABLE \
  "service_credential_operation_reconcile_unavailable"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_AUTH_REQUIRED \
  "service_credential_operation_status_auth_required"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_INVALID \
  "invalid_service_credential_operation_status_request"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_DENIED \
  "service_credential_operation_status_denied"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_FAILED \
  "service_credential_operation_status_failed"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_UNAVAILABLE \
  "service_credential_operation_status_unavailable"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_AUTH_REQUIRED \
  "service_credential_operation_recover_auth_required"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_INVALID \
  "invalid_service_credential_operation_recover_request"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_DENIED \
  "service_credential_operation_recover_denied"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_FAILED \
  "service_credential_operation_recover_failed"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_UNAVAILABLE \
  "service_credential_operation_recover_unavailable"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_NOT_FOUND \
  "service_credential_operation_recover_not_found"
#define WYL_DAEMON_ERR_SERVICE_TOKEN_INVALID \
  "invalid_service_token_request"
#define WYL_DAEMON_ERR_SERVICE_TOKEN_DENIED \
  "service_token_denied"
#define WYL_DAEMON_ERR_SERVICE_TOKEN_AUTH_REQUIRED \
  "service_token_auth_required"
#define WYL_DAEMON_ERR_SERVICE_TOKEN_RATE_LIMITED \
  "service_token_rate_limited"
#define WYL_DAEMON_ERR_SERVICE_TOKEN_FAILED \
  "service_token_failed"
#define WYL_DAEMON_ERR_OPERATION_REQUEST_CONFLICT \
  "operation_request_conflict"
#define WYL_DAEMON_ERR_SERVICE_PRINCIPAL_AUTH_REQUIRED \
  "service_principal_auth_required"
#define WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID \
  "invalid_service_principal_request"
#define WYL_DAEMON_ERR_SERVICE_PRINCIPAL_DENIED \
  "service_principal_denied"
#define WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED \
  "service_principal_failed"
#define WYL_DAEMON_ERR_SERVICE_PRINCIPAL_NOT_FOUND \
  "service_principal_not_found"
#define WYL_DAEMON_ERR_SERVICE_PRINCIPAL_EXISTS \
  "service_principal_exists"
#define WYL_DAEMON_ERR_SERVICE_PRINCIPAL_CONFLICT \
  "service_principal_conflict"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_AUTH_REQUIRED \
  "service_credential_auth_required"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID \
  "invalid_service_credential_request"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED \
  "service_credential_denied"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED \
  "service_credential_failed"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_CONFLICT \
  "service_credential_conflict"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND \
  "service_credential_not_found"
#define WYL_DAEMON_ERR_SERVICE_CREDENTIAL_UNAVAILABLE \
  "service_credential_unavailable"
#define WYL_DAEMON_ERR_SERVICE_AUTHORITY_AUTH_REQUIRED \
  "service_authority_auth_required"
#define WYL_DAEMON_ERR_SERVICE_AUTHORITY_INVALID \
  "invalid_service_authority_request"
#define WYL_DAEMON_ERR_SERVICE_AUTHORITY_DENIED \
  "service_authority_denied"
#define WYL_DAEMON_ERR_SERVICE_AUTHORITY_FAILED \
  "service_authority_failed"
#define WYL_DAEMON_SERVICE_RESPONSE_AUTHORITY_DATA \
  "wyl-daemon-service-response-authority"

typedef gchar WylSensitiveChar;

static void
wyl_sensitive_string_free (WylSensitiveChar *value)
{
  if (value == NULL)
    return;
  sodium_memzero (value, strlen (value));
  g_free (value);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylSensitiveChar, wyl_sensitive_string_free);

typedef struct
{
  gchar *value;
#ifdef WYL_TEST_DAEMON_HTTP
  const gchar *expected_for_test;
  gboolean *matched_for_test;
  gboolean *zeroed_for_test;
#endif
} WylSensitiveServiceTokenSecret;

static void
wyl_sensitive_service_token_secret_clear (WylSensitiveServiceTokenSecret *secret)
{
  if (secret == NULL)
    return;
  if (secret->value != NULL) {
    gsize len = strlen (secret->value);
#ifdef WYL_TEST_DAEMON_HTTP
    if (secret->expected_for_test != NULL
        && secret->matched_for_test != NULL) {
      gsize expected_len = strlen (secret->expected_for_test);
      *secret->matched_for_test = len == expected_len
          && sodium_memcmp (secret->value, secret->expected_for_test, len) == 0;
    }
#endif
    sodium_memzero (secret->value, len);
#ifdef WYL_TEST_DAEMON_HTTP
    if (secret->zeroed_for_test != NULL)
      *secret->zeroed_for_test = sodium_is_zero
            ((const unsigned char *) secret->value, len + 1);
#endif
    g_free (secret->value);
  }
  sodium_memzero (secret, sizeof *secret);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylSensitiveServiceTokenSecret,
    wyl_sensitive_service_token_secret_clear);

typedef struct
{
  gchar *jti;
  gchar *session_id;
  gchar *subject;
  gchar *tenant;
  gchar *key_id;
  wyl_session_auth_method_t auth_method;
  gchar *credential_id;
  guint64 credential_generation;
  gboolean revoked;
  gint64 issued_at;
  gint64 expires_at;
} WylAccessTokenState;

typedef struct
{
  const gchar *session_id;
  GPtrArray *token_ids;
} WylSessionTokenCollect;

typedef struct
{
  gchar *session_id;
  gchar *actor;
  gchar *tenant;
  gboolean bearer;
  /*
   * TRUE only after resolve_bearer_session's SERVICE branch has FULLY
   * validated a live service (svc:) bearer (token-exact, live session
   * active + SERVICE_CREDENTIAL, full live-field equality, registry
   * ACTIVE + reservation match). Threaded into wyl_decide via
   * wyl_decide_req_set_service_bearer_authenticated so the transient
   * principal_state fact (#740 WALL 1) is injected ONLY for a genuine
   * validated service bearer. Zero-init at every site and reset by
   * wyl_daemon_auth_context_clear, so it can never read TRUE from
   * uninitialised memory. Never set on the human or session-token path.
   */
  gboolean service_authenticated;
  /* Held from bearer resolution through the service decision. */
  WylServiceAuthReadLease *service_lease;
  /* #1475: set only when the bearer is a data credential's.  The actor is
   * then the credential id, never a user, and the credential is what the
   * per-use checks read. */
  WylDataCredentialInfo *data_credential;
} WylDaemonAuthContext;

/* The shared authorizer checks declared data scope before permitting use.
 * Remote listeners also restrict which bearer kind can reach a handler. */
typedef enum
{
  WYL_DAEMON_BEARER_ADMIT_PRINCIPALS = 0,
  WYL_DAEMON_BEARER_ADMIT_DATA_CREDENTIAL,
  WYL_DAEMON_BEARER_ADMIT_REMOTE_HUMAN,
  WYL_DAEMON_BEARER_ADMIT_REMOTE_DATA,
} WylDaemonBearerAdmission;

typedef struct _WylHumanRefreshResult
{
  gint ref_count;
  gchar *access_token;
  gchar *refresh_token;
} WylHumanRefreshResult;

typedef struct
{
  gchar *token;
  gchar *session_id;
  gchar *subject;
  gchar *tenant;
  WylHumanRefreshResult *successor;
  gboolean consumed;
  gboolean rotating;
  gboolean revoked;
  guint64 epoch;
  guint64 rotation_claim;
  gint64 issued_at;
  gint64 expires_at;
  gint64 consumed_at;
  wyl_session_auth_method_t auth_method;
} WylRefreshTokenState;

typedef enum
{
  WYL_HUMAN_REFRESH_DECISION_DENY = 0,
  WYL_HUMAN_REFRESH_DECISION_AVAILABLE,
  WYL_HUMAN_REFRESH_DECISION_COMMITTED_GRACE,
  WYL_HUMAN_REFRESH_DECISION_REUSE,
} WylHumanRefreshDecision;

typedef struct
{
  gchar *challenge;
  gchar *session_id;
  gchar *actor;
  gchar *subject;
  guint8 secret[WYL_TOTP_SEED_BYTES];
  gint64 expires_at_monotonic_us;
} WylMfaEnrollChallenge;

#ifdef WYL_TEST_DAEMON_HTTP
typedef struct
{
  guint64 selected;
  guint64 terminal_entries;
} WylDaemonExactRouteProbe;

typedef struct
{
  GMutex mutex;
  GCond changed;
  guint64 generation;
  WylDaemonRefreshPhase phase;
  gboolean armed;
  gboolean entered;
  gboolean released;
} WylHumanRefreshTestLatch;

typedef struct
{
  GMutex mutex;
  GCond changed;
  guint64 generation;
  gboolean armed;
  gboolean claimed;
  gboolean entered;
  gboolean released;
  gboolean aborted;
} WylPolicyWriteAcquireTestLatch;
#endif

typedef enum
{
  WYL_TENANT_RECOVERY_CREATE = 1,
  WYL_TENANT_RECOVERY_UNSEAL,
  WYL_TENANT_RECOVERY_SEAL,
} WylTenantRecoveryOperation;

typedef enum
{
  WYL_TENANT_RECOVERY_PENDING = 1,
  WYL_TENANT_RECOVERY_CLAIMED,
} WylTenantRecoveryState;

typedef struct
{
  gint ref_count;
  WylHandle *handle;
  guint64 id;
  WylTenantRecoveryOperation operation;
  gchar *tenant;
  gboolean expected_active;
  gchar *creator_subject;
  gchar *audit_id;
  gint64 audit_created_at_us;
  gchar *audit_subject;
  gchar *audit_action;
  gchar *audit_resource;
  gchar *audit_deny_reason;
  gchar *audit_deny_origin;
  gchar *audit_request_id;
  wyl_decision_t audit_decision;
  guint32 receipt_version;
  gchar *receipt_request_id;
  gchar *receipt_actor;
  guint8 receipt_fingerprint[WYL_SERVICE_RETIREMENT_FINGERPRINT_BYTES];
  guint64 recorded_lifecycle_generation;
  guint64 recorded_sealed_generation;
  gboolean invalidation_completed;
} WylTenantRecoveryDescriptor;

#ifdef WYL_TEST_DAEMON_HTTP
static gint tenant_recovery_descriptor_allocations;
static gint tenant_recovery_descriptor_frees;
#endif

static void
tenant_recovery_descriptor_unref (WylTenantRecoveryDescriptor *descriptor)
{
  if (descriptor == NULL || !g_atomic_int_dec_and_test (&descriptor->ref_count))
    return;
  g_clear_object (&descriptor->handle);
  g_free (descriptor->tenant);
  g_free (descriptor->creator_subject);
  g_free (descriptor->audit_id);
  g_free (descriptor->audit_subject);
  g_free (descriptor->audit_action);
  g_free (descriptor->audit_resource);
  g_free (descriptor->audit_deny_reason);
  g_free (descriptor->audit_deny_origin);
  g_free (descriptor->audit_request_id);
  g_free (descriptor->receipt_request_id);
  g_free (descriptor->receipt_actor);
  sodium_memzero (descriptor->receipt_fingerprint,
      sizeof descriptor->receipt_fingerprint);
#ifdef WYL_TEST_DAEMON_HTTP
  g_atomic_int_inc (&tenant_recovery_descriptor_frees);
#endif
  g_free (descriptor);
}

static WylTenantRecoveryDescriptor *
tenant_recovery_descriptor_ref (WylTenantRecoveryDescriptor *descriptor)
{
  if (descriptor != NULL)
    g_atomic_int_inc (&descriptor->ref_count);
  return descriptor;
}

typedef struct
{
  WylTenantRecoveryDescriptor *descriptor;
  WylTenantRecoveryState state;
} WylTenantRecoverySlot;

static void
tenant_recovery_slot_free (WylTenantRecoverySlot *slot)
{
  if (slot == NULL)
    return;
  tenant_recovery_descriptor_unref (slot->descriptor);
  g_free (slot);
}

typedef struct _WylDaemonHttpContext
{
  gint ref_count;
  WylHandle *handle;
  WylDaemonRuntime *runtime;
  WylServiceAuthRegistry *service_auth_registry;
  guint8 access_token_secret[WYL_DAEMON_JWT_KEY_LEN];
  gchar *access_token_key_id;
  gboolean access_token_secret_ready;
#ifdef WYL_HAS_AUDIT
  guint8 service_token_limiter_key[crypto_generichash_KEYBYTES];
  gboolean service_token_limiter_key_ready;
  WylServiceExchangeLimiter *service_token_limiter;
  /* Keys the session handles /audit/events shows in place of session ids;
   * random per context, so a handle never outlives the ids it hides. */
  guint8 audit_session_handle_key[crypto_generichash_KEYBYTES];
#endif
  gboolean production_mode;
  WylDaemonProfile profile;
  gchar *policy_keyprovider_path;
  gchar *fact_root;
  /* Optional owner-only roots for the escrow credential handoff. NULL when
   * the deployment leaves them unset; the handoff surface then reports
   * unavailable rather than failing. No route consumes them yet. */
  gchar *operation_root;
  gchar *credential_publication_root;
  gchar *system_url;
  gchar *event_spool_dir;
  guint event_queue_limit;
  const gchar *remote_data_transport;
  GHashTable *sessions_by_id;
  /* SHA-256(client secret) -> owned human session. Never keyed by identity. */
  GHashTable *sessions_by_digest;
  GHashTable *access_tokens_by_jti;
  GHashTable *refresh_tokens_by_token;
  GHashTable *mfa_enroll_challenges;
  GMainContext *dispatch_context;
  GSource *service_auth_retirement_source;
  GCond service_auth_maintenance_changed;
  guint service_auth_maintenance_inflight;
  gboolean service_auth_maintenance_suspended;
#ifdef WYL_HAS_AUDIT
  WylServiceExchangeLimiter *service_exchange_limiter;
  WylServiceExchangeLimiter *remote_data_exchange_limiter;
  WylServiceExchangeLimiter *remote_data_exchange_source_limiter;
  WylServiceExchangeLimiter *remote_data_operation_source_limiter;
  WylServiceExchangeLimiter *remote_data_operation_credential_limiter;
  gboolean remote_data_writes;
#endif
  /*
   * Set of internal session IDs that have entered the logout
   * teardown path. Once a session is in this set, both
   * wyl_daemon_http_context_store_access_token and _store_refresh_token
   * refuse to insert any new state for that session, closing the
   * window in which an /auth/refresh that already passed the
   * lock-protected revoked-state check could mint a fresh access
   * or refresh token after the logout's revoke pass had already
   * snapshotted the existing tokens. Entries are added under
   * ctx->lock during logout teardown and live for the lifetime of
   * the context.
   */
  GHashTable *revoked_session_ids;
  GMutex lock;
  guint64 auth_epoch;
  guint64 key_epoch;
  guint64 next_refresh_epoch;
  guint64 next_refresh_claim;
  guint64 next_tenant_recovery_id;
  WylTenantRecoverySlot *tenant_recovery;
  /* Wall-clock seconds, clamped monotonically for service JWT lifetime. */
  gint64 service_auth_clock_floor;
  /* #1475: the data-credential clock, in microseconds, never runs back. */
  gint64 data_credential_clock_floor_us;
  gboolean shutting_down;
  /* Registry of the request cancellables of policy WRITEs that may currently be
   * parked in the coordination acquire.  wyl_daemon_http_context_terminalize()
   * walks it and cancels each directly so a daemon shutdown never strands a
   * parked writer.  A direct per-request cancel (the same operation the
   * disconnect watcher performs) avoids g_cancellable_connect() on a shared
   * cancellable, whose signal emission races the per-request disconnect.
   * Protected by ctx->lock; holds no reference to the stack-owned writes, which
   * insert on acquire and remove under the lock before their frame unwinds. */
  GHashTable *policy_write_active;
  /* Single daemon-owned off-thread watcher that detects client disconnects on
   * parked policy WRITE requests.  A parked acquire freezes the server main
   * loop, so the socket-HUP watch has to run on a private context/thread.
   * Created eagerly in context-new, quit+joined in the final unref. */
  GThread *policy_write_watcher_thread;
  GMainContext *policy_write_watcher_context;
  GMainLoop *policy_write_watcher_loop;
  /* Completion signal for a marshaled arm/disarm op, waited on under ctx->lock.
   * ctx->lock's GMutex is the one synchronization primitive ThreadSanitizer
   * models here, so the handshake it anchors is provably race-free. */
  GCond policy_write_watch_changed;
#ifdef WYL_TEST_DAEMON_HTTP
  guint service_auth_retirement_ticks;
  gboolean service_auth_clock_injected;
  gint64 service_auth_clock_now;
  gint64 data_credential_clock_offset_us;
  gboolean refresh_clock_injected;
  gint64 refresh_clock_now;
  WylDaemonServiceResolverCheckpoint resolver_checkpoint;
  gpointer resolver_checkpoint_data;
  WylDaemonManagementReauthorizationCheckpoint
      management_reauthorization_checkpoint;
  gpointer management_reauthorization_checkpoint_data;
  WylDaemonRetirementResponseCheckpoint *retirement_response_checkpoint;
  gpointer retirement_response_checkpoint_data;
  void (*rotate_write_checkpoint) (gpointer data);
  gpointer rotate_write_checkpoint_data;
  WylDaemonPolicyWriteFinalizeFault policy_write_finalize_fault;
  WylDaemonPolicyWriteAcquireFault policy_write_acquire_fault;
  guint policy_write_acquire_fault_hits;
  /* Latches the reason (WylDaemonPolicyWriteCancel) of the most recent
  * cancelled policy WRITE acquisition so lifecycle tests can observe the
  * disconnect/shutdown path without depending on response delivery. */
  gint policy_write_last_cancel_reason;
  /* 1 when the most recent policy WRITE actually created a disconnect watch,
   * 0 when arming bailed out early (no watcher context, no socket, or a failed
   * dup).  A silent bail leaves the request unwatched, which is indistinguishable
   * from a watch that armed but never observed the peer's EOF unless the two are
   * recorded apart. */
  gint policy_write_last_watch_armed;
  guint policy_write_terminal_entries;
  guint64 policy_write_finalize_generation;
  WylDaemonPolicyWriteFinalizeSnapshot policy_write_finalize_snapshot;
  GCond policy_write_finalize_changed;
  WylPolicyWriteAcquireTestLatch policy_write_acquire_latch;
  gboolean fail_next_retirement_latch;
  gboolean fail_next_resolver_read_release;
  WylDaemonRetainedResolverReleaseFault
      fail_next_retained_resolver_release;
  GThread *retained_resolver_owner_thread;
  GThread *retained_resolver_release_thread;
  gboolean fail_next_decide_authority_handoff;
  gboolean fail_next_fact_op_audit;
  GPtrArray *fact_lifecycle_audit_records;
#if defined(WYL_HAS_FACT_STORE) && defined(WYL_TEST_HANDLE_SEAMS)
  WylDaemonFactStoreSetupForTest next_fact_store_setup;
  gpointer next_fact_store_setup_data;
#endif
  gboolean fail_next_tenant_lifecycle_audit_insert;
  gboolean fail_next_tenant_lifecycle_audit_append;
  gboolean fail_next_tenant_creator_grant;
  gboolean fail_next_tenant_creator_event;
  gboolean fail_next_tenant_creator_receipt_verification;
  gboolean fail_next_tenant_lifecycle_verification;
  guint fail_next_self_arm_fault_perm;
  WylDaemonSelfArmRowFault fail_next_self_arm_row_fault;
  gboolean fail_next_self_arm_verify;
  gboolean fail_next_self_arm_verify_persistent;
  guint tenant_create_publication_attempts;
  guint tenant_create_noop_fault_discards;
  gboolean fail_next_tenant_seal_verification;
  gboolean fail_next_tenant_seal_write_release;
  gboolean fail_next_tenant_recovery_repair;
  void (*tenant_recovery_install_checkpoint) (gpointer data);
  gpointer tenant_recovery_install_checkpoint_data;
  void (*tenant_recovery_claim_checkpoint) (gpointer data);
  gpointer tenant_recovery_claim_checkpoint_data;
  guint resolver_terminal_entries;
  guint refresh_handler_entries;
  guint refresh_dispatch_owned;
  guint refresh_dispatch_wrong;
  guint refresh_access_id_successes;
  guint refresh_jwt_sign_attempts;
  guint refresh_jwt_sign_successes;
  guint refresh_token_id_successes;
  guint refresh_publications;
  gboolean fail_next_refresh_publication;
  WylDaemonRefreshFault refresh_fault;
  WylDaemonServicePublicationFault service_publication_fault;
  gchar *last_service_publication_token;
  WylSession *last_service_publication_session;
  guint service_response_wipe_count;
  gboolean service_response_last_canary_seen;
  gboolean service_response_last_all_zero;
  guint data_credential_response_wipe_count;
  gboolean data_credential_response_last_secret_seen;
  gboolean data_credential_response_last_all_zero;
  gboolean fail_next_data_credential_audit;
  WylDaemonServiceResponseAuthoritySnapshot service_response_authority;
  WylDaemonServiceResponseCheckpoint service_response_checkpoint;
  gpointer service_response_checkpoint_data;
  WylDaemonServiceResponseRetireCheckpoint service_response_retire_checkpoint;
  gpointer service_response_retire_checkpoint_data;
  void (*service_due_write_checkpoint) (gpointer data);
  gpointer service_due_write_checkpoint_data;
  GPtrArray *refresh_generated_ids;
  GHashTable *exact_route_probes;
  guint prefix_route_registrations;
  guint raw_singleton_route_registrations;
  guint exact_route_registrations;
  guint login_handler_entries;
  guint mfa_verify_handler_entries;
  guint mfa_enroll_start_handler_entries;
  guint mfa_enroll_confirm_handler_entries;
  guint logout_handler_entries;
  guint profile_events_handler_entries;
  guint profile_events_ingestions;
  WylHumanRefreshTestLatch refresh_latch;
  /* Test-only escrow publication backend injection. When set, the service
   * credential issue/rotate handlers pass these into the handoff module context
   * so focused tests drive a mock owner-publication backend instead of the real
   * filesystem publication semantics. Production carries no override surface. */
  const WyctlPublicationBackendVTable *publication_override;
  gpointer publication_override_data;
#endif
} WylDaemonHttpContext;

typedef enum
{
  WYL_SERVICE_RESPONSE_AUTHORITY_PENDING = 0,
  WYL_SERVICE_RESPONSE_AUTHORITY_FINISHED,
  WYL_SERVICE_RESPONSE_AUTHORITY_ABORTED,
  WYL_SERVICE_RESPONSE_AUTHORITY_CLEANUP_FAILED,
} WylServiceResponseAuthorityOutcome;

typedef struct
{
  WylDaemonHttpContext *ctx;
  WylHandle *handle;
  WylServiceAuthReservation reservation;
  gint outcome;
  gint activated;
} WylServiceResponseAuthority;

typedef struct
{
  WylDaemonHttpContext *ctx;
  gchar *text;
  gsize len;
} WylSensitiveServiceTokenResponse;

static void wyl_daemon_http_context_unref (gpointer data);
static WylDaemonHttpContext *wyl_daemon_http_context_ref
  (WylDaemonHttpContext * ctx);
#ifdef WYL_TEST_DAEMON_HTTP
static void service_response_test_checkpoint (WylDaemonHttpContext * ctx,
    gint phase, const WylServiceAuthReservation * reservation);
#endif

static void
wyl_sensitive_service_token_response_free
  (WylSensitiveServiceTokenResponse * response)
{
  if (response == NULL)
    return;
  if (response->text != NULL) {
#ifdef WYL_TEST_DAEMON_HTTP
    static const gchar canary[] = "{\"access_token\":";
    gboolean canary_seen = response->len >= sizeof canary - 1
        && memcmp (response->text, canary, sizeof canary - 1) == 0;
#endif
    sodium_memzero (response->text, response->len);
#ifdef WYL_TEST_DAEMON_HTTP
    gboolean all_zero = TRUE;
    for (gsize i = 0; i < response->len; i++)
      all_zero = all_zero && response->text[i] == '\0';
    if (response->ctx != NULL) {
      WylDaemonHttpContext *ctx = response->ctx;
      g_mutex_lock (&ctx->lock);
      ctx->service_response_wipe_count++;
      ctx->service_response_last_canary_seen = canary_seen;
      ctx->service_response_last_all_zero = all_zero;
      g_mutex_unlock (&ctx->lock);
    }
#endif
    g_free (response->text);
#ifdef WYL_TEST_DAEMON_HTTP
    service_response_test_checkpoint (response->ctx,
        WYL_DAEMON_SERVICE_RESPONSE_BODY_WIPED, NULL);
#endif
  }
  wyl_daemon_http_context_unref (response->ctx);
  sodium_memzero (response, sizeof *response);
  g_free (response);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylSensitiveServiceTokenResponse,
    wyl_sensitive_service_token_response_free);

typedef enum
{
  WYL_DAEMON_POLICY_WRITE_EMPTY = 0,
  WYL_DAEMON_POLICY_WRITE_ACTIVE,
  WYL_DAEMON_POLICY_WRITE_FINALIZED,
} WylDaemonPolicyWriteState;

/* Why a policy WRITE acquisition was cancelled.  Written by the off-thread
 * disconnect watcher and by the shutdown-cancellable callback, read on the
 * request thread; always accessed through g_atomic_int_{get,set}. */
typedef enum
{
  WYL_DAEMON_POLICY_WRITE_CANCEL_NONE = 0,
  WYL_DAEMON_POLICY_WRITE_CANCEL_CLIENT_DISCONNECT = 1,
  WYL_DAEMON_POLICY_WRITE_CANCEL_SHUTDOWN = 2,
} WylDaemonPolicyWriteCancel;

#define WYL_DAEMON_POLICY_WRITE_OWNER_TABLE(X) \
  X (KEY_ROTATION, key_rotation) \
  X (TEST_CONFIGURE, test_configure) \
  X (TEST_POLICY_WRITE, test_policy_write) \
  X (TENANT, tenant) \
  X (GRAPH_CREATE, graph_create) \
  X (GRAPH_SEAL, graph_seal) \
  X (SCHEMA_REGISTER, schema_register) \
  X (FACT_FORGET, fact_forget) \
  X (FACT_PUBLICATION, fact_publication) \
  X (DIRECT_PERMISSION, direct_permission) \
  X (PERMISSION_TRANSITION, permission_transition) \
  X (ROLE_MEMBERSHIP, role_membership) \
  X (OPERATION_RECONCILE, operation_reconcile) \
  X (OPERATION_RECOVER, operation_recover) \
  X (MFA_CONFIRM, mfa_confirm) \
  X (SELF_ARM, self_arm) \
  X (FACT_QUOTA_CONFIGURE, fact_quota_configure) \
  X (FACT_RESTORE, fact_restore) \
  X (RULE_PACK_REGISTER, rule_pack_register) \
  X (DATA_CREDENTIAL, data_credential) \
  X (FACT_PHYSICAL_QUOTA_RECOMPUTE, fact_physical_quota_recompute) \
  X (GRAPH_RECONCILE, graph_reconcile)

typedef enum
{
#define WYL_DAEMON_POLICY_WRITE_OWNER_ENUM(symbol, name) \
  WYL_DAEMON_POLICY_WRITE_OWNER_ ## symbol,
  WYL_DAEMON_POLICY_WRITE_OWNER_TABLE (WYL_DAEMON_POLICY_WRITE_OWNER_ENUM)
#undef WYL_DAEMON_POLICY_WRITE_OWNER_ENUM
  WYL_DAEMON_POLICY_WRITE_OWNER_COUNT,
} WylDaemonPolicyWriteOwner;

#ifdef WYL_HAS_FACT_STORE
enum
{
  WYL_DAEMON_POLICY_WRITE_ACTIVE_FACT_STORE = 1,
};
#else
enum
{
  WYL_DAEMON_POLICY_WRITE_ACTIVE_FACT_STORE = 0,
};
#endif

enum
{
  WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE = 1u << 0,
  WYL_DAEMON_POLICY_WRITE_OBSERVED_TRANSACTION = 1u << 1,
  WYL_DAEMON_POLICY_WRITE_OBSERVED_OPERATION_STORAGE = 1u << 2,
  WYL_DAEMON_POLICY_WRITE_OBSERVED_OPERATION_LOCK = 1u << 3,
  WYL_DAEMON_POLICY_WRITE_OBSERVED_FACT_STORE = 1u << 4,
  WYL_DAEMON_POLICY_WRITE_OBSERVED_MAINTENANCE = 1u << 5,
  WYL_DAEMON_POLICY_WRITE_OBSERVED_CONTEXT = 1u << 6,
  WYL_DAEMON_POLICY_WRITE_OBSERVED_REGISTRY = 1u << 7,
};

/* Heap-allocated, refcounted watch state shared between the request handler
* thread and the off-thread disconnect watcher.  It owns its own refs on the
* cancellable and the client socket, so the watcher operates entirely on this
* object and never dereferences the handler's stack WylDaemonPolicyWrite. */
typedef struct _PolicyWriteWatch PolicyWriteWatch;

typedef struct
{
  WylServiceAuthWriteLease *lease;
  WylHandle *handle;            /* borrowed while the lease keeps it alive */
  SoupServerMessage *message;   /* borrowed; owns only stack qdata identity */
  wyl_policy_store_t *store;    /* borrowed from the lease-owned pin */
  WylDaemonPolicyWriteState state;
  wyrelog_error_t finalize_rc;
  wyrelog_error_t primary_rc;
  gboolean primary_rc_recorded;
  WylDaemonPolicyWriteOwner owner;
  /* Request-scoped cancellation.  ctx is borrowed for the whole acquisition so
   * the auto-cleanup teardown can reach the active-write registry and the
   * shared watcher context.  cancellable is passed to the coordination acquire
   * so a disconnect/shutdown removes this request from the writer wait queue.
   * The disconnect watcher NEVER touches this stack struct: all state it shares
   * with the off-thread watcher lives in the refcounted heap PolicyWriteWatch,
   * so neither thread can dereference the other's freed memory. */
  WylDaemonHttpContext *ctx;    /* borrowed with the daemon context */
  GCancellable *cancellable;    /* +1 ref; the watch holds its own ref */
  GCancellable *parent_cancellable; /* borrowed replay deadline/cancel */
  PolicyWriteWatch *watch;      /* +1 ref; NULL for message-less writers */
  gboolean watch_disarmed;      /* handler-thread only: source already removed */
#ifdef WYL_TEST_DAEMON_HTTP
  WylDaemonHttpContext *test_ctx;       /* borrowed with the daemon context */
  guint observed_cleanup_resources;
#endif
} WylDaemonPolicyWrite;

static void
policy_write_parent_cancelled (GCancellable *parent, gpointer user_data)
{
  (void) parent;
  g_cancellable_cancel (G_CANCELLABLE (user_data));
}

static const gchar *
wyl_daemon_policy_write_owner_name (WylDaemonPolicyWriteOwner owner)
{
  static const gchar *const names[] = {
#define WYL_DAEMON_POLICY_WRITE_OWNER_NAME(symbol, name) \
  [WYL_DAEMON_POLICY_WRITE_OWNER_ ## symbol] = #name,
    WYL_DAEMON_POLICY_WRITE_OWNER_TABLE (WYL_DAEMON_POLICY_WRITE_OWNER_NAME)
#undef WYL_DAEMON_POLICY_WRITE_OWNER_NAME
  };
  G_STATIC_ASSERT (G_N_ELEMENTS (names)
      == WYL_DAEMON_POLICY_WRITE_OWNER_COUNT);
  return owner >= WYL_DAEMON_POLICY_WRITE_OWNER_KEY_ROTATION
         && owner < WYL_DAEMON_POLICY_WRITE_OWNER_COUNT ? names[owner] : "invalid";
}

static guint64
human_refresh_next_nonzero (guint64 *counter)
{
  guint64 value = (*counter)++;
  if (value == 0)
    value = (*counter)++;
  return value;
}

static void
wyl_daemon_policy_write_detach_message (WylDaemonPolicyWrite *write)
{
  if (write == NULL)
    return;
  if (write->message != NULL
      && g_object_get_data (G_OBJECT (write->message),
      WYL_DAEMON_POLICY_WRITE_DATA) == write)
    g_object_set_data (G_OBJECT (write->message),
        WYL_DAEMON_POLICY_WRITE_DATA, NULL);
  write->message = NULL;
}

/* ------------------------------------------------------------------------- */
/* Request-cancellable policy WRITE plumbing (#761).                          */
/*                                                                            */
/* LOAD-BEARING INVARIANT: client-disconnect detection is valid ONLY while an  */
/* acquire blocks the server main loop.  libsoup-3.6 dispatches handlers       */
/* synchronously on the single main-loop thread, so a request parked in the    */
/* coordination writer wait (g_cond_wait) freezes that thread and the watcher  */
/* below is the SOLE reader of the connection socket.  A 1-byte MSG_PEEK then   */
/* unambiguously distinguishes an orderly client EOF from a pipelined byte.     */
/* If the acquire is ever moved OFF the main loop, this peek races libsoup's    */
/* own reads and MUST be redesigned.                                           */

/* Register/deregister a request's cancellable in the shutdown-reachable set.
 * The set stores the GCancellable (a refcounted, thread-safe object), NEVER the
 * stack-owned write, so terminalize can wake a parked writer without ever
 * touching a handler thread's live struct.  Both run under ctx->lock so a
 * shutdown snapshot and a request's teardown are mutually ordered.
 * Registration returns FALSE if the daemon is already shutting down, in which
 * case the caller self-cancels on its own thread. */
static gboolean
policy_write_register_active (WylDaemonPolicyWrite *write)
{
  WylDaemonHttpContext *ctx = write->ctx;
  if (ctx == NULL || ctx->policy_write_active == NULL)
    return TRUE;
  gboolean registered = FALSE;
  g_mutex_lock (&ctx->lock);
  if (!ctx->shutting_down) {
    g_hash_table_add (ctx->policy_write_active,
        g_object_ref (write->cancellable));
    registered = TRUE;
  }
  g_mutex_unlock (&ctx->lock);
  return registered;
}

static void
policy_write_deregister_active (WylDaemonPolicyWrite *write)
{
  WylDaemonHttpContext *ctx = write->ctx;
  if (ctx == NULL || ctx->policy_write_active == NULL
      || write->cancellable == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  g_hash_table_remove (ctx->policy_write_active, write->cancellable);
  g_mutex_unlock (&ctx->lock);
}

/* Cancel every currently-parked policy WRITE for shutdown.  Snapshot the
 * registered cancellables under ctx->lock (reffing each so it survives a racing
 * teardown), then cancel outside the lock so the coordination wakeup (which
 * takes the authority mutex) never nests under ctx->lock.  Only GCancellables
 * are touched -- no write struct -- so there is no race with the handler
 * threads that own those structs.  The woken writer infers the SHUTDOWN reason
 * from its already-cancelled cancellable plus ctx->shutting_down. */
static void
policy_write_cancel_all_for_shutdown (WylDaemonHttpContext *ctx)
{
  if (ctx->policy_write_active == NULL)
    return;
  g_autoptr (GPtrArray) pending = g_ptr_array_new_with_free_func
        (g_object_unref);
  g_mutex_lock (&ctx->lock);
  GHashTableIter iter;
  gpointer key;
  g_hash_table_iter_init (&iter, ctx->policy_write_active);
  while (g_hash_table_iter_next (&iter, &key, NULL))
    g_ptr_array_add (pending, g_object_ref (key));
  g_mutex_unlock (&ctx->lock);
  for (guint i = 0; i < pending->len; i++)
    g_cancellable_cancel (g_ptr_array_index (pending, i));
}

#ifndef G_OS_WIN32
#ifndef G_IO_RDHUP
#define G_IO_RDHUP (1 << 13)
#endif

/* TRUE when the peer has closed the connection (orderly EOF or hard error);
 * FALSE for a spurious readable wake or a live/pipelined byte still buffered.
 * Operates on a plain fd (a dup of the client fd) via recv(MSG_PEEK) and IO
 * condition checks only, so it never touches libsoup's GSocket object --
 * MSG_PEEK is non-destructive and concurrent recv on the shared kernel socket
 * is safe.
 *
 * POSIX-only, like the arm path that reaches it: the disconnect watch is never
 * created on Windows, so this would be dead code there, and its ssize_t/errno
 * result convention is not what Winsock recv reports. */
static gboolean
policy_write_socket_peer_gone (gint fd, GIOCondition condition)
{
  if ((condition & (G_IO_HUP | G_IO_ERR | G_IO_RDHUP | G_IO_NVAL)) != 0)
    return TRUE;

  gchar byte = 0;
  int flags = MSG_PEEK;
#ifdef MSG_DONTWAIT
  flags |= MSG_DONTWAIT;
#endif
  ssize_t n = recv (fd, &byte, 1, flags);
  if (n == 0)
    return TRUE;
  if (n < 0)
    return !(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
  return FALSE;
}
#endif /* !G_OS_WIN32 */

struct _PolicyWriteWatch
{
  gint refcount;                /* atomic */
  GCancellable *cancellable;    /* +1 ref, owned */
  gint fd;                      /* a DUP of the client fd, owned (closed at
                                * unref); the watcher polls/peeks this fd only,
                                * never libsoup's live GSocket, so it never
                                * touches GSocket state libsoup mutates. */
  gint cancel_reason;           /* atomic WylDaemonPolicyWriteCancel */
  GSource *source;              /* accessed ONLY on the watcher thread */
};

static PolicyWriteWatch *
policy_write_watch_new (GCancellable *cancellable, gint fd)
{
  PolicyWriteWatch *watch = g_new0 (PolicyWriteWatch, 1);
  watch->refcount = 1;
  watch->cancellable = g_object_ref (cancellable);
  watch->fd = fd;               /* owned dup; closed at unref */
  watch->cancel_reason = WYL_DAEMON_POLICY_WRITE_CANCEL_NONE;
  return watch;
}

static PolicyWriteWatch *
policy_write_watch_ref (PolicyWriteWatch *watch)
{
  g_atomic_int_inc (&watch->refcount);
  return watch;
}

static void
policy_write_watch_unref (gpointer data)
{
  PolicyWriteWatch *watch = data;
  if (watch == NULL || !g_atomic_int_dec_and_test (&watch->refcount))
    return;
  g_clear_object (&watch->cancellable);
#ifndef G_OS_WIN32
  if (watch->fd >= 0)
    close (watch->fd);
#endif
  g_free (watch);
}

#ifndef G_OS_WIN32
/* POSIX-only for the same reason as the peek helper it calls: its only
 * reference is the arm path, which does not exist on Windows. */
static gboolean
policy_write_socket_event (gint fd, GIOCondition condition, gpointer data)
{
  PolicyWriteWatch *watch = data;
  (void) fd;
  /* Runs on the shared watcher thread and touches ONLY the refcounted heap
   * watch (never the handler's stack write, never libsoup's GSocket), so the
   * cancellable and dup fd stay valid under our ref no matter when the handler
   * unwinds.  If the acquire was already cancelled (e.g. shutdown), drop the
   * watch -- nothing to detect. */
  if (g_cancellable_is_cancelled (watch->cancellable))
    return G_SOURCE_REMOVE;
  if (!policy_write_socket_peer_gone (watch->fd, condition))
    return G_SOURCE_CONTINUE;
  g_atomic_int_set (&watch->cancel_reason,
      WYL_DAEMON_POLICY_WRITE_CANCEL_CLIENT_DISCONNECT);
  g_cancellable_cancel (watch->cancellable);
  return G_SOURCE_REMOVE;
}
#endif /* !G_OS_WIN32 */

static gpointer
policy_write_watcher_run (gpointer data)
{
  WylDaemonHttpContext *ctx = data;
  g_main_context_push_thread_default (ctx->policy_write_watcher_context);
  g_main_loop_run (ctx->policy_write_watcher_loop);
  g_main_context_pop_thread_default (ctx->policy_write_watcher_context);
  return NULL;
}

static void
wyl_daemon_policy_write_watcher_start (WylDaemonHttpContext *ctx)
{
  ctx->policy_write_watcher_context = g_main_context_new ();
  ctx->policy_write_watcher_loop = g_main_loop_new
        (ctx->policy_write_watcher_context, FALSE);
  ctx->policy_write_watcher_thread = g_thread_new
        ("policy-write-watcher", policy_write_watcher_run, ctx);
}

/* Declared here, defined below: the watcher's single cross-thread marshalling
 * site and the stop op it dispatches.  watcher_stop quits the loop through that
 * one site so the "escaped its single site" structural guard stays satisfied. */
static gboolean policy_write_watch_stop_cb (gpointer data);
static void policy_write_watch_run_on_watcher (WylDaemonHttpContext *ctx,
    GSourceFunc cb, PolicyWriteWatch *watch, GMainContext *context);

static void
wyl_daemon_policy_write_watcher_stop (WylDaemonHttpContext *ctx)
{
  if (ctx->policy_write_watcher_loop != NULL)
    /* Quit through the watcher's marshalling site, NOT a bare g_main_loop_quit()
     * from this thread.  g_main_loop_run() unconditionally sets is_running=TRUE,
     * so a quit issued before the freshly spawned watcher thread has entered
     * run() is silently overwritten -- the loop then spins forever and the
     * g_thread_join() below hangs until the harness SIGTERMs the whole test
     * binary.  Marshalling the quit as a source blocks until the loop actually
     * dispatches it, so it can never be lost however start and stop interleave. */
    policy_write_watch_run_on_watcher (ctx, policy_write_watch_stop_cb, NULL,
        NULL);
  if (ctx->policy_write_watcher_thread != NULL) {
    g_thread_join (ctx->policy_write_watcher_thread);
    ctx->policy_write_watcher_thread = NULL;
  }
  g_clear_pointer (&ctx->policy_write_watcher_loop, g_main_loop_unref);
  g_clear_pointer (&ctx->policy_write_watcher_context, g_main_context_unref);
}

/* Marshal one GSource lifecycle op onto the watcher thread and BLOCK until it
 * completes.  GLib requires a GSource be created, attached AND destroyed on the
 * thread that owns its GMainContext; doing it on the handler thread corrupts
 * the source's internal poll/child-source state while the watcher is mid-poll.
 * The op is a heap object carrying only the refcounted heap watch (never the
 * handler's stack write).  g_main_context_invoke establishes no happens-before
 * ThreadSanitizer can see, so the op is published/consumed through g_atomic
 * flags (which it does model): the handler sets `ready` (release) after writing
 * the fields, the callback reads it (acquire); the callback sets `done`
 * (release) under ctx->lock, the handler reads it (acquire) before freeing.
 * ctx->lock + GCond only provide efficient blocking; the atomics carry the
 * ordering.  The GSource work runs OUTSIDE ctx->lock so it never nests with the
 * watcher-context mutex. */
typedef struct
{
  WylDaemonHttpContext *ctx;    /* borrowed; provides lock + completion cond */
  PolicyWriteWatch *watch;      /* borrowed; the handler holds a ref */
  GMainContext *context;        /* the watcher context (arm only) */
  gint ready;                   /* atomic: handler published the op fields */
  gint done;                    /* atomic: callback finished (under ctx->lock) */
} PolicyWriteWatchOp;

static void
policy_write_watch_op_complete (WylDaemonHttpContext *ctx,
    PolicyWriteWatchOp *op)
{
  /* Publish done under ctx->lock so the waiting handler cannot miss the wakeup;
   * the atomic set is the release edge ThreadSanitizer follows.  Read ctx into
   * a local first: once done is set the handler may free op. */
  g_mutex_lock (&ctx->lock);
  g_atomic_int_set (&op->done, 1);
  g_cond_broadcast (&ctx->policy_write_watch_changed);
  g_mutex_unlock (&ctx->lock);
}

/* Runs on the watcher thread: create+attach the disconnect source. */
static gboolean
policy_write_watch_arm_cb (gpointer data)
{
  PolicyWriteWatchOp *op = data;
  (void) g_atomic_int_get (&op->ready); /* acquire: observe op fields */
  WylDaemonHttpContext *ctx = op->ctx;
  PolicyWriteWatch *watch = op->watch;
#ifndef G_OS_WIN32
  /* A plain fd source over the dup fd -- NOT a GSocketSource -- so the watcher's
   * poll/check never reads libsoup's GSocket condition state (which libsoup
   * mutates from the main-loop thread).  It fires only on the dup fd's kernel
   * conditions and is removed explicitly at disarm. */
  watch->source = g_unix_fd_source_new (watch->fd,
          G_IO_IN | G_IO_HUP | G_IO_ERR | G_IO_RDHUP);
  g_source_set_callback (watch->source,
      G_SOURCE_FUNC (policy_write_socket_event),
      policy_write_watch_ref (watch), policy_write_watch_unref);
  g_source_attach (watch->source, op->context);
#else
  (void) watch;
#endif
  policy_write_watch_op_complete (ctx, op);
  return G_SOURCE_REMOVE;
}

/* Runs on the watcher thread: destroy the disconnect source.  Because the same
 * thread dispatches the socket source, no socket_event can be in flight here,
 * and after this the source can never dispatch again. */
static gboolean
policy_write_watch_disarm_cb (gpointer data)
{
  PolicyWriteWatchOp *op = data;
  (void) g_atomic_int_get (&op->ready); /* acquire: observe op fields */
  WylDaemonHttpContext *ctx = op->ctx;
  PolicyWriteWatch *watch = op->watch;
  if (watch->source != NULL) {
    g_source_destroy (watch->source);
    g_clear_pointer (&watch->source, g_source_unref);
  }
  policy_write_watch_op_complete (ctx, op);
  return G_SOURCE_REMOVE;
}

/* Runs on the watcher thread: quit the loop from inside a dispatch, so the quit
 * can never be lost to a thread that has not yet entered g_main_loop_run().  No
 * watch is involved, so the op carries only ctx. */
static gboolean
policy_write_watch_stop_cb (gpointer data)
{
  PolicyWriteWatchOp *op = data;
  (void) g_atomic_int_get (&op->ready); /* acquire: observe op fields */
  WylDaemonHttpContext *ctx = op->ctx;
  g_main_loop_quit (ctx->policy_write_watcher_loop);
  policy_write_watch_op_complete (ctx, op);
  return G_SOURCE_REMOVE;
}

static void
policy_write_watch_run_on_watcher (WylDaemonHttpContext *ctx, GSourceFunc cb,
    PolicyWriteWatch *watch, GMainContext *context)
{
  PolicyWriteWatchOp *op = g_new0 (PolicyWriteWatchOp, 1);
  op->ctx = ctx;
  op->watch = watch;
  op->context = context;
  g_atomic_int_set (&op->ready, 1);     /* release: publish op fields */
  g_main_context_invoke_full (ctx->policy_write_watcher_context,
      G_PRIORITY_DEFAULT, cb, op, NULL);
  g_mutex_lock (&ctx->lock);
  while (!g_atomic_int_get (&op->done)) /* acquire: op settled */
    g_cond_wait (&ctx->policy_write_watch_changed, &ctx->lock);
  g_mutex_unlock (&ctx->lock);
  g_free (op);
}

/* Arm a client-disconnect watch for a request about to park.  The create+attach
 * runs synchronously on the watcher thread so the source is live before the
 * acquire parks.  The heap watch holds a ref for the handler (write->watch) and
 * a ref for the source (dropped by the destroy-notify at disarm). */
static void
wyl_daemon_policy_write_arm_socket_watch (WylDaemonPolicyWrite *write,
    SoupServerMessage *message)
{
#ifdef WYL_TEST_DAEMON_HTTP
  /* Record the outcome for every bail-out below, so a test can tell "never
   * armed" apart from "armed but missed the EOF". */
  if (write->ctx != NULL)
    g_atomic_int_set (&write->ctx->policy_write_last_watch_armed, 0);
#endif
  if (write->ctx == NULL || write->ctx->policy_write_watcher_context == NULL)
    return;
#ifndef G_OS_WIN32
  GSocket *socket = soup_server_message_get_socket (message);
  if (socket == NULL)           /* O4: never dereference a NULL socket */
    return;
  /* Dup the client fd on the handler thread (g_socket_get_fd reads the socket's
   * immutable fd; dup is a syscall) so the watcher owns an independent fd and
   * never touches libsoup's GSocket.  The dup shares the kernel socket, so EOF
   * and a MSG_PEEK are still visible. */
  gint fd = dup (g_socket_get_fd (socket));
  if (fd < 0)
    return;
  write->watch = policy_write_watch_new (write->cancellable, fd);
  policy_write_watch_run_on_watcher (write->ctx, policy_write_watch_arm_cb,
      write->watch, write->ctx->policy_write_watcher_context);
#ifdef WYL_TEST_DAEMON_HTTP
  g_atomic_int_set (&write->ctx->policy_write_last_watch_armed, 1);
#endif
#else
  (void) message;               /* disconnect watch is POSIX-only */
#endif
}

/* Idempotent: destroy the client-disconnect source ON THE WATCHER THREAD.  Runs
 * the instant the coordination acquire returns so the watcher stops peeking
 * once the main loop unfreezes.  Blocking on the marshaled destroy restores the
 * quiesce guarantee correctly (on the owner thread) -- after this returns the
 * source is provably gone and no dispatch can be in flight. */
static void
wyl_daemon_policy_write_disarm_socket_watch (WylDaemonPolicyWrite *write)
{
  if (write->watch == NULL || write->watch_disarmed || write->ctx == NULL
      || write->ctx->policy_write_watcher_context == NULL)
    return;
  write->watch_disarmed = TRUE;
  policy_write_watch_run_on_watcher (write->ctx, policy_write_watch_disarm_cb,
      write->watch, NULL);
}

/* O1: unconditional cancellable/watcher teardown.  Invoked at the TOP of the
 * auto-cleanup, BEFORE the state guard, because a cancel-wins acquire leaves
 * state == EMPTY yet still owns the registry slot and cancellable.  The socket
 * watch is normally already disarmed at acquire-return; the disarm here is the
 * idempotent safety net (e.g. an early return before the acquire).  Deregister
 * under ctx->lock BEFORE dropping the cancellable so a concurrent shutdown
 * snapshot can never observe this write once its frame is unwinding. */
static void
wyl_daemon_policy_write_teardown_cancellable (WylDaemonPolicyWrite *write)
{
  wyl_daemon_policy_write_disarm_socket_watch (write);
  policy_write_deregister_active (write);
  /* The source (destroyed above) has dropped its watch ref; drop the handler's
   * ref last so the watch, and the socket/cancellable it owns, live until no
   * thread can touch them. */
  g_clear_pointer (&write->watch, policy_write_watch_unref);
  g_clear_object (&write->cancellable);
}

static void
wyl_daemon_policy_write_clear (WylDaemonPolicyWrite *write)
{
  if (write == NULL)
    return;
  wyl_daemon_policy_write_teardown_cancellable (write);
  wyl_daemon_policy_write_detach_message (write);
  if (write->state != WYL_DAEMON_POLICY_WRITE_ACTIVE || write->lease == NULL)
    return;

  /* Emergency abnormal-unwind fallback.  Production owners must call the
   * checked finalize path explicitly after unwinding higher-ranked owners.
   * If an invalid live claim prevents consumption, latch the service branch
   * unavailable and deliberately avoid assertion-based process termination. */
  write->store = NULL;
  wyrelog_error_t rc = wyl_service_auth_write_lease_release_terminal
        (&write->lease);
  if (write->lease != NULL) {
    (void) wyl_service_auth_write_lease_terminalize_cleanup (write->lease,
        write->handle);
    rc = wyl_service_auth_write_lease_release_terminal (&write->lease);
  }
  write->handle = NULL;
  write->finalize_rc = rc;
  write->state = WYL_DAEMON_POLICY_WRITE_FINALIZED;
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylDaemonPolicyWrite,
    wyl_daemon_policy_write_clear);

static wyrelog_error_t
wyl_daemon_policy_write_finalize (WylDaemonPolicyWrite *write)
{
  if (write == NULL)
    return WYRELOG_E_INVALID;
  if (write->state == WYL_DAEMON_POLICY_WRITE_FINALIZED)
    return write->finalize_rc;
  if (write->state != WYL_DAEMON_POLICY_WRITE_ACTIVE || write->lease == NULL)
    return WYRELOG_E_INVALID;

  write->store = NULL;
  wyrelog_error_t rc = wyl_service_auth_write_lease_release_terminal
        (&write->lease);
  if (write->lease == NULL) {
    write->handle = NULL;
    write->finalize_rc = rc;
    write->state = WYL_DAEMON_POLICY_WRITE_FINALIZED;
  }
  return rc;
}

static wyrelog_error_t
wyl_daemon_policy_write_record_primary (WylDaemonPolicyWrite *write,
    wyrelog_error_t primary_rc)
{
  if (write != NULL && !write->primary_rc_recorded) {
    write->primary_rc = primary_rc;
    write->primary_rc_recorded = TRUE;
  }
  return primary_rc;
}

static void
wyl_daemon_policy_write_observe_cleanup_resource (WylDaemonPolicyWrite *write,
    guint resources)
{
#ifdef WYL_TEST_DAEMON_HTTP
  if (write != NULL)
    write->observed_cleanup_resources |= resources;
#else
  (void) write;
  (void) resources;
#endif
}

static wyrelog_error_t
wyl_daemon_policy_write_finish (WylDaemonPolicyWrite *write,
    wyrelog_error_t primary_rc)
{
  (void) wyl_daemon_policy_write_record_primary (write, primary_rc);
  (void) wyl_daemon_policy_write_finalize (write);
  return primary_rc;
}

#ifdef WYL_TEST_DAEMON_HTTP
static void policy_write_record_non_http_finalize_snapshot
  (WylDaemonPolicyWrite * write, wyrelog_error_t primary_rc,
    wyrelog_error_t cleanup_rc);
#endif

static wyrelog_error_t
wyl_daemon_policy_write_finish_result (WylDaemonPolicyWrite *write,
    wyrelog_error_t primary_rc)
{
  (void) wyl_daemon_policy_write_record_primary (write, primary_rc);
  wyrelog_error_t cleanup_rc = wyl_daemon_policy_write_finalize (write);
#ifdef WYL_TEST_DAEMON_HTTP
  policy_write_record_non_http_finalize_snapshot (write, primary_rc,
      cleanup_rc);
#endif
  if (cleanup_rc != WYRELOG_E_OK)
    WYL_LOG_ERROR (WYL_LOG_SECTION_POLICY,
        "daemon_policy_write_cleanup owner=%s primary_rc=%d primary_rc_recorded=1 primary_status=0 primary_code=non_http cleanup_rc=%d",
        wyl_daemon_policy_write_owner_name (write->owner), primary_rc,
        cleanup_rc);
  return cleanup_rc != WYRELOG_E_OK ? cleanup_rc : primary_rc;
}

#ifdef WYL_TEST_DAEMON_HTTP
static gboolean
policy_write_acquire_test_latch_reach (WylDaemonHttpContext *ctx,
    WylDaemonPolicyWriteOwner owner)
{
  if (owner != WYL_DAEMON_POLICY_WRITE_OWNER_DIRECT_PERMISSION)
    return TRUE;

  WylPolicyWriteAcquireTestLatch *latch = &ctx->policy_write_acquire_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  if (!latch->armed || latch->claimed)
    return TRUE;

  guint64 generation = latch->generation;
  latch->claimed = TRUE;
  latch->entered = TRUE;
  g_cond_broadcast (&latch->changed);
  gint64 deadline = g_get_monotonic_time () + 10 * G_TIME_SPAN_SECOND;
  while (latch->armed && latch->generation == generation && !latch->released)
    if (!g_cond_wait_until (&latch->changed, &latch->mutex, deadline)) {
      latch->armed = FALSE;
      latch->aborted = TRUE;
      g_cond_broadcast (&latch->changed);
      return FALSE;
    }
  gboolean released = latch->generation == generation && latch->released
      && !latch->aborted;
  return released;
}

static void
policy_write_terminal_checkpoint (gpointer data)
{
  WylDaemonHttpContext *ctx = data;
  g_mutex_lock (&ctx->lock);
  ctx->policy_write_terminal_entries++;
  g_mutex_unlock (&ctx->lock);
}

static guint
policy_write_acquire_fault_hit_count (WylDaemonHttpContext *ctx)
{
  g_mutex_lock (&ctx->lock);
  guint hits = ctx->policy_write_acquire_fault_hits;
  g_mutex_unlock (&ctx->lock);
  return hits;
}

static void
policy_write_record_non_http_finalize_snapshot (WylDaemonPolicyWrite *write,
    wyrelog_error_t primary_rc, wyrelog_error_t cleanup_rc)
{
  if (write == NULL || write->test_ctx == NULL)
    return;
  WylDaemonHttpContext *ctx = write->test_ctx;
  WylDaemonPolicyWriteFinalizeSnapshot snapshot = {
    .primary_rc = primary_rc,
    .primary_rc_recorded = TRUE,
    .cleanup_rc = cleanup_rc,
    .post_finalize_lease_live = write->lease != NULL,
    .post_finalize_store_live = write->store != NULL,
    .post_finalize_total_pins = G_MAXUINT,
    .post_finalize_thread_pins = G_MAXUINT,
    .observed_cleanup_resources = write->observed_cleanup_resources,
    .acquire_fault_hits =
        policy_write_acquire_fault_hit_count (write->test_ctx),
    .owner = write->owner,
  };
  g_strlcpy (snapshot.primary_code, "non_http", sizeof snapshot.primary_code);
  g_strlcpy (snapshot.owner_name,
      wyl_daemon_policy_write_owner_name (write->owner),
      sizeof snapshot.owner_name);
  WylHandle *handle = write->handle != NULL ? write->handle :
      write->test_ctx->handle;
  snapshot.post_finalize_transaction_active =
      wyl_policy_store_service_authority_transaction_is_active
        (wyl_handle_get_policy_store (handle));
  wyl_handle_policy_store_pin_snapshot_for_test (handle,
      &snapshot.post_finalize_total_pins, &snapshot.post_finalize_thread_pins);
  for (guint rank = WYL_SERVICE_AUTH_RANK_COORDINATION;
      rank <= WYL_SERVICE_AUTH_RANK_REGISTRY; rank++) {
    if (wyl_service_auth_rank_is_held (handle, (WylServiceAuthRank) rank))
      snapshot.post_finalize_rank_mask |= 1u << rank;
  }
  g_mutex_lock (&ctx->lock);
  if (ctx->policy_write_finalize_generation < G_MAXUINT64)
    ctx->policy_write_finalize_generation++;
  snapshot.valid = TRUE;
  snapshot.generation = ctx->policy_write_finalize_generation;
  snapshot.terminal_entries = ctx->policy_write_terminal_entries;
  snapshot.diagnostic_count =
      ctx->policy_write_finalize_snapshot.diagnostic_count;
  if (cleanup_rc != WYRELOG_E_OK)
    snapshot.diagnostic_count++;
  ctx->policy_write_finalize_snapshot = snapshot;
  g_cond_broadcast (&ctx->policy_write_finalize_changed);
  g_mutex_unlock (&ctx->lock);
}
#endif

static wyrelog_error_t
wyl_daemon_policy_write_acquire (WylDaemonHttpContext *ctx,
    SoupServerMessage *message, WylDaemonPolicyWriteOwner owner,
    WylDaemonPolicyWrite *write)
{
  if (ctx == NULL || write == NULL
      || write->state != WYL_DAEMON_POLICY_WRITE_EMPTY
      || owner < WYL_DAEMON_POLICY_WRITE_OWNER_KEY_ROTATION
      || owner >= WYL_DAEMON_POLICY_WRITE_OWNER_COUNT)
    return WYRELOG_E_INVALID;

  /* Bind an owned request cancellable to the shutdown lifecycle, and (for a
   * real client request) to a disconnect watch, BEFORE parking in the
   * coordination acquire.  The coordination layer already honours the
   * cancellable in its writer wait loop, so a disconnect or shutdown now
   * removes this request from the queue instead of stranding it.  Registering
   * in the active set (or self-cancelling if shutdown already began) closes the
   * race where terminalize runs between here and the park. */
  write->ctx = ctx;
  write->cancellable = g_cancellable_new ();
  if (!policy_write_register_active (write))
    g_cancellable_cancel (write->cancellable);  /* shutdown inferred later */
  if (message != NULL)
    wyl_daemon_policy_write_arm_socket_watch (write, message);

  gulong parent_cancel_handler = write->parent_cancellable == NULL ? 0
      : g_cancellable_connect (write->parent_cancellable,
          G_CALLBACK (policy_write_parent_cancelled), write->cancellable,
          NULL);

  wyrelog_error_t rc = wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (ctx->handle), ctx->handle,
          write->cancellable, &write->lease);
  if (parent_cancel_handler != 0)
    g_cancellable_disconnect (write->parent_cancellable,
        parent_cancel_handler);
  /* Bound the socket watch strictly to the parked-wait window: the main loop
   * has now unfrozen, so disarm before the handler proceeds into the ACTIVE
   * mutation/response with libsoup owning the socket again.  Idempotent, so the
   * auto-cleanup teardown becomes a no-op for the socket source.  The registry
   * slot + cancellable stay live across ACTIVE (they never touch the socket). */
  wyl_daemon_policy_write_disarm_socket_watch (write);
  if (rc == WYRELOG_E_OK) {
    write->state = WYL_DAEMON_POLICY_WRITE_ACTIVE;
    write->handle = ctx->handle;
    write->message = message;
    write->owner = owner;
#ifdef WYL_TEST_DAEMON_HTTP
    write->test_ctx = ctx;
#endif
    if (message != NULL)
      g_object_set_data (G_OBJECT (message), WYL_DAEMON_POLICY_WRITE_DATA,
          write);
    rc = wyl_service_auth_write_lease_get_policy_store (write->lease,
            ctx->handle, &write->store);
#ifdef WYL_TEST_DAEMON_HTTP
    WylDaemonPolicyWriteFinalizeFault fault;
    WylDaemonPolicyWriteAcquireFault acquire_fault =
        WYL_DAEMON_POLICY_WRITE_ACQUIRE_FAULT_NONE;
    g_mutex_lock (&ctx->lock);
    fault = ctx->policy_write_finalize_fault;
    ctx->policy_write_finalize_fault =
        WYL_DAEMON_POLICY_WRITE_FINALIZE_FAULT_NONE;
    g_mutex_unlock (&ctx->lock);
    if (rc == WYRELOG_E_OK) {
      g_mutex_lock (&ctx->lock);
      acquire_fault = ctx->policy_write_acquire_fault;
      ctx->policy_write_acquire_fault =
          WYL_DAEMON_POLICY_WRITE_ACQUIRE_FAULT_NONE;
      g_mutex_unlock (&ctx->lock);
      wyl_service_auth_write_lease_test_set_terminal_checkpoint (write->lease,
          policy_write_terminal_checkpoint, ctx);
      if (fault == WYL_DAEMON_POLICY_WRITE_FINALIZE_FAULT_PREVALIDATION)
        wyl_service_auth_write_lease_test_fail_terminal_prevalidation
          (write->lease);
      else if (fault == WYL_DAEMON_POLICY_WRITE_FINALIZE_FAULT_RANK_AFTER_POP)
        wyl_service_auth_write_lease_test_fail_terminal_rank_after_pop
          (write->lease);
      else if (fault == WYL_DAEMON_POLICY_WRITE_FINALIZE_FAULT_PIN_IDENTITY)
        (void) wyl_service_auth_write_lease_test_swap_pinned_store
          (write->lease, (wyl_policy_store_t *) ctx);
      if (acquire_fault == WYL_DAEMON_POLICY_WRITE_ACQUIRE_FAULT_AFTER_STORE) {
        g_mutex_lock (&ctx->lock);
        ctx->policy_write_acquire_fault_hits++;
        g_mutex_unlock (&ctx->lock);
        rc = WYRELOG_E_INTERNAL;
      }
    }
    if (rc == WYRELOG_E_OK
        && !policy_write_acquire_test_latch_reach (ctx, owner))
      rc = WYRELOG_E_INTERNAL;
#endif
  }
  if (rc != WYRELOG_E_OK && write->state == WYL_DAEMON_POLICY_WRITE_ACTIVE) {
    if (message != NULL)
      rc = wyl_daemon_policy_write_finish (write, rc);
    else
      rc = wyl_daemon_policy_write_finish_result (write, rc);
  }
  /* Cancel-wins path: the acquire returned BUSY because the request was
   * cancelled while parked (state stays EMPTY, no lease).  Record the reason so
   * the terminal response reflects a disconnect/shutdown rather than a generic
   * BUSY, and (for a real request) stamp the message so set_json_error() maps
   * it centrally.  The disconnect watcher latches CLIENT_DISCONNECT directly;
   * a shutdown cancel touches only the cancellable, so it is inferred here from
   * an already-cancelled cancellable that no disconnect claimed.  The
   * watcher/cancellable are torn down by the auto-cleanup. */
  if (rc != WYRELOG_E_OK) {
    gint reason = write->watch != NULL
        ? g_atomic_int_get (&write->watch->cancel_reason)
        : WYL_DAEMON_POLICY_WRITE_CANCEL_NONE;
    if (reason == WYL_DAEMON_POLICY_WRITE_CANCEL_NONE
        && write->cancellable != NULL
        && g_cancellable_is_cancelled (write->cancellable))
      reason = WYL_DAEMON_POLICY_WRITE_CANCEL_SHUTDOWN;
    if (reason != WYL_DAEMON_POLICY_WRITE_CANCEL_NONE) {
#ifdef WYL_TEST_DAEMON_HTTP
      g_atomic_int_set (&ctx->policy_write_last_cancel_reason, reason);
#endif
      if (message != NULL)
        g_object_set_data (G_OBJECT (message),
            WYL_DAEMON_POLICY_WRITE_CANCEL_DATA, GINT_TO_POINTER (reason));
    }
  }
  return rc;
}

static WylDaemonHttpContext *wyl_daemon_http_get_context (SoupServer * server);
static gboolean mfa_code_is_well_formed (const gchar * code);
static void set_json_error (SoupServerMessage * msg, guint status,
    const gchar * code);
static void set_json_ok (SoupServerMessage * msg);

static wyrelog_error_t
tenant_active_status (WylDaemonHttpContext *ctx, const gchar *tenant,
    gboolean *out_active)
{
  if (out_active != NULL)
    *out_active = FALSE;
  if (ctx == NULL || ctx->handle == NULL || tenant == NULL ||
      !wyl_policy_store_tenant_id_is_valid (tenant))
    return WYRELOG_E_INVALID;
  return wyl_policy_store_tenant_is_active
           (wyl_handle_get_policy_store (ctx->handle), tenant, out_active);
}

static gboolean
tenant_is_known (WylDaemonHttpContext *ctx, const gchar *tenant)
{
  gboolean exists = FALSE;
  if (ctx == NULL || ctx->handle == NULL || tenant == NULL ||
      !wyl_policy_store_tenant_id_is_valid (tenant))
    return FALSE;
  if (wyl_policy_store_tenant_exists (wyl_handle_get_policy_store
        (ctx->handle), tenant, &exists) != WYRELOG_E_OK)
    return FALSE;
  return exists;
}

static gboolean
tenant_is_active (WylDaemonHttpContext *ctx, const gchar *tenant)
{
  gboolean active = FALSE;
  return tenant_active_status (ctx, tenant, &active) == WYRELOG_E_OK && active;
}

static void
auth_context_unconsumed_lease_fail_stop (const gchar *owner,
    const gchar *primary_code, wyrelog_error_t cleanup_rc)
{
  g_error ("daemon_auth_context_cleanup invariant=unconsumed_lease "
      "owner=%s primary=%s cleanup_rc=%d",
      owner != NULL ? owner : "unknown",
      primary_code != NULL ? primary_code : "unknown", cleanup_rc);
}

static wyrelog_error_t
wyl_daemon_auth_context_release_service_lease (WylDaemonAuthContext *auth,
    WylDaemonHttpContext *ctx, const gchar *owner, const gchar *primary_code)
{
  if (auth == NULL || auth->service_lease == NULL)
    return WYRELOG_E_OK;

#ifdef WYL_TEST_DAEMON_HTTP
  if (ctx != NULL) {
    g_mutex_lock (&ctx->lock);
    ctx->retained_resolver_release_thread = g_thread_self ();
    g_mutex_unlock (&ctx->lock);
  }
#else
  (void) ctx;
#endif

  wyrelog_error_t rc = wyl_service_auth_read_lease_release_terminal
        (&auth->service_lease);
  if (rc == WYRELOG_E_OK)
    return rc;
  if (auth->service_lease != NULL)
    auth_context_unconsumed_lease_fail_stop (owner, primary_code, rc);
  WYL_LOG_ERROR (WYL_LOG_SECTION_SESSION,
      "daemon_auth_context_cleanup owner=%s primary=%s cleanup_rc=%d "
      "lease_consumed=1",
      owner != NULL ? owner : "unknown",
      primary_code != NULL ? primary_code : "unknown", rc);
  return rc;
}

static void
wyl_daemon_auth_context_clear (WylDaemonAuthContext *auth)
{
  if (auth == NULL)
    return;
  g_free (auth->session_id);
  g_free (auth->actor);
  g_free (auth->tenant);
  g_clear_pointer (&auth->data_credential, wyl_data_credential_info_free);
  if (auth->service_lease != NULL)
    (void) wyl_daemon_auth_context_release_service_lease (auth, NULL,
        "auth_context_fallback", "unwound");
  memset (auth, 0, sizeof *auth);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylDaemonAuthContext,
    wyl_daemon_auth_context_clear);

static void
wyl_access_token_state_free (gpointer data)
{
  WylAccessTokenState *state = data;

  if (state == NULL)
    return;

  g_free (state->jti);
  g_free (state->session_id);
  g_free (state->subject);
  g_free (state->tenant);
  g_free (state->key_id);
  g_free (state->credential_id);
  g_free (state);
}

static WylHumanRefreshResult *
wyl_human_refresh_result_ref (WylHumanRefreshResult *result)
{
  g_atomic_int_inc (&result->ref_count);
  return result;
}

static void
wyl_human_refresh_result_unref (gpointer data)
{
  WylHumanRefreshResult *result = data;
  if (result == NULL || !g_atomic_int_dec_and_test (&result->ref_count))
    return;
  wyl_sensitive_string_free (result->access_token);
  wyl_sensitive_string_free (result->refresh_token);
  g_free (result);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylHumanRefreshResult,
    wyl_human_refresh_result_unref);

static void
wyl_refresh_token_state_free (gpointer data)
{
  WylRefreshTokenState *state = data;

  if (state == NULL)
    return;

  wyl_sensitive_string_free (state->token);
  g_free (state->session_id);
  g_free (state->subject);
  g_free (state->tenant);
  wyl_human_refresh_result_unref (state->successor);
  g_free (state);
}

static void wyl_daemon_http_context_unref (gpointer data);

/* A dispatch source may outlive the server object's shutdown callback.  Its
 * callback-data reference is therefore an owning reference, released only by
 * the source destroy notify after terminalize has detached the source. */
static WylDaemonHttpContext *
wyl_daemon_http_context_ref (WylDaemonHttpContext *ctx)
{
  if (ctx != NULL)
    g_atomic_int_inc (&ctx->ref_count);
  return ctx;
}

#ifdef WYL_TEST_DAEMON_HTTP
static void
service_response_test_checkpoint (WylDaemonHttpContext *ctx, gint phase,
    const WylServiceAuthReservation *reservation)
{
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  WylDaemonServiceResponseCheckpoint checkpoint =
      ctx->service_response_checkpoint;
  gpointer data = ctx->service_response_checkpoint_data;
  g_mutex_unlock (&ctx->lock);
  if (checkpoint != NULL)
    checkpoint (phase, reservation != NULL ? reservation->session_id : NULL,
        reservation != NULL ? reservation->jti : NULL, data);
}
#endif

static gboolean human_refresh_dispatch_owned (WylDaemonHttpContext * ctx);

typedef struct
{
  gchar *token;
  gchar *map_key;
  gchar *cache_token;
  WylAccessTokenState *state;
} WylHumanAccessCandidate;

typedef struct
{
  gchar *token;
  gchar *map_key;
  gchar *cache_token;
  WylRefreshTokenState *state;
} WylHumanRefreshCandidate;

typedef struct
{
  WylDaemonHttpContext *ctx;
  WylSession *session;
  WylRefreshTokenState *predecessor_state;
  const gchar *predecessor;
  const gchar *session_id;
  const gchar *subject;
  const gchar *tenant;
  const gchar *key_id;
  guint64 predecessor_epoch;
  guint64 claim_epoch;
  guint64 auth_epoch;
  guint64 key_epoch;
} WylHumanRefreshClaim;

static void wyl_human_access_candidate_clear
  (WylHumanAccessCandidate * candidate);
static void wyl_human_refresh_candidate_clear
  (WylHumanRefreshCandidate * candidate);

static void
wyl_human_access_candidate_clear (WylHumanAccessCandidate *candidate)
{
  if (candidate == NULL)
    return;
  g_clear_pointer (&candidate->token, wyl_sensitive_string_free);
  g_clear_pointer (&candidate->map_key, g_free);
  g_clear_pointer (&candidate->cache_token, wyl_sensitive_string_free);
  g_clear_pointer (&candidate->state, wyl_access_token_state_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylHumanAccessCandidate,
    wyl_human_access_candidate_clear);

static void
wyl_human_refresh_candidate_clear (WylHumanRefreshCandidate *candidate)
{
  if (candidate == NULL)
    return;
  g_clear_pointer (&candidate->token, wyl_sensitive_string_free);
  g_clear_pointer (&candidate->map_key, g_free);
  g_clear_pointer (&candidate->cache_token, wyl_sensitive_string_free);
  g_clear_pointer (&candidate->state, wyl_refresh_token_state_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylHumanRefreshCandidate,
    wyl_human_refresh_candidate_clear);

static WylHumanRefreshResult *
wyl_human_refresh_result_new_take (gchar *access_token, gchar *refresh_token)
{
  WylHumanRefreshResult *result = g_new0 (WylHumanRefreshResult, 1);
  result->ref_count = 1;
  result->access_token = access_token;
  result->refresh_token = refresh_token;
  return result;
}

static void
wyl_mfa_enroll_challenge_free (gpointer data)
{
  WylMfaEnrollChallenge *challenge = data;
  if (challenge == NULL)
    return;
  sodium_memzero (challenge->secret, sizeof challenge->secret);
  g_free (challenge->challenge);
  g_free (challenge->session_id);
  g_free (challenge->actor);
  g_free (challenge->subject);
  g_free (challenge);
}

typedef struct
{
  const gchar *actor;
  const gchar *session_id;
  gint64 now_monotonic_us;
} WylMfaChallengePrune;

static gboolean
wyl_mfa_enroll_challenge_should_remove (gpointer key, gpointer value,
    gpointer user_data)
{
  (void) key;
  WylMfaEnrollChallenge *challenge = value;
  WylMfaChallengePrune *prune = user_data;
  return challenge->expires_at_monotonic_us <= prune->now_monotonic_us ||
         (g_strcmp0 (challenge->actor, prune->actor) == 0 &&
         g_strcmp0 (challenge->session_id, prune->session_id) == 0);
}

static gint64
service_auth_now_seconds (WylDaemonHttpContext *ctx)
{
  gint64 candidate;
  g_mutex_lock (&ctx->lock);
#ifdef WYL_TEST_DAEMON_HTTP
  candidate = ctx->service_auth_clock_injected
      ? ctx->service_auth_clock_now : g_get_real_time () / G_USEC_PER_SEC;
#else
  candidate = g_get_real_time () / G_USEC_PER_SEC;
#endif
  if (candidate < ctx->service_auth_clock_floor)
    candidate = ctx->service_auth_clock_floor;
  else
    ctx->service_auth_clock_floor = candidate;
  g_mutex_unlock (&ctx->lock);
  return candidate;
}

#ifdef WYL_HAS_AUDIT
/* #1475: the clock data credentials are judged by.  Microseconds, because
 * the store compares it with a credential's creation time, and clamped so it
 * never runs back.  Tests may move it forward. */
static gint64
data_credential_now_us (WylDaemonHttpContext *ctx)
{
  g_mutex_lock (&ctx->lock);
  gint64 candidate = g_get_real_time ();
#ifdef WYL_TEST_DAEMON_HTTP
  candidate += ctx->data_credential_clock_offset_us;
#endif
  if (candidate < ctx->data_credential_clock_floor_us)
    candidate = ctx->data_credential_clock_floor_us;
  else
    ctx->data_credential_clock_floor_us = candidate;
  g_mutex_unlock (&ctx->lock);
  return candidate;
}
#endif

#ifdef WYL_HAS_AUDIT
static wyrelog_error_t service_auth_retire_due (WylDaemonHttpContext * ctx,
    gint64 now_seconds);
#endif

static gboolean
service_auth_retirement_tick (gpointer data)
{
  WylDaemonHttpContext *ctx = data;
  g_mutex_lock (&ctx->lock);
  gboolean suspended = ctx->shutting_down
      || ctx->service_auth_maintenance_suspended;
  if (!suspended)
    ctx->service_auth_maintenance_inflight++;
  g_mutex_unlock (&ctx->lock);
  if (suspended)
    return G_SOURCE_REMOVE;
#ifdef WYL_TEST_DAEMON_HTTP
  g_atomic_int_inc ((gint *) &ctx->service_auth_retirement_ticks);
#endif
  /* Failure latches service auth inside the maintenance WRITE lease. */
#ifdef WYL_HAS_AUDIT
  (void) service_auth_retire_due (ctx, service_auth_now_seconds (ctx));
#endif
  g_mutex_lock (&ctx->lock);
  ctx->service_auth_maintenance_inflight--;
  g_cond_broadcast (&ctx->service_auth_maintenance_changed);
  g_mutex_unlock (&ctx->lock);
  return G_SOURCE_CONTINUE;
}

static void user_revoke_daemon_state (gpointer data, const gchar *subject);

static void
wyl_daemon_http_context_unref (gpointer data)
{
  WylDaemonHttpContext *ctx = data;

  if (ctx == NULL || !g_atomic_int_dec_and_test (&ctx->ref_count))
    return;

  wyl_handle_set_human_revocation_callback (ctx->handle,ctx,NULL);
  sodium_memzero (ctx->access_token_secret, sizeof ctx->access_token_secret);
  if (ctx->service_auth_retirement_source != NULL) {
    g_source_destroy (ctx->service_auth_retirement_source);
    g_source_unref (ctx->service_auth_retirement_source);
  }
  /* All handlers have quit by the final unref, so every armed watch has already
   * been torn down through the auto-cleanup and the active-write registry is
   * empty; stop the watcher and drop the registry last. */
  wyl_daemon_policy_write_watcher_stop (ctx);
  g_clear_pointer (&ctx->policy_write_active, g_hash_table_unref);
  g_cond_clear (&ctx->service_auth_maintenance_changed);
  g_cond_clear (&ctx->policy_write_watch_changed);
  g_free (ctx->access_token_key_id);
#ifdef WYL_HAS_AUDIT
  sodium_memzero (ctx->service_token_limiter_key,
      sizeof ctx->service_token_limiter_key);
  sodium_memzero (ctx->audit_session_handle_key,
      sizeof ctx->audit_session_handle_key);
  g_clear_pointer (&ctx->service_token_limiter,
      wyl_service_exchange_limiter_free);
  g_clear_pointer (&ctx->service_exchange_limiter,
      wyl_service_exchange_limiter_free);
  g_clear_pointer (&ctx->remote_data_exchange_limiter,
      wyl_service_exchange_limiter_free);
  g_clear_pointer (&ctx->remote_data_exchange_source_limiter,
      wyl_service_exchange_limiter_free);
  g_clear_pointer (&ctx->remote_data_operation_source_limiter,
      wyl_service_exchange_limiter_free);
  g_clear_pointer (&ctx->remote_data_operation_credential_limiter,
      wyl_service_exchange_limiter_free);
#endif
  g_free (ctx->policy_keyprovider_path);
  g_free (ctx->fact_root);
  g_free (ctx->operation_root);
  g_free (ctx->credential_publication_root);
  g_free (ctx->system_url);
  g_free (ctx->event_spool_dir);
  g_hash_table_unref (ctx->sessions_by_digest);
  g_hash_table_unref (ctx->sessions_by_id);
  g_hash_table_unref (ctx->access_tokens_by_jti);
  g_hash_table_unref (ctx->refresh_tokens_by_token);
  g_hash_table_unref (ctx->mfa_enroll_challenges);
  g_clear_pointer (&ctx->revoked_session_ids, g_hash_table_unref);
  g_clear_pointer (&ctx->tenant_recovery, tenant_recovery_slot_free);
  g_clear_pointer (&ctx->dispatch_context, g_main_context_unref);
#ifdef WYL_TEST_DAEMON_HTTP
  g_clear_pointer (&ctx->last_service_publication_token,
      wyl_sensitive_string_free);
  g_clear_pointer (&ctx->refresh_generated_ids, g_ptr_array_unref);
  g_clear_pointer (&ctx->exact_route_probes, g_hash_table_unref);
  g_mutex_clear (&ctx->refresh_latch.mutex);
  g_cond_clear (&ctx->refresh_latch.changed);
  g_cond_clear (&ctx->policy_write_finalize_changed);
  g_mutex_clear (&ctx->policy_write_acquire_latch.mutex);
  g_cond_clear (&ctx->policy_write_acquire_latch.changed);
#endif
  g_mutex_clear (&ctx->lock);
  g_clear_pointer (&ctx->service_auth_registry,
      wyl_service_auth_registry_unref);
  g_clear_object (&ctx->handle);
  g_free (ctx);
}

static void
wyl_daemon_http_context_suspend_service_auth_maintenance
  (WylDaemonHttpContext * ctx)
{
  GSource *retirement_source = NULL;
  g_mutex_lock (&ctx->lock);
  ctx->service_auth_maintenance_suspended = TRUE;
  retirement_source = ctx->service_auth_retirement_source;
  ctx->service_auth_retirement_source = NULL;
  g_mutex_unlock (&ctx->lock);
  if (retirement_source != NULL) {
    g_source_destroy (retirement_source);
    g_source_unref (retirement_source);
    g_mutex_lock (&ctx->lock);
    while (ctx->service_auth_maintenance_inflight != 0)
      g_cond_wait (&ctx->service_auth_maintenance_changed, &ctx->lock);
    g_mutex_unlock (&ctx->lock);
  }
}

static void
wyl_daemon_http_context_terminalize (WylDaemonHttpContext *ctx,
    gboolean shutting_down)
{
  if (ctx == NULL)
    return;

  if (shutting_down) {
    g_mutex_lock (&ctx->lock);
    if (!ctx->shutting_down) {
      ctx->shutting_down = TRUE;
      ctx->auth_epoch++;
    }
#ifdef WYL_TEST_DAEMON_HTTP
    g_cond_broadcast (&ctx->policy_write_finalize_changed);
#endif
    g_mutex_unlock (&ctx->lock);
    /* Release every policy WRITE request currently parked behind an active
     * writer.  shutting_down is already latched above, so any acquire racing
     * this either self-cancels (registration refused) or is snapshotted here. */
    policy_write_cancel_all_for_shutdown (ctx);
    wyl_daemon_http_context_suspend_service_auth_maintenance (ctx);
  }
#ifdef WYL_TEST_DAEMON_HTTP
  if (shutting_down) {
    g_autoptr (GMutexLocker) locker = g_mutex_locker_new
          (&ctx->refresh_latch.mutex);
    ctx->refresh_latch.released = TRUE;
    ctx->refresh_latch.armed = FALSE;
    g_cond_broadcast (&ctx->refresh_latch.changed);
    g_autoptr (GMutexLocker) policy_write_locker = g_mutex_locker_new
          (&ctx->policy_write_acquire_latch.mutex);
    ctx->policy_write_acquire_latch.released = TRUE;
    ctx->policy_write_acquire_latch.aborted = TRUE;
    ctx->policy_write_acquire_latch.armed = FALSE;
    g_cond_broadcast (&ctx->policy_write_acquire_latch.changed);
  }
#endif
}

static void
wyl_daemon_http_context_shutdown (gpointer data)
{
  WylDaemonHttpContext *ctx = data;
  wyl_daemon_http_context_terminalize (ctx, TRUE);
  wyl_daemon_http_context_unref (ctx);
}

static wyrelog_error_t
derive_access_token_secret (const WylDaemonOptions *opts,
    guint8 out_secret[WYL_DAEMON_JWT_KEY_LEN], gchar **out_key_id)
{
  if (opts == NULL || out_secret == NULL || out_key_id == NULL)
    return WYRELOG_E_INVALID;
  *out_key_id = NULL;

  if (sodium_init () < 0)
    return WYRELOG_E_CRYPTO;

  guint8 epoch[WYL_DAEMON_JWT_EPOCH_LEN];
  randombytes_buf (epoch, sizeof epoch);
  g_autofree gchar *epoch_hex = g_malloc0 ((sizeof epoch * 2) + 1);
  sodium_bin2hex (epoch_hex, (sizeof epoch * 2) + 1, epoch, sizeof epoch);

  if (!opts->production_mode) {
    randombytes_buf (out_secret, WYL_DAEMON_JWT_KEY_LEN);
    *out_key_id = g_strdup_printf ("%s.%s", WYL_DAEMON_JWT_KEY_ID, epoch_hex);
    sodium_memzero (epoch, sizeof epoch);
    return WYRELOG_E_OK;
  }

  if (opts->policy_keyprovider_path == NULL
      || opts->policy_keyprovider_path[0] == '\0') {
    sodium_memzero (epoch, sizeof epoch);
    return WYRELOG_E_POLICY;
  }

  g_autoptr (wyl_keyprovider_file_t) keyprovider =
      wyl_keyprovider_file_new_from_spec (opts->policy_keyprovider_path);
  if (keyprovider == NULL) {
    sodium_memzero (epoch, sizeof epoch);
    return WYRELOG_E_CRYPTO;
  }

  const wyl_keyprovider_vtable_t *vt = wyl_keyprovider_file_get_vtable ();
  guint8 root[WYL_DAEMON_JWT_KEY_LEN];
  wyrelog_error_t rc = vt->derive (keyprovider,
          WYL_DAEMON_JWT_KEYPROVIDER_LABEL, root, sizeof root);
  if (rc != WYRELOG_E_OK) {
    sodium_memzero (epoch, sizeof epoch);
    return rc;
  }

  crypto_generichash_state state;
  if (crypto_generichash_init (&state, root, sizeof root,
      WYL_DAEMON_JWT_KEY_LEN) != 0) {
    sodium_memzero (root, sizeof root);
    sodium_memzero (epoch, sizeof epoch);
    return WYRELOG_E_CRYPTO;
  }
  crypto_generichash_update (&state,
      (const guint8 *) WYL_DAEMON_JWT_BOOT_EPOCH_CONTEXT,
      strlen (WYL_DAEMON_JWT_BOOT_EPOCH_CONTEXT));
  crypto_generichash_update (&state, epoch, sizeof epoch);
  crypto_generichash_final (&state, out_secret, WYL_DAEMON_JWT_KEY_LEN);

  sodium_memzero (root, sizeof root);
  sodium_memzero (epoch, sizeof epoch);
  *out_key_id = g_strdup_printf ("%s.%s", WYL_DAEMON_JWT_KEY_ID, epoch_hex);
  return WYRELOG_E_OK;
}

#ifdef WYL_HAS_AUDIT
static wyrelog_error_t
derive_service_token_limiter_key (guint8 out_key[crypto_generichash_KEYBYTES])
{
  if (out_key == NULL)
    return WYRELOG_E_INVALID;
  if (sodium_init () < 0)
    return WYRELOG_E_CRYPTO;
  randombytes_buf (out_key, crypto_generichash_KEYBYTES);
  return WYRELOG_E_OK;
}

static gint64
service_exchange_limiter_now_us (gpointer data)
{
  (void) data;
  return g_get_monotonic_time ();
}

static void
wyl_daemon_http_context_reset_service_token_limiter (WylDaemonHttpContext *ctx)
{
  if (ctx == NULL)
    return;
  g_clear_pointer (&ctx->service_token_limiter,
      wyl_service_exchange_limiter_free);
  sodium_memzero (ctx->service_token_limiter_key,
      sizeof ctx->service_token_limiter_key);
  ctx->service_token_limiter_key_ready = FALSE;
}

static wyrelog_error_t
wyl_daemon_http_context_refresh_service_token_limiter
  (WylDaemonHttpContext * ctx)
{
  if (ctx == NULL)
    return WYRELOG_E_INVALID;

  guint8 next_key[crypto_generichash_KEYBYTES];
  wyrelog_error_t rc = derive_service_token_limiter_key (next_key);
  if (rc != WYRELOG_E_OK)
    return rc;

  WylServiceExchangeLimiter *limiter = NULL;
  rc = wyl_service_exchange_limiter_new (next_key, sizeof next_key, 4096,
          service_exchange_limiter_now_us, NULL, &limiter);
  if (rc == WYRELOG_E_OK) {
    g_clear_pointer (&ctx->service_token_limiter,
        wyl_service_exchange_limiter_free);
    memcpy (ctx->service_token_limiter_key, next_key, sizeof next_key);
    ctx->service_token_limiter_key_ready = TRUE;
    ctx->service_token_limiter = limiter;
    limiter = NULL;
  }
  if (limiter != NULL)
    wyl_service_exchange_limiter_free (limiter);
  sodium_memzero (next_key, sizeof next_key);
  return rc;
}

#endif

static wyrelog_error_t
service_publication_context_lock (WylDaemonHttpContext *ctx)
{
  wyrelog_error_t rc = wyl_service_auth_rank_enter (ctx->handle,
          WYL_SERVICE_AUTH_RANK_CONTEXT);
  if (rc == WYRELOG_E_OK)
    g_mutex_lock (&ctx->lock);
  return rc;
}

static wyrelog_error_t
service_publication_context_unlock (WylDaemonHttpContext *ctx,
    wyrelog_error_t rc)
{
  g_mutex_unlock (&ctx->lock);
  wyrelog_error_t leave_rc = wyl_service_auth_rank_leave_expected (ctx->handle,
          WYL_SERVICE_AUTH_RANK_CONTEXT);
  return rc == WYRELOG_E_OK ? leave_rc : rc;
}

static gboolean
service_session_remove_on_key_rotation (gpointer key, gpointer value,
    gpointer user_data)
{
  (void) key;
  (void) user_data;
  return WYL_IS_SESSION (value)
         && wyl_session_get_auth_method_private (value)
         == WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL;
}

static wyrelog_error_t
wyl_daemon_http_context_rotate_access_token_key (WylDaemonHttpContext *ctx)
{
  if (ctx == NULL)
    return WYRELOG_E_INVALID;

  WylDaemonOptions opts = {
    .production_mode = ctx->production_mode,
    .policy_keyprovider_path = ctx->policy_keyprovider_path,
  };
  guint8 next_secret[WYL_DAEMON_JWT_KEY_LEN];
  g_autofree gchar *next_key_id = NULL;
  wyrelog_error_t rc = derive_access_token_secret (&opts, next_secret,
          &next_key_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  /* A rotation invalidates a single security epoch.  Take the service-auth
   * WRITE lease before the context lock, then clear every service companion
   * and its registry index while no exchange/resolver can observe a mixed
   * epoch.  Human access/refresh state is also key-bound and is discarded in
   * the same context critical section. */
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  WylServiceAuthRegistryMaintenanceParticipant *maintenance = NULL;
  rc = wyl_daemon_policy_write_acquire (ctx, NULL,
          WYL_DAEMON_POLICY_WRITE_OWNER_KEY_ROTATION, &write);
  if (rc != WYRELOG_E_OK)
    goto out;
  rc = wyl_service_auth_registry_maintenance_participant_new_for_write
        (ctx->service_auth_registry, ctx->handle, write.lease, &maintenance);
  if (rc != WYRELOG_E_OK)
    goto out;
  rc = service_publication_context_lock (ctx);
  if (rc != WYRELOG_E_OK)
    goto out;
  wyl_daemon_policy_write_observe_cleanup_resource (&write,
      WYL_DAEMON_POLICY_WRITE_OBSERVED_MAINTENANCE
      | WYL_DAEMON_POLICY_WRITE_OBSERVED_CONTEXT
      | WYL_DAEMON_POLICY_WRITE_OBSERVED_REGISTRY);
#ifdef WYL_HAS_AUDIT
  if (ctx->service_exchange_limiter != NULL)
    rc = wyl_service_exchange_limiter_reseed (ctx->service_exchange_limiter,
            next_secret, sizeof next_secret, 4096, service_exchange_limiter_now_us,
            NULL);
#endif
  if (rc == WYRELOG_E_OK) {
    rc = wyl_service_auth_registry_maintenance_participant_clear (maintenance);
  }
  if (rc == WYRELOG_E_OK) {
    g_hash_table_foreach_remove (ctx->sessions_by_id,
        service_session_remove_on_key_rotation, NULL);
    g_hash_table_remove_all (ctx->access_tokens_by_jti);
    g_hash_table_remove_all (ctx->refresh_tokens_by_token);
  }
  if (rc == WYRELOG_E_OK) {
    sodium_memzero (ctx->access_token_secret, sizeof ctx->access_token_secret);
    memcpy (ctx->access_token_secret, next_secret, sizeof next_secret);
    g_clear_pointer (&ctx->access_token_key_id, g_free);
    ctx->access_token_key_id = g_steal_pointer (&next_key_id);
    ctx->access_token_secret_ready = TRUE;
    ctx->auth_epoch++;
    ctx->key_epoch++;
  }
  rc = service_publication_context_unlock (ctx, rc);
out:
  if (maintenance != NULL)
    wyl_service_auth_registry_maintenance_participant_free (maintenance);
  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
    rc = wyl_daemon_policy_write_finish_result (&write, rc);
  sodium_memzero (next_secret, sizeof next_secret);
  return rc;
}

static WylDaemonHttpContext *
wyl_daemon_http_context_new (const WylDaemonOptions *opts, WylHandle *handle,
    WylDaemonRuntime *runtime, GError **error)
{
  WylServiceAuthRegistry *service_auth_registry = NULL;
  wyrelog_error_t rc;

  rc = wyl_service_auth_registry_new (&service_auth_registry);
  if (rc != WYRELOG_E_OK) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_FAILED,
        "service auth registry initialization failed: %s",
        wyrelog_error_string (rc));
    return NULL;
  }

  WylDaemonHttpContext *ctx = g_new0 (WylDaemonHttpContext, 1);
  ctx->ref_count = 1;
  ctx->service_auth_registry = service_auth_registry;
  ctx->handle = g_object_ref (handle);
  ctx->runtime = runtime;
  ctx->production_mode = opts->production_mode;
  ctx->profile = opts->profile;
  ctx->policy_keyprovider_path = g_strdup (opts->policy_keyprovider_path);
  ctx->fact_root = g_strdup (opts->fact_root);
  ctx->operation_root = g_strdup (opts->operation_root);
  ctx->credential_publication_root =
      g_strdup (opts->credential_publication_root);
  ctx->system_url = g_strdup (opts->system_url);
  ctx->event_spool_dir = g_strdup (opts->event_spool_dir);
  ctx->event_queue_limit = opts->event_queue_limit;
  ctx->remote_data_transport = wyl_daemon_remote_data_transport_name (opts);
  ctx->dispatch_context = g_main_context_ref_thread_default ();
  ctx->sessions_by_digest =
      g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_object_unref);
  ctx->sessions_by_id =
      g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_object_unref);
  ctx->access_tokens_by_jti = g_hash_table_new_full (g_str_hash, g_str_equal,
          g_free, wyl_access_token_state_free);
  ctx->refresh_tokens_by_token = g_hash_table_new_full (g_str_hash, g_str_equal,
          g_free, wyl_refresh_token_state_free);
  ctx->mfa_enroll_challenges = g_hash_table_new_full (g_str_hash, g_str_equal,
          g_free, wyl_mfa_enroll_challenge_free);
  ctx->revoked_session_ids = g_hash_table_new_full (g_str_hash, g_str_equal,
          g_free, NULL);
  g_mutex_init (&ctx->lock);
  g_cond_init (&ctx->service_auth_maintenance_changed);
  g_cond_init (&ctx->policy_write_watch_changed);
  ctx->policy_write_active = g_hash_table_new_full (g_direct_hash,
          g_direct_equal, g_object_unref, NULL);
  wyl_daemon_policy_write_watcher_start (ctx);
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_init (&ctx->refresh_latch.mutex);
  g_cond_init (&ctx->refresh_latch.changed);
  g_cond_init (&ctx->policy_write_finalize_changed);
  g_mutex_init (&ctx->policy_write_acquire_latch.mutex);
  g_cond_init (&ctx->policy_write_acquire_latch.changed);
  ctx->refresh_generated_ids = g_ptr_array_new_with_free_func
        ((GDestroyNotify) wyl_sensitive_string_free);
  ctx->exact_route_probes = g_hash_table_new_full (g_str_hash, g_str_equal,
          g_free, g_free);
#endif
  ctx->next_refresh_epoch = 1;
  ctx->next_refresh_claim = 1;
  ctx->service_auth_clock_floor = g_get_real_time () / G_USEC_PER_SEC;
  ctx->service_auth_retirement_source = g_timeout_source_new_seconds (1);
  g_source_set_callback (ctx->service_auth_retirement_source,
      service_auth_retirement_tick, wyl_daemon_http_context_ref (ctx),
      wyl_daemon_http_context_unref);
  g_source_attach (ctx->service_auth_retirement_source, ctx->dispatch_context);
  rc = wyl_daemon_http_context_rotate_access_token_key (ctx);
  if (rc != WYRELOG_E_OK) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_FAILED,
        "JWT signing key initialization failed: %s", wyrelog_error_string (rc));
    wyl_daemon_http_context_terminalize (ctx, TRUE);
    wyl_daemon_http_context_unref (ctx);
    return NULL;
  }
#ifdef WYL_HAS_AUDIT
  ctx->remote_data_writes = opts->remote_data_writes;
  /* Only fresh random bytes; unrelated to the service token limiter key. */
  rc = derive_service_token_limiter_key (ctx->audit_session_handle_key);
  if (rc != WYRELOG_E_OK) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_FAILED,
        "audit session handle key initialization failed: %s",
        wyrelog_error_string (rc));
    wyl_daemon_http_context_terminalize (ctx, TRUE);
    wyl_daemon_http_context_unref (ctx);
    return NULL;
  }
  rc = wyl_service_exchange_limiter_new (ctx->access_token_secret,
          sizeof ctx->access_token_secret, 4096, service_exchange_limiter_now_us,
          NULL, &ctx->service_exchange_limiter);
  if (rc == WYRELOG_E_OK && opts->remote_data_listen != NULL) {
    guint8 key[crypto_generichash_KEYBYTES];
    rc = derive_service_token_limiter_key (key);
    if (rc == WYRELOG_E_OK)
      rc = wyl_service_exchange_limiter_new (key, sizeof key, 4096,
              service_exchange_limiter_now_us, NULL, &ctx->remote_data_exchange_limiter);
    sodium_memzero (key, sizeof key);
    if (rc == WYRELOG_E_OK)
      rc = wyl_service_exchange_limiter_new_remote_data (WYL_REMOTE_DATA_LIMIT_EXCHANGE_SOURCE,
              NULL, NULL, &ctx->remote_data_exchange_source_limiter);
    if (rc == WYRELOG_E_OK)
      rc = wyl_service_exchange_limiter_new_remote_data (WYL_REMOTE_DATA_LIMIT_OPERATION_SOURCE,
              NULL, NULL, &ctx->remote_data_operation_source_limiter);
    if (rc == WYRELOG_E_OK)
      rc = wyl_service_exchange_limiter_new_remote_data (WYL_REMOTE_DATA_LIMIT_OPERATION_CREDENTIAL,
              NULL, NULL, &ctx->remote_data_operation_credential_limiter);
  }
  if (rc != WYRELOG_E_OK) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_FAILED,
        "service exchange limiter initialization failed: %s",
        wyrelog_error_string (rc));
    wyl_daemon_http_context_terminalize (ctx, TRUE);
    wyl_daemon_http_context_unref (ctx);
    return NULL;
  }
#endif
  wyl_handle_set_human_revocation_callback (ctx->handle,ctx,user_revoke_daemon_state);
  return ctx;
}

static void
wyl_daemon_http_context_mark_session_revoked (WylDaemonHttpContext *ctx,
    const gchar *session_id)
{
  if (ctx == NULL || session_id == NULL || session_id[0] == '\0')
    return;

  g_mutex_lock (&ctx->lock);
  g_hash_table_add (ctx->revoked_session_ids, g_strdup (session_id));
  g_mutex_unlock (&ctx->lock);
}

static gboolean
human_session_matches (WylDaemonHttpContext *ctx, WylSession *session,
    const gchar *session_id, const gchar *subject, const gchar *tenant)
{
  if (ctx == NULL || session == NULL || !WYL_IS_SESSION (session)
      || session_id == NULL
      || session_id[0] == '\0' || subject == NULL || subject[0] == '\0'
      || tenant == NULL || tenant[0] == '\0'
      || wyl_policy_subject_has_service_prefix (subject)
      || wyl_session_get_auth_method_private (session)
      != WYL_SESSION_AUTH_METHOD_HUMAN
      || !wyl_session_is_active_private (session))
    return FALSE;

  g_autofree gchar *live_id = wyl_session_dup_id_string (session);
  g_autofree gchar *live_subject = wyl_session_dup_username (session);
  g_autofree gchar *live_tenant = wyl_session_dup_tenant (session);
  if (g_strcmp0 (live_id, session_id) != 0
      || g_strcmp0 (live_subject, subject) != 0
      || g_strcmp0 (live_tenant, tenant) != 0)
    return FALSE;
  g_autofree gchar *principal_state = NULL;
  gboolean found = FALSE;
  return wyl_policy_store_user_require (wyl_handle_get_policy_store (ctx->handle), subject, TRUE) == WYRELOG_E_OK
         && wyl_policy_store_get_principal_state
           (wyl_handle_get_policy_store (ctx->handle), subject, &principal_state,
             &found) == WYRELOG_E_OK && found
         && g_strcmp0 (principal_state, "authenticated") == 0;
}

static gboolean
access_token_identity_is_valid (const gchar *jti, const gchar *session_id)
{
  wyl_id_t jti_id;
  wyl_id_t sid_id;
  gchar canonical_jti[WYL_ID_STRING_BUF];
  gchar canonical_sid[WYL_ID_STRING_BUF];
  return jti != NULL && session_id != NULL && g_strcmp0 (jti, session_id) != 0
         && wyl_id_parse (jti, &jti_id) == WYRELOG_E_OK
         && wyl_id_parse (session_id, &sid_id) == WYRELOG_E_OK
         && wyl_id_format (&jti_id, canonical_jti, sizeof canonical_jti)
         == WYRELOG_E_OK
         && wyl_id_format (&sid_id, canonical_sid, sizeof canonical_sid)
         == WYRELOG_E_OK && g_strcmp0 (jti, canonical_jti) == 0
         && g_strcmp0 (session_id, canonical_sid) == 0;
}

static gboolean
service_access_token_tuple_is_valid (const gchar *jti,
    const gchar *session_id, const gchar *subject, const gchar *tenant,
    const gchar *key_id, gint64 issued_at, gint64 expires_at,
    const gchar *credential_id, guint64 credential_generation)
{
  return access_token_identity_is_valid (jti, session_id)
         && subject != NULL
         && wyl_policy_service_subject_is_valid (subject, strlen (subject))
         && wyl_policy_store_tenant_id_is_valid (tenant)
         && key_id != NULL && key_id[0] != '\0' && issued_at >= 0
         && expires_at > issued_at
         && wyl_service_credential_id_is_canonical (credential_id,
             credential_id != NULL ? strlen (credential_id) : 0)
         && credential_generation > 0;
}

static gboolean
wyl_daemon_http_context_store_access_token_state (WylDaemonHttpContext *ctx,
    const gchar *jti, const gchar *session_id, const gchar *subject,
    const gchar *tenant, const gchar *key_id, gint64 issued_at,
    gint64 expires_at, wyl_session_auth_method_t auth_method,
    const gchar *credential_id, guint64 credential_generation, gboolean revoked)
{
  if (ctx == NULL || jti == NULL || jti[0] == '\0' || session_id == NULL
      || session_id[0] == '\0' || subject == NULL || subject[0] == '\0'
      || tenant == NULL || tenant[0] == '\0' || key_id == NULL
      || key_id[0] == '\0' || issued_at < 0 || expires_at <= issued_at
      || (auth_method == WYL_SESSION_AUTH_METHOD_HUMAN
          ? credential_id != NULL || credential_generation != 0
          : auth_method != WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL
      || !service_access_token_tuple_is_valid (jti, session_id, subject,
      tenant, key_id, issued_at, expires_at, credential_id,
      credential_generation)))
    return FALSE;

  WylAccessTokenState *state = g_new0 (WylAccessTokenState, 1);
  state->jti = g_strdup (jti);
  state->session_id = g_strdup (session_id);
  state->subject = g_strdup (subject);
  state->tenant = g_strdup (tenant);
  state->key_id = g_strdup (key_id);
  state->issued_at = issued_at;
  state->expires_at = expires_at;
  state->auth_method = auth_method;
  state->credential_id = g_strdup (credential_id);
  state->credential_generation = credential_generation;
  state->revoked = revoked;

  g_mutex_lock (&ctx->lock);
  if (g_hash_table_contains (ctx->revoked_session_ids, session_id)) {
    g_mutex_unlock (&ctx->lock);
    wyl_access_token_state_free (state);
    return FALSE;
  }
  g_hash_table_replace (ctx->access_tokens_by_jti, g_strdup (jti), state);
  g_mutex_unlock (&ctx->lock);
  return TRUE;
}

static gboolean
wyl_daemon_http_context_store_access_token (WylDaemonHttpContext *ctx,
    WylSession *session, const gchar *jti, const gchar *session_id,
    const gchar *subject,
    const gchar *tenant, const gchar *key_id, gint64 issued_at,
    gint64 expires_at)
{
  if (ctx == NULL || jti == NULL || jti[0] == '\0' || session_id == NULL ||
      session_id[0] == '\0' || subject == NULL || subject[0] == '\0' ||
      tenant == NULL || tenant[0] == '\0' || key_id == NULL ||
      key_id[0] == '\0' || issued_at < 0 || expires_at <= issued_at
      || !human_session_matches (ctx, session, session_id, subject, tenant))
    return FALSE;

  return wyl_daemon_http_context_store_access_token_state (ctx, jti,
             session_id, subject, tenant, key_id, issued_at, expires_at,
             WYL_SESSION_AUTH_METHOD_HUMAN, NULL, 0, FALSE);
}

static wyrelog_error_t
new_token_id_string (gchar **out_token)
{
  if (out_token == NULL)
    return WYRELOG_E_INVALID;
  *out_token = NULL;

  wyl_id_t id;
  wyrelog_error_t rc = wyl_id_new (&id);
  if (rc != WYRELOG_E_OK)
    return rc;

  gchar buf[WYL_ID_STRING_BUF];
  rc = wyl_id_format (&id, buf, sizeof buf);
  if (rc != WYRELOG_E_OK)
    return rc;

  *out_token = g_strdup (buf);
  return WYRELOG_E_OK;
}

static gboolean
wyl_daemon_http_context_store_refresh_token (WylDaemonHttpContext *ctx,
    WylSession *session, const gchar *token, const gchar *session_id,
    const gchar *subject,
    const gchar *tenant, gint64 issued_at, gint64 expires_at)
{
  if (ctx == NULL || token == NULL || token[0] == '\0' ||
      session_id == NULL || session_id[0] == '\0' || subject == NULL ||
      subject[0] == '\0' || tenant == NULL || tenant[0] == '\0' ||
      issued_at < 0 || expires_at <= issued_at
      || !human_session_matches (ctx, session, session_id, subject, tenant))
    return FALSE;

  WylRefreshTokenState *state = g_new0 (WylRefreshTokenState, 1);
  state->token = g_strdup (token);
  state->session_id = g_strdup (session_id);
  state->subject = g_strdup (subject);
  state->tenant = g_strdup (tenant);
  state->issued_at = issued_at;
  state->expires_at = expires_at;
  state->auth_method = WYL_SESSION_AUTH_METHOD_HUMAN;

  g_mutex_lock (&ctx->lock);
  /*
   * Same revoked-session gate as the access-token store path: refuse
   * to register a refresh token for a session that has already
   * entered logout teardown. Pairs with /auth/refresh handling so
   * the rotation cannot mint a new refresh that survives logout.
   */
  if (g_hash_table_contains (ctx->revoked_session_ids, session_id)) {
    g_mutex_unlock (&ctx->lock);
    wyl_refresh_token_state_free (state);
    return FALSE;
  }
  state->epoch = human_refresh_next_nonzero (&ctx->next_refresh_epoch);
  g_hash_table_replace (ctx->refresh_tokens_by_token, g_strdup (token), state);
  g_mutex_unlock (&ctx->lock);
  return TRUE;
}

static gboolean
wyl_daemon_http_context_access_token_is_active (WylDaemonHttpContext *ctx,
    const wyl_jwt_access_claims_t *claims, gint64 now)
{
  if (ctx == NULL || claims == NULL || claims->jti == NULL)
    return FALSE;

  g_mutex_lock (&ctx->lock);
  WylAccessTokenState *state = g_hash_table_lookup (ctx->access_tokens_by_jti,
          claims->jti);
  gboolean active = state != NULL && !state->revoked && now < state->expires_at
      && state->auth_method == WYL_SESSION_AUTH_METHOD_HUMAN
      && state->credential_id == NULL && state->credential_generation == 0
      && claims->auth_method == NULL && claims->credential_id == NULL
      && claims->credential_generation == 0
      && g_strcmp0 (state->session_id, claims->session_id) == 0
      && g_strcmp0 (state->subject, claims->subject) == 0
      && g_strcmp0 (state->tenant, claims->tenant) == 0
      && g_strcmp0 (state->key_id, ctx->access_token_key_id) == 0
      && state->issued_at == claims->issued_at
      && state->expires_at == claims->expires_at;
  g_mutex_unlock (&ctx->lock);
  return active;
}

static gboolean
wyl_daemon_http_context_service_access_token_is_exact
  (WylDaemonHttpContext * ctx, const gchar * jti, const gchar * session_id,
    const gchar * subject, const gchar * tenant, const gchar * key_id,
    gint64 issued_at, gint64 expires_at,
    wyl_session_auth_method_t auth_method,
    const gchar * credential_id, guint64 credential_generation, gint64 now)
{
  if (ctx == NULL || auth_method != WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL
      || !service_access_token_tuple_is_valid (jti, session_id, subject,
      tenant, key_id, issued_at, expires_at, credential_id,
      credential_generation))
    return FALSE;
  g_mutex_lock (&ctx->lock);
  WylAccessTokenState *state = g_hash_table_lookup (ctx->access_tokens_by_jti,
          jti);
  gboolean exact = state != NULL && !state->revoked && now >= 0
      && now < state->expires_at
      && state->auth_method == WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL
      && g_strcmp0 (state->jti, jti) == 0
      && g_strcmp0 (state->session_id, session_id) == 0
      && g_strcmp0 (state->subject, subject) == 0
      && g_strcmp0 (state->tenant, tenant) == 0
      && g_strcmp0 (state->key_id, key_id) == 0
      && state->issued_at == issued_at
      && state->expires_at == expires_at
      && g_strcmp0 (state->credential_id, credential_id) == 0
      && state->credential_generation == credential_generation;
  g_mutex_unlock (&ctx->lock);
  return exact;
}

static void
collect_session_access_token (gpointer key, gpointer value, gpointer data)
{
  WylAccessTokenState *state = value;
  WylSessionTokenCollect *collect = data;

  if (state == NULL || collect == NULL || collect->token_ids == NULL)
    return;
  if (g_strcmp0 (state->session_id, collect->session_id) == 0)
    g_ptr_array_add (collect->token_ids, g_strdup ((const gchar *) key));
}

static void
collect_session_refresh_token (gpointer key, gpointer value, gpointer data)
{
  WylRefreshTokenState *state = value;
  WylSessionTokenCollect *collect = data;

  if (state == NULL || collect == NULL || collect->token_ids == NULL)
    return;
  if (g_strcmp0 (state->session_id, collect->session_id) == 0)
    g_ptr_array_add (collect->token_ids, g_strdup ((const gchar *) key));
}

static void
wyl_daemon_http_context_revoke_session_access_tokens (WylDaemonHttpContext *ctx,
    const gchar *session_id)
{
  if (ctx == NULL || session_id == NULL || session_id[0] == '\0')
    return;

  g_autoptr (GPtrArray) token_ids = g_ptr_array_new_with_free_func (g_free);
  WylSessionTokenCollect collect = {
    .session_id = session_id,
    .token_ids = token_ids,
  };

  g_mutex_lock (&ctx->lock);
  g_hash_table_foreach (ctx->access_tokens_by_jti, collect_session_access_token,
      &collect);
  for (guint i = 0; i < token_ids->len; i++) {
    const gchar *jti = g_ptr_array_index (token_ids, i);
    WylAccessTokenState *state =
        g_hash_table_lookup (ctx->access_tokens_by_jti, jti);
    if (state != NULL)
      state->revoked = TRUE;
  }
  g_mutex_unlock (&ctx->lock);
}

static void
wyl_daemon_http_context_revoke_session_refresh_tokens (WylDaemonHttpContext
    *ctx, const gchar *session_id)
{
  if (ctx == NULL || session_id == NULL || session_id[0] == '\0')
    return;

  g_autoptr (GPtrArray) token_ids = g_ptr_array_new_with_free_func (g_free);
  WylSessionTokenCollect collect = {
    .session_id = session_id,
    .token_ids = token_ids,
  };

  g_mutex_lock (&ctx->lock);
  g_hash_table_foreach (ctx->refresh_tokens_by_token,
      collect_session_refresh_token, &collect);
  for (guint i = 0; i < token_ids->len; i++) {
    const gchar *token = g_ptr_array_index (token_ids, i);
    WylRefreshTokenState *state =
        g_hash_table_lookup (ctx->refresh_tokens_by_token, token);
    if (state != NULL)
      state->revoked = TRUE;
  }
  g_mutex_unlock (&ctx->lock);
}

#ifdef WYL_TEST_DAEMON_HTTP
void
wyl_daemon_http_data_credential_response_wipe_snapshot_for_test
  (SoupServer *server, guint *out_count, gboolean *out_secret_seen,
    gboolean *out_all_zero)
{
  *out_count = 0;
  *out_secret_seen = FALSE;
  *out_all_zero = FALSE;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  *out_count = ctx->data_credential_response_wipe_count;
  *out_secret_seen = ctx->data_credential_response_last_secret_seen;
  *out_all_zero = ctx->data_credential_response_last_all_zero;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_fail_next_data_credential_audit_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_data_credential_audit = TRUE;
  g_mutex_unlock (&ctx->lock);
}

gboolean
wyl_daemon_http_store_human_access_token_for_test (SoupServer *server,
    const gchar *jti, const gchar *session_id, const gchar *subject,
    const gchar *tenant, const gchar *key_id, gint64 issued_at,
    gint64 expires_at)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  return wyl_daemon_http_context_store_access_token_state (ctx, jti,
             session_id, subject, tenant, key_id, issued_at, expires_at,
             WYL_SESSION_AUTH_METHOD_HUMAN, NULL, 0, FALSE);
}

gboolean
wyl_daemon_http_access_token_is_active_for_test (SoupServer *server,
    const gchar *jti, const gchar *session_id, const gchar *subject,
    const gchar *tenant, gint64 issued_at, gint64 expires_at,
    const gchar *auth_method, const gchar *credential_id,
    guint64 credential_generation, gint64 now)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  wyl_jwt_access_claims_t claims = {
    .jti = (gchar *) jti,
    .session_id = (gchar *) session_id,
    .subject = (gchar *) subject,
    .tenant = (gchar *) tenant,
    .issued_at = issued_at,
    .expires_at = expires_at,
    .auth_method = (gchar *) auth_method,
    .credential_id = (gchar *) credential_id,
    .credential_generation = credential_generation,
  };
  return wyl_daemon_http_context_access_token_is_active (ctx, &claims, now);
}

static gboolean
service_auth_invalidation_validate_locked
  (const WylDaemonServiceAuthInvalidation * invalidation)
{
  if (invalidation == NULL)
    return FALSE;
  switch (invalidation->kind) {
    case WYL_DAEMON_SERVICE_AUTH_INVALIDATE_CREDENTIAL:
      return invalidation->credential_id != NULL
             && invalidation->credential_generation > 0
             && wyl_service_credential_id_is_canonical
               (invalidation->credential_id, strlen (invalidation->credential_id));
    case WYL_DAEMON_SERVICE_AUTH_INVALIDATE_PRINCIPAL:
      return invalidation->principal != NULL
             && wyl_policy_service_subject_is_valid (invalidation->principal,
                 strlen (invalidation->principal));
    case WYL_DAEMON_SERVICE_AUTH_INVALIDATE_TENANT:
      return wyl_policy_store_tenant_id_is_valid (invalidation->tenant);
    default:
      return FALSE;
  }
}

static wyrelog_error_t
service_auth_invalidation_execute_locked (WylDaemonHttpContext *ctx,
    const WylDaemonServiceAuthInvalidation *invalidation,
    WylServiceAuthRevokeResult *out_result)
{
  WylServiceAuthWriteLease *lease = NULL;
  wyrelog_error_t rc;

  if (ctx == NULL || invalidation == NULL || out_result == NULL)
    return WYRELOG_E_INVALID;
  memset (out_result, 0, sizeof *out_result);
  if (!service_auth_invalidation_validate_locked (invalidation))
    return WYRELOG_E_INVALID;

  rc = wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (ctx->handle), ctx->handle, NULL,
          &lease);
  if (rc != WYRELOG_E_OK)
    return rc;

  switch (invalidation->kind) {
    case WYL_DAEMON_SERVICE_AUTH_INVALIDATE_CREDENTIAL:
      rc = wyl_service_auth_registry_revoke_credential_generation
            (ctx->service_auth_registry, invalidation->credential_id,
              invalidation->credential_generation, out_result);
      break;
    case WYL_DAEMON_SERVICE_AUTH_INVALIDATE_PRINCIPAL:
      rc = wyl_service_auth_registry_revoke_principal
            (ctx->service_auth_registry, invalidation->principal, out_result);
      break;
    case WYL_DAEMON_SERVICE_AUTH_INVALIDATE_TENANT:
      rc = wyl_service_auth_registry_revoke_tenant
            (ctx->service_auth_registry, invalidation->tenant, out_result);
      break;
    default:
      rc = WYRELOG_E_INVALID;
      break;
  }

  if (rc != WYRELOG_E_OK)
    (void) wyl_service_auth_write_lease_mark_unavailable (lease, ctx->handle,
        WYL_SERVICE_AUTH_UNAVAILABLE_REGISTRY_INVARIANT);
  wyrelog_error_t release_rc =
      wyl_service_auth_write_lease_release_terminal (&lease);
  if (release_rc != WYRELOG_E_OK)
    rc = release_rc;
  return rc;
}

wyrelog_error_t
wyl_daemon_http_seed_service_session_for_test (SoupServer *server,
    WylSession *session, const gchar *session_id, const gchar *jti,
    const gchar *credential_id, guint64 generation, const gchar *principal,
    const gchar *tenant, gint registry_state)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || session == NULL)
    return WYRELOG_E_INVALID;
  WylServiceAuthReservation reservation = {
    .session_id = (gchar *) session_id,
    .jti = (gchar *) jti,
    .credential_id = (gchar *) credential_id,
    .generation = generation,
    .principal = (gchar *) principal,
    .tenant = (gchar *) tenant,
    .expires_at = wyl_session_get_service_expires_at_seconds_private (session),
  };
  wyrelog_error_t rc = wyl_service_auth_registry_reserve
        (ctx->service_auth_registry, &reservation);
  gboolean changed = FALSE;
  if (rc == WYRELOG_E_OK && registry_state >= WYL_SERVICE_AUTH_ACTIVE)
    rc = wyl_service_auth_registry_activate (ctx->service_auth_registry,
            &reservation, &changed);
  if (rc == WYRELOG_E_OK && registry_state == WYL_SERVICE_AUTH_REVOKED)
    rc = wyl_service_auth_registry_revoke_exact (ctx->service_auth_registry,
            &reservation, &changed);
  if (rc != WYRELOG_E_OK)
    return rc;
  wyl_handle_note_audit_session (ctx->handle, session_id);
  g_mutex_lock (&ctx->lock);
  g_hash_table_replace (ctx->sessions_by_id, g_strdup (session_id),
      g_object_ref (session));
  g_mutex_unlock (&ctx->lock);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_daemon_http_invalidate_service_auth_for_test (SoupServer *server,
    const WylDaemonServiceAuthInvalidation *invalidation,
    WylServiceAuthRevokeResult *out_result)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);

  if (out_result != NULL)
    memset (out_result, 0, sizeof *out_result);
  if (ctx == NULL || invalidation == NULL || out_result == NULL)
    return WYRELOG_E_INVALID;
  return service_auth_invalidation_execute_locked (ctx, invalidation,
             out_result);
}

wyrelog_error_t
wyl_daemon_http_disable_service_principal_for_test (SoupServer *server,
    const gchar *subject_id, const gchar *request_id,
    void (*after_write_acquired) (gpointer data), gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYRELOG_E_INVALID;
  wyl_service_principal_disable_runtime_t runtime = {
    .registry = ctx->service_auth_registry,
    .after_write_acquired = after_write_acquired,
    .data = data,
  };
  wyl_service_principal_t principal = { 0 };
  wyrelog_error_t rc = wyl_service_principal_disable_with_runtime
        (ctx->handle, subject_id, "admin", request_id, &runtime, &principal);
  wyl_service_principal_clear (&principal);
  return rc;
}

WylHandle *
wyl_daemon_http_get_handle_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  return ctx != NULL ? ctx->handle : NULL;
}

static wyrelog_error_t
tenant_seal_test_authorize (gpointer data, const gchar *actor_subject_id)
{
  (void) data;
  return g_strcmp0 (actor_subject_id, "admin") == 0 ?
         WYRELOG_E_OK : WYRELOG_E_AUTH;
}

wyrelog_error_t
wyl_daemon_http_seal_tenant_for_test (SoupServer *server,
    const gchar *tenant_id, void (*after_write_acquired) (gpointer data),
    gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYRELOG_E_INVALID;
  gchar request_id[WYL_REQUEST_ID_STRING_BUF] = { 0 };
  wyrelog_error_t rc = wyl_request_id_new (request_id, sizeof request_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  wyl_service_credential_mutation_authorization_t authorization = {
    .authorize = tenant_seal_test_authorize,
  };
  wyl_tenant_seal_runtime_t runtime = {
    .registry = ctx->service_auth_registry,
    .after_write_acquired = after_write_acquired,
    .authorization = &authorization,
    .data = data,
  };
  WylServiceRetirementOutcome outcome = { 0 };
  return wyl_tenant_seal_keyed_with_runtime (ctx->handle, tenant_id, "admin",
             request_id, WYL_SERVICE_RETIREMENT_RECEIPT_VERSION, &runtime, &outcome);
}

wyrelog_error_t
wyl_daemon_http_revoke_service_credential_for_test (SoupServer *server,
    const gchar *credential_id, const gchar *request_id,
    void (*after_write_acquired) (gpointer data), gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYRELOG_E_INVALID;
  wyl_service_credential_revoke_runtime_t runtime = {
    .registry = ctx->service_auth_registry,
    .after_write_acquired = after_write_acquired,
    .data = data,
  };
  wyl_service_credential_t credential = { 0 };
  wyrelog_error_t rc = wyl_service_credential_revoke_with_runtime
        (ctx->handle, credential_id, "admin", request_id, &runtime,
          &credential);
  wyl_service_credential_clear (&credential);
  return rc;
}

wyrelog_error_t
wyl_daemon_http_rotate_service_credential_for_test (SoupServer *server,
    const gchar *credential_id, guint64 credential_generation,
    const gchar *request_id,
    void (*after_write_acquired) (gpointer data), gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYRELOG_E_INVALID;
  wyl_service_credential_rotate_runtime_t runtime = {
    .registry = ctx->service_auth_registry,
    .after_write_acquired = after_write_acquired,
    .data = data,
    .old_credential_generation = credential_generation,
  };
  wyl_service_credential_issue_result_t rotated = { 0 };
  wyrelog_error_t rc = wyl_service_credential_rotate_with_runtime
        (ctx->handle, credential_id, "admin", request_id, 0, &runtime, &rotated);
  wyl_service_credential_issue_result_clear (&rotated);
  return rc;
}

void
wyl_daemon_http_set_service_resolver_checkpoint_for_test (SoupServer *server,
    WylDaemonServiceResolverCheckpoint checkpoint, gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  ctx->resolver_checkpoint = checkpoint;
  ctx->resolver_checkpoint_data = data;
}

void wyl_daemon_http_fail_next_service_resolver_read_release_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx != NULL)
    ctx->fail_next_resolver_read_release = TRUE;
}

void
wyl_daemon_http_fail_next_retained_resolver_release_for_test (SoupServer *server,
    WylDaemonRetainedResolverReleaseFault fault)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_retained_resolver_release = fault;
  ctx->retained_resolver_owner_thread = NULL;
  ctx->retained_resolver_release_thread = NULL;
  ctx->fail_next_decide_authority_handoff = FALSE;
  g_mutex_unlock (&ctx->lock);
}

guint wyl_daemon_http_service_resolver_terminal_entries_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  return ctx != NULL ? ctx->resolver_terminal_entries : 0;
}

gboolean
wyl_daemon_http_retained_resolver_thread_match_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  gboolean matches = ctx->retained_resolver_owner_thread != NULL
      && ctx->retained_resolver_owner_thread
      == ctx->retained_resolver_release_thread;
  g_mutex_unlock (&ctx->lock);
  return matches;
}

void
wyl_daemon_http_test_fatal_unconsumed_auth_lease_for_test (void)
{
  WylDaemonAuthContext auth = {
    .service_lease = (WylServiceAuthReadLease *) (guintptr) 1,
  };
  if (auth.service_lease != NULL)
    auth_context_unconsumed_lease_fail_stop ("test", "synthetic", WYRELOG_E_INVALID);
}

static void
service_resolver_terminal_entry_for_test (gpointer data)
{
  guint *entries = data;
  (*entries)++;
}

wyrelog_error_t
wyl_daemon_http_service_registry_transition_for_test (SoupServer *server,
    const gchar *session_id, const gchar *jti, const gchar *credential_id,
    guint64 generation, const gchar *principal, const gchar *tenant,
    gint operation, gboolean *out_changed)
{
  if (out_changed != NULL)
    *out_changed = FALSE;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_changed == NULL)
    return WYRELOG_E_INVALID;
  gint64 expires_at = 0;
  g_mutex_lock (&ctx->lock);
  WylSession *session = g_hash_table_lookup (ctx->sessions_by_id,
          session_id);
  if (session != NULL)
    expires_at = wyl_session_get_service_expires_at_seconds_private (session);
  else {
    WylAccessTokenState *access = g_hash_table_lookup
          (ctx->access_tokens_by_jti, jti);
    if (access != NULL)
      expires_at = access->expires_at;
  }
  g_mutex_unlock (&ctx->lock);
  if (expires_at <= 0)
    return WYRELOG_E_INVALID;
  WylServiceAuthReservation reservation = {
    .session_id = (gchar *) session_id,.jti = (gchar *) jti,
    .credential_id = (gchar *) credential_id,.generation = generation,
    .principal = (gchar *) principal,.tenant = (gchar *) tenant,
    .expires_at = expires_at,
  };
  switch (operation) {
    case WYL_DAEMON_SERVICE_REGISTRY_RESERVE:
      return wyl_service_auth_registry_reserve (ctx->service_auth_registry,
                 &reservation);
    case WYL_DAEMON_SERVICE_REGISTRY_ACTIVATE:
      return wyl_service_auth_registry_activate (ctx->service_auth_registry,
                 &reservation, out_changed);
    case WYL_DAEMON_SERVICE_REGISTRY_REVOKE:
      return wyl_service_auth_registry_revoke_exact (ctx->service_auth_registry,
                 &reservation, out_changed);
    case WYL_DAEMON_SERVICE_REGISTRY_REMOVE:
      return wyl_service_auth_registry_remove_exact (ctx->service_auth_registry,
                 &reservation, out_changed);
    default:
      return WYRELOG_E_INVALID;
  }
}

gboolean
wyl_daemon_http_replace_session_for_test (SoupServer *server,
    const gchar *session_id, WylSession *session)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || session_id == NULL || session == NULL)
    return FALSE;
  wyl_handle_note_audit_session (ctx->handle, session_id);
  g_mutex_lock (&ctx->lock);
  g_hash_table_replace (ctx->sessions_by_id, g_strdup (session_id),
      g_object_ref (session));
  g_mutex_unlock (&ctx->lock);
  return TRUE;
}

gboolean
wyl_daemon_http_seed_human_session_with_state_for_test (SoupServer *server,
    const gchar *session_id, const gchar *subject, const gchar *tenant,
    wyl_session_state_t state)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  wyl_id_t id = WYL_ID_NIL;
  if (ctx == NULL || wyl_id_parse (session_id, &id) != WYRELOG_E_OK
      || subject == NULL || tenant == NULL)
    return FALSE;
  /* A seeded session models one that won the subject's current
   * authentication. Give otherwise-empty test subjects a synthetic positive
   * auth event so fixtures exercise the same nonzero-watermark contract as a
   * production session (#1232). */
  gint64 epoch = 0;
  gboolean epoch_found = FALSE;
  wyl_policy_store_t *store = wyl_handle_get_policy_store (ctx->handle);
  if (store == NULL || wyl_policy_store_get_principal_authn_epoch
        (store, subject, &epoch, &epoch_found) != WYRELOG_E_OK)
    return FALSE;
  if (!epoch_found || epoch <= 0) {
    if (wyl_policy_store_append_principal_event (store, subject,
        "login_skip_mfa", "unverified", "authenticated", &epoch)
        != WYRELOG_E_OK || epoch <= 0)
      return FALSE;
    epoch_found = TRUE;
  }
  g_autoptr (WylSession) session = g_object_new (WYL_TYPE_SESSION, NULL);
  session->id = id;
  session->username = g_strdup (subject);
  session->tenant = g_strdup (tenant);
  session->authn_epoch = epoch_found ? epoch : 0;
  wyl_session_state_store_private (session, state);
  session->auth_method = WYL_SESSION_AUTH_METHOD_HUMAN;
  return wyl_daemon_http_replace_session_for_test (server, session_id, session);
}

gboolean
wyl_daemon_http_seed_human_session_for_test (SoupServer *server,
    const gchar *session_id, const gchar *subject, const gchar *tenant)
{
  return wyl_daemon_http_seed_human_session_with_state_for_test (server,
             session_id, subject, tenant, WYL_SESSION_STATE_ACTIVE);
}

gboolean
wyl_daemon_http_seed_mfa_human_session_for_test (SoupServer *server,
    const gchar *session_id, const gchar *subject, const gchar *tenant)
{
  if (!wyl_daemon_http_seed_human_session_for_test (server, session_id,
      subject, tenant))
    return FALSE;
  g_autoptr (WylSession) session = wyl_daemon_http_ref_session_by_id (server,
          session_id);
  if (session == NULL)
    return FALSE;
  g_atomic_int_set (&session->mfa_assured, 1);
  return TRUE;
}

wyrelog_error_t
wyl_daemon_http_configure_tenant_for_test (SoupServer *server,
    const gchar *tenant, gboolean create, gboolean sealed)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYRELOG_E_INVALID;
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, NULL,
          WYL_DAEMON_POLICY_WRITE_OWNER_TEST_CONFIGURE, &write);
  if (rc == WYRELOG_E_OK && create) {
    gboolean created = FALSE;
    /* Test configuration has no requesting subject; a fixed owner keeps
     * the #1338 invariant without widening every caller. */
    rc = wyl_policy_store_create_tenant (write.store, tenant,
            "test-tenant-owner", &created);
    if (rc == WYRELOG_E_OK && !created)
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_set_tenant_sealed (write.store, tenant, sealed);
  return write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE
      ? wyl_daemon_policy_write_finish_result (&write, rc) : rc;
}

gboolean
wyl_daemon_http_remove_access_token_for_test (SoupServer *server,
    const gchar *jti)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || jti == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  gboolean removed = g_hash_table_remove (ctx->access_tokens_by_jti, jti);
  g_mutex_unlock (&ctx->lock);
  return removed;
}

gboolean
wyl_daemon_http_revoke_access_token_for_test (SoupServer *server,
    const gchar *jti)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || jti == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  WylAccessTokenState *state = g_hash_table_lookup
        (ctx->access_tokens_by_jti, jti);
  if (state != NULL)
    state->revoked = TRUE;
  g_mutex_unlock (&ctx->lock);
  return state != NULL;
}

gboolean
wyl_daemon_http_mutate_access_token_for_test (SoupServer *server,
    const gchar *lookup_jti, gint field, const gchar *text, guint64 number)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || lookup_jti == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  WylAccessTokenState *state = g_hash_table_lookup
        (ctx->access_tokens_by_jti, lookup_jti);
  if (state == NULL)
    goto invalid;
  gchar **slot = NULL;
  switch (field) {
    case WYL_DAEMON_SERVICE_TOKEN_EXPIRES:
      state->expires_at = (gint64) number;
      break;
    case WYL_DAEMON_SERVICE_TOKEN_ISSUED_AT:
      state->issued_at = (gint64) number;
      break;
    case WYL_DAEMON_SERVICE_TOKEN_SESSION_ID:
      slot = &state->session_id;
      break;
    case WYL_DAEMON_SERVICE_TOKEN_JTI:
      slot = &state->jti;
      break;
    case WYL_DAEMON_SERVICE_TOKEN_SUBJECT:
      slot = &state->subject;
      break;
    case WYL_DAEMON_SERVICE_TOKEN_TENANT:
      slot = &state->tenant;
      break;
    case WYL_DAEMON_SERVICE_TOKEN_KEY_ID:
      slot = &state->key_id;
      break;
    case WYL_DAEMON_SERVICE_TOKEN_AUTH_METHOD:
      state->auth_method = (wyl_session_auth_method_t) number;
      break;
    case WYL_DAEMON_SERVICE_TOKEN_CREDENTIAL:
      slot = &state->credential_id;
      break;
    case WYL_DAEMON_SERVICE_TOKEN_GENERATION:
      state->credential_generation = number;
      break;
    default:
      goto invalid;
  }
  if (slot != NULL) {
    g_free (*slot);
    *slot = g_strdup (text);
  }
  g_mutex_unlock (&ctx->lock);
  return TRUE;
invalid:
  g_mutex_unlock (&ctx->lock);
  return FALSE;
}

void
wyl_daemon_http_service_authority_snapshot_for_test (SoupServer *server,
    WylServiceAuthAuthoritySnapshot *out_snapshot)
{
  memset (out_snapshot, 0, sizeof *out_snapshot);
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx != NULL)
    wyl_service_auth_authority_snapshot
      (wyl_handle_get_service_auth_authority (ctx->handle), out_snapshot);
}

wyrelog_error_t
wyl_daemon_http_latch_service_unavailable_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYRELOG_E_INVALID;
  WylServiceAuthWriteLease *lease = NULL;
  wyrelog_error_t rc = wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (ctx->handle), ctx->handle, NULL,
          &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_service_auth_write_lease_mark_unavailable (lease, ctx->handle,
            WYL_SERVICE_AUTH_UNAVAILABLE_COORDINATION_INVARIANT);
  if (lease != NULL) {
    wyrelog_error_t release_rc =
        wyl_service_auth_write_lease_release_terminal (&lease);
    if (release_rc != WYRELOG_E_OK)
      rc = release_rc;
  }
  return rc;
}

gboolean
wyl_daemon_http_mutate_service_session_for_test (SoupServer *server,
    const gchar *session_id, gint field, const gchar *text, guint64 number)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || session_id == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  WylSession *session = g_hash_table_lookup (ctx->sessions_by_id,
          session_id);
  if (session == NULL) {
    g_mutex_unlock (&ctx->lock);
    return FALSE;
  }
  switch (field) {
    case WYL_DAEMON_SERVICE_SESSION_INACTIVE:
      wyl_session_state_store_private (session, WYL_SESSION_STATE_CLOSED);
      break;
    case WYL_DAEMON_SERVICE_SESSION_AUTH_METHOD:
      session->auth_method = WYL_SESSION_AUTH_METHOD_HUMAN;
      break;
    case WYL_DAEMON_SERVICE_SESSION_ID:
      if (text == NULL || wyl_id_parse (text, &session->id) != WYRELOG_E_OK)
        goto invalid;
      break;
    case WYL_DAEMON_SERVICE_SESSION_JTI:
      g_free (session->service_jti);
      session->service_jti = g_strdup (text);
      break;
    case WYL_DAEMON_SERVICE_SESSION_SUBJECT:
      g_free (session->service_subject_id);
      session->service_subject_id = g_strdup (text);
      break;
    case WYL_DAEMON_SERVICE_SESSION_TENANT:
      g_free (session->tenant);
      session->tenant = g_strdup (text);
      break;
    case WYL_DAEMON_SERVICE_SESSION_CREDENTIAL:
      g_free (session->service_credential_id);
      session->service_credential_id = g_strdup (text);
      break;
    case WYL_DAEMON_SERVICE_SESSION_GENERATION:
      session->service_credential_generation = number;
      break;
    case WYL_DAEMON_SERVICE_SESSION_ISSUED_AT:
      session->service_issued_at_seconds = (gint64) number;
      break;
    case WYL_DAEMON_SERVICE_SESSION_EXPIRES_AT:
      session->service_expires_at_seconds = (gint64) number;
      break;
    default:
      goto invalid;
  }
  g_mutex_unlock (&ctx->lock);
  return TRUE;
invalid:
  g_mutex_unlock (&ctx->lock);
  return FALSE;
}

void wyl_daemon_access_token_snapshot_clear
  (wyl_daemon_access_token_snapshot_t * snapshot)
{
  if (snapshot == NULL)
    return;
  g_free (snapshot->jti);
  g_free (snapshot->session_id);
  g_free (snapshot->subject);
  g_free (snapshot->tenant);
  g_free (snapshot->key_id);
  g_free (snapshot->credential_id);
  memset (snapshot, 0, sizeof *snapshot);
}

gboolean
wyl_daemon_http_store_service_access_token_for_test (SoupServer *server,
    const gchar *jti, const gchar *session_id, const gchar *subject,
    const gchar *tenant, const gchar *key_id, gint64 expires_at,
    gint auth_method, const gchar *credential_id,
    guint64 credential_generation, gboolean revoked)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  gint64 issued_at = expires_at >= WYL_JWT_SERVICE_ACCESS_TTL_SECONDS
      ? expires_at - WYL_JWT_SERVICE_ACCESS_TTL_SECONDS : -1;
  return wyl_daemon_http_context_store_access_token_state (ctx, jti,
             session_id, subject, tenant, key_id, issued_at, expires_at,
             (wyl_session_auth_method_t) auth_method, credential_id,
             credential_generation, revoked);
}

gboolean
wyl_daemon_http_snapshot_access_token_for_test (SoupServer *server,
    const gchar *jti, wyl_daemon_access_token_snapshot_t *out_snapshot)
{
  if (out_snapshot == NULL)
    return FALSE;
  wyl_daemon_access_token_snapshot_clear (out_snapshot);
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || jti == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  WylAccessTokenState *state = g_hash_table_lookup (ctx->access_tokens_by_jti,
          jti);
  if (state != NULL) {
    out_snapshot->jti = g_strdup (state->jti);
    out_snapshot->session_id = g_strdup (state->session_id);
    out_snapshot->subject = g_strdup (state->subject);
    out_snapshot->tenant = g_strdup (state->tenant);
    out_snapshot->key_id = g_strdup (state->key_id);
    out_snapshot->auth_method = state->auth_method;
    out_snapshot->credential_id = g_strdup (state->credential_id);
    out_snapshot->credential_generation = state->credential_generation;
    out_snapshot->issued_at = state->issued_at;
    out_snapshot->expires_at = state->expires_at;
    out_snapshot->revoked = state->revoked;
  }
  g_mutex_unlock (&ctx->lock);
  return state != NULL;
}

gboolean
wyl_daemon_http_service_access_token_is_exact_for_test (SoupServer *server,
    const gchar *jti, const gchar *session_id, const gchar *subject,
    const gchar *tenant, const gchar *key_id, gint64 expires_at,
    gint auth_method, const gchar *credential_id,
    guint64 credential_generation, gint64 now)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  gint64 issued_at = expires_at >= WYL_JWT_SERVICE_ACCESS_TTL_SECONDS
      ? expires_at - WYL_JWT_SERVICE_ACCESS_TTL_SECONDS : -1;
  return wyl_daemon_http_context_service_access_token_is_exact (ctx, jti,
             session_id, subject, tenant, key_id, issued_at, expires_at,
             (wyl_session_auth_method_t) auth_method, credential_id,
             credential_generation, now);
}

wyrelog_error_t
wyl_daemon_http_copy_access_token_secret (SoupServer *server,
    guint8 *out_secret, gsize out_len)
{
  if (out_secret == NULL || out_len != WYL_DAEMON_JWT_KEY_LEN)
    return WYRELOG_E_INVALID;

  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYRELOG_E_INVALID;
  if (!ctx->access_token_secret_ready)
    return WYRELOG_E_INTERNAL;

  g_mutex_lock (&ctx->lock);
  memcpy (out_secret, ctx->access_token_secret, WYL_DAEMON_JWT_KEY_LEN);
  g_mutex_unlock (&ctx->lock);
  return WYRELOG_E_OK;
}

gchar *
wyl_daemon_http_dup_access_token_key_id (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return NULL;

  g_mutex_lock (&ctx->lock);
  gchar *key_id = g_strdup (ctx->access_token_key_id);
  g_mutex_unlock (&ctx->lock);
  return key_id;
}

wyrelog_error_t
wyl_daemon_http_rotate_access_token_key_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  return wyl_daemon_http_context_rotate_access_token_key (ctx);
}

static wyrelog_error_t service_token_exchange_core (WylDaemonHttpContext * ctx,
    const WylDaemonServiceTokenRequest * request, guint * out_status,
    gchar ** out_body, guint * out_retry_after);

#ifdef WYL_HAS_AUDIT
void wyl_daemon_http_service_exchange_limiter_snapshot_for_test
  (SoupServer * server, WylServiceExchangeLimiterSnapshot * out_snapshot)
{
  if (out_snapshot == NULL)
    return;
  memset (out_snapshot, 0, sizeof *out_snapshot);
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || ctx->service_exchange_limiter == NULL)
    return;
  wyl_service_exchange_limiter_snapshot_for_test (ctx->service_exchange_limiter,
      out_snapshot);
}

wyrelog_error_t
wyl_daemon_http_service_token_exchange_for_test (SoupServer *server,
    const WylDaemonServiceTokenRequest *request, guint *out_status,
    gchar **out_body, guint *out_retry_after)
{
  /* The output slot owns its previous response even when the server has no
   * context.  Clear it before the early validation return as well as on the
   * normal core path. */
  if (out_status != NULL)
    *out_status = 0;
  if (out_body != NULL)
    g_clear_pointer (out_body, g_free);
  if (out_retry_after != NULL)
    *out_retry_after = 0;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYRELOG_E_INVALID;
  return service_token_exchange_core (ctx, request, out_status, out_body,
             out_retry_after);
}

void
wyl_daemon_http_set_service_publication_fault_for_test (SoupServer *server,
    WylDaemonServicePublicationFault fault)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->service_publication_fault = fault;
  g_mutex_unlock (&ctx->lock);
}

gchar *wyl_daemon_http_dup_last_service_publication_token_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return NULL;
  g_mutex_lock (&ctx->lock);
  gchar *token = g_strdup (ctx->last_service_publication_token);
  g_mutex_unlock (&ctx->lock);
  return token;
}

void
wyl_daemon_http_service_publication_counts_for_test (SoupServer *server,
    guint *out_sessions, guint *out_access_tokens)
{
  if (out_sessions != NULL)
    *out_sessions = 0;
  if (out_access_tokens != NULL)
    *out_access_tokens = 0;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_sessions == NULL || out_access_tokens == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  *out_sessions = g_hash_table_size (ctx->sessions_by_id);
  *out_access_tokens = g_hash_table_size (ctx->access_tokens_by_jti);
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_service_response_wipe_snapshot_for_test (SoupServer *server,
    guint *out_count, gboolean *out_canary_seen, gboolean *out_all_zero)
{
  if (out_count != NULL)
    *out_count = 0;
  if (out_canary_seen != NULL)
    *out_canary_seen = FALSE;
  if (out_all_zero != NULL)
    *out_all_zero = FALSE;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_count == NULL || out_canary_seen == NULL
      || out_all_zero == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  *out_count = ctx->service_response_wipe_count;
  *out_canary_seen = ctx->service_response_last_canary_seen;
  *out_all_zero = ctx->service_response_last_all_zero;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_reset_service_response_authority_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  memset (&ctx->service_response_authority, 0,
      sizeof ctx->service_response_authority);
  ctx->service_response_wipe_count = 0;
  ctx->service_response_last_canary_seen = FALSE;
  ctx->service_response_last_all_zero = FALSE;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_set_service_response_checkpoint_for_test (SoupServer *server,
    WylDaemonServiceResponseCheckpoint checkpoint, gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->service_response_checkpoint = checkpoint;
  ctx->service_response_checkpoint_data = data;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_set_service_response_retire_checkpoint_for_test
  (SoupServer * server,
    WylDaemonServiceResponseRetireCheckpoint checkpoint, gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->service_response_retire_checkpoint = checkpoint;
  ctx->service_response_retire_checkpoint_data = data;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_set_service_due_write_checkpoint_for_test (SoupServer *server,
    void (*checkpoint) (gpointer data), gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->service_due_write_checkpoint = checkpoint;
  ctx->service_due_write_checkpoint_data = data;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_service_response_authority_snapshot_for_test
  (SoupServer * server,
    WylDaemonServiceResponseAuthoritySnapshot * out_snapshot)
{
  if (out_snapshot == NULL)
    return;
  memset (out_snapshot, 0, sizeof *out_snapshot);
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  *out_snapshot = ctx->service_response_authority;
  g_mutex_unlock (&ctx->lock);
}

gboolean
wyl_daemon_http_service_publication_session_is_mutated_same_pointer_for_test
  (SoupServer * server, const gchar * session_id)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || session_id == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  WylSession *current = g_hash_table_lookup (ctx->sessions_by_id,
          session_id);
  gboolean matches = current != NULL
      && current == ctx->last_service_publication_session
      && g_strcmp0 (current->service_subject_id, "svc:exchange:mutated") == 0;
  g_mutex_unlock (&ctx->lock);
  return matches;
}
#endif

gboolean
wyl_daemon_http_session_is_revoked (SoupServer *server,
    const gchar *session_id)
{
  if (server == NULL || session_id == NULL || session_id[0] == '\0')
    return FALSE;

  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return FALSE;

  g_mutex_lock (&ctx->lock);
  gboolean revoked = g_hash_table_contains (ctx->revoked_session_ids,
          session_id);
  g_mutex_unlock (&ctx->lock);
  return revoked;
}
#endif

/* The reserved prefix also prevents a retired credential from becoming an
 * arbitrary /decide resource that could be persisted in the audit log. */
#define WYL_SESSION_TOKEN_PREFIX "wst_"
#define WYL_SESSION_TOKEN_LENGTH 68

static gchar *
new_session_token (void)
{
  guint8 random[32];
  gchar token[WYL_SESSION_TOKEN_LENGTH + 1] = WYL_SESSION_TOKEN_PREFIX;
  randombytes_buf (random, sizeof random);
  sodium_bin2hex (token + 4, sizeof token - 4, random, sizeof random);
  sodium_memzero (random, sizeof random);
  gchar *result = g_strdup (token);
  sodium_memzero (token, sizeof token);
  return result;
}

static gchar *
session_token_digest (const gchar *token)
{
  if (token == NULL || strlen (token) != WYL_SESSION_TOKEN_LENGTH
      || !g_str_has_prefix (token, WYL_SESSION_TOKEN_PREFIX))
    return NULL;
  for (gsize i = 4; i < WYL_SESSION_TOKEN_LENGTH; i++)
    if (!(token[i] >= '0' && token[i] <= '9')
        && !(token[i] >= 'a' && token[i] <= 'f'))
      return NULL;
  return g_compute_checksum_for_string (G_CHECKSUM_SHA256, token, -1);
}

static gboolean
wyl_daemon_http_context_store_session (WylDaemonHttpContext *ctx,
    const gchar *session_token, WylSession *session)
{
  if (ctx == NULL || session == NULL || !WYL_IS_SESSION (session)
      || wyl_session_get_auth_method_private (session)
      != WYL_SESSION_AUTH_METHOD_HUMAN)
    return FALSE;
  g_autofree gchar *digest = session_token_digest (session_token);
  g_autofree gchar *session_id = wyl_session_dup_id_string (session);
  if (digest == NULL || session_id == NULL)
    return FALSE;
  wyl_handle_note_audit_session (ctx->handle, session_id);
  g_mutex_lock (&ctx->lock);
  WylSession *by_id = g_hash_table_lookup (ctx->sessions_by_id, session_id);
  WylSession *by_digest = g_hash_table_lookup (ctx->sessions_by_digest, digest);
  gboolean valid = !ctx->shutting_down
      && !g_hash_table_contains (ctx->revoked_session_ids, session_id)
      && (by_id == NULL || by_id == session)
      && (by_digest == NULL || by_digest == session);
  if (valid) {
    g_hash_table_replace (ctx->sessions_by_id, g_steal_pointer (&session_id),
        g_object_ref (session));
    g_hash_table_replace (ctx->sessions_by_digest, g_steal_pointer (&digest),
        g_object_ref (session));
  }
  g_mutex_unlock (&ctx->lock);
  return valid;
}

static gboolean
session_digest_matches_id (gpointer key, gpointer value, gpointer user_data)
{
  (void) key;
  g_autofree gchar *id = wyl_session_dup_id_string (value);
  return g_strcmp0 (id, user_data) == 0;
}

static gboolean
wyl_daemon_http_context_remove_session (WylDaemonHttpContext *ctx,
    const gchar *session_id)
{
  if (ctx == NULL || session_id == NULL || session_id[0] == '\0')
    return FALSE;

  g_mutex_lock (&ctx->lock);
  g_hash_table_foreach_remove (ctx->sessions_by_digest,
      session_digest_matches_id, (gpointer) session_id);
  gboolean removed = g_hash_table_remove (ctx->sessions_by_id, session_id);
  g_mutex_unlock (&ctx->lock);
  return removed;
}

static WylDaemonHttpContext *
wyl_daemon_http_get_context (SoupServer *server)
{
  if (server == NULL || !SOUP_IS_SERVER (server))
    return NULL;
  return g_object_get_data (G_OBJECT (server), "wyl-daemon-http-context");
}

WylSession *
wyl_daemon_http_ref_session (SoupServer *server, const gchar *session_token)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  g_autofree gchar *digest = session_token_digest (session_token);
  if (ctx == NULL || digest == NULL)
    return NULL;
  g_mutex_lock (&ctx->lock);
  WylSession *session = g_hash_table_lookup (ctx->sessions_by_digest, digest);
  if (session != NULL) {
    g_autofree gchar *id = wyl_session_dup_id_string (session);
    if (g_hash_table_lookup (ctx->sessions_by_id, id) != session
        || g_hash_table_contains (ctx->revoked_session_ids, id))
      session = NULL;
    else
      g_object_ref (session);
  }
  g_mutex_unlock (&ctx->lock);
  return session;
}

WylSession *
wyl_daemon_http_ref_session_by_id (SoupServer *server, const gchar *session_id)
{
  if (session_id == NULL || session_id[0] == '\0')
    return NULL;

  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return NULL;

  g_mutex_lock (&ctx->lock);
  WylSession *session = g_hash_table_lookup (ctx->sessions_by_id,
          session_id);
  if (session != NULL)
    g_object_ref (session);
  g_mutex_unlock (&ctx->lock);
  return session;
}

#ifdef WYL_TEST_DAEMON_HTTP
gchar *
wyl_daemon_http_new_session_token_for_test (SoupServer *server,
    const gchar *session_id)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  g_autoptr (WylSession) session =
      wyl_daemon_http_ref_session_by_id (server, session_id);
  g_autoptr (WylSensitiveChar) token = new_session_token ();
  if (!wyl_daemon_http_context_store_session (ctx, token, session))
    return NULL;
  return g_steal_pointer (&token);
}

wyrelog_error_t
wyl_daemon_http_policy_write_for_test (SoupServer *server,
    WylDaemonPolicyWriteCheckpoint checkpoint, gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYRELOG_E_INVALID;

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, NULL,
          WYL_DAEMON_POLICY_WRITE_OWNER_TEST_POLICY_WRITE, &write);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (checkpoint != NULL)
    checkpoint (data);
  rc = wyl_policy_store_set_tenant_sealed (write.store, WYL_TENANT_DEFAULT,
          FALSE);
  rc = wyl_daemon_policy_write_finish_result (&write, rc);
  return wyl_daemon_policy_write_finalize (&write) == rc
      ? rc : WYRELOG_E_INTERNAL;
}

void
wyl_daemon_http_fail_next_policy_write_finalize_for_test (SoupServer *server,
    WylDaemonPolicyWriteFinalizeFault fault)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || fault < WYL_DAEMON_POLICY_WRITE_FINALIZE_FAULT_NONE
      || fault > WYL_DAEMON_POLICY_WRITE_FINALIZE_FAULT_PIN_IDENTITY)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->policy_write_finalize_fault = fault;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_fail_next_policy_write_acquire_for_test (SoupServer *server,
    WylDaemonPolicyWriteAcquireFault fault)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || fault < WYL_DAEMON_POLICY_WRITE_ACQUIRE_FAULT_NONE
      || fault > WYL_DAEMON_POLICY_WRITE_ACQUIRE_FAULT_AFTER_STORE)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->policy_write_acquire_fault = fault;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_fail_next_fact_op_audit_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_fact_op_audit = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_record_fact_lifecycle_audit_for_test (SoupServer *server,
    GPtrArray *records)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fact_lifecycle_audit_records = records;
  g_mutex_unlock (&ctx->lock);
}

#if defined(WYL_HAS_FACT_STORE) && defined(WYL_TEST_HANDLE_SEAMS)
void
wyl_daemon_http_set_next_fact_store_setup_for_test (SoupServer *server,
    WylDaemonFactStoreSetupForTest setup, gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->next_fact_store_setup = setup;
  ctx->next_fact_store_setup_data = data;
  g_mutex_unlock (&ctx->lock);
}

static wyrelog_error_t
run_next_fact_store_setup_for_test (WylDaemonHttpContext *ctx,
    wyl_fact_store_t *store)
{
  g_mutex_lock (&ctx->lock);
  WylDaemonFactStoreSetupForTest setup = ctx->next_fact_store_setup;
  gpointer data = ctx->next_fact_store_setup_data;
  ctx->next_fact_store_setup = NULL;
  ctx->next_fact_store_setup_data = NULL;
  g_mutex_unlock (&ctx->lock);
  return setup == NULL ? WYRELOG_E_OK : setup (store, data);
}
#endif

void wyl_daemon_http_fail_next_tenant_lifecycle_audit_insert_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_tenant_lifecycle_audit_insert = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_fail_next_tenant_lifecycle_audit_append_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_tenant_lifecycle_audit_append = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_fail_next_tenant_creator_grant_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_tenant_creator_grant = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_fail_next_tenant_creator_event_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_tenant_creator_event = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_fail_next_tenant_creator_receipt_verification_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_tenant_creator_receipt_verification = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_fail_next_tenant_lifecycle_verification_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_tenant_lifecycle_verification = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_fail_next_self_arm_row_for_test (SoupServer *server,
    guint perm_index, WylDaemonSelfArmRowFault row)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_self_arm_fault_perm = perm_index;
  ctx->fail_next_self_arm_row_fault = row;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_fail_next_self_arm_verify_for_test (SoupServer *server,
    gboolean persistent)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_self_arm_verify = TRUE;
  ctx->fail_next_self_arm_verify_persistent = persistent;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_fail_next_tenant_seal_verification_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_tenant_seal_verification = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_fail_next_tenant_seal_write_release_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_tenant_seal_write_release = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_fail_next_tenant_recovery_repair_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_tenant_recovery_repair = TRUE;
  g_mutex_unlock (&ctx->lock);
}

gboolean wyl_daemon_http_take_tenant_recovery_repair_failure_for_test
  (SoupServer * server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  gboolean pending = ctx->fail_next_tenant_recovery_repair;
  ctx->fail_next_tenant_recovery_repair = FALSE;
  g_mutex_unlock (&ctx->lock);
  return pending;
}

gboolean
wyl_daemon_http_detach_tenant_recovery_slot_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  WylTenantRecoverySlot *detached = ctx->tenant_recovery;
  ctx->tenant_recovery = NULL;
  g_mutex_unlock (&ctx->lock);
  tenant_recovery_slot_free (detached);
  return detached != NULL;
}

void wyl_daemon_http_set_tenant_recovery_install_checkpoint_for_test
  (SoupServer * server, void (*checkpoint) (gpointer data), gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->tenant_recovery_install_checkpoint = checkpoint;
  ctx->tenant_recovery_install_checkpoint_data = data;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_set_tenant_recovery_claim_checkpoint_for_test
  (SoupServer * server, void (*checkpoint) (gpointer data), gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->tenant_recovery_claim_checkpoint = checkpoint;
  ctx->tenant_recovery_claim_checkpoint_data = data;
  g_mutex_unlock (&ctx->lock);
}

void wyl_daemon_http_tenant_recovery_descriptor_counts_for_test
  (guint * out_allocations, guint * out_frees)
{
  if (out_allocations != NULL)
    *out_allocations = (guint) g_atomic_int_get
          (&tenant_recovery_descriptor_allocations);
  if (out_frees != NULL)
    *out_frees = (guint) g_atomic_int_get (&tenant_recovery_descriptor_frees);
}

void wyl_daemon_http_tenant_create_publication_snapshot_for_test
  (SoupServer * server, guint * out_attempts, guint * out_noop_fault_discards)
{
  if (out_attempts != NULL)
    *out_attempts = 0;
  if (out_noop_fault_discards != NULL)
    *out_noop_fault_discards = 0;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  if (out_attempts != NULL)
    *out_attempts = ctx->tenant_create_publication_attempts;
  if (out_noop_fault_discards != NULL)
    *out_noop_fault_discards = ctx->tenant_create_noop_fault_discards;
  g_mutex_unlock (&ctx->lock);
}

guint
wyl_daemon_http_policy_write_terminal_entries_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return 0;
  g_mutex_lock (&ctx->lock);
  guint entries = ctx->policy_write_terminal_entries;
  g_mutex_unlock (&ctx->lock);
  return entries;
}

guint64
wyl_daemon_http_arm_policy_write_acquired_latch_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return 0;
  WylPolicyWriteAcquireTestLatch *latch = &ctx->policy_write_acquire_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  if (latch->armed)
    return 0;
  latch->generation++;
  if (latch->generation == 0)
    latch->generation++;
  latch->armed = TRUE;
  latch->claimed = FALSE;
  latch->entered = FALSE;
  latch->released = FALSE;
  latch->aborted = FALSE;
  return latch->generation;
}

gboolean
wyl_daemon_http_wait_policy_write_acquired_latch_for_test
  (SoupServer * server, guint64 generation, gint64 deadline_us)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || generation == 0)
    return FALSE;
  WylPolicyWriteAcquireTestLatch *latch = &ctx->policy_write_acquire_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  while (latch->generation == generation && latch->armed && !latch->entered)
    if (!g_cond_wait_until (&latch->changed, &latch->mutex, deadline_us))
      break;
  return latch->generation == generation && latch->armed && latch->claimed
         && latch->entered && !latch->released;
}

void
wyl_daemon_http_release_policy_write_acquired_latch_for_test
  (SoupServer * server, guint64 generation)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  WylPolicyWriteAcquireTestLatch *latch = &ctx->policy_write_acquire_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  if (latch->generation == generation && latch->armed && latch->claimed) {
    latch->released = TRUE;
    latch->aborted = FALSE;
    latch->armed = FALSE;
    g_cond_broadcast (&latch->changed);
  }
}

void
wyl_daemon_http_disarm_policy_write_acquired_latch_for_test
  (SoupServer * server, guint64 generation)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  WylPolicyWriteAcquireTestLatch *latch = &ctx->policy_write_acquire_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  if (latch->generation == generation) {
    latch->released = FALSE;
    latch->aborted = TRUE;
    latch->armed = FALSE;
    g_cond_broadcast (&latch->changed);
  }
}

gboolean
wyl_daemon_http_wait_policy_write_finalize_for_test (SoupServer *server,
    guint64 baseline_generation, gint64 deadline_us,
    WylDaemonPolicyWriteFinalizeSnapshot *out_snapshot)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_snapshot == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  while (ctx->policy_write_finalize_generation <= baseline_generation
      && !ctx->shutting_down)
    if (!g_cond_wait_until (&ctx->policy_write_finalize_changed, &ctx->lock,
        deadline_us))
      break;
  gboolean finalized = ctx->policy_write_finalize_generation
      > baseline_generation;
  *out_snapshot = ctx->policy_write_finalize_snapshot;
  g_mutex_unlock (&ctx->lock);
  return finalized;
}

gboolean
wyl_daemon_http_policy_write_finalize_snapshot_for_test (SoupServer *server,
    WylDaemonPolicyWriteFinalizeSnapshot *out_snapshot)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_snapshot == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  *out_snapshot = ctx->policy_write_finalize_snapshot;
  g_mutex_unlock (&ctx->lock);
  return TRUE;
}

gint
wyl_daemon_http_policy_write_last_cancel_reason_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return WYL_DAEMON_POLICY_WRITE_CANCEL_NONE;
  return g_atomic_int_get (&ctx->policy_write_last_cancel_reason);
}

gint
wyl_daemon_http_policy_write_last_watch_armed_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return -1;
  return g_atomic_int_get (&ctx->policy_write_last_watch_armed);
}

void
wyl_daemon_http_set_publication_override_for_test (SoupServer *server,
    const WyctlPublicationBackendVTable *vtable, gpointer vtable_data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  ctx->publication_override = vtable;
  ctx->publication_override_data = vtable_data;
}

void
wyl_daemon_http_set_rotate_write_checkpoint_for_test (SoupServer *server,
    void (*checkpoint) (gpointer data), gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  ctx->rotate_write_checkpoint = checkpoint;
  ctx->rotate_write_checkpoint_data = data;
}

gboolean
wyl_daemon_http_remove_session_for_test (SoupServer *server,
    const gchar *session_id)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  return wyl_daemon_http_context_remove_session (ctx, session_id);
}

gboolean
wyl_daemon_http_expire_refresh_grace_for_test (SoupServer *server,
    const gchar *refresh_token)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || refresh_token == NULL || refresh_token[0] == '\0')
    return FALSE;

  gboolean updated = FALSE;
  g_mutex_lock (&ctx->lock);
  WylRefreshTokenState *state =
      g_hash_table_lookup (ctx->refresh_tokens_by_token, refresh_token);
  if (state != NULL && state->consumed) {
    state->consumed_at -= WYL_DAEMON_REFRESH_GRACE_SECONDS + 1;
    updated = TRUE;
  }
  g_mutex_unlock (&ctx->lock);
  return updated;
}
#endif

static void
append_json_string (GString *json, const gchar *value)
{
  g_string_append_c (json, '"');
  for (const guchar * p = (const guchar *)value; *p != '\0'; p++) {
    switch (*p) {
      case '"':
        g_string_append (json, "\\\"");
        break;
      case '\\':
        g_string_append (json, "\\\\");
        break;
      case '\b':
        g_string_append (json, "\\b");
        break;
      case '\f':
        g_string_append (json, "\\f");
        break;
      case '\n':
        g_string_append (json, "\\n");
        break;
      case '\r':
        g_string_append (json, "\\r");
        break;
      case '\t':
        g_string_append (json, "\\t");
        break;
      default:
        if (*p < 0x20)
          g_string_append_printf (json, "\\u%04x", *p);
        else
          g_string_append_c (json, (gchar) * p);
        break;
    }
  }
  g_string_append_c (json, '"');
}

static void
append_json_nullable_string (GString *json, const gchar *name,
    const gchar *value)
{
  g_string_append_c (json, '"');
  g_string_append (json, name);
  g_string_append (json, "\":");
  if (value == NULL)
    g_string_append (json, "null");
  else
    append_json_string (json, value);
}

static gchar *
build_decide_json (const wyl_decide_resp_t *resp)
{
  g_autoptr (GString) json = g_string_new ("{");

  g_string_append_printf (json, "\"decision\":%d",
      (gint) wyl_decide_resp_get_decision (resp));
  g_string_append_c (json, ',');
  append_json_nullable_string (json, "deny_reason",
      wyl_decide_resp_get_deny_reason (resp));
  g_string_append_c (json, ',');
  append_json_nullable_string (json, "deny_origin",
      wyl_decide_resp_get_deny_origin (resp));
  g_string_append_c (json, '}');
  return g_string_free (g_steal_pointer (&json), FALSE);
}

static gchar *
build_login_json (const gchar *session_token, const gchar *username,
    const gchar *tenant, const gchar *principal_state,
    const gchar *access_token, const gchar *refresh_token)
{
  g_autoptr (GString) json = g_string_new ("{");

  if (session_token != NULL) {
    g_string_append (json, "\"session_token\":");
    append_json_string (json, session_token);
    g_string_append_c (json, ',');
  }
  g_string_append (json, "\"username\":");
  append_json_string (json, username);
  g_string_append (json, ",\"tenant\":");
  append_json_string (json, tenant);
  g_string_append (json, ",\"principal_state\":");
  append_json_string (json, principal_state);
  g_string_append (json, ",\"session_state\":\"active\"");
  if (access_token != NULL) {
    g_string_append (json, ",\"access_token\":");
    append_json_string (json, access_token);
    /*
     * #1030: a client that treats the token as opaque -- the correct default
     * for a bearer it does not verify -- could otherwise learn the lifetime
     * only by decoding the JWT or by hitting a 401.
     *
     * This is the constant, not the remaining time.  The refresh replay path
     * rebuilds this body from the stored tokens to answer an idempotent
     * retry, so a decaying value would make a replayed response differ from
     * the one it replays.  A caller that needs the true remaining life of an
     * already-issued token has the exp claim.
     */
    g_string_append_printf (json, ",\"expires_in\":%d",
        WYL_JWT_ACCESS_TTL_SECONDS);
  }
  if (refresh_token != NULL) {
    g_string_append (json, ",\"refresh_token\":");
    append_json_string (json, refresh_token);
    g_string_append_printf (json, ",\"refresh_expires_in\":%d",
        WYL_DAEMON_REFRESH_TTL_SECONDS);
  }
  g_string_append_c (json, '}');
  return g_string_free (g_steal_pointer (&json), FALSE);
}

#ifdef WYL_HAS_AUDIT
static WylSensitiveServiceTokenResponse *
build_service_token_response (WylDaemonHttpContext *ctx,
    const gchar *access_token)
{
  WylSensitiveServiceTokenResponse *response =
      g_try_new0 (WylSensitiveServiceTokenResponse, 1);
  if (response == NULL)
    return NULL;
  response->ctx = wyl_daemon_http_context_ref (ctx);
  g_autoptr (GString) json = g_string_new ("{\"access_token\":");
  append_json_string (json, access_token);
  g_string_append_c (json, '}');
  response->text = g_string_free (g_steal_pointer (&json), FALSE);
  response->len = strlen (response->text);
  return response;
}
#endif

#ifndef WYL_TEST_DAEMON_HTTP
typedef struct
{
  gboolean transport_ok;
  gboolean data_only;
  gboolean body_oversize;
  const gchar *body_json;
  gsize body_len;
  const gchar *remote_data_peer;
  const gchar *remote_data_source;
  const gchar *remote_data_request_id;
} WylDaemonServiceTokenRequest;
#endif

static void set_json_error_with_retry_after (SoupServerMessage * msg,
    guint status, const gchar * code, guint retry_after_seconds);
static wyrelog_error_t service_token_exchange_core_with_authority
  (WylDaemonHttpContext * ctx,
    const WylDaemonServiceTokenRequest * request, guint * out_status,
    gchar ** out_body, guint * out_retry_after,
    WylSensitiveServiceTokenResponse ** out_sensitive_response,
    WylServiceResponseAuthority ** out_authority);
static wyrelog_error_t copy_access_token_secret (WylDaemonHttpContext * ctx,
    guint8 out_secret[WYL_DAEMON_JWT_KEY_LEN]);
static void attach_request_id_header (SoupServerMessage * msg);
static const gchar *ensure_request_id_header (SoupServerMessage *msg);
static gboolean authorize_guarded_session_action_extended
  (SoupServer *server, SoupServerMessage *msg, GHashTable *query,
    WylDaemonHttpContext *ctx, const gchar *action, const gchar *resource,
    const gchar *auth_required_code, const gchar *invalid_code,
    const gchar *denied_code, const gchar *failed_code,
    WylDaemonAuthContext *out_auth, gchar **out_actor, WylSession **out_session,
    gint64 *out_guard_timestamp, gchar **out_guard_loc_class,
    gint64 *out_guard_risk);

#ifdef WYL_HAS_AUDIT
typedef struct
{
  gchar *session_key;
  WylSession *session_value;
  gchar *access_key;
  WylAccessTokenState *access_value;
} WylServiceLivePublicationCandidate;

#define WYL_SERVICE_AUTH_RETIRE_BATCH_MAX 32u

typedef struct
{
  gpointer session_key;
  WylSession *session_value;
  gpointer access_key;
  WylAccessTokenState *access_value;
} WylServiceRetiredLivePair;

static void
service_retired_live_pair_free (gpointer data)
{
  WylServiceRetiredLivePair *pair = data;
  if (pair == NULL)
    return;
  g_free (pair->session_key);
  g_clear_object (&pair->session_value);
  g_free (pair->access_key);
  wyl_access_token_state_free (pair->access_value);
  g_free (pair);
}

static void
service_live_publication_candidate_clear
  (WylServiceLivePublicationCandidate * candidate)
{
  if (candidate == NULL)
    return;
  g_clear_pointer (&candidate->session_key, g_free);
  g_clear_object (&candidate->session_value);
  g_clear_pointer (&candidate->access_key, g_free);
  g_clear_pointer (&candidate->access_value, wyl_access_token_state_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylServiceLivePublicationCandidate,
    service_live_publication_candidate_clear);

static gboolean
service_access_state_matches_view (const WylAccessTokenState *state,
    const WylServiceExchangePublicationView *view)
{
  return state != NULL && view != NULL && !state->revoked
         && state->auth_method == WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL
         && g_strcmp0 (state->jti, view->jti) == 0
         && g_strcmp0 (state->session_id, view->session_id) == 0
         && g_strcmp0 (state->subject, view->principal) == 0
         && g_strcmp0 (state->tenant, view->tenant) == 0
         && g_strcmp0 (state->key_id, view->key_id) == 0
         && state->issued_at == view->issued_at
         && state->expires_at == view->expires_at
         && g_strcmp0 (state->credential_id, view->credential_id) == 0
         && state->credential_generation == view->generation;
}

static gchar *
service_response_authority_try_strdup (const gchar *value)
{
  if (value == NULL)
    return NULL;
  gsize len = strlen (value) + 1;
  gchar *copy = g_try_malloc (len);
  if (copy != NULL)
    memcpy (copy, value, len);
  return copy;
}

static wyrelog_error_t service_auth_retire_exact (WylDaemonHttpContext * ctx,
    const WylServiceAuthReservation * reservation);
static void service_response_authority_complete
  (WylServiceResponseAuthority * authority,
    WylServiceResponseAuthorityOutcome outcome);

static void
service_response_authority_free (WylServiceResponseAuthority *authority)
{
  if (authority == NULL)
    return;
  WylDaemonHttpContext *ctx = authority->ctx;
  if (g_atomic_int_get (&authority->activated)
      && g_atomic_int_get (&authority->outcome)
      == WYL_SERVICE_RESPONSE_AUTHORITY_PENDING) {
#ifdef WYL_TEST_DAEMON_HTTP
    g_mutex_lock (&ctx->lock);
    ctx->service_response_authority.unclaimed_fallbacks++;
    g_mutex_unlock (&ctx->lock);
    service_response_test_checkpoint (ctx,
        WYL_DAEMON_SERVICE_RESPONSE_UNCLAIMED_FALLBACK,
        &authority->reservation);
#endif
    wyrelog_error_t rc = service_auth_retire_exact (ctx,
            &authority->reservation);
    service_response_authority_complete (authority,
        rc == WYRELOG_E_OK ? WYL_SERVICE_RESPONSE_AUTHORITY_ABORTED
        : WYL_SERVICE_RESPONSE_AUTHORITY_CLEANUP_FAILED);
  }
#ifdef WYL_TEST_DAEMON_HTTP
  if (ctx != NULL) {
    g_mutex_lock (&ctx->lock);
    ctx->service_response_authority.destroyed++;
    g_mutex_unlock (&ctx->lock);
    service_response_test_checkpoint (ctx,
        WYL_DAEMON_SERVICE_RESPONSE_AUTHORITY_DESTROYED,
        &authority->reservation);
  }
#endif
  wyl_sensitive_string_free (authority->reservation.session_id);
  wyl_sensitive_string_free (authority->reservation.jti);
  wyl_sensitive_string_free (authority->reservation.credential_id);
  wyl_sensitive_string_free (authority->reservation.principal);
  wyl_sensitive_string_free (authority->reservation.tenant);
  sodium_memzero (&authority->reservation, sizeof authority->reservation);
  g_clear_object (&authority->handle);
  wyl_daemon_http_context_unref (authority->ctx);
  sodium_memzero (authority, sizeof *authority);
  g_free (authority);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylServiceResponseAuthority,
    service_response_authority_free);

static WylServiceResponseAuthority *
service_response_authority_new (WylDaemonHttpContext *ctx,
    const WylServiceExchangePublicationView *view)
{
  if (ctx == NULL || view == NULL)
    return NULL;
  g_autoptr (WylServiceResponseAuthority) authority =
      g_try_new0 (WylServiceResponseAuthority, 1);
  if (authority == NULL)
    return NULL;
  authority->ctx = wyl_daemon_http_context_ref (ctx);
  authority->handle = g_object_ref (ctx->handle);
  authority->reservation.session_id = service_response_authority_try_strdup
        (view->session_id);
  authority->reservation.jti =
      service_response_authority_try_strdup (view->jti);
  authority->reservation.credential_id =
      service_response_authority_try_strdup (view->credential_id);
  authority->reservation.principal =
      service_response_authority_try_strdup (view->principal);
  authority->reservation.tenant =
      service_response_authority_try_strdup (view->tenant);
  authority->reservation.generation = view->generation;
  authority->reservation.expires_at = view->expires_at;
  if (authority->reservation.session_id == NULL
      || authority->reservation.jti == NULL
      || authority->reservation.credential_id == NULL
      || authority->reservation.principal == NULL
      || authority->reservation.tenant == NULL)
    return NULL;
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  ctx->service_response_authority.created++;
  ctx->service_response_authority.complete++;
  g_mutex_unlock (&ctx->lock);
#endif
  return g_steal_pointer (&authority);
}

static void
service_response_authority_complete (WylServiceResponseAuthority *authority,
    WylServiceResponseAuthorityOutcome outcome)
{
  if (authority == NULL)
    return;
#ifdef WYL_TEST_DAEMON_HTTP
  WylDaemonHttpContext *ctx = authority->ctx;
#endif
  if (!g_atomic_int_compare_and_exchange (&authority->outcome,
      WYL_SERVICE_RESPONSE_AUTHORITY_PENDING, outcome)) {
#ifdef WYL_TEST_DAEMON_HTTP
    g_mutex_lock (&ctx->lock);
    ctx->service_response_authority.duplicate_outcomes++;
    g_mutex_unlock (&ctx->lock);
#endif
    return;
  }
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  if (outcome == WYL_SERVICE_RESPONSE_AUTHORITY_FINISHED)
    ctx->service_response_authority.finished++;
  else if (outcome == WYL_SERVICE_RESPONSE_AUTHORITY_ABORTED)
    ctx->service_response_authority.aborted++;
  else
    ctx->service_response_authority.cleanup_failed++;
  g_mutex_unlock (&ctx->lock);
  gint phase = outcome == WYL_SERVICE_RESPONSE_AUTHORITY_FINISHED
      ? WYL_DAEMON_SERVICE_RESPONSE_FINISHED
      : outcome == WYL_SERVICE_RESPONSE_AUTHORITY_ABORTED
      ? WYL_DAEMON_SERVICE_RESPONSE_ABORTED
      : WYL_DAEMON_SERVICE_RESPONSE_CLEANUP_FAILED;
  service_response_test_checkpoint (ctx, phase, &authority->reservation);
#endif
}

static void
service_response_finished (SoupServer *server, SoupServerMessage *msg,
    gpointer user_data)
{
  (void) server;
  (void) user_data;
  WylServiceResponseAuthority *authority = g_object_steal_data (G_OBJECT (msg),
          WYL_DAEMON_SERVICE_RESPONSE_AUTHORITY_DATA);
  if (authority == NULL)
    return;
  service_response_authority_complete (authority,
      WYL_SERVICE_RESPONSE_AUTHORITY_FINISHED);
  service_response_authority_free (authority);
}

static void
service_response_aborted (SoupServer *server, SoupServerMessage *msg,
    gpointer user_data)
{
  (void) server;
  (void) user_data;
  WylServiceResponseAuthority *authority = g_object_steal_data (G_OBJECT (msg),
          WYL_DAEMON_SERVICE_RESPONSE_AUTHORITY_DATA);
  if (authority == NULL)
    return;
  wyrelog_error_t rc = service_auth_retire_exact (authority->ctx,
          &authority->reservation);
  service_response_authority_complete (authority,
      rc == WYRELOG_E_OK ? WYL_SERVICE_RESPONSE_AUTHORITY_ABORTED
      : WYL_SERVICE_RESPONSE_AUTHORITY_CLEANUP_FAILED);
  service_response_authority_free (authority);
}

static gboolean
service_live_state_matches_reservation (WylDaemonHttpContext *ctx,
    const WylServiceAuthReservation *reservation)
{
  WylSession *session = g_hash_table_lookup (ctx->sessions_by_id,
          reservation->session_id);
  WylAccessTokenState *access = g_hash_table_lookup (ctx->access_tokens_by_jti,
          reservation->jti);
  return session != NULL && access != NULL
         && wyl_session_get_auth_method_private (session)
         == WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL
         && wyl_session_matches_service_tuple_private (session,
             reservation->session_id, reservation->jti, reservation->principal,
             reservation->tenant, reservation->credential_id,
             reservation->generation,
             wyl_session_get_service_issued_at_seconds_private (session),
             reservation->expires_at)
         && access->auth_method == WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL
         && !access->revoked && g_strcmp0 (access->jti, reservation->jti) == 0
         && g_strcmp0 (access->session_id, reservation->session_id) == 0
         && g_strcmp0 (access->subject, reservation->principal) == 0
         && g_strcmp0 (access->tenant, reservation->tenant) == 0
         && g_strcmp0 (access->credential_id, reservation->credential_id) == 0
         && access->credential_generation == reservation->generation
         /* The registry records the immutable terminal expiry.  The two live
          * companions must additionally agree on their issuance instant, and a
          * retirement pass must never delete a bearer minted under a stale key. */
         && access->issued_at ==
         wyl_session_get_service_issued_at_seconds_private (session)
         && g_strcmp0 (access->key_id, ctx->access_token_key_id) == 0
         && access->expires_at == reservation->expires_at;
}

static gboolean
service_auth_reservation_equal (const WylServiceAuthReservation *left,
    const WylServiceAuthReservation *right)
{
  return left != NULL && right != NULL
         && left->generation == right->generation
         && left->expires_at == right->expires_at
         && g_strcmp0 (left->session_id, right->session_id) == 0
         && g_strcmp0 (left->jti, right->jti) == 0
         && g_strcmp0 (left->credential_id, right->credential_id) == 0
         && g_strcmp0 (left->principal, right->principal) == 0
         && g_strcmp0 (left->tenant, right->tenant) == 0;
}

/* Caller holds WRITE then the publication-context lock.  Registry operations
 * enter the final lock rank through the #621 maintenance participant. */
static wyrelog_error_t
service_auth_retire_exact_locked (WylDaemonHttpContext *ctx,
    WylServiceAuthRegistryMaintenanceParticipant *maintenance,
    const WylServiceAuthReservation *expected,
    const WylServiceAuthReservation *current, WylServiceAuthState state,
    gboolean found, WylServiceRetiredLivePair *retired, gboolean *out_absent)
{
  if (out_absent != NULL)
    *out_absent = FALSE;
  if (ctx == NULL || maintenance == NULL || expected == NULL || current == NULL
      || retired == NULL || out_absent == NULL)
    return WYRELOG_E_INVALID;
  memset (retired, 0, sizeof *retired);

  WylSession *session = g_hash_table_lookup (ctx->sessions_by_id,
          expected->session_id);
  WylAccessTokenState *access = g_hash_table_lookup (ctx->access_tokens_by_jti,
          expected->jti);
  if (!found) {
    *out_absent = session == NULL && access == NULL;
    return *out_absent ? WYRELOG_E_OK : WYRELOG_E_POLICY;
  }
  gboolean exact = service_auth_reservation_equal (current, expected);
  if (!exact || (state != WYL_SERVICE_AUTH_ACTIVE
      && state != WYL_SERVICE_AUTH_REVOKED)
      || !service_live_state_matches_reservation (ctx, expected))
    return WYRELOG_E_POLICY;

  if (!g_hash_table_steal_extended (ctx->sessions_by_id,
      expected->session_id, &retired->session_key,
      (gpointer *) &retired->session_value)
      || !g_hash_table_steal_extended (ctx->access_tokens_by_jti,
      expected->jti, &retired->access_key,
      (gpointer *) &retired->access_value)) {
    if (retired->session_key != NULL) {
      g_hash_table_insert (ctx->sessions_by_id, retired->session_key,
          retired->session_value);
      retired->session_key = NULL;
      retired->session_value = NULL;
    }
    g_free (retired->access_key);
    wyl_access_token_state_free (retired->access_value);
    retired->access_key = NULL;
    retired->access_value = NULL;
    return WYRELOG_E_POLICY;
  }

  gboolean removed = FALSE;
  wyrelog_error_t rc =
      wyl_service_auth_registry_maintenance_participant_remove_exact
        (maintenance, expected, &removed);
  if (rc != WYRELOG_E_OK || !removed) {
    g_hash_table_insert (ctx->sessions_by_id, retired->session_key,
        retired->session_value);
    g_hash_table_insert (ctx->access_tokens_by_jti, retired->access_key,
        retired->access_value);
    retired->session_key = NULL;
    retired->session_value = NULL;
    retired->access_key = NULL;
    retired->access_value = NULL;
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  }
  return WYRELOG_E_OK;
}

static wyrelog_error_t
service_auth_retire_exact (WylDaemonHttpContext *ctx,
    const WylServiceAuthReservation *reservation)
{
  if (ctx == NULL || reservation == NULL)
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  WylDaemonServiceResponseRetireCheckpoint retire_checkpoint =
      ctx->service_response_retire_checkpoint;
  gpointer retire_checkpoint_data =
      ctx->service_response_retire_checkpoint_data;
  g_mutex_unlock (&ctx->lock);
#endif
  WylServiceAuthWriteLease *lease = NULL;
  WylServiceAuthRegistryMaintenanceParticipant *maintenance = NULL;
  WylServiceRetiredLivePair retired = { 0 };
  WylServiceAuthReservation current = { 0 };
  WylServiceAuthState state = WYL_SERVICE_AUTH_PENDING;
  gboolean found = FALSE;
  gboolean absent = FALSE;
#ifdef WYL_TEST_DAEMON_HTTP
  if (retire_checkpoint != NULL)
    retire_checkpoint
      (WYL_DAEMON_SERVICE_RESPONSE_RETIRE_BEFORE_WRITE_ACQUIRE,
        reservation->session_id, reservation->jti, retire_checkpoint_data);
#endif
  wyrelog_error_t rc = wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (ctx->handle), ctx->handle, NULL,
          &lease);
  if (rc != WYRELOG_E_OK)
    return rc;
#ifdef WYL_TEST_DAEMON_HTTP
  if (retire_checkpoint != NULL)
    retire_checkpoint (WYL_DAEMON_SERVICE_RESPONSE_RETIRE_WRITE_ACQUIRED,
        reservation->session_id, reservation->jti, retire_checkpoint_data);
#endif
  rc = wyl_service_auth_registry_maintenance_participant_new_for_write
        (ctx->service_auth_registry, ctx->handle, lease, &maintenance);
  if (rc == WYRELOG_E_OK)
    rc = wyl_service_auth_registry_maintenance_participant_lookup_exact
          (maintenance, reservation->session_id, reservation->jti, &current,
            &state, &found);
  if (rc == WYRELOG_E_OK)
    rc = service_publication_context_lock (ctx);
  if (rc == WYRELOG_E_OK) {
    rc = service_auth_retire_exact_locked (ctx, maintenance, reservation,
            &current, state, found, &retired, &absent);
    rc = service_publication_context_unlock (ctx, rc);
  }
  if (rc != WYRELOG_E_OK)
    (void) wyl_service_auth_write_lease_mark_unavailable (lease, ctx->handle,
        WYL_SERVICE_AUTH_UNAVAILABLE_REGISTRY_INVARIANT);
  if (maintenance != NULL)
    wyl_service_auth_registry_maintenance_participant_free (maintenance);
  wyrelog_error_t release_rc =
      wyl_service_auth_write_lease_release_terminal (&lease);
  if (release_rc != WYRELOG_E_OK)
    rc = release_rc;
  wyl_service_auth_reservation_clear (&current);
  g_free (retired.session_key);
  g_clear_object (&retired.session_value);
  g_free (retired.access_key);
  wyl_access_token_state_free (retired.access_value);
  return rc;
}

static wyrelog_error_t
service_live_publication_candidate_prepare
  (const WylServiceExchangePublicationView * view,
    WylServiceLivePublicationCandidate * candidate)
{
  if (view == NULL || candidate == NULL || view->session == NULL
      || view->access_token == NULL
      || !service_access_token_tuple_is_valid (view->jti, view->session_id,
      view->principal, view->tenant, view->key_id, view->issued_at,
      view->expires_at, view->credential_id, view->generation))
    return WYRELOG_E_INVALID;
  WylAccessTokenState *state = g_new0 (WylAccessTokenState, 1);
  state->jti = g_strdup (view->jti);
  state->session_id = g_strdup (view->session_id);
  state->subject = g_strdup (view->principal);
  state->tenant = g_strdup (view->tenant);
  state->key_id = g_strdup (view->key_id);
  state->auth_method = WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL;
  state->credential_id = g_strdup (view->credential_id);
  state->credential_generation = view->generation;
  state->issued_at = view->issued_at;
  state->expires_at = view->expires_at;
  candidate->session_key = g_strdup (view->session_id);
  candidate->session_value = g_object_ref (view->session);
  candidate->access_key = g_strdup (view->jti);
  candidate->access_value = state;
  return service_access_state_matches_view (state, view)
      ? WYRELOG_E_OK : WYRELOG_E_INTERNAL;
}

#ifdef WYL_TEST_DAEMON_HTTP
static gboolean
service_publication_fault_is_locked (WylDaemonHttpContext *ctx,
    WylDaemonServicePublicationFault fault, gboolean consume)
{
  gboolean matched = ctx->service_publication_fault == fault;
  if (matched && consume)
    ctx->service_publication_fault = WYL_DAEMON_SERVICE_PUBLICATION_FAULT_NONE;
  return matched;
}
#endif

static wyrelog_error_t
service_live_publication_insert (WylDaemonHttpContext *ctx,
    const WylServiceExchangePublicationView *view,
    WylServiceLivePublicationCandidate *candidate,
    WylSession **out_published_session,
    WylAccessTokenState **out_published_access)
{
  *out_published_session = NULL;
  *out_published_access = NULL;
  wyrelog_error_t rc = service_publication_context_lock (ctx);
  if (rc != WYRELOG_E_OK)
    return rc;
#ifdef WYL_TEST_DAEMON_HTTP
  if (service_publication_fault_is_locked (ctx,
      WYL_DAEMON_SERVICE_PUBLICATION_FAULT_PRE_ACTIVE_CANCEL, TRUE))
    rc = WYRELOG_E_BUSY;
#endif
  if (rc == WYRELOG_E_OK
      && (ctx->shutting_down || !ctx->access_token_secret_ready
      || g_strcmp0 (ctx->access_token_key_id, view->key_id) != 0
      || g_hash_table_contains (ctx->revoked_session_ids,
      view->session_id)
      || g_hash_table_contains (ctx->sessions_by_id, view->session_id)
      || g_hash_table_contains (ctx->access_tokens_by_jti, view->jti)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    wyl_handle_note_audit_session (ctx->handle, view->session_id);
    *out_published_session = candidate->session_value;
#ifdef WYL_TEST_DAEMON_HTTP
    ctx->last_service_publication_session = candidate->session_value;
#endif
    g_hash_table_insert (ctx->sessions_by_id,
        g_steal_pointer (&candidate->session_key),
        g_steal_pointer (&candidate->session_value));
#ifdef WYL_TEST_DAEMON_HTTP
    if (service_publication_fault_is_locked (ctx,
        WYL_DAEMON_SERVICE_PUBLICATION_FAULT_AFTER_SESSION_INSERT, TRUE))
      rc = WYRELOG_E_INTERNAL;
#endif
  }
  if (rc == WYRELOG_E_OK) {
    *out_published_access = candidate->access_value;
    g_hash_table_insert (ctx->access_tokens_by_jti,
        g_steal_pointer (&candidate->access_key),
        g_steal_pointer (&candidate->access_value));
#ifdef WYL_TEST_DAEMON_HTTP
    if (service_publication_fault_is_locked (ctx,
        WYL_DAEMON_SERVICE_PUBLICATION_FAULT_PRE_ACTIVE_DISCONNECT, TRUE)
        || service_publication_fault_is_locked (ctx,
        WYL_DAEMON_SERVICE_PUBLICATION_FAULT_SESSION_ROLLBACK_MISMATCH,
        FALSE)
        || service_publication_fault_is_locked (ctx,
        WYL_DAEMON_SERVICE_PUBLICATION_FAULT_SESSION_ROLLBACK_TUPLE_MUTATION,
        FALSE)
        || service_publication_fault_is_locked (ctx,
        WYL_DAEMON_SERVICE_PUBLICATION_FAULT_ACCESS_ROLLBACK_MISMATCH,
        FALSE)
        || service_publication_fault_is_locked (ctx,
        WYL_DAEMON_SERVICE_PUBLICATION_FAULT_ACCESS_ROLLBACK_IAT_MUTATION,
        FALSE)
        || service_publication_fault_is_locked (ctx,
        WYL_DAEMON_SERVICE_PUBLICATION_FAULT_ROLLBACK_SECOND_REMOVE_FAILURE,
        FALSE))
      rc = WYRELOG_E_INTERNAL;
    if (service_publication_fault_is_locked (ctx,
        WYL_DAEMON_SERVICE_PUBLICATION_FAULT_SESSION_ROLLBACK_TUPLE_MUTATION,
        FALSE)) {
      g_free ((*out_published_session)->service_subject_id);
      (*out_published_session)->service_subject_id =
          g_strdup ("svc:exchange:mutated");
    }
    if (service_publication_fault_is_locked (ctx,
        WYL_DAEMON_SERVICE_PUBLICATION_FAULT_ACCESS_ROLLBACK_IAT_MUTATION,
        FALSE))
      (*out_published_access)->issued_at++;
#endif
  }
  return service_publication_context_unlock (ctx, rc);
}

static gboolean
service_live_publication_rollback (WylDaemonHttpContext *ctx,
    const WylServiceExchangePublicationView *view,
    WylSession *published_session, WylAccessTokenState *published_access)
{
  gpointer session_key = NULL;
  gpointer session_value = NULL;
  gpointer access_key = NULL;
  gpointer access_value = NULL;
  gboolean session_exact = TRUE;
  gboolean access_exact = TRUE;
  gboolean second_remove_failure = FALSE;
  if (service_publication_context_lock (ctx) != WYRELOG_E_OK)
    return FALSE;
  if (published_session != NULL) {
    WylSession *current = g_hash_table_lookup (ctx->sessions_by_id,
            view->session_id);
#ifdef WYL_TEST_DAEMON_HTTP
    gboolean mismatch = service_publication_fault_is_locked (ctx,
            WYL_DAEMON_SERVICE_PUBLICATION_FAULT_SESSION_ROLLBACK_MISMATCH, TRUE);
#else
    gboolean mismatch = FALSE;
#endif
    session_exact = !mismatch && current == published_session
        && wyl_session_matches_service_tuple_private (current,
            view->session_id, view->jti, view->principal, view->tenant,
            view->credential_id, view->generation, view->issued_at,
            view->expires_at);
  }
  if (published_access != NULL) {
    WylAccessTokenState *current = g_hash_table_lookup
          (ctx->access_tokens_by_jti, view->jti);
#ifdef WYL_TEST_DAEMON_HTTP
    gboolean mismatch = service_publication_fault_is_locked (ctx,
            WYL_DAEMON_SERVICE_PUBLICATION_FAULT_ACCESS_ROLLBACK_MISMATCH, TRUE);
    second_remove_failure = service_publication_fault_is_locked (ctx,
            WYL_DAEMON_SERVICE_PUBLICATION_FAULT_ROLLBACK_SECOND_REMOVE_FAILURE,
            TRUE);
#else
    gboolean mismatch = FALSE;
#endif
    access_exact = !mismatch && current == published_access
        && service_access_state_matches_view (current, view);
  }
  gboolean exact = session_exact && access_exact;
  if (exact && published_session != NULL
      && !g_hash_table_steal_extended (ctx->sessions_by_id,
      view->session_id, &session_key, &session_value))
    exact = FALSE;
  if (exact && published_access != NULL) {
    if (second_remove_failure
        || !g_hash_table_steal_extended (ctx->access_tokens_by_jti, view->jti,
        &access_key, &access_value)) {
      if (session_key != NULL) {
        g_hash_table_insert (ctx->sessions_by_id, session_key,
            session_value);
        session_key = NULL;
        session_value = NULL;
      }
      exact = FALSE;
    }
  }
  if (service_publication_context_unlock (ctx, WYRELOG_E_OK) != WYRELOG_E_OK)
    exact = FALSE;
  g_free (session_key);
  if (session_value != NULL)
    g_object_unref (session_value);
  g_free (access_key);
  wyl_access_token_state_free (access_value);
  return exact;
}

/*
 * WRITE -> context -> registry is the only maintenance lock order.  Candidate
 * snapshots are taken before the context lock; the WRITE lease prevents a
 * resolver, exchange ticket, or invalidator from changing the tuple while the
 * exact live companions are prevalidated and removed.
 */
static wyrelog_error_t
service_auth_retire_due (WylDaemonHttpContext *ctx, gint64 now_seconds)
{
  WylServiceAuthWriteLease *lease = NULL;
  GPtrArray *due = NULL;
  GPtrArray *retired = NULL;
  WylServiceAuthRegistryMaintenanceParticipant *maintenance = NULL;
  wyrelog_error_t rc;

  if (ctx == NULL || now_seconds < 0)
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  void (*write_checkpoint) (gpointer data) = ctx->service_due_write_checkpoint;
  gpointer write_checkpoint_data = ctx->service_due_write_checkpoint_data;
  g_mutex_unlock (&ctx->lock);
#endif
  rc = wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (ctx->handle), ctx->handle, NULL,
          &lease);
  if (rc != WYRELOG_E_OK)
    return rc;
#ifdef WYL_TEST_DAEMON_HTTP
  if (write_checkpoint != NULL)
    write_checkpoint (write_checkpoint_data);
#endif
  rc = wyl_service_auth_registry_copy_due (ctx->service_auth_registry,
          now_seconds, WYL_SERVICE_AUTH_RETIRE_BATCH_MAX, &due);
  if (rc != WYRELOG_E_OK)
    goto fail_stop;
  if (due->len == 0)
    goto out;

  /* The maintenance capability claims this WRITE lease while still at the
   * coordination rank. Its exact removal enters REGISTRY only after the
   * caller has entered CONTEXT, preserving the global rank order. */
  rc = wyl_service_auth_registry_maintenance_participant_new_for_write
        (ctx->service_auth_registry, ctx->handle, lease, &maintenance);
  if (rc != WYRELOG_E_OK)
    goto fail_stop;

  retired = g_ptr_array_new_with_free_func (service_retired_live_pair_free);
  rc = service_publication_context_lock (ctx);
  if (rc != WYRELOG_E_OK)
    goto fail_stop;
  for (guint i = 0; i < due->len; i++) {
    WylServiceAuthReservation *reservation = g_ptr_array_index (due, i);
    if (!service_live_state_matches_reservation (ctx, reservation)) {
      rc = WYRELOG_E_POLICY;
      goto unlock_fail_stop;
    }
  }
  for (guint i = 0; i < due->len; i++) {
    WylServiceAuthReservation *reservation = g_ptr_array_index (due, i);
    WylServiceRetiredLivePair *pair = g_new0 (WylServiceRetiredLivePair, 1);
    if (pair == NULL) {
      rc = WYRELOG_E_NOMEM;
      goto unlock_fail_stop;
    }
    gboolean absent = FALSE;
    rc = service_auth_retire_exact_locked (ctx, maintenance, reservation,
            reservation, WYL_SERVICE_AUTH_ACTIVE, TRUE, pair, &absent);
    if (rc != WYRELOG_E_OK || absent) {
      g_free (pair);
      if (rc == WYRELOG_E_OK)
        rc = WYRELOG_E_POLICY;
      goto unlock_fail_stop;
    }
    g_ptr_array_add (retired, pair);
  }
  rc = service_publication_context_unlock (ctx, WYRELOG_E_OK);
  if (rc != WYRELOG_E_OK)
    goto fail_stop;
  goto out;

unlock_fail_stop:
  (void) service_publication_context_unlock (ctx, WYRELOG_E_OK);
fail_stop:
  (void) wyl_service_auth_write_lease_mark_unavailable (lease, ctx->handle,
      WYL_SERVICE_AUTH_UNAVAILABLE_REGISTRY_INVARIANT);
out:
  if (due != NULL)
    g_ptr_array_unref (due);
  if (retired != NULL)
    g_ptr_array_unref (retired);
  if (maintenance != NULL)
    wyl_service_auth_registry_maintenance_participant_free (maintenance);
  if (lease != NULL) {
    wyrelog_error_t release_rc =
        wyl_service_auth_write_lease_release_terminal (&lease);
    if (release_rc != WYRELOG_E_OK)
      rc = release_rc;
  }
  return rc;
}

static wyrelog_error_t
service_token_limiter_decide (WylServiceExchangeLimiter *limiter,
    WylServiceExchangeLimiterRequestKind kind, const gchar *credential_id,
    WylServiceExchangeLimiterDecision *out_decision)
{
  if (limiter == NULL)
    return WYRELOG_E_INTERNAL;
  return wyl_service_exchange_limiter_decide (limiter, kind, credential_id,
             out_decision);
}

static gboolean
remote_data_limit_allows (SoupServerMessage *msg, WylServiceExchangeLimiter *limiter,
    const gchar *key, const gchar *code)
{
  WylServiceExchangeLimiterDecision decision = { 0 };
  wyrelog_error_t rc = service_token_limiter_decide (limiter,
          WYL_SERVICE_EXCHANGE_LIMITER_REQUEST_CANONICAL, key, &decision);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 503, "remote_data_limiter_unavailable");
    return FALSE;
  }
  if (!decision.allowed) {
    g_autofree gchar *retry_after = g_strdup_printf ("%u", decision.retry_after_seconds);
    soup_message_headers_replace (soup_server_message_get_response_headers (msg),
        "Retry-After", retry_after);
    set_json_error (msg, 429, code);
    return FALSE;
  }
  return TRUE;
}

static wyrelog_error_t
service_token_response_set_error (guint status, const gchar *code,
    guint retry_after_seconds, guint *out_status, gchar **out_body,
    guint *out_retry_after)
{
  if (out_status == NULL || out_body == NULL)
    return WYRELOG_E_INVALID;
  /* Response outputs own their previous allocation.  The test/API callers
   * intentionally reuse one response slot across requests; replacing it
   * without releasing the old body loses that allocation. */
  g_clear_pointer (out_body, g_free);
  *out_status = status;
  if (out_retry_after != NULL)
    *out_retry_after = retry_after_seconds;
  *out_body = g_strdup_printf ("{\"error\":\"%s\"}", code);
  return *out_body != NULL ? WYRELOG_E_OK : WYRELOG_E_NOMEM;
}

static wyrelog_error_t
service_token_exchange_prepare (WylDaemonHttpContext *ctx,
    const gchar *credential_id, const gchar *credential_secret,
    gsize credential_secret_len,
    WylSensitiveServiceTokenResponse **out_response,
    WylServiceResponseAuthority **out_authority)
{
  if (out_response != NULL)
    *out_response = NULL;
  if (out_authority != NULL)
    *out_authority = NULL;
  if (ctx == NULL || credential_id == NULL || credential_secret == NULL
      || credential_secret_len == 0 || out_response == NULL
      || out_authority == NULL)
    return WYRELOG_E_INVALID;

  gint64 now_seconds = service_auth_now_seconds (ctx);
  /* The credential authority consumes UTC microseconds.  Reject an
   * unrepresentable seconds value before touching retirement, admission, or
   * credential state: wrapping this multiplication could otherwise mint a
   * token with an attacker-controlled historical timestamp. */
  if (now_seconds > G_MAXINT64 / G_USEC_PER_SEC)
    return WYRELOG_E_INVALID;
  gint64 now_us = now_seconds * G_USEC_PER_SEC;
  wyrelog_error_t rc = service_auth_retire_due (ctx, now_seconds);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!wyl_service_auth_registry_has_capacity (ctx->service_auth_registry))
    return WYRELOG_E_BUSY;
  WylServiceExchangeAuthority authority = { 0 };
  rc = wyl_service_exchange_authority_begin (ctx->handle,
          credential_id, credential_secret, credential_secret_len,
          now_us, &authority);
  if (rc != WYRELOG_E_OK) {
    wyl_service_exchange_authority_clear (&authority);
    return rc;
  }

  guint8 token_secret[WYL_DAEMON_JWT_KEY_LEN];
  g_autofree gchar *key_id = NULL;
  rc = service_publication_context_lock (ctx);
  if (rc == WYRELOG_E_OK) {
    if (!ctx->access_token_secret_ready || ctx->access_token_key_id == NULL)
      rc = WYRELOG_E_INTERNAL;
    else {
      memcpy (token_secret, ctx->access_token_secret, sizeof token_secret);
      key_id = g_strdup (ctx->access_token_key_id);
    }
    rc = service_publication_context_unlock (ctx, rc);
  }
  if (rc != WYRELOG_E_OK) {
    sodium_memzero (token_secret, sizeof token_secret);
    wyl_service_exchange_authority_clear (&authority);
    return rc;
  }

  WylServiceExchangePrepared prepared = { 0 };
  rc = wyl_service_exchange_authority_prepare_token (&authority, key_id,
          WYL_DAEMON_JWT_ISSUER, WYL_DAEMON_JWT_AUDIENCE,
          now_seconds, token_secret, sizeof token_secret, &prepared);
  sodium_memzero (token_secret, sizeof token_secret);
  if (rc != WYRELOG_E_OK) {
    wyl_service_exchange_authority_clear (&authority);
    return rc;
  }

  g_autoptr (WylServiceExchangePublicationTicket) ticket = NULL;
  rc = wyl_service_exchange_publication_ticket_new_take (&authority,
          ctx->service_auth_registry, ctx, key_id, &prepared, &ticket);
  if (rc == WYRELOG_E_OK)
    rc = wyl_service_exchange_publication_ticket_reserve (ticket);
  if (rc != WYRELOG_E_OK) {
    wyl_service_exchange_prepared_clear (&prepared);
    wyl_service_exchange_authority_clear (&authority);
    return rc;
  }

  rc = wyl_service_exchange_authority_rollback (&authority);
  if (rc != WYRELOG_E_OK) {
    (void) wyl_service_exchange_publication_ticket_abort_fail_stop (ticket,
        WYL_SERVICE_AUTH_UNAVAILABLE_COORDINATION_INVARIANT);
    return rc;
  }

  WylServiceExchangePublicationView view = { 0 };
  rc = wyl_service_exchange_publication_ticket_view (ticket, ctx->handle,
          ctx->service_auth_registry, ctx, &view);
  g_auto (WylServiceLivePublicationCandidate) candidate = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = service_live_publication_candidate_prepare (&view, &candidate);
  g_autoptr (WylSensitiveServiceTokenResponse) response = NULL;
#ifdef WYL_TEST_DAEMON_HTTP
  if (rc == WYRELOG_E_OK) {
    g_autofree gchar *observed = g_strdup (view.access_token);
    if (service_publication_context_lock (ctx) == WYRELOG_E_OK) {
      gchar *previous = ctx->last_service_publication_token;
      ctx->last_service_publication_token = g_steal_pointer (&observed);
      (void) service_publication_context_unlock (ctx, WYRELOG_E_OK);
      wyl_sensitive_string_free (previous);
    }
  }
  if (rc == WYRELOG_E_OK
      && service_publication_context_lock (ctx) == WYRELOG_E_OK) {
    gboolean fail = service_publication_fault_is_locked (ctx,
            WYL_DAEMON_SERVICE_PUBLICATION_FAULT_RESPONSE_PREPARE, TRUE);
    (void) service_publication_context_unlock (ctx, WYRELOG_E_OK);
    if (fail)
      rc = WYRELOG_E_NOMEM;
  }
#endif
  if (rc == WYRELOG_E_OK)
    response = build_service_token_response (ctx, view.access_token);
  if (rc == WYRELOG_E_OK && response == NULL)
    rc = WYRELOG_E_NOMEM;
  g_autoptr (WylServiceResponseAuthority) response_authority = NULL;
  if (rc == WYRELOG_E_OK)
    response_authority = service_response_authority_new (ctx, &view);
  if (rc == WYRELOG_E_OK && response_authority == NULL)
    rc = WYRELOG_E_NOMEM;
  if (rc != WYRELOG_E_OK) {
    wyrelog_error_t abort_rc =
        wyl_service_exchange_publication_ticket_abort (ticket);
    return abort_rc == WYRELOG_E_OK ? rc : abort_rc;
  }

  WylSession *published_session = NULL;
  WylAccessTokenState *published_access = NULL;
  rc = service_live_publication_insert (ctx, &view, &candidate,
          &published_session, &published_access);
  if (rc == WYRELOG_E_OK)
    rc = wyl_service_exchange_publication_ticket_mark_live (ticket);
  if (rc != WYRELOG_E_OK) {
    gboolean exact = service_live_publication_rollback (ctx, &view,
            published_session, published_access);
    wyrelog_error_t abort_rc = exact
        ? wyl_service_exchange_publication_ticket_abort (ticket)
        : wyl_service_exchange_publication_ticket_abort_fail_stop (ticket,
            WYL_SERVICE_AUTH_UNAVAILABLE_REGISTRY_INDEX_CONFLICT);
    return abort_rc == WYRELOG_E_OK ? rc : abort_rc;
  }

  rc = wyl_service_exchange_publication_ticket_activate (ticket);
  if (rc != WYRELOG_E_OK) {
    gboolean exact = service_live_publication_rollback (ctx, &view,
            published_session, published_access);
    wyrelog_error_t abort_rc = exact
        ? wyl_service_exchange_publication_ticket_abort (ticket)
        : wyl_service_exchange_publication_ticket_abort_fail_stop (ticket,
            WYL_SERVICE_AUTH_UNAVAILABLE_REGISTRY_INDEX_CONFLICT);
    return abort_rc == WYRELOG_E_OK ? rc : abort_rc;
  }
  g_atomic_int_set (&response_authority->activated, TRUE);
#ifdef WYL_TEST_DAEMON_HTTP
  if (service_publication_context_lock (ctx) == WYRELOG_E_OK) {
    gboolean release_fault = service_publication_fault_is_locked (ctx,
            WYL_DAEMON_SERVICE_PUBLICATION_FAULT_TERMINAL_RELEASE, TRUE);
    (void) service_publication_context_unlock (ctx, WYRELOG_E_OK);
    if (release_fault)
      wyl_service_exchange_publication_ticket_test_fail_terminal_release
        (ticket);
  }
#endif
  rc = wyl_service_exchange_publication_ticket_release_terminal (ticket);
  if (rc != WYRELOG_E_OK) {
    service_response_authority_complete (response_authority,
        WYL_SERVICE_RESPONSE_AUTHORITY_CLEANUP_FAILED);
    return rc;
  }
#ifdef WYL_TEST_DAEMON_HTTP
  gboolean pre_handoff_failed = FALSE;
  if (service_publication_context_lock (ctx) == WYRELOG_E_OK) {
    pre_handoff_failed = service_publication_fault_is_locked (ctx,
            WYL_DAEMON_SERVICE_PUBLICATION_FAULT_POST_ACTIVE_PRE_HANDOFF, TRUE);
    (void) service_publication_context_unlock (ctx, WYRELOG_E_OK);
  }
  if (pre_handoff_failed) {
    service_response_test_checkpoint (ctx,
        WYL_DAEMON_SERVICE_RESPONSE_ACTIVE_PRE_HANDOFF_FAILURE,
        &response_authority->reservation);
    rc = service_auth_retire_exact (ctx, &response_authority->reservation);
    service_response_authority_complete (response_authority,
        rc == WYRELOG_E_OK ? WYL_SERVICE_RESPONSE_AUTHORITY_ABORTED
        : WYL_SERVICE_RESPONSE_AUTHORITY_CLEANUP_FAILED);
    return WYRELOG_E_IO;
  }
#endif
  *out_response = g_steal_pointer (&response);
  *out_authority = g_steal_pointer (&response_authority);
  return WYRELOG_E_OK;
}

/* #1475: exchanging an owner-issued data credential.  The exchange
 * verifies the credential and records its use, audited in the same
 * transaction; authority is not decided here but on every use, so a
 * credential in a sealed tenant still exchanges and is refused when used. */
typedef struct
{
  const gchar *credential_id;
  const gchar *secret;
  gsize secret_len;
  gint64 now_us;
  const WylDataCredentialInfo *expected;
  const WylAuditEvent *audit;
  const gchar *audit_id;
  WylDataCredentialInfo info;
  /* What the verify itself answered, as distinct from the lane around it. */
  wyrelog_error_t verify_rc;
} DataCredentialExchange;

/* The one-audit-row lane commits this body: the verify (which records last
 * use) and the exchange's audit row, or neither.  The data_credentials
 * table is not projected into the engine, so the lane's projection of the
 * audit row alone keeps the pair exact. */
static wyrelog_error_t
mutate_data_credential_exchange (wyl_policy_store_t *store, gpointer data)
{
  DataCredentialExchange *exchange = data;
  wyrelog_error_t rc = wyl_policy_store_data_credential_verify (store,
          exchange->credential_id, exchange->secret, exchange->secret_len,
          exchange->now_us, &exchange->info);
  exchange->verify_rc = rc;
  if (rc != WYRELOG_E_OK)
    return rc;
  /* The audit row was built from a lookup made outside the transaction. */
  if (!g_str_equal (exchange->info.tenant_id, exchange->expected->tenant_id)
      || !g_str_equal (exchange->info.issuer_subject_id,
      exchange->expected->issuer_subject_id)
      || exchange->info.generation != exchange->expected->generation)
    return WYRELOG_E_AUTH;
  const WylAuditEvent *event = exchange->audit;
  gboolean inserted = FALSE;
  rc = wyl_policy_store_record_audit_intention_full (store,
          exchange->audit_id, wyl_audit_event_get_created_at_us (event),
          wyl_audit_event_get_subject_id (event),
          wyl_audit_event_get_action (event),
          wyl_audit_event_get_resource_id (event),
          wyl_audit_event_get_deny_reason (event),
          wyl_audit_event_get_deny_origin (event),
          wyl_audit_event_get_request_id (event),
          wyl_audit_event_get_decision (event), &inserted);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_append_audit_event_full (store,
            exchange->audit_id, wyl_audit_event_get_created_at_us (event),
            wyl_audit_event_get_subject_id (event),
            wyl_audit_event_get_action (event),
            wyl_audit_event_get_resource_id (event),
            wyl_audit_event_get_deny_reason (event),
            wyl_audit_event_get_deny_origin (event),
            wyl_audit_event_get_request_id (event),
            wyl_audit_event_get_decision (event), &inserted);
  return rc;
}

/* Every refusal of a well-formed exchange is WYRELOG_E_AUTH: an unknown,
 * revoked, expired or mismatching credential is answered alike. */
static wyrelog_error_t
data_credential_token_exchange (WylDaemonHttpContext *ctx,
    const gchar *credential_id, const gchar *secret, gsize secret_len,
    const WylDaemonServiceTokenRequest *request, WylSensitiveServiceTokenResponse **out_response)
{
  const gchar *request_id = request->remote_data_request_id;
  *out_response = NULL;
  wyl_policy_store_t *store = wyl_handle_get_policy_store (ctx->handle);
  WylDataCredentialInfo expected = { 0 };
  wyrelog_error_t rc = wyl_policy_store_data_credential_lookup (store,
          credential_id, &expected);
  if (rc == WYRELOG_E_NOT_FOUND)
    rc = WYRELOG_E_AUTH;
  if (rc == WYRELOG_E_OK) {
    const guint8 *cvk = NULL;
    gsize cvk_len = 0;
    rc = wyl_policy_store_materialize_service_cvk_existing (store, &cvk,
            &cvk_len);
    if (rc == WYRELOG_E_POLICY || rc == WYRELOG_E_NOT_FOUND)
      rc = WYRELOG_E_BUSY;
  }
  g_autoptr (WylAuditEvent) audit = NULL;
  g_autofree gchar *audit_id = NULL;
  g_autofree gchar *summary = NULL;
  DataCredentialExchange exchange = {
    .credential_id = credential_id,.secret = secret,.secret_len = secret_len,
    .now_us = data_credential_now_us (ctx),.expected = &expected,
  };
  if (rc == WYRELOG_E_OK) {
    summary = g_strdup_printf ("issuer=%s;generation=%" G_GUINT64_FORMAT,
            expected.issuer_subject_id, expected.generation);
    if (request->remote_data_source != NULL) {
      gchar *local_summary = g_steal_pointer (&summary);
      summary = g_strdup_printf ("%s;peer=%s;source=%s", local_summary,
              request->remote_data_peer, request->remote_data_source);
      g_free (local_summary);
    }
    audit = wyl_audit_event_new ();
    wyl_audit_event_set_subject_id (audit, credential_id);
    wyl_audit_event_set_action (audit, "data_token_exchange");
    wyl_audit_event_set_resource_id (audit, expected.tenant_id);
    wyl_audit_event_set_deny_reason (audit, summary);
    wyl_audit_event_set_request_id (audit, request_id);
    wyl_audit_event_set_decision (audit, WYL_DECISION_ALLOW);
    audit_id = wyl_audit_event_dup_id_string (audit);
    if (audit_id == NULL)
      rc = WYRELOG_E_NOMEM;
    exchange.audit = audit;
    exchange.audit_id = audit_id;
  }
  if (rc == WYRELOG_E_OK) {
    g_autoptr (WylEngineSession) session =
        wyl_engine_session_acquire (ctx->handle);
    if (session == NULL) {
      rc = WYRELOG_E_BUSY;
    } else {
      WylCommittedAuditProjection projection = {
        .id = audit_id,
        .created_at_us = wyl_audit_event_get_created_at_us (audit),
        .subject_id = credential_id,
        .action = "data_token_exchange",
        .resource_id = expected.tenant_id,
        .deny_reason = summary,
        .deny_origin = NULL,
        .request_id = request_id,
        .decision = WYL_DECISION_ALLOW,
      };
      rc = wyl_engine_session_run_committed_audit_publication (session,
              mutate_data_credential_exchange, &exchange, &projection);
    }
    /* Only the verify's own refusals are refusals of the credential; an
     * unavailable lane is an outage. */
    if (exchange.verify_rc == WYRELOG_E_AUTH
        || exchange.verify_rc == WYRELOG_E_INVALID)
      rc = WYRELOG_E_AUTH;
    else if (rc == WYRELOG_E_INVALID)
      rc = WYRELOG_E_BUSY;
    if (rc == WYRELOG_E_OK)
      wyl_audit_complete_authoritative_event (ctx->handle, audit);
  }

  /* The bearer lives at most five minutes and never past its credential. */
  gint64 issued_at = service_auth_now_seconds (ctx);
  gint64 expires_at = 0;
  if (rc == WYRELOG_E_OK) {
    expires_at = MIN (issued_at + WYL_JWT_DATA_CREDENTIAL_ACCESS_TTL_SECONDS,
            exchange.info.expires_at_us / G_USEC_PER_SEC);
    if (expires_at <= issued_at)
      rc = WYRELOG_E_AUTH;
  }
  gchar jti[WYL_ID_STRING_BUF], session_id[WYL_ID_STRING_BUF];
  wyl_id_t generated = WYL_ID_NIL;
  if (rc == WYRELOG_E_OK
      && (wyl_id_new (&generated) != WYRELOG_E_OK
      || wyl_id_format (&generated, jti, sizeof jti) != WYRELOG_E_OK
      || wyl_id_new (&generated) != WYRELOG_E_OK
      || wyl_id_format (&generated, session_id, sizeof session_id)
      != WYRELOG_E_OK))
    rc = WYRELOG_E_INTERNAL;
  guint8 token_secret[WYL_DAEMON_JWT_KEY_LEN];
  g_autofree gchar *key_id = NULL;
  if (rc == WYRELOG_E_OK) {
    rc = service_publication_context_lock (ctx);
    if (rc == WYRELOG_E_OK) {
      if (!ctx->access_token_secret_ready || ctx->access_token_key_id == NULL)
        rc = WYRELOG_E_INTERNAL;
      else {
        memcpy (token_secret, ctx->access_token_secret, sizeof token_secret);
        key_id = g_strdup (ctx->access_token_key_id);
      }
      rc = service_publication_context_unlock (ctx, rc);
    }
  }
  g_autofree gchar *token = NULL;
  if (rc == WYRELOG_E_OK) {
    const wyl_jwt_data_credential_issue_input_t input = {
      .key_id = key_id,.jti = jti,.issuer = WYL_DAEMON_JWT_ISSUER,
      .audience = WYL_DAEMON_JWT_AUDIENCE,.tenant = exchange.info.tenant_id,
      .session_id = session_id,.credential_id = credential_id,
      .credential_generation = exchange.info.generation,
      .issued_at = issued_at,.expires_at = expires_at,
    };
    rc = wyl_jwt_sign_hs256_data_credential (&input, token_secret,
            sizeof token_secret, &token);
  }
  sodium_memzero (token_secret, sizeof token_secret);
  if (rc == WYRELOG_E_OK) {
    *out_response = build_service_token_response (ctx, token);
    if (*out_response == NULL)
      rc = WYRELOG_E_NOMEM;
  }
  if (token != NULL)
    sodium_memzero (token, strlen (token));
  wyl_data_credential_info_clear (&exchange.info);
  wyl_data_credential_info_clear (&expected);
  return rc;
}

static wyrelog_error_t
service_token_exchange_core_with_authority (WylDaemonHttpContext *ctx,
    const WylDaemonServiceTokenRequest *request, guint *out_status,
    gchar **out_body, guint *out_retry_after,
    WylSensitiveServiceTokenResponse **out_sensitive_response,
    WylServiceResponseAuthority **out_authority)
{
  if (out_status != NULL)
    *out_status = 0;
  if (out_body != NULL)
    g_clear_pointer (out_body, g_free);
  if (out_retry_after != NULL)
    *out_retry_after = 0;
  if (out_sensitive_response != NULL)
    g_clear_pointer (out_sensitive_response,
        wyl_sensitive_service_token_response_free);
  if (out_authority != NULL)
    g_clear_pointer (out_authority, service_response_authority_free);
  if (ctx == NULL || request == NULL || out_status == NULL || out_body == NULL
      || out_sensitive_response == NULL || out_authority == NULL)
    return WYRELOG_E_INVALID;

  if (!request->transport_ok) {
    *out_status = 403;
    *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
            WYL_DAEMON_ERR_SERVICE_TOKEN_AUTH_REQUIRED);
    return WYRELOG_E_OK;
  }

  WylServiceExchangeLimiter *limiter = request->data_only
      ? ctx->remote_data_exchange_limiter : ctx->service_exchange_limiter;
  if (request->body_oversize) {
    WylServiceExchangeLimiterDecision decision = { 0 };
    wyrelog_error_t rc = service_token_limiter_decide (limiter,
            WYL_SERVICE_EXCHANGE_LIMITER_REQUEST_MALFORMED, NULL, &decision);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (!decision.allowed) {
      *out_status = 429;
      if (out_retry_after != NULL)
        *out_retry_after = decision.retry_after_seconds;
      *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
              WYL_DAEMON_ERR_SERVICE_TOKEN_RATE_LIMITED);
      return WYRELOG_E_OK;
    }
    *out_status = 400;
    *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
            WYL_DAEMON_ERR_SERVICE_TOKEN_INVALID);
    return WYRELOG_E_OK;
  }

  static const WylDaemonHttpStrictJsonField fields[] = {
    {"credential_id", 4096, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"credential_secret", 16384, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
  };
  g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
  gboolean parsed = wyl_daemon_http_dup_strict_json_object
        (request->body_json, request->body_len, fields, G_N_ELEMENTS (fields),
          values);
  if (!parsed) {
    WylServiceExchangeLimiterDecision decision = { 0 };
    wyrelog_error_t rc = service_token_limiter_decide (limiter,
            WYL_SERVICE_EXCHANGE_LIMITER_REQUEST_MALFORMED, NULL, &decision);
    if (rc != WYRELOG_E_OK) {
      return rc;
    }
    if (!decision.allowed) {
      *out_status = 429;
      if (out_retry_after != NULL)
        *out_retry_after = decision.retry_after_seconds;
      *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
              WYL_DAEMON_ERR_SERVICE_TOKEN_RATE_LIMITED);
      return WYRELOG_E_OK;
    }
    *out_status = 400;
    *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
            WYL_DAEMON_ERR_SERVICE_TOKEN_INVALID);
    return WYRELOG_E_OK;
  }

  const gchar *credential_id = values[0];
  g_auto (WylSensitiveServiceTokenSecret) credential_secret = { 0 };
  credential_secret.value = g_steal_pointer (&values[1]);
#ifdef WYL_TEST_DAEMON_HTTP
  credential_secret.expected_for_test = request->secret_cleanup_expected;
  credential_secret.matched_for_test = request->secret_cleanup_matched;
  credential_secret.zeroed_for_test = request->secret_cleanup_zeroed;
#endif
  if (credential_id == NULL || credential_secret.value == NULL
      || (!wyl_service_credential_id_is_canonical (credential_id,
      strlen (credential_id))
      && !wyl_data_credential_id_is_canonical (credential_id,
      strlen (credential_id)))) {
    WylServiceExchangeLimiterDecision decision = { 0 };
    wyrelog_error_t rc = service_token_limiter_decide (limiter,
            WYL_SERVICE_EXCHANGE_LIMITER_REQUEST_MALFORMED, NULL, &decision);
    if (rc != WYRELOG_E_OK) {
      return rc;
    }
    if (!decision.allowed) {
      *out_status = 429;
      if (out_retry_after != NULL)
        *out_retry_after = decision.retry_after_seconds;
      *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
              WYL_DAEMON_ERR_SERVICE_TOKEN_RATE_LIMITED);
      return WYRELOG_E_OK;
    }
    *out_status = 400;
    *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
            WYL_DAEMON_ERR_SERVICE_TOKEN_INVALID);
    return WYRELOG_E_OK;
  }

  WylServiceExchangeLimiterDecision decision = { 0 };
  wyrelog_error_t rc = service_token_limiter_decide (limiter,
          WYL_SERVICE_EXCHANGE_LIMITER_REQUEST_CANONICAL, credential_id,
          &decision);
  if (rc != WYRELOG_E_OK) {
    return rc;
  }
  if (!decision.allowed) {
    *out_status = 429;
    if (out_retry_after != NULL)
      *out_retry_after = decision.retry_after_seconds;
    *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
            WYL_DAEMON_ERR_SERVICE_TOKEN_RATE_LIMITED);
    return WYRELOG_E_OK;
  }

  /* A data credential exchanges under the same limiter bucket rules, and
   * is answered with the same refusals. */
  if (wyl_data_credential_id_is_canonical (credential_id,
      strlen (credential_id))) {
    g_autoptr (WylSensitiveServiceTokenResponse) data_response = NULL;
    rc = data_credential_token_exchange (ctx, credential_id,
            credential_secret.value, strlen (credential_secret.value),
            request, &data_response);
    if (rc == WYRELOG_E_AUTH) {
      *out_status = 401;
      *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
              WYL_DAEMON_ERR_SERVICE_TOKEN_AUTH_REQUIRED);
      return WYRELOG_E_OK;
    }
    if (rc == WYRELOG_E_BUSY) {
      *out_status = 503;
      *out_body = g_strdup ("{\"error\":\"service_token_unavailable\"}");
      return WYRELOG_E_OK;
    }
    if (rc != WYRELOG_E_OK) {
      *out_status = 500;
      *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
              WYL_DAEMON_ERR_SERVICE_TOKEN_FAILED);
      return WYRELOG_E_OK;
    }
    *out_sensitive_response = g_steal_pointer (&data_response);
    *out_status = 200;
    return WYRELOG_E_OK;
  }

  if (request->data_only) {
    *out_status = 401;
    *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
            WYL_DAEMON_ERR_SERVICE_TOKEN_AUTH_REQUIRED);
    return WYRELOG_E_OK;
  }

  g_autoptr (WylSensitiveServiceTokenResponse) response = NULL;
  g_autoptr (WylServiceResponseAuthority) response_authority = NULL;
  rc = service_token_exchange_prepare (ctx, credential_id,
          credential_secret.value, strlen (credential_secret.value), &response,
          &response_authority);
  if (rc == WYRELOG_E_AUTH) {
    *out_status = 401;
    *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
            WYL_DAEMON_ERR_SERVICE_TOKEN_AUTH_REQUIRED);
    return WYRELOG_E_OK;
  }
  if (rc == WYRELOG_E_BUSY) {
    *out_status = 503;
    *out_body = g_strdup_printf ("{\"error\":\"service_token_unavailable\"}");
    return WYRELOG_E_OK;
  }
  if (rc != WYRELOG_E_OK || response == NULL) {
    *out_status = 500;
    *out_body = g_strdup_printf ("{\"error\":\"%s\"}",
            WYL_DAEMON_ERR_SERVICE_TOKEN_FAILED);
    return WYRELOG_E_OK;
  }
  *out_sensitive_response = g_steal_pointer (&response);
  *out_authority = g_steal_pointer (&response_authority);
  *out_status = 200;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
service_token_exchange_core (WylDaemonHttpContext *ctx,
    const WylDaemonServiceTokenRequest *request, guint *out_status,
    gchar **out_body, guint *out_retry_after)
{
  g_autoptr (WylSensitiveServiceTokenResponse) response = NULL;
  g_autoptr (WylServiceResponseAuthority) authority = NULL;
  wyrelog_error_t rc = service_token_exchange_core_with_authority (ctx, request,
          out_status, out_body, out_retry_after, &response, &authority);
  if (rc == WYRELOG_E_OK && response != NULL) {
    *out_body = g_steal_pointer (&response->text);
    response->len = 0;
  }
  if (authority != NULL)
    service_response_authority_complete (authority,
        WYL_SERVICE_RESPONSE_AUTHORITY_FINISHED);
  return rc;
}

static void
service_token_exchange_handle (SoupServer *server, SoupServerMessage *msg,
    WylDaemonHttpContext *ctx, const WylDaemonServiceTokenRequest *request)
{
  (void) server;
  guint status = 0;
  guint retry_after = 0;
  g_autofree gchar *body = NULL;
  g_autoptr (WylSensitiveServiceTokenResponse) response = NULL;
  g_autoptr (WylServiceResponseAuthority) response_authority = NULL;
  wyrelog_error_t rc = service_token_exchange_core_with_authority (ctx, request,
          &status, &body, &retry_after, &response, &response_authority);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_TOKEN_FAILED);
    return;
  }
  attach_request_id_header (msg);
  if (status == 429 && retry_after > 0) {
    g_autofree gchar *retry_after_str = g_strdup_printf ("%u", retry_after);
    soup_message_headers_replace (soup_server_message_get_response_headers
          (msg), "Retry-After", retry_after_str);
  }
  if (response_authority != NULL) {
#ifdef WYL_TEST_DAEMON_HTTP
    service_response_test_checkpoint (ctx,
        WYL_DAEMON_SERVICE_RESPONSE_PRE_HANDOFF,
        &response_authority->reservation);
    g_mutex_lock (&ctx->lock);
    ctx->service_response_authority.attached++;
    g_mutex_unlock (&ctx->lock);
#endif
    g_object_set_data_full (G_OBJECT (msg),
        WYL_DAEMON_SERVICE_RESPONSE_AUTHORITY_DATA,
        g_steal_pointer (&response_authority),
        (GDestroyNotify) service_response_authority_free);
#ifdef WYL_TEST_DAEMON_HTTP
    gboolean force_unclaimed_fallback = FALSE;
    gboolean emit_request_aborted = FALSE;
    if (service_publication_context_lock (ctx) == WYRELOG_E_OK) {
      force_unclaimed_fallback = service_publication_fault_is_locked (ctx,
              WYL_DAEMON_SERVICE_PUBLICATION_FAULT_FORCE_RESPONSE_AUTHORITY_FALLBACK,
              TRUE);
      emit_request_aborted = service_publication_fault_is_locked (ctx,
              WYL_DAEMON_SERVICE_PUBLICATION_FAULT_EMIT_REQUEST_ABORTED_AFTER_HANDOFF,
              TRUE);
      (void) service_publication_context_unlock (ctx, WYRELOG_E_OK);
    }
    if (force_unclaimed_fallback) {
      g_object_set_data (G_OBJECT (msg),
          WYL_DAEMON_SERVICE_RESPONSE_AUTHORITY_DATA, NULL);
      set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_TOKEN_FAILED);
      return;
    }
    if (emit_request_aborted) {
      g_signal_emit_by_name (server, "request-aborted", msg);
      set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_TOKEN_FAILED);
      return;
    }
#endif
  }
  soup_server_message_set_status (msg, status, NULL);
  if (response != NULL) {
    SoupMessageHeaders *headers =
        soup_server_message_get_response_headers (msg);
    soup_message_headers_set_content_type (headers, "application/json", NULL);
    SoupMessageBody *message_body = soup_server_message_get_response_body (msg);
    WylSensitiveServiceTokenResponse *body_owner = g_steal_pointer (&response);
    g_autoptr (GBytes) bytes = g_bytes_new_with_free_func (body_owner->text,
            body_owner->len,
            (GDestroyNotify) wyl_sensitive_service_token_response_free, body_owner);
    if (bytes == NULL) {
      /* GBytes takes ownership only after successful construction.  Keep the
       * response owner local until that handoff succeeds so an allocation
       * failure cannot leak the sensitive response. */
      wyl_sensitive_service_token_response_free (body_owner);
      set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_TOKEN_FAILED);
      return;
    }
    soup_message_body_append_bytes (message_body, bytes);
    soup_message_body_complete (message_body);
  } else {
    soup_server_message_set_response (msg, "application/json",
        SOUP_MEMORY_COPY, body != NULL ? body : "{}", body != NULL ?
        strlen (body) : 2);
  }
}

static void
service_token_exchange_http_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  (void) path;
  (void) query;
  WylDaemonHttpContext *ctx = user_data;
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  SoupMessageBody *body = soup_server_message_get_request_body (msg);
  gboolean data_only = wyl_daemon_http_remote_transport (server, msg)
      == WYL_REMOTE_INGRESS_DATA;
  WylDaemonServiceTokenRequest request = {
    .transport_ok = data_only || wyl_daemon_http_message_has_actual_loopback_transport (msg),
    .data_only = data_only,
    .body_oversize = body != NULL && body->length > 16 * 1024,
    .body_json = body != NULL && body->data != NULL ? body->data : "",
    .body_len = body != NULL ? (gsize) body->length : 0,
    .remote_data_peer = g_object_get_data (G_OBJECT (msg), "wyl-remote-data-peer"),
    .remote_data_source = g_object_get_data (G_OBJECT (msg), "wyl-remote-data-source"),
    .remote_data_request_id = data_only ? ensure_request_id_header (msg) : NULL,
  };
  service_token_exchange_handle (server, msg, ctx, &request);
}

wyrelog_error_t
wyl_daemon_http_issue_service_token_for_test (SoupServer *server,
    gboolean transport_ok, const gchar *request_body, gsize request_body_len,
    guint *out_status, gchar **out_body, guint *out_retry_after)
{
  if (out_status != NULL)
    *out_status = 0;
  if (out_body != NULL)
    g_clear_pointer (out_body, g_free);
  if (out_retry_after != NULL)
    *out_retry_after = 0;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_status == NULL || out_body == NULL)
    return WYRELOG_E_INVALID;

  WylDaemonServiceTokenRequest request = {
    .transport_ok = transport_ok,
    .body_oversize = request_body_len > 16 * 1024,
    .body_json = request_body,
    .body_len = request_body_len,
  };
  return service_token_exchange_core (ctx, &request, out_status, out_body,
             out_retry_after);
}

wyrelog_error_t
wyl_daemon_http_publish_service_token_for_test (SoupServer *server,
    const gchar *credential_id, const gchar *credential_secret,
    gsize credential_secret_len, gchar **out_body)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (out_body == NULL)
    return WYRELOG_E_INVALID;
  g_clear_pointer (out_body, g_free);
  g_autoptr (WylSensitiveServiceTokenResponse) response = NULL;
  g_autoptr (WylServiceResponseAuthority) authority = NULL;
  wyrelog_error_t rc = service_token_exchange_prepare (ctx, credential_id,
          credential_secret, credential_secret_len, &response, &authority);
  if (rc == WYRELOG_E_OK && response != NULL) {
    *out_body = g_steal_pointer (&response->text);
    response->len = 0;
  }
  if (authority != NULL)
    service_response_authority_complete (authority,
        WYL_SERVICE_RESPONSE_AUTHORITY_FINISHED);
  return rc;
}

wyrelog_error_t
wyl_daemon_http_lookup_service_registry_for_test (SoupServer *server,
    const gchar *session_id, const gchar *jti, gint *out_state,
    gboolean *out_found)
{
  if (out_state != NULL)
    *out_state = WYL_SERVICE_AUTH_PENDING;
  if (out_found != NULL)
    *out_found = FALSE;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_state == NULL || out_found == NULL)
    return WYRELOG_E_INVALID;
  WylServiceAuthReservation reservation = { 0 };
  WylServiceAuthState state = WYL_SERVICE_AUTH_PENDING;
  wyrelog_error_t rc = wyl_service_auth_registry_lookup
        (ctx->service_auth_registry, session_id, jti, &reservation, &state,
          out_found);
  if (rc == WYRELOG_E_OK)
    *out_state = state;
  wyl_service_auth_reservation_clear (&reservation);
  return rc;
}

wyrelog_error_t
wyl_daemon_http_retire_due_service_auth_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  return ctx != NULL ? service_auth_retire_due (ctx,
             service_auth_now_seconds (ctx))
      : WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_daemon_http_retire_service_auth_exact_for_test (SoupServer *server,
    const gchar *session_id, const gchar *jti, const gchar *credential_id,
    guint64 generation, const gchar *principal, const gchar *tenant,
    gint64 expires_at)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || session_id == NULL || jti == NULL
      || credential_id == NULL || principal == NULL || tenant == NULL)
    return WYRELOG_E_INVALID;
  WylServiceAuthReservation reservation = {
    .session_id = (gchar *) session_id,
    .jti = (gchar *) jti,
    .credential_id = (gchar *) credential_id,
    .generation = generation,
    .principal = (gchar *) principal,
    .tenant = (gchar *) tenant,
    .expires_at = expires_at,
  };
  return service_auth_retire_exact (ctx, &reservation);
}
#endif

static wyrelog_error_t
copy_access_token_secret (WylDaemonHttpContext *ctx,
    guint8 out_secret[WYL_DAEMON_JWT_KEY_LEN])
{
  if (ctx == NULL || out_secret == NULL)
    return WYRELOG_E_INVALID;
  if (!ctx->access_token_secret_ready)
    return WYRELOG_E_INTERNAL;
  g_mutex_lock (&ctx->lock);
  memcpy (out_secret, ctx->access_token_secret, WYL_DAEMON_JWT_KEY_LEN);
  g_mutex_unlock (&ctx->lock);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
issue_access_token (WylDaemonHttpContext *ctx, WylSession *session,
    const gchar *session_id, const gchar *username, const gchar *tenant,
    const gchar *principal_state, gint64 issued_at, gchar **out_token)
{
  if (out_token == NULL)
    return WYRELOG_E_INVALID;
  *out_token = NULL;
  if (session_id == NULL || username == NULL || tenant == NULL
      || principal_state == NULL || issued_at < 0)
    return WYRELOG_E_INVALID;
  if (!human_session_matches (ctx, session, session_id, username, tenant))
    return WYRELOG_E_POLICY;

  guint8 secret[WYL_DAEMON_JWT_KEY_LEN];
  wyrelog_error_t rc = copy_access_token_secret (ctx, secret);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autofree gchar *token_id = NULL;
  rc = new_token_id_string (&token_id);
  if (rc != WYRELOG_E_OK) {
    sodium_memzero (secret, sizeof secret);
    return rc;
  }

  gint64 ttl = WYL_JWT_ACCESS_TTL_SECONDS;
  if (issued_at > G_MAXINT64 - ttl) {
    sodium_memzero (secret, sizeof secret);
    return WYRELOG_E_INVALID;
  }
  wyl_jwt_issue_input_t input = {
    .key_id = ctx->access_token_key_id,
    .jti = token_id,
    .subject = username,
    .issuer = WYL_DAEMON_JWT_ISSUER,
    .audience = WYL_DAEMON_JWT_AUDIENCE,
    .tenant = tenant,
    .principal_state_at_issue = principal_state,
    .session_id = session_id,
    /* Issue #752: bind the token to the live session's authentication epoch -
     * the rowid of the transition the session won, or, for a session that
     * attached to an already-authenticated principal, the watermark that
     * login observed inside its own commit.  Read from the session, not a
     * fresh durable query, so the token carries exactly the epoch this
     * session is bound to; authorization later rejects it if the durable
     * watermark advances past this value. */
    .authn_epoch = wyl_session_authn_epoch_load_private (session),
    .issued_at = issued_at,
    .ttl_seconds = ttl,
  };
  rc = wyl_jwt_sign_hs256 (&input, secret, sizeof secret, out_token);
  sodium_memzero (secret, sizeof secret);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!wyl_daemon_http_context_store_access_token (ctx, session, token_id,
      session_id, username, tenant, ctx->access_token_key_id,
      issued_at, issued_at + ttl)) {
    g_clear_pointer (out_token, g_free);
    return WYRELOG_E_INTERNAL;
  }
  return rc;
}

static wyrelog_error_t
issue_login_access_token (WylDaemonHttpContext *ctx, const gchar *session_id,
    WylSession *session, const gchar *username, const gchar *tenant,
    const gchar *principal_state, gchar **out_token)
{
  return issue_access_token (ctx, session, session_id, username, tenant,
             principal_state, g_get_real_time () / G_USEC_PER_SEC, out_token);
}

static wyrelog_error_t
issue_refresh_token (WylDaemonHttpContext *ctx, WylSession *session,
    const gchar *session_id, const gchar *username, const gchar *tenant,
    gchar **out_token)
{
  if (out_token == NULL)
    return WYRELOG_E_INVALID;
  *out_token = NULL;
  if (ctx == NULL || session_id == NULL || username == NULL
      || tenant == NULL)
    return WYRELOG_E_INVALID;
  if (!human_session_matches (ctx, session, session_id, username, tenant))
    return WYRELOG_E_POLICY;

  g_autofree gchar *token = NULL;
  wyrelog_error_t rc = new_token_id_string (&token);
  if (rc != WYRELOG_E_OK)
    return rc;

  gint64 now = g_get_real_time () / G_USEC_PER_SEC;
  if (now > G_MAXINT64 - WYL_DAEMON_REFRESH_TTL_SECONDS)
    return WYRELOG_E_INVALID;

  if (!wyl_daemon_http_context_store_refresh_token (ctx, session, token,
      session_id, username, tenant, now,
      now + WYL_DAEMON_REFRESH_TTL_SECONDS))
    return WYRELOG_E_INTERNAL;

  *out_token = g_steal_pointer (&token);
  return WYRELOG_E_OK;
}

#ifdef WYL_TEST_DAEMON_HTTP
wyrelog_error_t
wyl_daemon_http_issue_human_tokens_for_test (SoupServer *server,
    WylSession *session, const gchar *session_id, const gchar *subject,
    const gchar *tenant, gchar **out_access, gchar **out_refresh)
{
  if (out_access == NULL || out_refresh == NULL)
    return WYRELOG_E_INVALID;
  *out_access = NULL;
  *out_refresh = NULL;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  wyrelog_error_t rc = issue_login_access_token (ctx, session_id, session,
          subject, tenant, "authenticated", out_access);
  if (rc == WYRELOG_E_OK)
    rc = issue_refresh_token (ctx, session, session_id, subject, tenant,
            out_refresh);
  if (rc != WYRELOG_E_OK) {
    g_clear_pointer (out_access, g_free);
    g_clear_pointer (out_refresh, g_free);
  }
  return rc;
}

gboolean
wyl_daemon_http_seed_refresh_for_test (SoupServer *server,
    WylSession *session, const gchar *token, const gchar *session_id,
    const gchar *subject, const gchar *tenant, gint auth_method,
    gboolean consumed, const gchar *successor_access,
    const gchar *successor_refresh)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || session == NULL || token == NULL || session_id == NULL
      || subject == NULL || tenant == NULL)
    return FALSE;
  WylRefreshTokenState *state = g_new0 (WylRefreshTokenState, 1);
  state->token = g_strdup (token);
  state->session_id = g_strdup (session_id);
  state->subject = g_strdup (subject);
  state->tenant = g_strdup (tenant);
  state->auth_method = (wyl_session_auth_method_t) auth_method;
  state->issued_at = g_get_real_time () / G_USEC_PER_SEC;
  state->expires_at = state->issued_at + WYL_DAEMON_REFRESH_TTL_SECONDS;
  state->consumed = consumed;
  state->consumed_at = state->issued_at;
  if (successor_access != NULL && successor_refresh != NULL)
    state->successor = wyl_human_refresh_result_new_take
          (g_strdup (successor_access), g_strdup (successor_refresh));
  wyl_handle_note_audit_session (ctx->handle, session_id);
  g_mutex_lock (&ctx->lock);
  state->epoch = human_refresh_next_nonzero (&ctx->next_refresh_epoch);
  g_hash_table_replace (ctx->sessions_by_id, g_strdup (session_id),
      g_object_ref (session));
  g_hash_table_replace (ctx->refresh_tokens_by_token, g_strdup (token), state);
  g_mutex_unlock (&ctx->lock);
  return TRUE;
}

gchar *
wyl_daemon_http_dup_refresh_state_for_test (SoupServer *server,
    const gchar *token, guint *out_refresh_count, guint *out_access_count)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || token == NULL || out_refresh_count == NULL
      || out_access_count == NULL)
    return NULL;
  g_mutex_lock (&ctx->lock);
  *out_refresh_count = g_hash_table_size (ctx->refresh_tokens_by_token);
  *out_access_count = g_hash_table_size (ctx->access_tokens_by_jti);
  WylRefreshTokenState *state =
      g_hash_table_lookup (ctx->refresh_tokens_by_token, token);
  gchar *snapshot =
      state ==
      NULL ? NULL : g_strdup_printf ("%s|%s|%s|%s|%d|%d|%d|%" G_GINT64_FORMAT
          "|%" G_GINT64_FORMAT "|%" G_GINT64_FORMAT "|%s|%s", state->token,
          state->session_id,
          state->subject, state->tenant, (gint) state->auth_method,
          state->consumed, state->revoked, state->issued_at, state->expires_at,
          state->consumed_at, state->successor != NULL
      ? state->successor->access_token : "", state->successor != NULL
      ? state->successor->refresh_token : "");
  g_mutex_unlock (&ctx->lock);
  return snapshot;
}

void
wyl_daemon_http_reset_refresh_counters_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->refresh_handler_entries = 0;
  ctx->refresh_dispatch_owned = 0;
  ctx->refresh_dispatch_wrong = 0;
  g_atomic_int_set ((gint *) &ctx->refresh_access_id_successes, 0);
  g_atomic_int_set ((gint *) &ctx->refresh_jwt_sign_attempts, 0);
  g_atomic_int_set ((gint *) &ctx->refresh_jwt_sign_successes, 0);
  g_atomic_int_set ((gint *) &ctx->refresh_token_id_successes, 0);
  g_atomic_int_set ((gint *) &ctx->refresh_publications, 0);
  g_ptr_array_set_size (ctx->refresh_generated_ids, 0);
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_refresh_counters_for_test (SoupServer *server,
    WylDaemonRefreshCounters *out_counters)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_counters == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  out_counters->handler_entries = ctx->refresh_handler_entries;
  out_counters->wrong_context = ctx->refresh_dispatch_wrong;
  g_mutex_unlock (&ctx->lock);
  out_counters->access_id_successes = g_atomic_int_get
        ((gint *) &ctx->refresh_access_id_successes);
  out_counters->jwt_sign_attempts = g_atomic_int_get
        ((gint *) &ctx->refresh_jwt_sign_attempts);
  out_counters->jwt_sign_successes = g_atomic_int_get
        ((gint *) &ctx->refresh_jwt_sign_successes);
  out_counters->refresh_id_successes = g_atomic_int_get
        ((gint *) &ctx->refresh_token_id_successes);
  out_counters->publications = g_atomic_int_get
        ((gint *) &ctx->refresh_publications);
}

void
wyl_daemon_http_set_refresh_clock_for_test (SoupServer *server,
    gboolean enabled, gint64 now)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->refresh_clock_injected = enabled;
  ctx->refresh_clock_now = now;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_advance_data_credential_clock_for_test (SoupServer *server,
    gint64 offset_us)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || offset_us < 0)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->data_credential_clock_offset_us += offset_us;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_set_service_auth_clock_for_test (SoupServer *server,
    gboolean enabled, gint64 now_seconds)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || now_seconds < 0)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->service_auth_clock_injected = enabled;
  ctx->service_auth_clock_now = now_seconds;
  g_mutex_unlock (&ctx->lock);
}

gint64
wyl_daemon_http_service_auth_now_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return -1;
  return service_auth_now_seconds (ctx);
}

gint64
wyl_daemon_http_service_auth_clock_floor_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return -1;
  g_mutex_lock (&ctx->lock);
  gint64 floor_seconds = ctx->service_auth_clock_floor;
  g_mutex_unlock (&ctx->lock);
  return floor_seconds;
}

gboolean
wyl_daemon_http_service_auth_maintenance_active_for_test (SoupServer *server,
    guint *out_ticks)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (out_ticks != NULL)
    *out_ticks = 0;
  if (ctx == NULL || out_ticks == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  *out_ticks = g_atomic_int_get ((gint *) &ctx->service_auth_retirement_ticks);
  gboolean active = ctx->service_auth_retirement_source != NULL;
  g_mutex_unlock (&ctx->lock);
  return active;
}

void
wyl_daemon_http_suspend_service_auth_maintenance_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx != NULL)
    wyl_daemon_http_context_suspend_service_auth_maintenance (ctx);
}

void
wyl_daemon_http_shutdown_service_auth_maintenance_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  wyl_daemon_http_context_terminalize (ctx, TRUE);
}

gboolean
wyl_daemon_http_set_refresh_times_for_test (SoupServer *server,
    const gchar *token, gint64 expires_at, gint64 consumed_at)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || token == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  WylRefreshTokenState *state = g_hash_table_lookup
        (ctx->refresh_tokens_by_token, token);
  gboolean changed = state != NULL;
  if (changed) {
    state->expires_at = expires_at;
    state->consumed_at = consumed_at;
  }
  g_mutex_unlock (&ctx->lock);
  return changed;
}

void
wyl_daemon_http_fail_next_refresh_publication_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_refresh_publication = TRUE;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_set_refresh_fault_for_test (SoupServer *server,
    WylDaemonRefreshFault fault)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->refresh_fault = fault;
  g_mutex_unlock (&ctx->lock);
}

static gint
human_refresh_id_compare (gconstpointer left, gconstpointer right)
{
  return g_strcmp0 (*(const gchar * const *) left,
             *(const gchar * const *) right);
}

static gchar **
human_refresh_snapshot_ids_locked (WylDaemonHttpContext *ctx,
    const gchar *session_id, gboolean refresh_ids)
{
  GPtrArray *values = g_ptr_array_new_with_free_func (g_free);
  GHashTableIter iter;
  gpointer value = NULL;
  g_hash_table_iter_init (&iter, refresh_ids ? ctx->refresh_tokens_by_token
      : ctx->access_tokens_by_jti);
  while (g_hash_table_iter_next (&iter, NULL, &value)) {
    const gchar *owner = refresh_ids
        ? ((WylRefreshTokenState *) value)->session_id
        : ((WylAccessTokenState *) value)->session_id;
    const gchar *id = refresh_ids ? ((WylRefreshTokenState *) value)->token
        : ((WylAccessTokenState *) value)->jti;
    if (g_strcmp0 (owner, session_id) == 0)
      g_ptr_array_add (values, g_strdup (id));
  }
  g_ptr_array_sort (values, human_refresh_id_compare);
  g_ptr_array_add (values, NULL);
  return (gchar **) g_ptr_array_free (values, FALSE);
}

gchar **
wyl_daemon_http_snapshot_session_access_ids_for_test (SoupServer *server,
    const gchar *session_id)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || session_id == NULL)
    return NULL;
  g_mutex_lock (&ctx->lock);
  gchar **values = human_refresh_snapshot_ids_locked (ctx, session_id, FALSE);
  g_mutex_unlock (&ctx->lock);
  return values;
}

gchar **
wyl_daemon_http_snapshot_session_refresh_ids_for_test (SoupServer *server,
    const gchar *session_id)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || session_id == NULL)
    return NULL;
  g_mutex_lock (&ctx->lock);
  gchar **values = human_refresh_snapshot_ids_locked (ctx, session_id, TRUE);
  g_mutex_unlock (&ctx->lock);
  return values;
}

gchar **
wyl_daemon_http_snapshot_generated_refresh_ids_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return NULL;
  g_mutex_lock (&ctx->lock);
  gchar **values = g_new0 (gchar *, ctx->refresh_generated_ids->len + 1);
  for (guint i = 0; i < ctx->refresh_generated_ids->len; i++)
    values[i] = g_strdup (g_ptr_array_index (ctx->refresh_generated_ids, i));
  g_mutex_unlock (&ctx->lock);
  return values;
}

void
wyl_daemon_http_sensitive_strv_free_for_test (gchar **values)
{
  if (values == NULL)
    return;
  for (guint i = 0; values[i] != NULL; i++)
    wyl_sensitive_string_free (values[i]);
  g_free (values);
}

void
wyl_daemon_http_revoke_human_session_for_test (SoupServer *server,
    const gchar *session_id)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || session_id == NULL)
    return;
  wyl_daemon_http_context_revoke_session_refresh_tokens (ctx, session_id);
  wyl_daemon_http_context_revoke_session_access_tokens (ctx, session_id);
  wyl_daemon_http_context_mark_session_revoked (ctx, session_id);
  wyl_daemon_http_context_remove_session (ctx, session_id);
}

void
wyl_daemon_http_terminalize_refreshes_for_test (SoupServer *server)
{
  wyl_daemon_http_context_terminalize (wyl_daemon_http_get_context (server),
      TRUE);
}

guint64
wyl_daemon_http_arm_refresh_latch_for_test (SoupServer *server,
    WylDaemonRefreshPhase phase)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return 0;
  WylHumanRefreshTestLatch *latch = &ctx->refresh_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  latch->generation++;
  if (latch->generation == 0)
    latch->generation++;
  latch->phase = phase;
  latch->armed = TRUE;
  latch->entered = FALSE;
  latch->released = FALSE;
  guint64 generation = latch->generation;
  return generation;
}

gboolean
wyl_daemon_http_wait_refresh_latch_for_test (SoupServer *server,
    guint64 generation, gint64 deadline_us)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || generation == 0)
    return FALSE;
  WylHumanRefreshTestLatch *latch = &ctx->refresh_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  while (latch->generation == generation && latch->armed && !latch->entered)
    if (!g_cond_wait_until (&latch->changed, &latch->mutex, deadline_us))
      break;
  gboolean entered = latch->generation == generation && latch->entered;
  return entered;
}

void
wyl_daemon_http_release_refresh_latch_for_test (SoupServer *server,
    guint64 generation)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  WylHumanRefreshTestLatch *latch = &ctx->refresh_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  if (latch->generation == generation) {
    latch->released = TRUE;
    g_cond_broadcast (&latch->changed);
  }
}

void
wyl_daemon_http_disarm_refresh_latch_for_test (SoupServer *server,
    guint64 generation)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  WylHumanRefreshTestLatch *latch = &ctx->refresh_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  if (latch->generation == generation) {
    latch->released = TRUE;
    latch->armed = FALSE;
    g_cond_broadcast (&latch->changed);
  }
}

void
wyl_daemon_http_refresh_lifecycle_counts_for_test (SoupServer *server,
    guint *out_owned, guint *out_wrong)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_owned == NULL || out_wrong == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  *out_owned = ctx->refresh_dispatch_owned;
  *out_wrong = ctx->refresh_dispatch_wrong;
  g_mutex_unlock (&ctx->lock);
}

gboolean
wyl_daemon_http_refresh_context_owned_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  return ctx != NULL && human_refresh_dispatch_owned (ctx);
}

gboolean
wyl_daemon_http_refresh_context_is_for_test (SoupServer *server,
    GMainContext *expected)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  return ctx != NULL && ctx->dispatch_context == expected;
}

#endif

static const gchar *
lookup_bearer_token (SoupServerMessage *msg)
{
  SoupMessageHeaders *headers = soup_server_message_get_request_headers (msg);
  const gchar *authorization = soup_message_headers_get_one (headers,
          "Authorization");
  if (authorization == NULL)
    return NULL;
  if (!g_str_has_prefix (authorization, "Bearer "))
    return "";
  const gchar *token = authorization + strlen ("Bearer ");
  if (token[0] == '\0')
    return "";
  return token;
}

/* Sole bearer resolver for human and service credentials. */
/* |retain_service_lease| is TRUE only for the decision path.  The resolver
 * cannot infer it: it has no endpoint argument, and a service bearer reaches
 * five other owners that must not keep the lease.  Two of them acquire a READ
 * lease of their own on the same thread, which the coordination authority
 * refuses while one is already held, so retaining unconditionally turns every
 * service-bearer management request into WYRELOG_E_BUSY. */
#ifdef WYL_HAS_AUDIT
/* #1475: the first per-use check.  A data-credential bearer stands only
 * while the credential it names is active, unexpired and of the generation
 * it was issued for, so a revoked, rotated or expired credential stops its
 * bearers at their next use. */
static wyrelog_error_t
data_credential_session_resolve (WylDaemonHttpContext *ctx,
    const wyl_jwt_access_claims_t *claims, WylDaemonAuthContext *out_auth)
{
  WylDataCredentialInfo *info = g_new0 (WylDataCredentialInfo, 1);
  wyrelog_error_t rc = wyl_policy_store_data_credential_lookup
        (wyl_handle_get_policy_store (ctx->handle), claims->credential_id,
          info);
  if (rc != WYRELOG_E_OK || !g_str_equal (info->state, "active")
      || info->expires_at_us <= data_credential_now_us (ctx)
      || info->generation != claims->credential_generation
      || !g_str_equal (info->tenant_id, claims->tenant)) {
    wyl_data_credential_info_free (info);
    return WYRELOG_E_POLICY;
  }
  out_auth->session_id = g_strdup (claims->session_id);
  out_auth->actor = g_strdup (claims->credential_id);
  out_auth->tenant = g_strdup (info->tenant_id);
  out_auth->bearer = TRUE;
  out_auth->data_credential = info;
  return WYRELOG_E_OK;
}
#endif

static wyrelog_error_t
resolve_bearer_session (SoupServer *server, WylDaemonHttpContext *ctx,
    const gchar *token, WylDaemonAuthContext *out_auth,
    const gchar **out_auth_error_code, WylDaemonBearerAdmission admission,
    gboolean retain_service_lease)
{
  if (out_auth_error_code != NULL)
    *out_auth_error_code = NULL;
  if (ctx == NULL || token == NULL || out_auth == NULL)
    return WYRELOG_E_INVALID;
  wyl_daemon_auth_context_clear (out_auth);

  guint8 secret[WYL_DAEMON_JWT_KEY_LEN];
  wyrelog_error_t rc = copy_access_token_secret (ctx, secret);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autoptr (GBytes) payload = NULL;
  gint64 now = service_auth_now_seconds (ctx);
  rc = wyl_jwt_verify_hs256_access_token (token, secret, sizeof secret,
          ctx->access_token_key_id, WYL_DAEMON_JWT_ISSUER,
          WYL_DAEMON_JWT_AUDIENCE, now, &payload);
  sodium_memzero (secret, sizeof secret);
  if (rc != WYRELOG_E_OK)
    return WYRELOG_E_POLICY;

  wyl_jwt_access_claims_t claims = { 0 };
  rc = wyl_jwt_parse_access_claims_json (payload, &claims);
  if (rc != WYRELOG_E_OK)
    return WYRELOG_E_POLICY;
  gboolean data_credential = g_strcmp0 (claims.auth_method, "data_credential") == 0;
  if ((admission == WYL_DAEMON_BEARER_ADMIT_REMOTE_HUMAN && claims.auth_method != NULL)
      || (admission == WYL_DAEMON_BEARER_ADMIT_REMOTE_DATA && !data_credential)) {
    wyl_jwt_access_claims_clear (&claims);
    return WYRELOG_E_POLICY;
  }
  if (g_strcmp0 (claims.auth_method, "service_credential") == 0) {
    WylServiceAuthReadLease *lease = NULL;
    WylServiceAuthReservation reservation = { 0 };
    WylServiceAuthState registry_state = WYL_SERVICE_AUTH_PENDING;
    gboolean found = FALSE, tenant_exists = FALSE, tenant_active = FALSE;
    WylServiceAuthUnavailableReason unavailable_reason =
        WYL_SERVICE_AUTH_UNAVAILABLE_NONE;
    wyl_policy_store_t *store = NULL;
    g_autoptr (WylSession) service_session = NULL;
    g_autofree gchar *session_id = NULL;
    g_autofree gchar *actor = NULL;
    g_autofree gchar *tenant = NULL;
    g_autofree gchar *live_jti = NULL;
    g_autofree gchar *live_subject = NULL;
    g_autofree gchar *live_tenant = NULL;
    g_autofree gchar *live_credential = NULL;
    wyl_id_t persistent_id = WYL_ID_NIL;
    gchar persistent_text[WYL_ID_STRING_BUF];
#ifdef WYL_TEST_DAEMON_HTTP
    ctx->resolver_terminal_entries = 0;
#endif

    rc = wyl_service_auth_authority_acquire_read
          (wyl_handle_get_service_auth_authority (ctx->handle), ctx->handle,
            NULL, &lease);
    if (rc == WYRELOG_E_OK)
      rc = wyl_service_auth_authority_validate_available
            (wyl_handle_get_service_auth_authority (ctx->handle), ctx->handle,
              &unavailable_reason);
    if (rc == WYRELOG_E_OK)
      rc = wyl_service_auth_read_lease_get_policy_store (lease, ctx->handle,
              &store);
    if (rc == WYRELOG_E_OK) {
      rc = wyl_policy_store_tenant_exists (store, claims.tenant,
              &tenant_exists);
      if (rc != WYRELOG_E_OK || !tenant_exists) {
        if (out_auth_error_code != NULL)
          *out_auth_error_code = WYL_DAEMON_ERR_TENANT_INVALID;
        rc = WYRELOG_E_POLICY;
      }
    }
    if (rc == WYRELOG_E_OK) {
      rc = wyl_policy_store_tenant_is_active (store, claims.tenant,
              &tenant_active);
      if (rc != WYRELOG_E_OK || !tenant_active) {
        if (out_auth_error_code != NULL)
          *out_auth_error_code = WYL_DAEMON_ERR_TENANT_SEALED;
        rc = WYRELOG_E_POLICY;
      }
    }
    if (rc == WYRELOG_E_OK
        && !wyl_daemon_http_context_service_access_token_is_exact (ctx,
        claims.jti, claims.session_id, claims.subject, claims.tenant,
        ctx->access_token_key_id, claims.issued_at, claims.expires_at,
        WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL, claims.credential_id,
        claims.credential_generation, now))
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK) {
      service_session = wyl_daemon_http_ref_session_by_id (server, claims.session_id);
      if (service_session == NULL
          || wyl_session_get_auth_method_private (service_session)
          != WYL_SESSION_AUTH_METHOD_SERVICE_CREDENTIAL
          || !wyl_session_is_active_private (service_session))
        rc = WYRELOG_E_POLICY;
    }
    if (rc == WYRELOG_E_OK) {
      live_jti = wyl_session_dup_service_jti_private (service_session);
      live_subject = wyl_session_dup_service_subject_private (service_session);
      live_tenant = wyl_session_dup_service_tenant_private (service_session);
      live_credential = wyl_session_dup_service_credential_id_private
            (service_session);
      if (wyl_session_copy_persistent_id_private (service_session,
          &persistent_id) != WYRELOG_E_OK
          || wyl_id_format (&persistent_id, persistent_text,
          sizeof persistent_text) != WYRELOG_E_OK
          || g_strcmp0 (persistent_text, claims.session_id) != 0
          || g_strcmp0 (live_jti, claims.jti) != 0
          || g_strcmp0 (live_subject, claims.subject) != 0
          || g_strcmp0 (live_tenant, claims.tenant) != 0
          || g_strcmp0 (live_credential, claims.credential_id) != 0
          || wyl_session_get_service_credential_generation_private
            (service_session) != claims.credential_generation
          || wyl_session_get_service_issued_at_seconds_private
            (service_session) != claims.issued_at
          || wyl_session_get_service_expires_at_seconds_private
            (service_session) != claims.expires_at)
        rc = WYRELOG_E_POLICY;
    }
    if (rc == WYRELOG_E_OK) {
      rc = wyl_service_auth_registry_lookup (ctx->service_auth_registry,
              claims.session_id, claims.jti, &reservation, &registry_state, &found);
      if (rc != WYRELOG_E_OK || !found
          || registry_state != WYL_SERVICE_AUTH_ACTIVE
          || g_strcmp0 (reservation.session_id, claims.session_id) != 0
          || g_strcmp0 (reservation.jti, claims.jti) != 0
          || g_strcmp0 (reservation.credential_id, claims.credential_id) != 0
          || reservation.generation != claims.credential_generation
          || g_strcmp0 (reservation.principal, claims.subject) != 0
          || g_strcmp0 (reservation.tenant, claims.tenant) != 0
          || reservation.expires_at != claims.expires_at)
        rc = WYRELOG_E_POLICY;
    }
    if (rc == WYRELOG_E_OK) {
      session_id = g_strdup (claims.session_id);
      actor = g_strdup (claims.subject);
      tenant = g_strdup (claims.tenant);
      out_auth->session_id = g_steal_pointer (&session_id);
      out_auth->actor = g_steal_pointer (&actor);
      out_auth->tenant = g_steal_pointer (&tenant);
      out_auth->bearer = TRUE;
      /*
       * #740 WALL 1: mark this bearer as a FULLY validated live service
       * credential. Every check above (token-exact, live session active +
       * SERVICE_CREDENTIAL, full live-field equality, registry ACTIVE +
       * reservation match) has passed at this point. The decide handlers
       * thread this into wyl_decide so it may transiently assert the
       * service principal's authenticated state. Never set on the human
       * bearer tail below or the session-token path.
       */
      out_auth->service_authenticated = TRUE;
      /* Keep the resolver's lease until the request-local authority has
       * completed its policy query. Re-acquiring here would leave a revoke
       * race between authentication and authorization. */
      /* Only the decision path keeps it.  Everywhere else |lease| survives
       * into the checked terminal release below, which is what reports a
       * failed release and emits the RESOLVER_RELEASED checkpoint. */
      if (retain_service_lease) {
        out_auth->service_lease = g_steal_pointer (&lease);
#ifdef WYL_TEST_DAEMON_HTTP
        WylDaemonRetainedResolverReleaseFault retained_fault;
        g_mutex_lock (&ctx->lock);
        retained_fault = ctx->fail_next_retained_resolver_release;
        ctx->fail_next_retained_resolver_release =
            WYL_DAEMON_RETAINED_RESOLVER_RELEASE_FAULT_NONE;
        ctx->retained_resolver_owner_thread = g_thread_self ();
        ctx->retained_resolver_release_thread = NULL;
        if (retained_fault
            == WYL_DAEMON_RETAINED_RESOLVER_RELEASE_FAULT_BEFORE_HANDOFF)
          ctx->fail_next_decide_authority_handoff = TRUE;
        g_mutex_unlock (&ctx->lock);
        wyl_service_auth_read_lease_test_set_terminal_checkpoint
          (out_auth->service_lease, service_resolver_terminal_entry_for_test,
            &ctx->resolver_terminal_entries);
        if (retained_fault ==
            WYL_DAEMON_RETAINED_RESOLVER_RELEASE_FAULT_PREVALIDATION)
          wyl_service_auth_read_lease_test_fail_terminal_prevalidation
            (out_auth->service_lease);
        else if (retained_fault ==
            WYL_DAEMON_RETAINED_RESOLVER_RELEASE_FAULT_RANK_AFTER_POP)
          wyl_service_auth_read_lease_test_fail_terminal_rank_after_pop
            (out_auth->service_lease);
#endif
      }
#ifdef WYL_TEST_DAEMON_HTTP
      if (ctx->resolver_checkpoint != NULL)
        ctx->resolver_checkpoint (WYL_DAEMON_SERVICE_RESOLVER_PUBLISHED,
            ctx->resolver_checkpoint_data);
#endif
    }
    if (lease != NULL) {
#ifdef WYL_TEST_DAEMON_HTTP
      wyl_service_auth_read_lease_test_set_terminal_checkpoint (lease,
          service_resolver_terminal_entry_for_test,
          &ctx->resolver_terminal_entries);
      if (ctx->fail_next_resolver_read_release) {
        ctx->fail_next_resolver_read_release = FALSE;
        wyl_service_auth_read_lease_test_fail_terminal_prevalidation (lease);
      }
#endif
      wyrelog_error_t release_rc =
          wyl_service_auth_read_lease_release_terminal (&lease);
      if (release_rc != WYRELOG_E_OK)
        rc = release_rc;
#ifdef WYL_TEST_DAEMON_HTTP
      if (ctx->resolver_checkpoint != NULL)
        ctx->resolver_checkpoint (WYL_DAEMON_SERVICE_RESOLVER_RELEASED,
            ctx->resolver_checkpoint_data);
#endif
    }
    wyl_service_auth_reservation_clear (&reservation);
    if (rc != WYRELOG_E_OK)
      wyl_daemon_auth_context_clear (out_auth);
    wyl_jwt_access_claims_clear (&claims);
    return rc == WYRELOG_E_OK ? WYRELOG_E_OK : WYRELOG_E_POLICY;
  }
  /* #1475: a data-credential bearer resolves only where it was admitted, and
   * only while its credential is live; it never reaches the human tail. */
  if (data_credential) {
#ifdef WYL_HAS_AUDIT
    rc = (admission == WYL_DAEMON_BEARER_ADMIT_DATA_CREDENTIAL
        || admission == WYL_DAEMON_BEARER_ADMIT_REMOTE_DATA) ?
        data_credential_session_resolve (ctx, &claims, out_auth) :
        WYRELOG_E_POLICY;
#else
    (void) admission;
    rc = WYRELOG_E_POLICY;
#endif
    if (rc != WYRELOG_E_OK)
      wyl_daemon_auth_context_clear (out_auth);
    wyl_jwt_access_claims_clear (&claims);
    return rc == WYRELOG_E_OK ? WYRELOG_E_OK : WYRELOG_E_POLICY;
  }
  /*
   * Direct JWT-claims tenant gate (defense-in-depth, see function
   * header comment). Runs immediately after signature verify and
   * BEFORE the live-session comparison so a foreign-tenant claim
   * is rejected as a tenant violation even if the transitive check
   * below would also reject it.
   */
  if (!tenant_is_active (ctx, claims.tenant)) {
    if (out_auth_error_code != NULL)
      *out_auth_error_code = tenant_is_known (ctx, claims.tenant) ?
          WYL_DAEMON_ERR_TENANT_SEALED : WYL_DAEMON_ERR_TENANT_INVALID;
    wyl_jwt_access_claims_clear (&claims);
    return WYRELOG_E_POLICY;
  }
  if (g_strcmp0 (claims.principal_state_at_issue, "authenticated") != 0) {
    wyl_jwt_access_claims_clear (&claims);
    return WYRELOG_E_POLICY;
  }
  if (g_strcmp0 (claims.jti, claims.session_id) == 0) {
    wyl_jwt_access_claims_clear (&claims);
    return WYRELOG_E_POLICY;
  }
  if (!wyl_daemon_http_context_access_token_is_active (ctx, &claims, now)) {
    wyl_jwt_access_claims_clear (&claims);
    return WYRELOG_E_POLICY;
  }

  g_autoptr (WylSession) session =
      wyl_daemon_http_ref_session_by_id (server, claims.session_id);
  if (session == NULL
      || (admission == WYL_DAEMON_BEARER_ADMIT_REMOTE_HUMAN
      && !wyl_session_is_mfa_assured_private (session))) {
    wyl_jwt_access_claims_clear (&claims);
    return WYRELOG_E_POLICY;
  }
  g_autofree gchar *live_username = wyl_session_dup_username (session);
  g_autofree gchar *live_tenant = wyl_session_dup_tenant (session);
  if (g_strcmp0 (live_username, claims.subject) != 0 ||
      g_strcmp0 (live_tenant, claims.tenant) != 0) {
    wyl_jwt_access_claims_clear (&claims);
    return WYRELOG_E_POLICY;
  }

  /*
   * Issue #752 supersession gate.  principal_state is subject-global, so a
   * principal can be 'authenticated' again after a lock/unlock/re-auth cycle
   * driven by a different session - an ABA that the plain state check above
   * cannot see.  Compare the token's bound authentication epoch against the
   * live durable watermark (the greatest 'authenticated' principal event):
   * a token minted against an older epoch is stale even though the state
   * once again reads 'authenticated', and is rejected here.  A durable read
   * fault fails closed.  A subject with no authenticated event yields a
   * watermark of 0, which only a (test-seam) epoch-0 token can match.
   */
  gint64 current_epoch = 0;
  gboolean epoch_found = FALSE;
  if (wyl_policy_store_get_principal_authn_epoch
        (wyl_handle_get_policy_store (ctx->handle), claims.subject,
      &current_epoch, &epoch_found) != WYRELOG_E_OK
      || claims.authn_epoch != current_epoch) {
    wyl_jwt_access_claims_clear (&claims);
    return WYRELOG_E_POLICY;
  }

  out_auth->session_id = g_steal_pointer (&claims.session_id);
  out_auth->actor = g_steal_pointer (&claims.subject);
  out_auth->tenant = g_steal_pointer (&claims.tenant);
  out_auth->bearer = TRUE;
  wyl_jwt_access_claims_clear (&claims);
  return WYRELOG_E_OK;
}

#ifdef WYL_TEST_DAEMON_HTTP
wyrelog_error_t
wyl_daemon_http_resolve_bearer_for_test (SoupServer *server,
    const gchar *token, gchar **out_session_id, gchar **out_actor,
    gchar **out_tenant)
{
  if (out_session_id == NULL || out_actor == NULL || out_tenant == NULL)
    return WYRELOG_E_INVALID;
  *out_session_id = NULL;
  *out_actor = NULL;
  *out_tenant = NULL;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  WylDaemonAuthContext auth = { 0 };
  wyrelog_error_t rc = resolve_bearer_session (server, ctx, token, &auth,
          NULL, WYL_DAEMON_BEARER_ADMIT_PRINCIPALS, FALSE);
  if (rc == WYRELOG_E_OK) {
    *out_session_id = g_steal_pointer (&auth.session_id);
    *out_actor = g_steal_pointer (&auth.actor);
    *out_tenant = g_steal_pointer (&auth.tenant);
  }
  wyl_daemon_auth_context_clear (&auth);
  return rc;
}
#endif

/*
 * Session-token (cookie-equivalent) auth resolver. Same
 * defense-in-depth tenant gate as resolve_bearer_session: the
 * live session's tenant must be one of the daemon's active tenants.
 * out_auth_error_code may be NULL.
 */
static wyrelog_error_t
resolve_session_token_auth (SoupServer *server, WylDaemonHttpContext *ctx,
    const gchar *session_token, WylDaemonAuthContext *out_auth,
    const gchar **out_auth_error_code)
{
  if (out_auth_error_code != NULL)
    *out_auth_error_code = NULL;
  if (server == NULL || ctx == NULL || session_token == NULL ||
      out_auth == NULL)
    return WYRELOG_E_INVALID;
  wyl_daemon_auth_context_clear (out_auth);

  g_autoptr (WylSession) session =
      wyl_daemon_http_ref_session (server, session_token);
  if (session == NULL)
    return WYRELOG_E_POLICY;

  g_autofree gchar *username = wyl_session_dup_username (session);
  g_autofree gchar *tenant = wyl_session_dup_tenant (session);
  if (username == NULL || username[0] == '\0' || tenant == NULL ||
      tenant[0] == '\0')
    return WYRELOG_E_POLICY;
  if (!tenant_is_active (ctx, tenant)) {
    if (out_auth_error_code != NULL)
      *out_auth_error_code = tenant_is_known (ctx, tenant) ?
          WYL_DAEMON_ERR_TENANT_SEALED : WYL_DAEMON_ERR_TENANT_INVALID;
    return WYRELOG_E_POLICY;
  }

  /*
   * Issue #1232: a live session is not an authenticated one.
   * principal_state is subject-global, so a login that proved nothing still
   * leaves a session every guarded decision would accept.  Admit only a
   * session that established the principal's current authentication, the
   * property the bearer path gets from its mint and the #752 gate:
   *
   *   - an attached session pending re-authentication presented no proof;
   *     /auth/mfa/verify clears the flag when it does;
   *   - a session whose epoch is not the durable watermark either never won
   *     one (a login opened while the principal owed its proof) or won one a
   *     later authenticating transition retired.
   *
   * A durable read fault, a subject with no established authentication
   * watermark, or a non-current session epoch all fail closed.
   * As with the bearer gate, the read is not one transaction with the
   * decision, so a supersession landing in between admits that one request.
   */
  if (wyl_session_reauth_pending_private (session))
    return WYRELOG_E_POLICY;
  gint64 current_epoch = 0;
  gboolean epoch_found = FALSE;
  if (wyl_policy_store_get_principal_authn_epoch
        (wyl_handle_get_policy_store (ctx->handle), username,
      &current_epoch, &epoch_found) != WYRELOG_E_OK
      || !epoch_found || current_epoch <= 0
      || wyl_session_authn_epoch_load_private (session) != current_epoch)
    return WYRELOG_E_POLICY;

  out_auth->session_id = wyl_session_dup_id_string (session);
  out_auth->actor = g_steal_pointer (&username);
  out_auth->tenant = g_steal_pointer (&tenant);
  out_auth->bearer = FALSE;
  return WYRELOG_E_OK;
}

static const gchar *
lookup_request_tenant (GHashTable *query)
{
  if (query != NULL && g_hash_table_contains (query, "tenant"))
    return g_hash_table_lookup (query, "tenant");
  return WYL_TENANT_DEFAULT;
}

/*
 * Pure-decision form of the tenant gate: takes the request tenant and
 * the authenticated principal's tenant and returns 0 on pass, or the
 * HTTP status (400 / 403) that the gate would emit on failure. On
 * failure, *out_code points to one of the stable wire-format error
 * code constants (WYL_DAEMON_ERR_TENANT_INVALID /
 * WYL_DAEMON_ERR_TENANT_DENIED). Used by both the SoupServerMessage
 * wrapper below and the WYL_TEST_DAEMON_HTTP test seam.
 */
static guint
decide_request_tenant_gate (WylDaemonHttpContext *ctx,
    const gchar *request_tenant,
    const gchar *auth_tenant, const gchar **out_code)
{
  if (request_tenant == NULL || request_tenant[0] == '\0' ||
      !tenant_is_active (ctx, request_tenant)) {
    if (out_code != NULL)
      *out_code = tenant_is_known (ctx, request_tenant) ?
          WYL_DAEMON_ERR_TENANT_SEALED : WYL_DAEMON_ERR_TENANT_INVALID;
    return 400;
  }

  if (auth_tenant == NULL || g_strcmp0 (auth_tenant, request_tenant) != 0) {
    if (out_code != NULL)
      *out_code = WYL_DAEMON_ERR_TENANT_DENIED;
    return 403;
  }

  if (out_code != NULL)
    *out_code = NULL;
  return 0;
}

/*
 * Cross-check the request's declared tenant against the authenticated
 * principal's tenant and emit the stable tenant gate error codes
 * (WYL_DAEMON_ERR_TENANT_INVALID / WYL_DAEMON_ERR_TENANT_DENIED) on
 * failure. The codes are wire strings independent of the surrounding
 * handler family (decide / audit / policy / login) so that clients can
 * recognise a tenant-gate rejection regardless of which endpoint
 * produced it.
 */
static gboolean
ensure_auth_context_request_tenant (SoupServerMessage *msg, GHashTable *query,
    WylDaemonHttpContext *ctx, const WylDaemonAuthContext *auth)
{
  const gchar *request_tenant = lookup_request_tenant (query);
  const gchar *auth_tenant = (auth != NULL) ? auth->tenant : NULL;
  const gchar *code = NULL;
  guint status = decide_request_tenant_gate (ctx, request_tenant, auth_tenant,
          &code);
  if (status == 0)
    return TRUE;
  set_json_error (msg, status, code);
  return FALSE;
}

#ifdef WYL_TEST_DAEMON_HTTP
gboolean
wyl_daemon_http_check_request_tenant_for_test (SoupServer *server,
    const gchar *request_tenant,
    const gchar *auth_tenant, guint *out_status, gchar **out_code)
{
  /*
   * #1064: this delegates to decide_request_tenant_gate rather than
   * reimplementing it.  The previous body was a parallel implementation that
   * knew only WYL_TENANT_DEFAULT, so it answered 400 tenant_invalid for an
   * active non-default tenant the gate refuses with 403 tenant_denied, and
   * had no tenant_sealed branch at all.  A contract check driving that copy
   * could not fail when the gate changed.
   */
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL) {
    /* Fixture error, not a gate rejection: status 0 keeps the two apart,
     * since every rejection the gate makes carries a non-zero status. */
    if (out_status != NULL)
      *out_status = 0;
    if (out_code != NULL)
      *out_code = NULL;
    return FALSE;
  }
  /*
   * Mirrors lookup_request_tenant()'s NULL-query fallback: if the
   * caller passes request_tenant=NULL we treat that as "no tenant
   * query parameter" and fall back to the default tenant, exactly as
   * lookup_request_tenant() does inside a real handler.
   */
  const gchar *effective = request_tenant != NULL ? request_tenant
      : WYL_TENANT_DEFAULT;
  const gchar *code = NULL;
  guint status = decide_request_tenant_gate (ctx, effective, auth_tenant,
          &code);
  if (out_status != NULL)
    *out_status = status;
  if (out_code != NULL)
    *out_code = code != NULL ? g_strdup (code) : NULL;
  return status == 0;
}
#endif

static const gchar *
ensure_request_id_header (SoupServerMessage *msg)
{
  const gchar *existing = g_object_get_data (G_OBJECT (msg),
          WYL_DAEMON_REQUEST_ID_DATA);
  if (existing != NULL)
    return existing;

  if (g_object_get_data (G_OBJECT (msg),
      WYL_DAEMON_REQUEST_ID_ATTEMPTED_DATA) != NULL)
    return NULL;
  g_object_set_data (G_OBJECT (msg), WYL_DAEMON_REQUEST_ID_ATTEMPTED_DATA,
      GINT_TO_POINTER (1));

  gchar request_id[WYL_REQUEST_ID_STRING_BUF];
  if (wyl_request_id_new (request_id, sizeof request_id) != WYRELOG_E_OK)
    return NULL;

  g_object_set_data_full (G_OBJECT (msg), WYL_DAEMON_REQUEST_ID_DATA,
      g_strdup (request_id), g_free);

  return g_object_get_data (G_OBJECT (msg), WYL_DAEMON_REQUEST_ID_DATA);
}

static void
attach_request_id_header (SoupServerMessage *msg)
{
  const gchar *request_id = ensure_request_id_header (msg);
  if (request_id != NULL) {
    SoupMessageHeaders *headers =
        soup_server_message_get_response_headers (msg);
    soup_message_headers_replace (headers, WYL_DAEMON_REQUEST_ID_HEADER,
        request_id);
  }
}

#ifdef WYL_TEST_DAEMON_HTTP
static void
policy_write_count_response_header (const gchar *name, const gchar *value,
    gpointer user_data)
{
  (void) value;
  if (g_ascii_strcasecmp (name, WYL_DAEMON_REQUEST_ID_HEADER) == 0
      || g_ascii_strcasecmp (name, "Content-Type") == 0
      || g_ascii_strcasecmp (name, "Retry-After") == 0) {
    guint *count = user_data;
    (*count)++;
  }
}

static void
policy_write_record_finalize_snapshot (WylDaemonPolicyWrite *write,
    SoupServerMessage *msg, guint primary_status, const gchar *primary_code,
    wyrelog_error_t cleanup_rc, guint pre_finalize_status,
    guint pre_finalize_header_count, gsize pre_finalize_body_length)
{
  if (write == NULL || write->test_ctx == NULL)
    return;
  WylDaemonHttpContext *ctx = write->test_ctx;

  WylDaemonPolicyWriteFinalizeSnapshot snapshot = {
    .primary_status = primary_status,
    .primary_rc = write->primary_rc,
    .primary_rc_recorded = write->primary_rc_recorded,
    .cleanup_rc = cleanup_rc,
    .pre_finalize_status = pre_finalize_status,
    .pre_finalize_header_count = pre_finalize_header_count,
    .pre_finalize_body_length = pre_finalize_body_length,
    .post_finalize_lease_live = write->lease != NULL,
    .post_finalize_store_live = write->store != NULL,
    .post_finalize_total_pins = G_MAXUINT,
    .post_finalize_thread_pins = G_MAXUINT,
    .observed_cleanup_resources = write->observed_cleanup_resources,
    .acquire_fault_hits =
        policy_write_acquire_fault_hit_count (write->test_ctx),
    .owner = write->owner,
  };
  g_strlcpy (snapshot.primary_code,
      primary_code != NULL ? primary_code : "success",
      sizeof snapshot.primary_code);
  g_strlcpy (snapshot.owner_name,
      wyl_daemon_policy_write_owner_name (write->owner),
      sizeof snapshot.owner_name);
  wyl_handle_policy_store_pin_snapshot_for_test (write->handle != NULL ?
      write->handle : write->test_ctx->handle,
      &snapshot.post_finalize_total_pins, &snapshot.post_finalize_thread_pins);
  WylHandle *handle = write->handle != NULL ? write->handle :
      write->test_ctx->handle;
  snapshot.post_finalize_transaction_active =
      wyl_policy_store_service_authority_transaction_is_active
        (wyl_handle_get_policy_store (handle));
  for (guint rank = WYL_SERVICE_AUTH_RANK_COORDINATION;
      rank <= WYL_SERVICE_AUTH_RANK_REGISTRY; rank++) {
    if (wyl_service_auth_rank_is_held (handle, (WylServiceAuthRank) rank))
      snapshot.post_finalize_rank_mask |= 1u << rank;
  }

  g_mutex_lock (&ctx->lock);
  if (ctx->policy_write_finalize_generation < G_MAXUINT64)
    ctx->policy_write_finalize_generation++;
  snapshot.valid = TRUE;
  snapshot.generation = ctx->policy_write_finalize_generation;
  snapshot.terminal_entries = ctx->policy_write_terminal_entries;
  snapshot.diagnostic_count =
      ctx->policy_write_finalize_snapshot.diagnostic_count;
  if (cleanup_rc != WYRELOG_E_OK)
    snapshot.diagnostic_count++;
  ctx->policy_write_finalize_snapshot = snapshot;
  g_cond_broadcast (&ctx->policy_write_finalize_changed);
  g_mutex_unlock (&ctx->lock);
  (void) msg;
}
#endif

static wyrelog_error_t
wyl_daemon_policy_write_finalize_for_response (SoupServerMessage *msg,
    guint primary_status, const gchar *primary_code)
{
  WylDaemonPolicyWrite *write = g_object_get_data (G_OBJECT (msg),
          WYL_DAEMON_POLICY_WRITE_DATA);
  if (write == NULL)
    return WYRELOG_E_OK;
#ifdef WYL_TEST_DAEMON_HTTP
  guint pre_finalize_header_count = 0;
  SoupMessageHeaders *response_headers =
      soup_server_message_get_response_headers (msg);
  soup_message_headers_foreach (response_headers,
      policy_write_count_response_header, &pre_finalize_header_count);
  SoupMessageBody *response_body = soup_server_message_get_response_body (msg);
  gsize pre_finalize_body_length =
      response_body != NULL ? response_body->length : 0;
  guint pre_finalize_status = soup_server_message_get_status (msg);
#endif
  wyrelog_error_t cleanup_rc = wyl_daemon_policy_write_finalize (write);
#ifdef WYL_TEST_DAEMON_HTTP
  policy_write_record_finalize_snapshot (write, msg, primary_status,
      primary_code, cleanup_rc, pre_finalize_status,
      pre_finalize_header_count, pre_finalize_body_length);
#endif
  wyl_daemon_policy_write_detach_message (write);
  if (cleanup_rc != WYRELOG_E_OK)
    WYL_LOG_ERROR (WYL_LOG_SECTION_POLICY,
        "daemon_policy_write_cleanup owner=%s primary_rc=%d primary_rc_recorded=%u primary_status=%u primary_code=%s cleanup_rc=%d",
        wyl_daemon_policy_write_owner_name (write->owner), write->primary_rc,
        write->primary_rc_recorded ? 1 : 0,
        primary_status, primary_code != NULL ? primary_code : "success",
        cleanup_rc);
  return cleanup_rc;
}

static void
set_json_error (SoupServerMessage *msg, guint status, const gchar *code)
{
  /* #761 central mapping for a policy WRITE that was cancelled while parked.
   * A client disconnect leaves nothing to answer; a shutdown gets the canonical
   * 503.  The stamp is one-shot so ordinary errors are untouched. */
  gpointer cancel = g_object_steal_data (G_OBJECT (msg),
          WYL_DAEMON_POLICY_WRITE_CANCEL_DATA);
  if (cancel != NULL) {
    gint reason = GPOINTER_TO_INT (cancel);
    if (reason == WYL_DAEMON_POLICY_WRITE_CANCEL_CLIENT_DISCONNECT)
      return;
    if (reason == WYL_DAEMON_POLICY_WRITE_CANCEL_SHUTDOWN) {
      status = 503;
      code = "server_shutting_down";
    }
  }
  wyrelog_error_t cleanup_rc = wyl_daemon_policy_write_finalize_for_response
        (msg, status, code);
  if (cleanup_rc != WYRELOG_E_OK) {
    status = 500;
    code = "policy_write_cleanup_failed";
  }
  attach_request_id_header (msg);

  g_autoptr (GString) body = g_string_new ("{\"error\":");
  append_json_string (body, code);
  g_string_append_c (body, '}');

  soup_server_message_set_status (msg, status, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

/*
 * #1030: RFC 6750 challenge for a 401 from a route that takes a bearer.
 * Without it a client cannot tell "you sent no credential" from "what you
 * sent is not usable", so its only correct strategy is to refresh on every
 * 401 and treat a second 401 as terminal -- two extra round trips for a
 * routine expiry, and a genuine credential error that looks transient.
 *
 * rfc_error is NULL for the bare challenge and "invalid_token" only where a
 * bearer was certainly presented and certainly not accepted.  Most sites take
 * NULL, and that is deliberate rather than unfinished: lookup_bearer_token
 * returns the same empty-string sentinel for a non-Bearer scheme as for an
 * empty Bearer token, so a branch that fires on both cannot claim a token was
 * presented.  The bare form is also the more useful answer there -- it tells
 * a wrong-scheme client which scheme this route wants.
 *
 * Callers invoke this AFTER the response is set, not before: set_json_error
 * can rewrite a 401 into 503 server_shutting_down or 500, and can return
 * having set no status at all.  Reading the status here, once it is final,
 * is what keeps the challenge off those replies and off the 409 that a
 * sealed tenant answers with, without naming any of them.
 */
static void
attach_bearer_challenge (SoupServerMessage *msg, const gchar *rfc_error)
{
  static const gchar *const challenge = "Bearer realm=\"wyrelog\"";
  if (soup_server_message_get_status (msg) != 401)
    return;
  g_autofree gchar *value = rfc_error != NULL
      ? g_strdup_printf ("%s, error=\"%s\"", challenge, rfc_error)
      : g_strdup (challenge);
  soup_message_headers_replace
    (soup_server_message_get_response_headers (msg), "WWW-Authenticate",
      value);
}

/*
 * #1032: a credential-resolution failure is 401, but a sealed tenant is not a
 * credential problem -- the credential verified and the resource is closed.
 * Answering 401 tells the client to re-authenticate, and the prescribed
 * reaction is refresh-and-retry: the refresh succeeds, the retry fails
 * identically, and a correct client never reaches a terminal state.  409
 * matches graph_sealed, the same condition one level down.
 *
 * The precondition is narrower than "the session is live".  At two of the
 * three resolver sites the tenant gate runs immediately after signature
 * verification and before the live-session comparison, so a revoked or
 * superseded but unexpired token also reaches it.  Reporting it is safe
 * regardless: /auth/login answers tenant_sealed to a caller presenting no
 * credential at all, so 409 discloses nothing that is not already public.
 */
static void
set_auth_failure_error (SoupServerMessage *msg, const gchar *tenant_error,
    const gchar *auth_required_code)
{
  if (g_strcmp0 (tenant_error, WYL_DAEMON_ERR_TENANT_SEALED) == 0) {
    set_json_error (msg, 409, tenant_error);
    return;
  }
  set_json_error (msg, 401,
      tenant_error != NULL ? tenant_error : auth_required_code);
}

/* soup_server_add_handler() owns a path prefix, even when callers intend to
 * register a singleton resource.  Keep the exact-path check in one reusable
 * adapter so terminal handlers can never observe a trailing or deeper alias.
 * The adapter owns only its registration record; user_data ownership follows
 * the same destroy-notify contract as soup_server_add_handler(). */
typedef struct
{
  gchar *canonical_path;
  SoupServerCallback callback;
  gpointer user_data;
  GDestroyNotify user_data_destroy;
} WylDaemonHttpExactHandler;

static void
wyl_daemon_http_exact_handler_free (gpointer data)
{
  WylDaemonHttpExactHandler *exact = data;
  if (exact == NULL)
    return;
  if (exact->user_data_destroy != NULL)
    exact->user_data_destroy (exact->user_data);
  g_free (exact->canonical_path);
  g_free (exact);
}

static void
wyl_daemon_http_exact_handler_dispatch (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  WylDaemonHttpExactHandler *exact = user_data;
#ifdef WYL_TEST_DAEMON_HTTP
  if (exact != NULL) {
    WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
    if (ctx != NULL) {
      g_mutex_lock (&ctx->lock);
      WylDaemonExactRouteProbe *probe = g_hash_table_lookup
            (ctx->exact_route_probes, exact->canonical_path);
      if (probe != NULL)
        probe->selected++;
      g_mutex_unlock (&ctx->lock);
    }
  }
#endif
  if (exact == NULL || g_strcmp0 (path, exact->canonical_path) != 0) {
    set_json_error (msg, 404, "not_found");
    return;
  }
#ifdef WYL_TEST_DAEMON_HTTP
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx != NULL) {
    g_mutex_lock (&ctx->lock);
    WylDaemonExactRouteProbe *probe = g_hash_table_lookup
          (ctx->exact_route_probes, exact->canonical_path);
    if (probe != NULL)
      probe->terminal_entries++;
    g_mutex_unlock (&ctx->lock);
  }
#endif
  exact->callback (server, msg, path, query, exact->user_data);
}

#ifdef WYL_TEST_DAEMON_HTTP
typedef enum
{
  WYL_DAEMON_HTTP_ROUTE_PREFIX,
  WYL_DAEMON_HTTP_ROUTE_RAW_SINGLETON,
  WYL_DAEMON_HTTP_ROUTE_EXACT_SINGLETON,
} WylDaemonHttpRouteClass;

static void
wyl_daemon_http_note_route_registration_for_test (SoupServer *server,
    const gchar *canonical_path, WylDaemonHttpRouteClass route_class)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  if (route_class == WYL_DAEMON_HTTP_ROUTE_EXACT_SINGLETON) {
    ctx->exact_route_registrations++;
    g_hash_table_insert (ctx->exact_route_probes, g_strdup (canonical_path),
        g_new0 (WylDaemonExactRouteProbe, 1));
  } else if (route_class == WYL_DAEMON_HTTP_ROUTE_PREFIX) {
    ctx->prefix_route_registrations++;
  } else {
    ctx->raw_singleton_route_registrations++;
  }
  g_mutex_unlock (&ctx->lock);
}

gboolean
wyl_daemon_http_exact_route_probe_snapshot_for_test (SoupServer *server,
    const gchar *canonical_path, WylDaemonExactRouteProbeSnapshot *out_snapshot)
{
  if (out_snapshot != NULL)
    memset (out_snapshot, 0, sizeof *out_snapshot);
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || canonical_path == NULL || out_snapshot == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  WylDaemonExactRouteProbe *probe = g_hash_table_lookup
        (ctx->exact_route_probes, canonical_path);
  if (probe != NULL) {
    out_snapshot->selected = probe->selected;
    out_snapshot->terminal_entries = probe->terminal_entries;
  }
  g_mutex_unlock (&ctx->lock);
  return probe != NULL;
}

gboolean
wyl_daemon_http_exact_route_state_snapshot_for_test (SoupServer *server,
    WylDaemonExactRouteStateSnapshot *out_snapshot)
{
  if (out_snapshot != NULL)
    memset (out_snapshot, 0, sizeof *out_snapshot);
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || out_snapshot == NULL)
    return FALSE;
  g_mutex_lock (&ctx->lock);
  out_snapshot->sessions = g_hash_table_size (ctx->sessions_by_id);
  out_snapshot->access_tokens = g_hash_table_size (ctx->access_tokens_by_jti);
  out_snapshot->refresh_tokens =
      g_hash_table_size (ctx->refresh_tokens_by_token);
  out_snapshot->mfa_enroll_challenges =
      g_hash_table_size (ctx->mfa_enroll_challenges);
  out_snapshot->revoked_sessions =
      g_hash_table_size (ctx->revoked_session_ids);
  out_snapshot->login_entries = ctx->login_handler_entries;
  out_snapshot->mfa_verify_entries = ctx->mfa_verify_handler_entries;
  out_snapshot->mfa_enroll_start_entries =
      ctx->mfa_enroll_start_handler_entries;
  out_snapshot->mfa_enroll_confirm_entries =
      ctx->mfa_enroll_confirm_handler_entries;
  out_snapshot->refresh_entries = ctx->refresh_handler_entries;
  out_snapshot->logout_entries = ctx->logout_handler_entries;
  out_snapshot->profile_events_entries = ctx->profile_events_handler_entries;
  out_snapshot->profile_events_ingestions = ctx->profile_events_ingestions;
  g_mutex_unlock (&ctx->lock);
  return TRUE;
}

void
wyl_daemon_http_route_registration_counts_for_test (SoupServer *server,
    guint *out_total, guint *out_prefixes, guint *out_raw_singletons,
    guint *out_exact_singletons)
{
  if (out_total != NULL)
    *out_total = 0;
  if (out_prefixes != NULL)
    *out_prefixes = 0;
  if (out_raw_singletons != NULL)
    *out_raw_singletons = 0;
  if (out_exact_singletons != NULL)
    *out_exact_singletons = 0;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  if (out_total != NULL)
    *out_total = ctx->prefix_route_registrations
        + ctx->raw_singleton_route_registrations
        + ctx->exact_route_registrations;
  if (out_prefixes != NULL)
    *out_prefixes = ctx->prefix_route_registrations;
  if (out_raw_singletons != NULL)
    *out_raw_singletons = ctx->raw_singleton_route_registrations;
  if (out_exact_singletons != NULL)
    *out_exact_singletons = ctx->exact_route_registrations;
  g_mutex_unlock (&ctx->lock);
}
#endif

static void
wyl_daemon_http_add_prefix_handler (SoupServer *server,
    const gchar *canonical_path, SoupServerCallback callback,
    gpointer user_data, GDestroyNotify user_data_destroy)
{
#ifdef WYL_TEST_DAEMON_HTTP
  wyl_daemon_http_note_route_registration_for_test (server, canonical_path,
      WYL_DAEMON_HTTP_ROUTE_PREFIX);
#endif
  soup_server_add_handler (server, canonical_path, callback, user_data,
      user_data_destroy);
}

static void
wyl_daemon_http_add_singleton_handler (SoupServer *server,
    const gchar *canonical_path, SoupServerCallback callback,
    gpointer user_data, GDestroyNotify user_data_destroy)
{
#ifdef WYL_TEST_DAEMON_HTTP
  wyl_daemon_http_note_route_registration_for_test (server, canonical_path,
      WYL_DAEMON_HTTP_ROUTE_RAW_SINGLETON);
#endif
  soup_server_add_handler (server, canonical_path, callback, user_data,
      user_data_destroy);
}

static void
wyl_daemon_http_add_exact_handler (SoupServer *server,
    const gchar *canonical_path, SoupServerCallback callback,
    gpointer user_data, GDestroyNotify user_data_destroy)
{
  g_return_if_fail (SOUP_IS_SERVER (server));
  g_return_if_fail (canonical_path != NULL);
  g_return_if_fail (canonical_path[0] == '/');
  g_return_if_fail (callback != NULL);

  WylDaemonHttpExactHandler *exact = g_new0 (WylDaemonHttpExactHandler, 1);
  exact->canonical_path = g_strdup (canonical_path);
  exact->callback = callback;
  exact->user_data = user_data;
  exact->user_data_destroy = user_data_destroy;
#ifdef WYL_TEST_DAEMON_HTTP
  wyl_daemon_http_note_route_registration_for_test (server, canonical_path,
      WYL_DAEMON_HTTP_ROUTE_EXACT_SINGLETON);
#endif
  soup_server_add_handler (server, canonical_path,
      wyl_daemon_http_exact_handler_dispatch, exact,
      wyl_daemon_http_exact_handler_free);
}

static gboolean
wants_json_format (GHashTable *query)
{
  const gchar *format = query != NULL ? g_hash_table_lookup (query,
          "format") : NULL;
  return g_strcmp0 (format, "json") == 0;
}

static gboolean
require_method (SoupServerMessage *msg, const gchar *expected_method)
{
  if (g_strcmp0 (soup_server_message_get_method (msg), expected_method) == 0)
    return TRUE;

  soup_message_headers_replace (soup_server_message_get_response_headers (msg),
      "Allow", expected_method);
  set_json_error (msg, 405, "method_not_allowed");
  return FALSE;
}

static void
set_status_json (SoupServerMessage *msg, guint status, const gchar *state,
    const gchar *reason)
{
  attach_request_id_header (msg);

  g_autoptr (GString) body = g_string_new ("{\"status\":");
  append_json_string (body, state);
  if (reason != NULL) {
    g_string_append (body, ",\"reason\":");
    append_json_string (body, reason);
  }
  g_string_append_c (body, '}');

  soup_server_message_set_status (msg, status, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
set_readyz_json (SoupServerMessage *msg, guint status, const gchar *state,
    const gchar *reason, WylHandle *handle, WylDaemonRuntime *runtime)
{
  attach_request_id_header (msg);

  g_autofree gchar *facts = wyl_daemon_fact_status_json (handle, FALSE, NULL);
  g_autoptr (GString) body = g_string_new ("{\"status\":");
  append_json_string (body, state);
  if (reason != NULL) {
    g_string_append (body, ",\"reason\":");
    append_json_string (body, reason);
  }
  g_string_append (body, ",\"subsystems\":{\"facts\":");
  g_string_append (body, facts != NULL ? facts : "{\"status\":\"disabled\"}");
  g_string_append (body, "}");
  /* Monotonic, and never cleared.  Recovering from a degradation says this
   * process can record what it does again -- it does not say nothing was
   * lost, and without this count on the surface that distinction would exist
   * only in memory nothing reads. */
  if (runtime != NULL)
    g_string_append_printf (body, ",\"audit_errors\":%" G_GUINT64_FORMAT,
        runtime->audit_errors);
  g_string_append (body, "}");

  soup_server_message_set_status (msg, status, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static gboolean
parse_int64_query_param (const gchar *value, gint64 *out_value)
{
  if (value == NULL || value[0] == '\0' || out_value == NULL)
    return FALSE;

  return g_ascii_string_to_signed (value, 10, G_MININT64, G_MAXINT64,
             out_value, NULL);
}

static void
healthz_handler (SoupServer *server, SoupServerMessage *msg, const char *path,
    GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;
  (void) user_data;

  if (!require_method (msg, "GET"))
    return;

  if (wants_json_format (query)) {
    set_status_json (msg, 200, "ok", NULL);
    return;
  }

  const gchar *body = "ok\n";
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "text/plain", SOUP_MEMORY_COPY, body,
      strlen (body));
}

#ifdef WYL_HAS_AUDIT
static void
mark_runtime_audit_degraded (WylDaemonRuntime *runtime, wyrelog_error_t rc)
{
  if (runtime == NULL || rc == WYRELOG_E_OK)
    return;

  /* Say it once, where an operator can find it later.  The flag is a boolean
   * with no room for what was lost, and the counter beside it is not on any
   * surface, so without this line a failed audit emission leaves nothing
   * behind but a 5xx to the one client that made the request. */
  WYL_LOG_ERROR (WYL_LOG_SECTION_AUDIT,
      "audit degraded: an audit record could not be written (rc=%d)", rc);
  g_atomic_int_set (&runtime->audit_degraded, TRUE);
  runtime->audit_errors++;
  runtime->last_audit_error = rc;
}
#endif

static wyrelog_error_t
check_runtime_ready (WylHandle *handle, const gchar **out_error)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (handle);
  if (out_error != NULL)
    *out_error = "not_ready";
  if (!wyl_handle_engine_pair_is_ready (handle))
    return WYRELOG_E_INVALID;

  gint64 row[1];
  wyrelog_error_t rc =
      wyl_engine_session_intern_symbol (session, "wr.audit.read", &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;

  gboolean ready = FALSE;
  rc = wyl_engine_session_contains (session, "guarded_perm", row, 1, &ready);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!ready)
    return WYRELOG_E_POLICY;

  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);

  for (gsize i = 0; i < wyl_policy_store_required_table_count (); i++) {
    gboolean found = FALSE;
    const gchar *table = wyl_policy_store_required_table_name (i);
    rc = wyl_policy_store_table_exists (store, table, &found);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (!found)
      return WYRELOG_E_POLICY;
  }

#ifdef WYL_HAS_AUDIT
  wyl_audit_conn_t *conn = wyl_handle_get_audit_conn (handle);
  gboolean found = FALSE;
  rc = wyl_audit_conn_table_exists (conn, "audit_events", &found);
  if (rc != WYRELOG_E_OK) {
    if (out_error != NULL)
      *out_error = "audit_degraded";
    return rc;
  }
  if (!found) {
    if (out_error != NULL)
      *out_error = "audit_degraded";
    return WYRELOG_E_IO;
  }

  g_autofree gchar *json = NULL;
  rc = wyl_audit_conn_query_events_json (conn, NULL, &json);
  if (rc != WYRELOG_E_OK) {
    if (out_error != NULL)
      *out_error = "audit_degraded";
    return rc;
  }

  rc = wyl_audit_conn_verify_chain (conn, NULL);
  if (rc != WYRELOG_E_OK) {
    if (out_error != NULL)
      *out_error = "audit_degraded";
    return rc;
  }
#endif

  return WYRELOG_E_OK;
}

static const gchar *
check_runtime_liveness_ready (WylDaemonRuntime *runtime)
{
  if (runtime == NULL)
    return NULL;
  if (!g_atomic_int_get (&runtime->delta_session_live))
    return "delta_not_ready";
  if (runtime->last_delta_error != WYRELOG_E_OK)
    return "delta_not_ready";
  /* audit_degraded is deliberately NOT checked here.  Returning early on it
   * is what made the latch permanent: check_runtime_ready below probes the
   * audit store on every request and is the only thing that can observe the
   * condition being repaired, and this short-circuit meant it never ran. */
  return NULL;
}

static void
readyz_handler (SoupServer *server, SoupServerMessage *msg, const char *path,
    GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;

  WylDaemonHttpContext *ctx = user_data;
  if (!require_method (msg, "GET"))
    return;

  gboolean json = wants_json_format (query);
  const gchar *liveness_error = check_runtime_liveness_ready (ctx->runtime);
  if (liveness_error != NULL) {
    if (json)
      set_readyz_json (msg, 503, "not_ready", liveness_error, ctx->handle,
          ctx->runtime);
    else
      set_json_error (msg, 503, liveness_error);
    return;
  }

  /* Snapshot before probing.  A failure landing on another thread while the
   * probe runs must not be erased by a clear that decided the store was
   * healthy a moment earlier. */
  gboolean was_degraded = ctx->runtime != NULL
      && g_atomic_int_get (&ctx->runtime->audit_degraded);
  guint64 errors_before = ctx->runtime != NULL ? ctx->runtime->audit_errors : 0;

  const gchar *readiness_error = "not_ready";
  wyrelog_error_t rc = check_runtime_ready (ctx->handle, &readiness_error);
  if (rc != WYRELOG_E_OK) {
    /* Keep the more specific reason.  A latched process failing readiness for
     * an unrelated cause reported audit_degraded before this change, and
     * degrading that to not_ready would lose information outside the recovery
     * this is for. */
    if (was_degraded)
      readiness_error = "audit_degraded";
    if (json)
      set_readyz_json (msg, 503, "not_ready", readiness_error, ctx->handle,
          ctx->runtime);
    else
      set_json_error (msg, 503, readiness_error);
    return;
  }

  /* The store answered every probe, so the condition that set the flag is
   * gone.  Compare-and-exchange rather than a blind set, and only when the
   * error count has not moved: either means a failure raced this probe, and
   * the next request will re-probe anyway. */
  if (was_degraded && ctx->runtime != NULL
      && ctx->runtime->audit_errors == errors_before)
    (void) g_atomic_int_compare_and_exchange (&ctx->runtime->audit_degraded,
        TRUE, FALSE);

  if (json) {
    set_readyz_json (msg, 200, "ready", NULL, ctx->handle, ctx->runtime);
    return;
  }

  const gchar *body = "ready\n";
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "text/plain", SOUP_MEMORY_COPY, body,
      strlen (body));
}

static gboolean authorize_guarded_session_action (SoupServer *server,
    SoupServerMessage *msg, GHashTable *query, WylDaemonHttpContext *ctx,
    const gchar *action, const gchar *resource,
    const gchar *auth_required_code, const gchar *invalid_code,
    const gchar *denied_code, const gchar *failed_code, gchar **out_actor);
#ifdef WYL_HAS_FACT_STORE
static void facts_verify_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data);
#endif

static void
facts_status_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;

  if (!require_method (msg, "GET"))
    return;

  WylDaemonHttpContext *ctx = user_data;

  /*
   * #1031: the aggregate is public health data, but every per-graph row
   * names a tenant and a graph.  Branch on whether a credential was
   * PRESENTED, never on whether one resolved: deciding on the resolution
   * outcome would let a forged or expired token fall through to the
   * anonymous body and read as success.
   */
  const gchar *bearer_token = lookup_bearer_token (msg);
  const gchar *session_token = query != NULL
      ? g_hash_table_lookup (query, "session_token") : NULL;
  gboolean has_bearer = bearer_token != NULL && bearer_token[0] != '\0';
  gboolean has_session = session_token != NULL && session_token[0] != '\0';
  const gchar *tenant_filter = NULL;
  g_auto (WylDaemonAuthContext) auth = { 0 };

  if (has_session && bearer_token != NULL) {
    set_json_error (msg, 400, "invalid_fact_status_auth");
    return;
  }
  /* An Authorization header that is present but not a usable Bearer -- a
   * Basic scheme, or an empty token -- is a credential the caller meant to
   * present.  Treating it as absent would hand it the anonymous body and
   * call that success, which is the same fall-through this branch exists to
   * prevent; every other route refuses it here (see :7490). */
  if (bearer_token != NULL && !has_bearer) {
    set_json_error (msg, 401, "fact_status_auth_required");
    attach_bearer_challenge (msg, NULL);
    return;
  }
  if (has_bearer || has_session) {
    const gchar *auth_tenant_error = NULL;
    wyrelog_error_t auth_rc = has_session
        ? resolve_session_token_auth (server, ctx, session_token, &auth,
            &auth_tenant_error)
        : resolve_bearer_session (server, ctx, bearer_token, &auth,
            &auth_tenant_error, WYL_DAEMON_BEARER_ADMIT_PRINCIPALS, FALSE);
    if (auth_rc != WYRELOG_E_OK) {
      set_auth_failure_error (msg, auth_tenant_error,
          "fact_status_auth_required");
      attach_bearer_challenge (msg, has_bearer ? "invalid_token" : NULL);
      return;
    }
    /* Same gate every other tenant-scoped route uses, so a request for a
     * tenant the caller is not in is refused the same way.  It reads the
     * `tenant` query parameter, which defaults to __wr_default, so a caller
     * in any other tenant must name its own tenant explicitly. */
    if (!ensure_auth_context_request_tenant (msg, query, ctx, &auth))
      return;
    tenant_filter = auth.tenant;
  }

  g_autofree gchar *body = wyl_daemon_fact_status_json (ctx->handle,
          tenant_filter != NULL, tenant_filter);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body, strlen (body));
}

static void
facts_quota_operation_status_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  (void) path;
#ifndef WYL_HAS_FACT_STORE
  (void) server;
  (void) query;
  (void) user_data;
  set_json_error (msg, 503, "fact_store_disabled");
  return;
#else
  WylDaemonHttpContext *ctx = user_data;
  if (!require_method (msg, "GET"))
    return;

  const gchar *tenant = query != NULL
      ? g_hash_table_lookup (query, "tenant") : NULL;
  const gchar *graph = query != NULL
      ? g_hash_table_lookup (query, "graph") : NULL;
  const gchar *batch_id = query != NULL
      ? g_hash_table_lookup (query, "batch_id") : NULL;
  const gchar *operation_id = query != NULL
      ? g_hash_table_lookup (query, "operation_id") : NULL;
  const gchar *payload_digest = query != NULL
      ? g_hash_table_lookup (query, "payload_digest") : NULL;
  if (!wyl_policy_store_tenant_id_is_valid (tenant)
      || graph == NULL || graph[0] == '\0'
      || batch_id == NULL || batch_id[0] == '\0'
      || operation_id == NULL || operation_id[0] == '\0'
      || payload_digest == NULL || strlen (payload_digest) != 64) {
    set_json_error (msg, 400, "invalid_fact_quota_operation_request");
    return;
  }
  for (const gchar *p = payload_digest; *p != '\0'; p++) {
    if (!g_ascii_isxdigit (*p)) {
      set_json_error (msg, 400, "invalid_fact_quota_operation_request");
      return;
    }
  }

  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL;
  if (!authorize_guarded_session_action_extended (server, msg, query, ctx,
      "wr.sys.admin", tenant, "fact_quota_auth_required",
      "invalid_fact_quota_auth", "fact_quota_denied",
      "fact_quota_auth_failed", &auth, &actor, NULL, NULL, NULL, NULL))
    return;
  if (!wyl_policy_store_tenant_id_is_valid (auth.tenant)) {
    set_json_error (msg, 403, "fact_quota_denied");
    return;
  }

  const WylPolicyFactLogicalQuotaOperation operation = {
    .tenant_id = auth.tenant,
    .graph_id = graph,
    .batch_id = batch_id,
    .request_id = operation_id,
    .payload_digest = payload_digest,
  };
  WylPolicyFactLogicalOperationStatus status = { 0 };
  wyrelog_error_t rc =
      wyl_policy_store_get_fact_logical_quota_operation_status
        (wyl_handle_get_policy_store (ctx->handle), &operation, &status);
  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, "fact_quota_operation_not_found");
    return;
  }
  if (rc == WYRELOG_E_CONFLICT) {
    set_json_error (msg, 409, "fact_quota_operation_conflict");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "fact_quota_operation_status_failed");
    return;
  }
  const gchar *state = "pending";
  if (status.state == WYL_POLICY_FACT_LOGICAL_OPERATION_SETTLED)
    state = "settled";
  else if (status.state == WYL_POLICY_FACT_LOGICAL_OPERATION_RECONCILING)
    state = "reconciling";
  else if (status.state == WYL_POLICY_FACT_LOGICAL_OPERATION_CANCELLED)
    state = "cancelled";
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"tenant_id\":");
  append_json_string (body, auth.tenant);
  g_string_append (body, ",\"graph_id\":");
  append_json_string (body, graph);
  g_string_append (body, ",\"batch_id\":");
  append_json_string (body, batch_id);
  g_string_append (body, ",\"operation_id\":");
  append_json_string (body, operation_id);
  g_string_append_printf (body,
      ",\"state\":\"%s\",\"replay\":%s"
      ",\"requested_rows\":%" G_GUINT64_FORMAT
      ",\"requested_bytes\":%" G_GUINT64_FORMAT
      ",\"applied_rows\":%" G_GUINT64_FORMAT
      ",\"applied_bytes\":%" G_GINT64_FORMAT "}", state,
      status.replay ? "true" : "false", status.requested_rows,
      status.requested_bytes, status.applied_rows, status.applied_bytes);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY,
      body->str, body->len);
#endif
}

static void
facts_physical_quota_recompute_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  (void) path;
#ifndef WYL_HAS_FACT_STORE
  (void) server; (void) query; (void) user_data;
  set_json_error (msg, 503, "fact_store_disabled");
#else
  WylDaemonHttpContext *ctx = user_data;
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  const gchar *tenant = query == NULL ? NULL : g_hash_table_lookup (query, "tenant");
  const gchar *graph = query == NULL ? NULL : g_hash_table_lookup (query, "graph");
  if (!wyl_policy_store_tenant_id_is_valid (tenant) || graph == NULL || *graph == '\0') {
    set_json_error (msg, 400, "invalid_fact_quota_request");
    return;
  }
  const gchar *allowed[] = { "tenant", "graph", "session_token", "guard_timestamp",
                             "guard_loc_class", "guard_risk", NULL };
  GHashTableIter iter;
  gpointer key;
  g_hash_table_iter_init (&iter, query);
  while (g_hash_table_iter_next (&iter, &key, NULL)) {
    gboolean found = FALSE;
    for (guint i = 0; allowed[i] != NULL; i++)
      found |= g_strcmp0 (key, allowed[i]) == 0;
    if (!found) {
      set_json_error (msg, 400, "invalid_fact_quota_request");
      return;
    }
  }
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL;
  if (!authorize_guarded_session_action_extended (server, msg, query, ctx,
      "wr.sys.admin", tenant, "fact_quota_auth_required", "invalid_fact_quota_auth",
      "fact_quota_denied", "fact_quota_auth_failed", &auth, &actor,
      NULL, NULL, NULL, NULL))
    return;
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_FACT_PHYSICAL_QUOTA_RECOMPUTE, &write);
  WylFactRootWriterLeaseBorrowScope root_scope = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_fact_root_writer_lease_borrow_scope_begin (ctx->handle, &root_scope);
  WylPolicyFactPhysicalQuotaRecomputeResult result = { 0 };
  if (rc == WYRELOG_E_OK) {
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
    rc = wyl_fact_store_recompute_graph_physical_quota (write.store,
            ctx->fact_root, auth.tenant, graph,
            wyl_handle_fact_resource_recorder (ctx->handle), actor,
            ensure_request_id_header (msg), &result);
#else
    rc = WYRELOG_E_POLICY;
#endif
  }
  wyl_handle_fact_root_writer_lease_borrow_scope_end (&root_scope);
  guint status = rc == WYRELOG_E_OK ? 200 : rc == WYRELOG_E_BUSY ? 409 :
      rc == WYRELOG_E_NOT_FOUND ? 404 : rc == WYRELOG_E_INVALID ? 400 : 500;
  const gchar *code = rc == WYRELOG_E_OK ? "success" : rc == WYRELOG_E_BUSY ?
      "fact_physical_quota_recompute_busy" : "fact_physical_quota_recompute_failed";
#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
  if (rc == WYRELOG_E_POLICY) {
    status = 503;
    code = "fact_physical_quota_recompute_unavailable";
  }
#endif
  if (wyl_daemon_policy_write_finalize_for_response (msg, status, code) != WYRELOG_E_OK) {
    status = 500;
    code = "policy_write_cleanup_failed";
  }
  if (!result.committed && !result.outcome_unknown) {
    set_json_error (msg, status, code);
    return;
  }
  g_autoptr (GString) scope_json = g_string_new (NULL);
  append_json_string (scope_json, auth.tenant);
  g_string_append (scope_json, ",\"graph_id\":");
  append_json_string (scope_json, graph);
  g_autofree gchar *body = g_strdup_printf (
    "{\"%s\":\"%s\",\"tenant_id\":%s,"
    "\"committed\":%s,\"outcome_unknown\":%s,"
    "\"old_charged_bytes\":%" G_GUINT64_FORMAT ",\"new_charged_bytes\":%" G_GUINT64_FORMAT
    ",\"old_committed_bytes\":%" G_GUINT64_FORMAT ",\"new_committed_bytes\":%" G_GUINT64_FORMAT "}",
    status == 200 ? "status" : "error", code, scope_json->str, result.committed ? "true" : "false",
    result.outcome_unknown ? "true" : "false", result.old_charged_bytes,
    result.new_charged_bytes, result.old_committed_bytes, result.new_committed_bytes);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, status, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY, body, strlen (body));
#endif
}

static void
facts_quota_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
#ifndef WYL_HAS_FACT_STORE
  (void) server;
  (void) query;
  (void) user_data;
  set_json_error (msg, 503, "fact_store_disabled");
  return;
#else
  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  const gchar *method = soup_server_message_get_method (msg);
  if (g_strcmp0 (method, "GET") != 0 && g_strcmp0 (method, "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *tenant = query != NULL
      ? g_hash_table_lookup (query, "tenant") : NULL;
  if (!wyl_policy_store_tenant_id_is_valid (tenant)) {
    set_json_error (msg, 400, "invalid_fact_quota_request");
    return;
  }
  const gchar *dimension_arg = query != NULL
      ? g_hash_table_lookup (query, "dimension") : NULL;
  WylPolicyFactQuotaDimension dimension =
      WYL_POLICY_FACT_QUOTA_GRAPH_COUNT;
  gboolean logical_bytes_dimension = FALSE;
  if (dimension_arg != NULL) {
    if (g_strcmp0 (dimension_arg, "graph_count") == 0)
      dimension = WYL_POLICY_FACT_QUOTA_GRAPH_COUNT;
    else if (g_strcmp0 (dimension_arg, "write_rate") == 0)
      dimension = WYL_POLICY_FACT_QUOTA_WRITE_RATE;
    else if (g_strcmp0 (dimension_arg, "schema_count") == 0)
      dimension = WYL_POLICY_FACT_QUOTA_SCHEMA_COUNT;
    else if (g_strcmp0 (dimension_arg, "concurrent_opens") == 0)
      dimension = WYL_POLICY_FACT_QUOTA_CONCURRENT_OPENS;
    else if (g_strcmp0 (dimension_arg, "logical_bytes") == 0)
      logical_bytes_dimension = TRUE;
    else if (g_strcmp0 (dimension_arg, "physical_bytes") == 0)
      dimension = WYL_POLICY_FACT_QUOTA_PHYSICAL_BYTES;
    else {
      set_json_error (msg, 400, "invalid_fact_quota_request");
      return;
    }
  }
  gboolean invalid_get_quota_options = query != NULL
      && (g_hash_table_lookup (query, "rate_per_second") != NULL
      || g_hash_table_lookup (query, "burst") != NULL);
  if (logical_bytes_dimension)
    invalid_get_quota_options = invalid_get_quota_options
        || g_hash_table_lookup (query, "limit") != NULL
        || g_hash_table_lookup (query, "row_limit") != NULL;
  else if (dimension != WYL_POLICY_FACT_QUOTA_GRAPH_COUNT)
    invalid_get_quota_options = invalid_get_quota_options
        || g_hash_table_lookup (query, "limit") != NULL;
  if (g_strcmp0 (method, "GET") == 0 && query != NULL
      && invalid_get_quota_options) {
    set_json_error (msg, 400, "invalid_fact_quota_request");
    return;
  }
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL;
  if (!authorize_guarded_session_action_extended (server, msg, query, ctx,
      "wr.sys.admin", tenant, "fact_quota_auth_required",
      "invalid_fact_quota_auth", "fact_quota_denied",
      "fact_quota_auth_failed", &auth, &actor, NULL, NULL, NULL, NULL))
    return;
  const gchar *auth_tenant = auth.tenant;
  if (!wyl_policy_store_tenant_id_is_valid (auth_tenant)) {
    set_json_error (msg, 403, "fact_quota_denied");
    return;
  }

  wyrelog_error_t rc = WYRELOG_E_OK;
  if (g_strcmp0 (method, "POST") == 0) {
    rc = wyl_daemon_policy_write_acquire (ctx, msg,
            WYL_DAEMON_POLICY_WRITE_OWNER_FACT_QUOTA_CONFIGURE, &write);
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, "fact_quota_configuration_failed");
      return;
    }
  }

  if (logical_bytes_dimension) {
    WylPolicyFactLogicalQuotaConfig logical_config = { 0 };
    wyrelog_error_t logical_rc = WYRELOG_E_OK;
    if (g_strcmp0 (method, "POST") == 0) {
      if (g_hash_table_lookup (query, "rate_per_second") != NULL
          || g_hash_table_lookup (query, "burst") != NULL) {
        set_json_error (msg, 400, "invalid_fact_quota_request");
        return;
      }
      const gchar *byte_limit_arg = query != NULL
          ? g_hash_table_lookup (query, "limit") : NULL;
      const gchar *row_limit_arg = query != NULL
          ? g_hash_table_lookup (query, "row_limit") : NULL;
      gint64 byte_limit = -1;
      gint64 row_limit = -1;
      if (byte_limit_arg == NULL || row_limit_arg == NULL
          || !parse_int64_query_param (byte_limit_arg, &byte_limit)
          || !parse_int64_query_param (row_limit_arg, &row_limit)
          || byte_limit < 0 || row_limit < 0) {
        set_json_error (msg, 400, "invalid_fact_quota_request");
        return;
      }
      logical_config.has_limit = TRUE;
      logical_config.logical_byte_limit = (guint64) byte_limit;
      logical_config.logical_row_limit = (guint64) row_limit;
      logical_rc = wyl_policy_store_set_fact_logical_quota (write.store,
              auth_tenant, &logical_config);
    } else {
      logical_rc = wyl_policy_store_get_fact_logical_quota
            (wyl_handle_get_policy_store (ctx->handle), auth_tenant,
              &logical_config);
    }
    if (logical_rc == WYRELOG_E_INVALID) {
      set_json_error (msg, 400, "invalid_fact_quota_request");
      return;
    }
    if (logical_rc == WYRELOG_E_NOT_FOUND) {
      set_json_error (msg, 404, "tenant_invalid");
      return;
    }
    if (logical_rc == WYRELOG_E_CONFLICT) {
      set_json_error (msg, 409, "fact_quota_limit_below_usage");
      return;
    }
    if (logical_rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, "fact_quota_configuration_failed");
      return;
    }
    WylPolicyFactLogicalQuotaStatus logical_status = { 0 };
    logical_rc = wyl_policy_store_get_fact_logical_quota_status
          (wyl_handle_get_policy_store (ctx->handle), auth_tenant,
            &logical_status);
    if (logical_rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, "fact_quota_status_failed");
      return;
    }
    if (g_strcmp0 (method, "POST") == 0
        && wyl_daemon_policy_write_finalize_for_response (msg, 200,
        "success") != WYRELOG_E_OK) {
      set_json_error (msg, 500, "policy_write_cleanup_failed");
      return;
    }
    g_autoptr (GString) logical_body = g_string_new
          ("{\"ok\":true,\"tenant_id\":");
    append_json_string (logical_body, auth_tenant);
    g_string_append (logical_body,
        ",\"dimension\":\"logical_bytes\",\"row_limit\":");
    if (logical_config.has_limit)
      g_string_append_printf (logical_body, "%" G_GUINT64_FORMAT,
          logical_config.logical_row_limit);
    else
      g_string_append (logical_body, "null");
    g_string_append (logical_body, ",\"limit\":");
    if (logical_config.has_limit)
      g_string_append_printf (logical_body, "%" G_GUINT64_FORMAT,
          logical_config.logical_byte_limit);
    else
      g_string_append (logical_body, "null");
    g_string_append_printf (logical_body,
        ",\"committed_rows\":%" G_GUINT64_FORMAT
        ",\"committed_bytes\":%" G_GUINT64_FORMAT
        ",\"pending_rows\":%" G_GUINT64_FORMAT
        ",\"pending_bytes\":%" G_GUINT64_FORMAT "}",
        logical_status.committed_rows, logical_status.committed_bytes,
        logical_status.pending_rows, logical_status.pending_bytes);
    attach_request_id_header (msg);
    soup_server_message_set_status (msg, 200, NULL);
    soup_server_message_set_response (msg, "application/json",
        SOUP_MEMORY_COPY, logical_body->str, logical_body->len);
    return;
  }

  if (g_strcmp0 (method, "POST") == 0) {
    WylPolicyFactQuotaConfig config = { .has_limit = TRUE };
    if (dimension == WYL_POLICY_FACT_QUOTA_GRAPH_COUNT
        || dimension == WYL_POLICY_FACT_QUOTA_SCHEMA_COUNT
        || dimension == WYL_POLICY_FACT_QUOTA_CONCURRENT_OPENS
        || dimension == WYL_POLICY_FACT_QUOTA_PHYSICAL_BYTES) {
      const gchar *limit_arg = query != NULL
          ? g_hash_table_lookup (query, "limit") : NULL;
      gint64 limit = -1;
      if (limit_arg == NULL || !parse_int64_query_param (limit_arg, &limit)
          || limit < 0 || (query != NULL
          && (g_hash_table_lookup (query, "rate_per_second") != NULL
          || g_hash_table_lookup (query, "burst") != NULL))) {
        set_json_error (msg, 400, "invalid_fact_quota_request");
        return;
      }
      config.hard_limit = (guint64) limit;
    } else {
      const gchar *rate_arg = query != NULL
          ? g_hash_table_lookup (query, "rate_per_second") : NULL;
      const gchar *burst_arg = query != NULL
          ? g_hash_table_lookup (query, "burst") : NULL;
      gint64 rate = -1;
      gint64 burst = -1;
      if (rate_arg == NULL || burst_arg == NULL
          || !parse_int64_query_param (rate_arg, &rate)
          || !parse_int64_query_param (burst_arg, &burst)
          || rate <= 0 || burst <= 0 || (query != NULL
          && g_hash_table_lookup (query, "limit") != NULL)) {
        set_json_error (msg, 400, "invalid_fact_quota_request");
        return;
      }
      config.rate_per_second = (guint64) rate;
      config.burst = (guint64) burst;
    }
    rc = wyl_policy_store_set_fact_quota_config (write.store, auth_tenant,
            dimension, &config);
    if (rc == WYRELOG_E_INVALID) {
      set_json_error (msg, 400, "invalid_fact_quota_request");
      return;
    }
    if (rc == WYRELOG_E_NOT_FOUND) {
      set_json_error (msg, 404, "tenant_invalid");
      return;
    }
    if (rc == WYRELOG_E_CONFLICT) {
      set_json_error (msg, 409, "fact_quota_limit_below_usage");
      return;
    }
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, "fact_quota_configuration_failed");
      return;
    }
    if (wyl_daemon_policy_write_finalize_for_response (msg, 200,
        "success") != WYRELOG_E_OK) {
      set_json_error (msg, 500, "policy_write_cleanup_failed");
      return;
    }
  }

  WylPolicyFactQuotaConfig config = { 0 };
  WylPolicyGraphQuotaStatus graph_status = { 0 };
  WylPolicyFactSchemaQuotaStatus schema_status = { 0 };
  WylPolicyFactConcurrentOpenQuotaStatus concurrent_status = { 0 };
  WylPolicyFactPhysicalQuotaStatus physical_status = { 0 };
  if (dimension == WYL_POLICY_FACT_QUOTA_GRAPH_COUNT) {
    rc = wyl_policy_store_get_graph_quota_status
          (ctx->handle != NULL ? wyl_handle_get_policy_store (ctx->handle) : NULL,
            auth_tenant, &graph_status);
    config.has_limit = graph_status.has_limit;
    config.hard_limit = graph_status.hard_limit;
  } else if (dimension == WYL_POLICY_FACT_QUOTA_SCHEMA_COUNT) {
    rc = wyl_policy_store_get_fact_schema_quota_status
          (ctx->handle != NULL ? wyl_handle_get_policy_store (ctx->handle) : NULL,
            auth_tenant, &schema_status);
    config.has_limit = schema_status.has_limit;
    config.hard_limit = schema_status.hard_limit;
  } else if (dimension == WYL_POLICY_FACT_QUOTA_CONCURRENT_OPENS) {
    rc = wyl_policy_store_get_fact_concurrent_open_quota
          (ctx->handle != NULL ? wyl_handle_get_policy_store (ctx->handle) : NULL,
            auth_tenant, &concurrent_status);
    config.has_limit = concurrent_status.has_limit;
    config.hard_limit = concurrent_status.hard_limit;
  } else if (dimension == WYL_POLICY_FACT_QUOTA_PHYSICAL_BYTES) {
    rc = wyl_policy_store_get_fact_physical_quota_status
          (ctx->handle != NULL ? wyl_handle_get_policy_store (ctx->handle) : NULL,
            auth_tenant, &physical_status);
    config.has_limit = physical_status.has_limit;
    config.hard_limit = physical_status.hard_limit;
  } else {
    rc = wyl_policy_store_get_fact_quota_config
          (ctx->handle != NULL ? wyl_handle_get_policy_store (ctx->handle) : NULL,
            auth_tenant, dimension, &config);
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_NOT_FOUND ? 404 : 500,
        rc == WYRELOG_E_NOT_FOUND ? "tenant_invalid" : "fact_quota_status_failed");
    return;
  }

  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"tenant_id\":");
  append_json_string (body, auth_tenant);
  if (dimension == WYL_POLICY_FACT_QUOTA_WRITE_RATE) {
    g_string_append (body,
        ",\"dimension\":\"write_rate\",\"rate_per_second\":");
    if (config.has_limit)
      g_string_append_printf (body, "%" G_GUINT64_FORMAT,
          config.rate_per_second);
    else
      g_string_append (body, "null");
    g_string_append (body, ",\"burst\":");
    if (config.has_limit)
      g_string_append_printf (body, "%" G_GUINT64_FORMAT, config.burst);
    else
      g_string_append (body, "null");
    g_string_append_c (body, '}');
  } else if (dimension == WYL_POLICY_FACT_QUOTA_CONCURRENT_OPENS) {
    g_string_append (body,
        ",\"dimension\":\"concurrent_opens\",\"limit\":");
    if (config.has_limit)
      g_string_append_printf (body, "%" G_GUINT64_FORMAT,
          config.hard_limit);
    else
      g_string_append (body, "null");
    g_string_append_printf (body,
        ",\"pending\":%" G_GUINT64_FORMAT
        ",\"active\":%" G_GUINT64_FORMAT
        ",\"acquiring\":%" G_GUINT64_FORMAT
        ",\"cleanup_pending\":%" G_GUINT64_FORMAT
        ",\"charged\":%" G_GUINT64_FORMAT "}",
        concurrent_status.pending, concurrent_status.active,
        concurrent_status.acquiring, concurrent_status.cleanup_pending,
        concurrent_status.charged);
  } else if (dimension == WYL_POLICY_FACT_QUOTA_PHYSICAL_BYTES) {
    g_string_append (body,
        ",\"dimension\":\"physical_bytes\",\"limit\":");
    if (config.has_limit)
      g_string_append_printf (body, "%" G_GUINT64_FORMAT,
          config.hard_limit);
    else
      g_string_append (body, "null");
    g_string_append_printf (body,
        ",\"committed_bytes\":%" G_GUINT64_FORMAT
        ",\"pending_bytes\":%" G_GUINT64_FORMAT
        ",\"reconciling_bytes\":%" G_GUINT64_FORMAT "}",
        physical_status.committed_bytes, physical_status.pending_bytes,
        physical_status.reconciling_bytes);
  } else {
    const gchar *name = dimension == WYL_POLICY_FACT_QUOTA_SCHEMA_COUNT
        ? "schema_count" : "graph_count";
    g_string_append_printf (body, ",\"dimension\":\"%s\",\"limit\":", name);
    if (config.has_limit)
      g_string_append_printf (body, "%" G_GUINT64_FORMAT, config.hard_limit);
    else
      g_string_append (body, "null");
    if (dimension == WYL_POLICY_FACT_QUOTA_SCHEMA_COUNT)
      g_string_append_printf (body,
          ",\"registered\":%" G_GUINT64_FORMAT "}",
          schema_status.registered);
    else
      g_string_append_printf (body,
          ",\"committed\":%" G_GUINT64_FORMAT
          ",\"pending\":%" G_GUINT64_FORMAT "}", graph_status.committed,
          graph_status.pending);
  }
  (void) actor;
  gsize body_len = body->len;
  g_autofree gchar *body_data = g_string_free (
    g_steal_pointer (&body), FALSE);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_TAKE, g_steal_pointer (&body_data), body_len);
#endif
}

static void
profile_status_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;
  (void) query;

  if (!require_method (msg, "GET"))
    return;

  WylDaemonHttpContext *ctx = user_data;
  const gchar *profile =
      ctx->profile == WYL_DAEMON_PROFILE_SERVICE ? "service" : "system";
  g_autoptr (GString) body = g_string_new ("{\"profile\":");
  append_json_string (body, profile);
  g_string_append (body, ",\"system_url\":");
  if (ctx->system_url == NULL)
    g_string_append (body, "null");
  else
    append_json_string (body, ctx->system_url);
  g_string_append (body, ",\"event_spool_dir\":");
  if (ctx->event_spool_dir == NULL)
    g_string_append (body, "null");
  else
    append_json_string (body, ctx->event_spool_dir);
  g_string_append_printf (body, ",\"event_queue_limit\":%u}",
      ctx->event_queue_limit);

  soup_message_headers_replace (soup_server_message_get_response_headers (msg),
      "Wyrelog-Remote-Data-Transport", ctx->remote_data_transport);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

#define WYL_DAEMON_PROFILE_EVENT_MAX_BODY 1024

/* Ingest core for POST /profile/events. Applies all denials before any
 * dispatch and only populates out_* on success (status 200). Authorization
 * denials strictly precede request-shape denials so an unauthorized caller
 * cannot learn the endpoint exists or probe its size boundary:
 *   1. !transport_ok            -> 403 profile_event_ingest_denied
 *   2. profile != SYSTEM        -> 403 profile_event_ingest_denied (same
 *                                  token; the loopback gate is not disclosed)
 *   3. body_oversize            -> 400 invalid_profile_event_request
 *   4. empty body               -> 400 invalid_profile_event_request
 *   5. strict typed parse fail  -> 400 invalid_profile_event_request
 *   6. empty profile/event      -> 400 invalid_profile_event_request
 *   7. success                  -> 200, out_* = parsed values
 * There is deliberately NO whitelist on the event value: the receiver is
 * permissive-but-bounded so a future producer can add event names without a
 * coordinated receiver upgrade. */
static wyrelog_error_t
profile_events_ingest_core (WylDaemonProfile profile, gboolean transport_ok,
    gboolean body_oversize, const gchar *body, gsize body_len, gint *out_status,
    const gchar **out_token, gchar **out_profile, gchar **out_event,
    gint64 *out_timestamp_us)
{
  if (out_status == NULL || out_token == NULL || out_profile == NULL
      || out_event == NULL || out_timestamp_us == NULL)
    return WYRELOG_E_INVALID;
  *out_status = 0;
  *out_token = NULL;
  *out_profile = NULL;
  *out_event = NULL;
  *out_timestamp_us = 0;

  if (!transport_ok) {
    *out_status = 403;
    *out_token = "profile_event_ingest_denied";
    return WYRELOG_E_OK;
  }
  if (profile != WYL_DAEMON_PROFILE_SYSTEM) {
    *out_status = 403;
    *out_token = "profile_event_ingest_denied";
    return WYRELOG_E_OK;
  }
  if (body_oversize) {
    *out_status = 400;
    *out_token = "invalid_profile_event_request";
    return WYRELOG_E_OK;
  }
  if (body == NULL || body_len == 0) {
    *out_status = 400;
    *out_token = "invalid_profile_event_request";
    return WYRELOG_E_OK;
  }

  static const WylDaemonHttpStrictJsonField fields[] = {
    {"profile", 64, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"event", 128, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"timestamp_us", 32, WYL_DAEMON_HTTP_STRICT_JSON_INT64},
  };
  g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
  if (!wyl_daemon_http_dup_strict_json_object (body, body_len, fields,
      G_N_ELEMENTS (fields), values)) {
    *out_status = 400;
    *out_token = "invalid_profile_event_request";
    return WYRELOG_E_OK;
  }

  const gchar *profile_value = values[0];
  const gchar *event_value = values[1];
  const gchar *timestamp_value = values[2];
  if (profile_value == NULL || profile_value[0] == '\0'
      || event_value == NULL || event_value[0] == '\0'
      || timestamp_value == NULL) {
    *out_status = 400;
    *out_token = "invalid_profile_event_request";
    return WYRELOG_E_OK;
  }

  /* The typed parser already guaranteed a canonical, non-negative,
   * in-range decimal string; the reconvert cannot fail but is checked
   * defensively. */
  gint64 timestamp_us = 0;
  if (!g_ascii_string_to_signed (timestamp_value, 10, 0, G_MAXINT64,
      &timestamp_us, NULL)) {
    *out_status = 400;
    *out_token = "invalid_profile_event_request";
    return WYRELOG_E_OK;
  }

  *out_profile = g_strdup (profile_value);
  *out_event = g_strdup (event_value);
  *out_timestamp_us = timestamp_us;
  *out_status = 200;
  return WYRELOG_E_OK;
}

/* POST /profile/events receives events forwarded by a service-profile
 * daemon over the loopback transport (no session token; the loopback gate
 * is the authenticator, matching /auth/service-token). The producer
 * (runtime.c) drains its spool and stops on the first non-2xx, retrying up
 * to event_queue_limit, so a body this handler 400s would wedge the
 * producer's queue. Today the producer emits exactly the well-formed shape
 * this handler accepts (200), so malformed-body 400 does not regress it;
 * the literal-payload regression test guards that shape. Returning 400 for
 * genuinely malformed input is the honest contract for #555. A future
 * producer schema change must remain parseable by deployed receivers, or
 * migrate to additive-tolerant handling; lenient accept-and-200 is the
 * safer-against-version-skew alternative but is out of #555 scope. */
static void
profile_events_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;
  (void) query;

  WylDaemonHttpContext *ctx = user_data;
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  ctx->profile_events_handler_entries++;
  g_mutex_unlock (&ctx->lock);
#endif
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  gboolean transport_ok =
      wyl_daemon_http_message_has_actual_loopback_transport (msg);

  /* Bound the read: only copy the body when it fits. Oversize is reported
   * to the core as a flag so the authorization (403) gates evaluate before
   * this request-shape (400) denial, keeping all denials ordered in one
   * place. */
  SoupMessageBody *req = soup_server_message_get_request_body (msg);
  gsize raw_len = (req != NULL && req->data != NULL && req->length > 0)
      ? (gsize) req->length : 0;
  gboolean body_oversize = raw_len > WYL_DAEMON_PROFILE_EVENT_MAX_BODY;

  g_autofree gchar *body = NULL;
  gsize body_len = 0;
  if (!body_oversize && raw_len > 0) {
    body = g_strndup (req->data, raw_len);
    body_len = raw_len;
  }

  gint status = 0;
  const gchar *token = NULL;
  g_autofree gchar *out_profile = NULL;
  g_autofree gchar *out_event = NULL;
  gint64 out_ts = 0;
  wyrelog_error_t rc = profile_events_ingest_core (ctx->profile, transport_ok,
          body_oversize, body, body_len, &status, &token, &out_profile, &out_event,
          &out_ts);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "invalid_profile_event_request");
    return;
  }

  if (status == 200) {
#ifdef WYL_TEST_DAEMON_HTTP
    g_mutex_lock (&ctx->lock);
    ctx->profile_events_ingestions++;
    g_mutex_unlock (&ctx->lock);
#endif
    WYL_LOG_INFO (WYL_LOG_SECTION_GENERAL,
        "profile event ingested profile=%s event=%s timestamp_us=%"
        G_GINT64_FORMAT, out_profile, out_event, out_ts);
    set_json_ok (msg);
    return;
  }
  if (status == 400) {
    /* Only reached once authorization passed, so an oversize warn here does
     * not leak to unauthorized callers (they are denied 403 first). */
    if (body_oversize)
      WYL_LOG_WARN (WYL_LOG_SECTION_GENERAL,
          "profile event rejected: oversize body %zu bytes", raw_len);
    else
      WYL_LOG_WARN (WYL_LOG_SECTION_GENERAL,
          "profile event rejected: malformed body (%d)", (int) body_len);
  }
  set_json_error (msg, (guint) status, token);
}

#ifdef WYL_TEST_DAEMON_HTTP
wyrelog_error_t
wyl_daemon_http_profile_events_ingest_for_test (WylDaemonProfile profile,
    gboolean transport_ok, gboolean body_oversize, const gchar *body,
    gsize body_len, gint *out_status, const gchar **out_token,
    gchar **out_profile, gchar **out_event, gint64 *out_timestamp_us)
{
  return profile_events_ingest_core (profile, transport_ok, body_oversize,
             body, body_len, out_status, out_token, out_profile, out_event,
             out_timestamp_us);
}
#endif

static gboolean
tenant_scope_is_allowed (const gchar * tenant, const gchar * scope);

/* Evaluate a request only after the bearer resolver has established its
 * complete subject/tenant tuple. Service credentials receive a fresh,
 * request-local authority whose READ lease spans context insertion, signed
 * policy evaluation, and cleanup; human sessions retain the existing path. */
static wyrelog_error_t
decide_authenticated_request (WylHandle *handle, const wyl_decide_req_t *req,
    gboolean service_authenticated, const gchar *subject, const gchar *tenant,
    WylServiceAuthReadLease **inout_lease,
    wyl_decide_resp_t *resp)
{
  if (!service_authenticated)
    return wyl_decide (handle, req, resp);
  if (subject == NULL || tenant == NULL)
    return WYRELOG_E_INVALID;

  if (inout_lease == NULL || *inout_lease == NULL)
    return WYRELOG_E_INVALID;
  WylServiceDecisionAuthority *authority = NULL;
  wyrelog_error_t rc = wyl_service_decision_authority_new_resolved (handle,
          inout_lease, subject,
          tenant, &authority);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_decide_with_service_authority (handle, req, authority, resp);
  wyl_service_decision_authority_free (authority);
  return rc;
}

static void
decide_reply_finish (SoupServerMessage *msg, WylDaemonHttpContext *ctx,
    WylDaemonAuthContext *auth, guint status, const gchar *error_code,
    const gchar *success_body)
{
  const gchar *primary_code = error_code != NULL ? error_code : "success";
  wyrelog_error_t cleanup_rc =
      wyl_daemon_auth_context_release_service_lease (auth, ctx, "decide",
          primary_code);
  if (cleanup_rc != WYRELOG_E_OK) {
    status = 500;
    error_code = "decide_failed";
    success_body = NULL;
  }

  if (error_code != NULL) {
    set_json_error (msg, status, error_code);
    return;
  }
  if (success_body == NULL) {
    set_json_error (msg, 500, "decide_failed");
    return;
  }
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, status, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, success_body, strlen (success_body));
}

/* #1475: what a data route declares before it authorizes, so that a data
 * credential may be judged against it.  A route that declares nothing
 * refuses every data credential. */
typedef struct
{
  const gchar *tenant;
  const gchar *graph;
  /* The route writes no audit row of its own for an allowed use. */
  gboolean audit_allowed_use;
} WylDaemonDataRouteScope;

#define WYL_DAEMON_DATA_ROUTE_SCOPE "wyl-data-route-scope"

/* Records one use of a data credential, allowed or refused.  An audit that
 * cannot be written fails the request closed. */
static gboolean
data_credential_audit_use (SoupServerMessage *msg, WylDaemonHttpContext *ctx,
    const WylDaemonAuthContext *auth, const gchar *action,
    const WylDaemonDataRouteScope *scope, const gchar *refused)
{
  const WylDataCredentialInfo *info = auth->data_credential;
  g_autofree gchar *resource = scope != NULL && scope->graph != NULL ?
      g_strdup_printf ("%s/%s", info->tenant_id, scope->graph) :
      g_strdup (info->tenant_id);
  g_autofree gchar *summary = g_strdup_printf ("issuer=%s;permission=%s;%s%s",
          info->issuer_subject_id, action != NULL ? action : "none",
          refused != NULL ? "refused=" : "result=allow",
          refused != NULL ? refused : "");
  const gchar *source = g_object_get_data (G_OBJECT (msg), "wyl-remote-data-source");
  if (source != NULL) {
    const gchar *peer = g_object_get_data (G_OBJECT (msg), "wyl-remote-data-peer");
    gchar *local_summary = g_steal_pointer (&summary);
    summary = g_strdup_printf ("%s;peer=%s;source=%s", local_summary, peer, source);
    g_free (local_summary);
  }
  g_autoptr (WylAuditEvent) event = wyl_audit_event_new ();
  wyl_audit_event_set_subject_id (event, info->credential_id);
  wyl_audit_event_set_action (event, "data_token_use");
  wyl_audit_event_set_resource_id (event, resource);
  wyl_audit_event_set_deny_reason (event, summary);
  wyl_audit_event_set_deny_origin (event, info->credential_id);
  wyl_audit_event_set_request_id (event, ensure_request_id_header (msg));
  wyl_audit_event_set_decision (event, refused != NULL ? WYL_DECISION_DENY :
      WYL_DECISION_ALLOW);
  return wyl_audit_emit (ctx->handle, event) == WYRELOG_E_OK;
}

static gboolean tenant_authority_is_sealed (const
    WylPolicyTenantAuthorityRecord * record);
/* What each operation requires of its issuer, as the threat model's table
 * states it: an issuer may hand out only operations it holds itself. */
static const gchar *const data_credential_operation_permissions[][2] = {
  { "wr.datalog.query", "wr.fact.read" },
  { "wr.datalog.infer", NULL },
  { "wr.fact.append", NULL },
  { "wr.fact.retract", NULL },
  { "wr.fact.update", NULL },
};
#define WYL_DATA_CREDENTIAL_OPERATION_COUNT \
  G_N_ELEMENTS (data_credential_operation_permissions)

/* The operation a data credential needs for @action, as a bit, or 0 when
 * the action is no data operation. */
static guint32
data_credential_operation_for_action (const gchar *action)
{
  for (guint i = 0; action != NULL && i < WYL_DATA_CREDENTIAL_OPERATION_COUNT;
      i++)
    for (guint j = 0; j < 2; j++)
      if (g_strcmp0 (data_credential_operation_permissions[i][j], action) == 0)
        return 1u << i;
  return 0;
}

/* Check 5: the issuer is still the tenant's owner, an active human, not
 * locked out, and holds @action in the tenant now.  The issuer need not be
 * logged in for its credential to work, so its decision treats it as
 * authenticated; nothing else about the decision is relaxed. */
static wyrelog_error_t
data_credential_issuer_holds (SoupServerMessage *msg,
    WylDaemonHttpContext *ctx, const WylDataCredentialInfo *info,
    const WylPolicyTenantAuthorityRecord *record, const gchar *action,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk)
{
  wyl_policy_store_t *store = wyl_handle_get_policy_store (ctx->handle);
  if (g_strcmp0 (record->owner_subject_id, info->issuer_subject_id) != 0
      || wyl_policy_store_user_require (store, info->issuer_subject_id, TRUE)
      != WYRELOG_E_OK)
    return WYRELOG_E_AUTH;
  g_autofree gchar *state = NULL;
  gboolean found = FALSE;
  if (wyl_policy_store_get_principal_state (store, info->issuer_subject_id,
      &state, &found) != WYRELOG_E_OK)
    return WYRELOG_E_IO;
  if (found && (g_strcmp0 (state, "locked") == 0
      || g_strcmp0 (state, "revoked") == 0))
    return WYRELOG_E_AUTH;
  g_autoptr (wyl_decide_req_t) req = wyl_decide_req_new ();
  g_autoptr (wyl_decide_resp_t) resp = wyl_decide_resp_new ();
  if (req == NULL || resp == NULL)
    return WYRELOG_E_NOMEM;
  wyl_decide_req_set_subject_id (req, info->issuer_subject_id);
  wyl_decide_req_set_action (req, action);
  wyl_decide_req_set_resource_id (req, info->tenant_id);
  wyl_decide_req_set_guard_context (req, guard_timestamp, guard_loc_class,
      guard_risk);
  wyl_decide_req_set_request_id (req, ensure_request_id_header (msg));
  wyl_decide_req_set_data_credential_issuer_authenticated (req, TRUE);
  wyrelog_error_t rc = wyl_decide (ctx->handle, req, resp);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (g_strcmp0 (wyl_decide_resp_get_deny_reason (resp),
      "audit_unavailable") == 0)
    return WYRELOG_E_BUSY;
  return wyl_decide_resp_get_decision (resp) == WYL_DECISION_ALLOW ?
         WYRELOG_E_OK : WYRELOG_E_AUTH;
}

/* The per-use checks of a data credential (#1475), in order:
 *   1. the credential is active and unexpired (when its bearer resolved);
 *   2. the request's tenant is the credential's;
 *   3. a graph-addressed route's graph lies in the credential's narrowing;
 *   4. the route's operation is in the credential's operation set;
 *   5. the issuer still owns the tenant, is active and holds the operation;
 *   6. the tenant is not sealed.
 * A route that declared no data scope is refused before any of them.  An
 * issuer decision refused only because the tenant is sealed reports the
 * seal; nothing a check refused is ever allowed by a later one.  Every
 * refusal is audited, and so is an allowed use on a route that writes no
 * audit of its own. */
static gboolean
data_credential_authorize_use (SoupServerMessage *msg,
    WylDaemonHttpContext *ctx, const WylDaemonAuthContext *auth,
    const gchar *action, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk)
{
  const WylDataCredentialInfo *info = auth->data_credential;
  gboolean remote = g_object_get_data (G_OBJECT (msg), "wyl-remote-data-source") != NULL;
#ifdef WYL_HAS_AUDIT
  if (remote && !g_object_get_data (G_OBJECT (msg), "wyl-remote-data-credential-charged")) {
    if (!remote_data_limit_allows (msg, ctx->remote_data_operation_credential_limiter,
        info->credential_id, "remote_data_rate_limited"))
      return FALSE;
    g_object_set_data (G_OBJECT (msg), "wyl-remote-data-credential-charged", GINT_TO_POINTER (TRUE));
  }
#endif
  const WylDaemonDataRouteScope *scope =
      g_object_get_data (G_OBJECT (msg), WYL_DAEMON_DATA_ROUTE_SCOPE);
  guint32 operation = data_credential_operation_for_action (action);
  const gchar *refused = NULL;
  guint status = 403;
  const gchar *code = "data_credential_denied";
  wyrelog_error_t rc = WYRELOG_E_OK;
  WylPolicyTenantAuthorityRecord *record = NULL;
  if (scope == NULL || operation == 0) {
    refused = "scope";
  } else if (g_strcmp0 (scope->tenant, info->tenant_id) != 0) {
    refused = "tenant";
    code = WYL_DAEMON_ERR_TENANT_DENIED;
  } else if (info->graph_ids != NULL && info->graph_ids->len > 0
      && (scope->graph == NULL
      || !g_ptr_array_find_with_equal_func (info->graph_ids, scope->graph,
      g_str_equal, NULL))) {
    refused = "graph";
    code = "data_credential_graph_denied";
  } else if ((info->operations & operation) == 0) {
    refused = "operation";
    code = "data_credential_operation_denied";
  } else {
    rc = wyl_policy_store_read_tenant_authority
          (wyl_handle_get_policy_store (ctx->handle), info->tenant_id,
            &record);
    if (rc == WYRELOG_E_OK)
      rc = data_credential_issuer_holds (msg, ctx, info, record, action,
              guard_timestamp, guard_loc_class, guard_risk);
    gboolean sealed = record != NULL && tenant_authority_is_sealed (record);
    if ((rc == WYRELOG_E_OK || rc == WYRELOG_E_AUTH) && sealed) {
      rc = WYRELOG_E_OK;
      refused = "sealed";
      status = 409;
      code = WYL_DAEMON_ERR_TENANT_SEALED;
    } else if (rc == WYRELOG_E_AUTH || rc == WYRELOG_E_NOT_FOUND) {
      rc = WYRELOG_E_OK;
      refused = "issuer";
      code = "data_credential_issuer_denied";
    }
    wyl_policy_tenant_authority_record_free (record);
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
        "data_credential_failed");
    return FALSE;
  }
  if ((refused != NULL || scope->audit_allowed_use || remote)
      && !data_credential_audit_use (msg, ctx, auth, action, scope, refused)) {
    set_json_error (msg, 500, "data_credential_failed");
    return FALSE;
  }
  if (refused != NULL) {
    set_json_error (msg, status, code);
    return FALSE;
  }
  return TRUE;
}

#ifdef WYL_HAS_FACT_STORE
/* Authorizes a data route, declaring its scope so that a data credential
 * may be judged against it.  Everything else is the shared authorizer's. */
static gboolean
authorize_data_route (SoupServer *server, SoupServerMessage *msg,
    GHashTable *query, WylDaemonHttpContext *ctx, const gchar *action,
    const gchar *tenant, const gchar *graph, gboolean audit_allowed_use,
    const gchar *auth_required_code, const gchar *invalid_code,
    const gchar *denied_code, const gchar *failed_code,
    WylDaemonAuthContext *out_auth, gchar **out_actor)
{
  WylDaemonDataRouteScope scope = {
    .tenant = tenant,.graph = graph,.audit_allowed_use = audit_allowed_use,
  };
  g_object_set_data (G_OBJECT (msg), WYL_DAEMON_DATA_ROUTE_SCOPE, &scope);
  gboolean allowed = authorize_guarded_session_action_extended (server, msg,
          query, ctx, action, tenant, auth_required_code, invalid_code,
          denied_code, failed_code, out_auth, out_actor, NULL, NULL, NULL, NULL);
  g_object_set_data (G_OBJECT (msg), WYL_DAEMON_DATA_ROUTE_SCOPE, NULL);
  return allowed;
}

/* The issuer a data-credential use is attributed to, or NULL for a user. */
static const gchar *
data_credential_issuer_of (const WylDaemonAuthContext *auth)
{
  return auth->data_credential != NULL ?
         auth->data_credential->issuer_subject_id : NULL;
}
#endif

static gboolean
authorize_guarded_session_action_extended (SoupServer *server,
    SoupServerMessage *msg,
    GHashTable *query, WylDaemonHttpContext *ctx, const gchar *action,
    const gchar *resource, const gchar *auth_required_code,
    const gchar *invalid_code, const gchar *denied_code,
    const gchar *failed_code, WylDaemonAuthContext *out_auth,
    gchar **out_actor, WylSession **out_session, gint64 *out_guard_timestamp,
    gchar **out_guard_loc_class, gint64 *out_guard_risk)
{
  const gchar *session_token = NULL;
  const gchar *guard_timestamp = NULL;
  const gchar *guard_loc_class = NULL;
  const gchar *guard_risk = NULL;
  if (query != NULL) {
    session_token = g_hash_table_lookup (query, "session_token");
    guard_timestamp = g_hash_table_lookup (query, "guard_timestamp");
    guard_loc_class = g_hash_table_lookup (query, "guard_loc_class");
    guard_risk = g_hash_table_lookup (query, "guard_risk");
  }
  const gchar *bearer_token = lookup_bearer_token (msg);
  gboolean has_session_token = session_token != NULL
      && session_token[0] != '\0';
  gboolean has_bearer_token = bearer_token != NULL && bearer_token[0] != '\0';
  if (!has_session_token && !has_bearer_token) {
    set_json_error (msg, 401, auth_required_code);
    attach_bearer_challenge (msg, NULL);
    return FALSE;
  }
  if (has_session_token && bearer_token != NULL) {
    set_json_error (msg, 400, invalid_code);
    return FALSE;
  }
  if (bearer_token != NULL && !has_bearer_token) {
    set_json_error (msg, 401, auth_required_code);
    attach_bearer_challenge (msg, NULL);
    return FALSE;
  }
  if (guard_timestamp == NULL || guard_loc_class == NULL || guard_risk == NULL) {
    set_json_error (msg, 400, invalid_code);
    return FALSE;
  }

  gint64 timestamp = 0;
  gint64 risk = 0;
  if (!parse_int64_query_param (guard_timestamp, &timestamp) ||
      !parse_int64_query_param (guard_risk, &risk) || timestamp < 0 ||
      risk < 0 || risk > 100 ||
      !wyl_guard_loc_class_is_valid (guard_loc_class)) {
    set_json_error (msg, 400, invalid_code);
    return FALSE;
  }

  g_auto (WylDaemonAuthContext) auth = { 0 };
  const gchar *auth_tenant_error = NULL;
  if (has_session_token) {
    wyrelog_error_t auth_rc =
        resolve_session_token_auth (server, ctx, session_token, &auth,
            &auth_tenant_error);
    if (auth_rc != WYRELOG_E_OK) {
      set_auth_failure_error (msg, auth_tenant_error, auth_required_code);
      attach_bearer_challenge (msg, NULL);
      return FALSE;
    }
  } else {
    WylDaemonBearerAdmission admission = wyl_daemon_http_remote_transport (server, msg)
        == WYL_REMOTE_INGRESS_DATA ? WYL_DAEMON_BEARER_ADMIT_REMOTE_DATA
        : WYL_DAEMON_BEARER_ADMIT_DATA_CREDENTIAL;
    wyrelog_error_t auth_rc = resolve_bearer_session (server, ctx,
            bearer_token, &auth, &auth_tenant_error, admission, FALSE);
    if (auth_rc != WYRELOG_E_OK) {
      set_auth_failure_error (msg, auth_tenant_error, auth_required_code);
      attach_bearer_challenge (msg, "invalid_token");
      return FALSE;
    }
  }
  /* A data credential is never a decision subject: its use is judged by the
   * per-use checks against the route's declared scope, or refused. */
  if (auth.data_credential != NULL
      && !data_credential_authorize_use (msg, ctx, &auth, action, timestamp,
      guard_loc_class, risk))
    return FALSE;
  if (!ensure_auth_context_request_tenant (msg, query, ctx, &auth))
    return FALSE;
  if (resource != NULL &&
      !tenant_scope_is_allowed (lookup_request_tenant (query), resource)) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_TENANT_DENIED);
    return FALSE;
  }

  /* NULL action authenticates and validates guard input for ownership paths;
   * their authority is checked inside WRITE. */
  if (action != NULL && auth.data_credential == NULL) {
    g_autoptr (wyl_decide_req_t) req = wyl_decide_req_new ();
    g_autoptr (wyl_decide_resp_t) resp = wyl_decide_resp_new ();
    wyl_decide_req_set_subject_id (req, auth.actor);
    wyl_decide_req_set_action (req, action);
    wyl_decide_req_set_resource_id (req,
        resource != NULL ? resource : auth.session_id);
    wyl_decide_req_set_guard_context (req, timestamp, guard_loc_class, risk);
    wyl_decide_req_set_request_id (req, ensure_request_id_header (msg));
    /* #740 WALL 1: pass the validated service-bearer signal; FALSE for
     * human/session-token bearers so nothing is asserted for them. */
    wyl_decide_req_set_service_bearer_authenticated (req,
        auth.service_authenticated);

    /* No retained lease reaches this owner: only the decision path asks the
     * resolver to keep one.  Back to the public entry, as on main. */
    wyrelog_error_t rc = wyl_decide (ctx->handle, req, resp);
    if (rc == WYRELOG_E_INVALID) {
      set_json_error (msg, 400, invalid_code);
      return FALSE;
    }
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, failed_code);
      return FALSE;
    }
    if (wyl_decide_resp_get_decision (resp) != WYL_DECISION_ALLOW) {
      set_json_error (msg, 403, denied_code);
      return FALSE;
    }

  }

  g_autoptr (WylSession) session = out_session != NULL ?
      wyl_daemon_http_ref_session_by_id (server, auth.session_id) : NULL;
  if (out_session != NULL && session == NULL) {
    set_json_error (msg, 403, denied_code);
    return FALSE;
  }
  gchar *actor_copy = g_strdup (auth.actor);
  if (out_auth != NULL) {
    out_auth->session_id = g_steal_pointer (&auth.session_id);
    out_auth->actor = g_steal_pointer (&auth.actor);
    out_auth->tenant = g_steal_pointer (&auth.tenant);
    out_auth->bearer = auth.bearer;
    out_auth->data_credential = g_steal_pointer (&auth.data_credential);
  }
  if (out_actor != NULL)
    *out_actor = actor_copy;
  else
    g_free (actor_copy);
  if (out_session != NULL)
    *out_session = g_steal_pointer (&session);
  if (out_guard_timestamp != NULL)
    *out_guard_timestamp = timestamp;
  if (out_guard_loc_class != NULL)
    *out_guard_loc_class = g_strdup (guard_loc_class);
  if (out_guard_risk != NULL)
    *out_guard_risk = risk;
  return TRUE;
}

static gboolean
authorize_guarded_session_action (SoupServer *server, SoupServerMessage *msg,
    GHashTable *query, WylDaemonHttpContext *ctx, const gchar *action,
    const gchar *resource, const gchar *auth_required_code,
    const gchar *invalid_code, const gchar *denied_code,
    const gchar *failed_code, gchar **out_actor)
{
  return authorize_guarded_session_action_extended (server, msg, query, ctx,
             action, resource, auth_required_code, invalid_code, denied_code,
             failed_code, NULL, out_actor, NULL, NULL, NULL, NULL);
}

typedef struct
{
  GString *json;
  gboolean first;
} ServicePrincipalListJsonCtx;

typedef struct
{
  WylDaemonHttpContext *ctx;
  WylHandle *handle;
  WylSession *session;
  const gchar *session_id;
  const gchar *actor;
  const gchar *expected_session_tenant;
  const gchar *action;
  const gchar *resource_id;
  const gchar *target_tenant;
  const gchar *decision_request_id;
  gboolean require_mfa;
  gint64 guard_timestamp;
  const gchar *guard_loc_class;
  gint64 guard_risk;
  const gchar *owner_tenant;
  gboolean ownership_replay;
  gboolean creating_tenant;
  gboolean unsealing;
  const gchar *acting_capacity;
} WylManagementReauthorization;

static gboolean
management_session_matches_live (WylSession *session,
    const gchar *session_id, const gchar *actor,
    const gchar *expected_session_tenant, gboolean require_mfa)
{
  /* Thin wrapper over the single coherent liveness primitive.  The decisive
   * ACTIVE-human decision is one atomic load of the session-state word, so a
   * logout that wins the race is observed fail-closed here. */
  return wyl_session_liveness_check_private (session, session_id, actor,
             expected_session_tenant, require_mfa);
}

#ifdef WYL_TEST_DAEMON_HTTP
void wyl_daemon_http_set_management_reauthorization_checkpoint_for_test
  (SoupServer * server,
    WylDaemonManagementReauthorizationCheckpoint checkpoint, gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  ctx->management_reauthorization_checkpoint = checkpoint;
  ctx->management_reauthorization_checkpoint_data = data;
}

void wyl_daemon_http_set_retirement_response_checkpoint_for_test
  (SoupServer * server, WylDaemonRetirementResponseCheckpoint * checkpoint,
    gpointer data)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->retirement_response_checkpoint = checkpoint;
  ctx->retirement_response_checkpoint_data = data;
  g_mutex_unlock (&ctx->lock);
}

void
wyl_daemon_http_fail_next_retirement_latch_for_test (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return;
  g_mutex_lock (&ctx->lock);
  ctx->fail_next_retirement_latch = TRUE;
  g_mutex_unlock (&ctx->lock);
}
#endif

static wyrelog_error_t
management_target_is_active (wyl_policy_store_t *store,
    const gchar *target_tenant)
{
  if (target_tenant == NULL)
    return WYRELOG_E_OK;
  if (!wyl_policy_store_tenant_id_is_valid (target_tenant))
    return WYRELOG_E_INVALID;
  gboolean active = FALSE;
  wyrelog_error_t rc = wyl_policy_store_tenant_is_active (store,
          target_tenant, &active);
  return rc != WYRELOG_E_OK ? rc : active ? WYRELOG_E_OK : WYRELOG_E_NOT_FOUND;
}

static wyrelog_error_t
management_reauthorize_inside_write (gpointer data,
    const gchar *actor_subject_id)
{
  WylManagementReauthorization *authorization = data;
  if (authorization == NULL || authorization->handle == NULL
      || g_strcmp0 (actor_subject_id, authorization->actor) != 0)
    return WYRELOG_E_AUTH;
#ifdef WYL_TEST_DAEMON_HTTP
  if (authorization->ctx != NULL
      && authorization->ctx->management_reauthorization_checkpoint != NULL) {
    WylDaemonManagementReauthorizationCheckpoint checkpoint =
        authorization->ctx->management_reauthorization_checkpoint;
    gpointer checkpoint_data =
        authorization->ctx->management_reauthorization_checkpoint_data;
    /* One-shot synchronous checkpoint: mutate authority state after the
     * front-door ALLOW but immediately before the decisive liveness load and
     * the WRITE-lease decision. */
    authorization->ctx->management_reauthorization_checkpoint = NULL;
    authorization->ctx->management_reauthorization_checkpoint_data = NULL;
    wyrelog_error_t checkpoint_rc = checkpoint (authorization->handle,
            authorization->actor, authorization->action,
            authorization->session_id, authorization->target_tenant,
            checkpoint_data);
    if (checkpoint_rc != WYRELOG_E_OK)
      return checkpoint_rc;
  }
#endif
  /* Decisive liveness linearization point.  The atomic session-state load
   * happens here, after any test checkpoint and before any durable authority
   * work, so a logout that flips state to CLOSED first is observed and this
   * fails closed with zero durable work.  In production the checkpoint above
   * compiles out, leaving this identically ordered before the write. */
  if (!management_session_matches_live (authorization->session,
      authorization->session_id, authorization->actor,
      authorization->expected_session_tenant, authorization->require_mfa))
    return WYRELOG_E_AUTH;
  wyrelog_error_t rc = management_target_is_active
        (wyl_handle_get_policy_store (authorization->handle),
          authorization->target_tenant);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autoptr (wyl_decide_req_t) req = wyl_decide_req_new ();
  g_autoptr (wyl_decide_resp_t) resp = wyl_decide_resp_new ();
  if (req == NULL || resp == NULL)
    return WYRELOG_E_NOMEM;
  wyl_decide_req_set_subject_id (req, authorization->actor);
  wyl_decide_req_set_action (req, authorization->action);
  wyl_decide_req_set_resource_id (req,
      authorization->resource_id != NULL ? authorization->resource_id :
      authorization->session_id);
  wyl_decide_req_set_guard_context (req, authorization->guard_timestamp,
      authorization->guard_loc_class, authorization->guard_risk);
  wyl_decide_req_set_request_id (req, authorization->decision_request_id);
  rc = wyl_decide (authorization->handle, req, resp);
  if (authorization->creating_tenant) {
    /* Global management remains sufficient. A denied management decision is
     * not a fallback opportunity when its guard or durable audit failed. */
    if (rc != WYRELOG_E_OK)
      return rc;
    if (!wyl_decide_req_guard_is_satisfied (req)
        || g_strcmp0 (wyl_decide_resp_get_deny_reason (resp),
        "audit_unavailable") == 0)
      return WYRELOG_E_AUTH;
    if (wyl_decide_resp_get_decision (resp) == WYL_DECISION_ALLOW) {
      authorization->acting_capacity = "system_admin";
      return WYRELOG_E_OK;
    }
    wyl_decide_req_set_action (req, "wr.tenant.create");
    g_clear_pointer (&resp, wyl_decide_resp_free);
    resp = wyl_decide_resp_new ();
    if (resp == NULL)
      return WYRELOG_E_NOMEM;
    rc = wyl_decide (authorization->handle, req, resp);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (!wyl_decide_req_guard_is_satisfied (req)
        || g_strcmp0 (wyl_decide_resp_get_deny_reason (resp),
        "audit_unavailable") == 0
        || wyl_decide_resp_get_decision (resp) != WYL_DECISION_ALLOW)
      return WYRELOG_E_AUTH;
    authorization->acting_capacity = "creator";
    return WYRELOG_E_OK;
  }
  if (rc == WYRELOG_E_OK && authorization->owner_tenant != NULL) {
    /* wyl_decide reports audit failure as an OK call with a fail-closed
     * denial. It does not establish that SYSTEM authority was absent:
     * falling back here could downgrade a dual-role seal to owner capacity. */
    if (g_strcmp0 (wyl_decide_resp_get_deny_reason (resp),
        "audit_unavailable") == 0)
      return WYRELOG_E_AUTH;
    if (!wyl_decide_req_guard_is_satisfied (req))
      return WYRELOG_E_AUTH;
    if (wyl_decide_resp_get_decision (resp) == WYL_DECISION_ALLOW) {
      authorization->acting_capacity = "system_admin";
      return WYRELOG_E_OK;
    }
    authorization->acting_capacity = "owner";
    /* Transfer's transaction checks its exact receipt before current owner. */
    if (authorization->ownership_replay)
      return WYRELOG_E_OK;
    WylPolicyTenantAuthorityRecord *record = NULL;
    rc = wyl_policy_store_read_tenant_authority (
      wyl_handle_get_policy_store (authorization->handle),
      authorization->owner_tenant, &record);
    if (rc == WYRELOG_E_OK && (g_strcmp0 (record->owner_subject_id,
        authorization->actor) != 0 || (authorization->unsealing
        && record->sealed_compatibility
        && g_strcmp0 (record->sealed_by_capacity, "owner") != 0)))
      rc = WYRELOG_E_AUTH;
    wyl_policy_tenant_authority_record_free (record);
    return rc;
  }
  if (rc == WYRELOG_E_OK
      && wyl_decide_resp_get_decision (resp) != WYL_DECISION_ALLOW)
    rc = WYRELOG_E_AUTH;
  return rc;
}

static void
append_service_principal_json_object (GString *json,
    const wyl_service_principal_t *info)
{
  g_string_append (json, "{\"subject_id\":");
  append_json_string (json, info->subject_id);
  g_string_append (json, ",\"display_name\":");
  append_json_string (json, info->display_name);
  g_string_append (json, ",\"state\":");
  append_json_string (json, info->state);
  g_string_append_printf (json, ",\"generation\":%" G_GUINT64_FORMAT,
      info->generation);
  g_string_append (json, ",\"created_by\":");
  append_json_string (json, info->created_by);
  g_string_append_printf (json, ",\"created_at_us\":%" G_GINT64_FORMAT,
      info->created_at_us);
  g_string_append_printf (json, ",\"updated_at_us\":%" G_GINT64_FORMAT,
      info->updated_at_us);
  g_string_append_c (json, ',');
  append_json_nullable_string (json, "disabled_by", info->disabled_by);
  g_string_append_printf (json, ",\"disabled_at_us\":%" G_GINT64_FORMAT,
      info->disabled_at_us);
  g_string_append_c (json, '}');
}

static void
service_credential_handoff_log_refusal (const gchar *action,
    const gchar *check)
{
  if (g_strcmp0 (action, "wr.service_credential.manage") == 0)
    WYL_LOG_DEBUG (WYL_LOG_SECTION_POLICY,
        "service-credential handoff refused: %s", check);
}

static wyrelog_error_t
append_service_principal_json (const wyl_service_principal_t *info,
    gpointer user_data)
{
  ServicePrincipalListJsonCtx *ctx = user_data;
  if (ctx == NULL || ctx->json == NULL || info == NULL)
    return WYRELOG_E_INVALID;
  if (!ctx->first)
    g_string_append_c (ctx->json, ',');
  ctx->first = FALSE;
  append_service_principal_json_object (ctx->json, info);
  return WYRELOG_E_OK;
}

/* Authorize a service-principal management request and, in addition to the
 * bound actor, hand the caller the live WylSession and the parsed guard
 * context. All out-parameters are optional and are populated only on an
 * ALLOW: out_session transfers a session reference the caller must unref,
 * out_guard_loc_class transfers an owned copy the caller must free. On any
 * denial the message error is already set and every out-parameter is left
 * untouched. The escrow handoff surface consumes the session and guard
 * context; existing callers use the thin authorize() wrapper below. */
/* Shared front-door for privileged, loopback-only service-management routes.
 *
 * Enforces the security gates every such route requires and hands the caller
 * the resolved auth context plus the parsed guard triple:
 *   1. SYSTEM daemon profile
 *   2. actual loopback transport
 *   3. a bearer token, and never a session_token alongside it
 *   4. a well-formed guard triple (timestamp, loc_class, risk)
 *   5. a resolved bearer whose session tenant is the default tenant
 * The human + MFA gate is applied by the caller via
 * management_session_matches_live() on the session it refs from
 * auth.session_id; that predicate is itself shared, so both the management
 * authorize path and the self-arm route enforce an identical five-gate front
 * door and cannot drift apart.
 *
 * On success the resolved auth context is moved into *out_auth and an owned
 * copy of the guard loc_class into *out_guard_loc_class (caller frees both);
 * on any denial the message error is set and every out-parameter is left
 * untouched. The guard triple is client-asserted and is NOT the primary
 * control (same semantics as wr.policy.write) -- the gates above are. */
static gboolean
service_management_front_door (SoupServer *server, SoupServerMessage *msg,
    GHashTable *query, WylDaemonHttpContext *ctx, const gchar *action,
    const gchar *auth_required_code, const gchar *invalid_code,
    const gchar *denied_code, WylDaemonAuthContext *out_auth,
    gint64 *out_guard_timestamp, gchar **out_guard_loc_class,
    gint64 *out_guard_risk)
{
  if (ctx == NULL || ctx->profile != WYL_DAEMON_PROFILE_SYSTEM
      || action == NULL || action[0] == '\0') {
    service_credential_handoff_log_refusal (action, "system-profile-requirement");
    set_json_error (msg, 403, denied_code);
    return FALSE;
  }
  if (!wyl_daemon_http_message_has_actual_loopback_transport (msg)) {
    service_credential_handoff_log_refusal (action, "loopback-transport-requirement");
    set_json_error (msg, 403, denied_code);
    return FALSE;
  }
  const gchar *session_token = NULL;
  const gchar *guard_timestamp = NULL;
  const gchar *guard_loc_class = NULL;
  const gchar *guard_risk = NULL;
  if (query != NULL) {
    session_token = g_hash_table_lookup (query, "session_token");
    guard_timestamp = g_hash_table_lookup (query, "guard_timestamp");
    guard_loc_class = g_hash_table_lookup (query, "guard_loc_class");
    guard_risk = g_hash_table_lookup (query, "guard_risk");
  }
  const gchar *bearer_token = lookup_bearer_token (msg);
  gboolean has_session_token = session_token != NULL
      && session_token[0] != '\0';
  gboolean has_bearer_token = bearer_token != NULL && bearer_token[0] != '\0';
  if (!has_bearer_token) {
    service_credential_handoff_log_refusal (action, "bearer-required");
    set_json_error (msg, 401, auth_required_code);
    attach_bearer_challenge (msg, NULL);
    return FALSE;
  }
  if (has_session_token && has_bearer_token) {
    service_credential_handoff_log_refusal (action,
        "ambiguous-auth-credentials");
    set_json_error (msg, 400, invalid_code);
    return FALSE;
  }
  if (guard_timestamp == NULL || guard_loc_class == NULL || guard_risk == NULL) {
    service_credential_handoff_log_refusal (action,
        "guard-context-required");
    set_json_error (msg, 400, invalid_code);
    return FALSE;
  }

  gint64 timestamp = 0;
  gint64 risk = 0;
  if (!parse_int64_query_param (guard_timestamp, &timestamp) ||
      !parse_int64_query_param (guard_risk, &risk) || timestamp < 0 ||
      risk < 0 || risk > 100 ||
      !wyl_guard_loc_class_is_valid (guard_loc_class)) {
    service_credential_handoff_log_refusal (action,
        "guard-context-invalid");
    set_json_error (msg, 400, invalid_code);
    return FALSE;
  }

  g_auto (WylDaemonAuthContext) auth = { 0 };
  const gchar *auth_tenant_error = NULL;
  wyrelog_error_t auth_rc = resolve_bearer_session (server, ctx,
          bearer_token, &auth, &auth_tenant_error, WYL_DAEMON_BEARER_ADMIT_PRINCIPALS, FALSE);
  if (auth_rc != WYRELOG_E_OK) {
    service_credential_handoff_log_refusal (action,
        auth_tenant_error != NULL ? "bearer-session-tenant-resolution" :
        "bearer-session-authentication");
    set_auth_failure_error (msg, auth_tenant_error, auth_required_code);
    attach_bearer_challenge (msg, "invalid_token");
    return FALSE;
  }
  if (!auth.bearer || g_strcmp0 (auth.tenant, WYL_TENANT_DEFAULT) != 0) {
    service_credential_handoff_log_refusal (action,
        "management-tenant-binding");
    set_json_error (msg, 403, denied_code);
    return FALSE;
  }

  out_auth->session_id = g_steal_pointer (&auth.session_id);
  out_auth->actor = g_steal_pointer (&auth.actor);
  out_auth->tenant = g_steal_pointer (&auth.tenant);
  out_auth->bearer = auth.bearer;
  *out_guard_timestamp = timestamp;
  *out_guard_loc_class = g_strdup (guard_loc_class);
  *out_guard_risk = risk;
  return TRUE;
}

static gboolean
service_principal_management_authorize_session (SoupServer *server,
    SoupServerMessage *msg, GHashTable *query, WylDaemonHttpContext *ctx,
    const gchar *action,
    const gchar *auth_required_code, const gchar *invalid_code,
    const gchar *denied_code, const gchar *failed_code,
    WylDaemonAuthContext *out_auth, gchar **out_actor,
    WylSession **out_session, gint64 *out_guard_timestamp,
    gchar **out_guard_loc_class, gint64 *out_guard_risk,
    WylServiceAuthReadLease **out_read_lease)
{
  g_auto (WylDaemonAuthContext) auth = { 0 };
  gint64 timestamp = 0;
  gint64 risk = 0;
  g_autofree gchar *guard_loc_class = NULL;
  if (!service_management_front_door (server, msg, query, ctx, action,
      auth_required_code, invalid_code, denied_code, &auth, &timestamp,
      &guard_loc_class, &risk))
    return FALSE;

  gboolean principal_management =
      g_strcmp0 (action, "wr.service_principal.manage") == 0;
  const gchar *target_tenant = principal_management ? NULL :
      lookup_request_tenant (query);
  if (principal_management && query != NULL
      && g_hash_table_contains (query, "tenant")
      && g_strcmp0 (g_hash_table_lookup (query, "tenant"),
      WYL_TENANT_DEFAULT) != 0) {
    service_credential_handoff_log_refusal (action,
        "management-target-tenant-binding");
    set_json_error (msg, 400, invalid_code);
    return FALSE;
  }

  WylServiceAuthReadLease *lease = NULL;
  wyl_policy_store_t *store = NULL;
  wyrelog_error_t decision_rc = wyl_service_auth_authority_acquire_read
        (wyl_handle_get_service_auth_authority (ctx->handle), ctx->handle, NULL,
          &lease);
  if (decision_rc == WYRELOG_E_OK)
    decision_rc = wyl_service_auth_read_lease_get_policy_store (lease,
            ctx->handle, &store);
  if (decision_rc == WYRELOG_E_OK)
    decision_rc = management_target_is_active (store, target_tenant);
  if (decision_rc == WYRELOG_E_POLICY)
    service_credential_handoff_log_refusal (action, "target-tenant-state");
  if (decision_rc == WYRELOG_E_INVALID) {
    if (lease != NULL) {
      wyrelog_error_t release_rc =
          wyl_service_auth_read_lease_release_terminal (&lease);
      if (release_rc != WYRELOG_E_OK) {
        service_credential_handoff_log_refusal (action,
            "management-read-lease-release");
        set_json_error (msg, release_rc == WYRELOG_E_BUSY ? 503 : 500,
            failed_code);
        return FALSE;
      }
    }
    service_credential_handoff_log_refusal (action,
        "management-target-tenant-invalid");
    set_json_error (msg, 400, invalid_code);
    return FALSE;
  }
  if (decision_rc == WYRELOG_E_NOT_FOUND) {
    if (lease != NULL) {
      wyrelog_error_t release_rc =
          wyl_service_auth_read_lease_release_terminal (&lease);
      if (release_rc != WYRELOG_E_OK) {
        service_credential_handoff_log_refusal (action,
            "management-read-lease-release");
        set_json_error (msg, release_rc == WYRELOG_E_BUSY ? 503 : 500,
            failed_code);
        return FALSE;
      }
    }
    service_credential_handoff_log_refusal (action,
        "management-target-tenant-not-found");
    set_json_error (msg, 404,
        principal_management ? WYL_DAEMON_ERR_SERVICE_PRINCIPAL_NOT_FOUND :
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
    return FALSE;
  }
  if (decision_rc != WYRELOG_E_OK) {
    if (lease != NULL) {
      wyrelog_error_t release_rc =
          wyl_service_auth_read_lease_release_terminal (&lease);
      if (release_rc != WYRELOG_E_OK) {
        service_credential_handoff_log_refusal (action,
            "management-read-lease-release");
        set_json_error (msg, release_rc == WYRELOG_E_BUSY ? 503 : 500,
            failed_code);
        return FALSE;
      }
    }
    service_credential_handoff_log_refusal (action,
        "management-read-authority");
    set_json_error (msg, decision_rc == WYRELOG_E_BUSY ? 503 : 500,
        failed_code);
    return FALSE;
  }

  g_autoptr (WylSession) session = wyl_daemon_http_ref_session_by_id (server,
          auth.session_id);
  if (!management_session_matches_live (session, auth.session_id, auth.actor,
      WYL_TENANT_DEFAULT, TRUE)) {
    service_credential_handoff_log_refusal (action,
        "live-mfa-human-session");
    if (lease != NULL) {
      wyrelog_error_t release_rc =
          wyl_service_auth_read_lease_release_terminal (&lease);
      if (release_rc != WYRELOG_E_OK) {
        service_credential_handoff_log_refusal (action,
            "management-read-lease-release");
        set_json_error (msg, release_rc == WYRELOG_E_BUSY ? 503 : 500,
            failed_code);
        return FALSE;
      }
    }
    set_json_error (msg, 403, denied_code);
    return FALSE;
  }

  g_autoptr (wyl_decide_req_t) req = wyl_decide_req_new ();
  g_autoptr (wyl_decide_resp_t) resp = wyl_decide_resp_new ();
  wyl_decide_req_set_subject_id (req, auth.actor);
  wyl_decide_req_set_action (req, action);
  wyl_decide_req_set_resource_id (req, auth.session_id);
  wyl_decide_req_set_guard_context (req, timestamp, guard_loc_class, risk);
  wyl_decide_req_set_request_id (req, ensure_request_id_header (msg));
  /* #740 WALL 1: pass the validated service-bearer signal; FALSE for
   * human/session-token bearers so nothing is asserted for them. */
  wyl_decide_req_set_service_bearer_authenticated (req,
      auth.service_authenticated);
  /* Same here, and this owner additionally acquires its own READ lease
   * further down -- which the coordination authority refuses if the
   * resolver still holds one on this thread. */
  decision_rc = wyl_decide (ctx->handle, req, resp);
  if (decision_rc == WYRELOG_E_POLICY)
    service_credential_handoff_log_refusal (action,
        "authorization-decision-evaluation");
  if (decision_rc == WYRELOG_E_INVALID) {
    if (lease != NULL) {
      wyrelog_error_t release_rc =
          wyl_service_auth_read_lease_release_terminal (&lease);
      if (release_rc != WYRELOG_E_OK) {
        service_credential_handoff_log_refusal (action,
            "management-read-lease-release");
        set_json_error (msg, release_rc == WYRELOG_E_BUSY ? 503 : 500,
            failed_code);
        return FALSE;
      }
    }
    service_credential_handoff_log_refusal (action,
        "authorization-decision-request-invalid");
    set_json_error (msg, 400, invalid_code);
    return FALSE;
  }
  if (decision_rc != WYRELOG_E_OK) {
    if (lease != NULL) {
      wyrelog_error_t release_rc =
          wyl_service_auth_read_lease_release_terminal (&lease);
      if (release_rc != WYRELOG_E_OK) {
        service_credential_handoff_log_refusal (action,
            "management-read-lease-release");
        set_json_error (msg, release_rc == WYRELOG_E_BUSY ? 503 : 500,
            failed_code);
        return FALSE;
      }
    }
    if (decision_rc != WYRELOG_E_POLICY)
      service_credential_handoff_log_refusal (action,
          "management-authorization-decision");
    set_json_error (msg, 500, failed_code);
    return FALSE;
  }
  if (wyl_decide_resp_get_decision (resp) != WYL_DECISION_ALLOW) {
    service_credential_handoff_log_refusal (action,
        "service-credential-management-permission");
    if (lease != NULL) {
      wyrelog_error_t release_rc =
          wyl_service_auth_read_lease_release_terminal (&lease);
      if (release_rc != WYRELOG_E_OK) {
        service_credential_handoff_log_refusal (action,
            "management-read-lease-release");
        set_json_error (msg, release_rc == WYRELOG_E_BUSY ? 503 : 500,
            failed_code);
        return FALSE;
      }
    }
    set_json_error (msg, 403, denied_code);
    return FALSE;
  }
  if (out_read_lease == NULL) {
    wyrelog_error_t release_rc =
        wyl_service_auth_read_lease_release_terminal (&lease);
    if (release_rc != WYRELOG_E_OK) {
      service_credential_handoff_log_refusal (action,
          "management-read-lease-release");
      set_json_error (msg, release_rc == WYRELOG_E_BUSY ? 503 : 500,
          failed_code);
      return FALSE;
    }
  }

  gchar *actor_copy = g_strdup (auth.actor);
  if (out_auth != NULL) {
    out_auth->session_id = g_steal_pointer (&auth.session_id);
    out_auth->actor = g_steal_pointer (&auth.actor);
    out_auth->tenant = g_steal_pointer (&auth.tenant);
    out_auth->bearer = auth.bearer;
  }
  if (out_actor != NULL)
    *out_actor = actor_copy;
  else
    g_free (actor_copy);
  if (out_session != NULL)
    *out_session = g_steal_pointer (&session);
  if (out_guard_timestamp != NULL)
    *out_guard_timestamp = timestamp;
  if (out_guard_loc_class != NULL)
    *out_guard_loc_class = g_strdup (guard_loc_class);
  if (out_guard_risk != NULL)
    *out_guard_risk = risk;
  if (out_read_lease != NULL)
    *out_read_lease = lease;
  return TRUE;
}

/* Thin back-compat wrapper: authorize without exposing the live session or
 * guard context. Delegates to the _session variant so both share one audit
 * and decision path. */
static gboolean
service_principal_management_authorize (SoupServer *server,
    SoupServerMessage *msg, GHashTable *query, WylDaemonHttpContext *ctx,
    const gchar *action,
    const gchar *auth_required_code, const gchar *invalid_code,
    const gchar *denied_code, const gchar *failed_code,
    WylDaemonAuthContext *out_auth, gchar **out_actor,
    WylServiceAuthReadLease **out_read_lease)
{
  return service_principal_management_authorize_session (server, msg, query,
             ctx, action, auth_required_code, invalid_code, denied_code, failed_code,
             out_auth, out_actor, NULL, NULL, NULL, NULL, out_read_lease);
}

static gboolean
service_management_read_release (SoupServerMessage *msg,
    WylServiceAuthReadLease **lease, const gchar *failed_code)
{
  wyrelog_error_t rc = wyl_service_auth_read_lease_release_terminal (lease);
  if (rc == WYRELOG_E_OK)
    return TRUE;
  set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500, failed_code);
  return FALSE;
}

static gchar *
service_principal_build_json (const wyl_service_principal_t *info)
{
  g_autoptr (GString) body = g_string_new ("{\"service_principal\":");
  append_service_principal_json_object (body, info);
  g_string_append_c (body, '}');
  return g_string_free (g_steal_pointer (&body), FALSE);
}

static void
append_service_credential_json_object (GString *json,
    const wyl_service_credential_t *info)
{
  g_string_append (json, "{\"credential_id\":");
  append_json_string (json, info->credential_id);
  g_string_append_printf (json, ",\"credential_format_version\":%u",
      info->credential_format_version);
  g_string_append (json, ",\"subject_id\":");
  append_json_string (json, info->subject_id);
  g_string_append (json, ",\"tenant_id\":");
  append_json_string (json, info->tenant_id);
  g_string_append_printf (json, ",\"generation\":%" G_GUINT64_FORMAT,
      info->generation);
  g_string_append (json, ",\"state\":");
  append_json_string (json, info->state);
  g_string_append (json, ",\"created_by\":");
  append_json_string (json, info->created_by);
  g_string_append_printf (json, ",\"created_at_us\":%" G_GINT64_FORMAT,
      info->created_at_us);
  g_string_append_printf (json, ",\"updated_at_us\":%" G_GINT64_FORMAT,
      info->updated_at_us);
  g_string_append_printf (json, ",\"expires_at_us\":%" G_GINT64_FORMAT,
      info->expires_at_us);
  g_string_append_printf (json, ",\"last_used_at_us\":%" G_GINT64_FORMAT,
      info->last_used_at_us);
  g_string_append_c (json, ',');
  append_json_nullable_string (json, "revoked_by", info->revoked_by);
  g_string_append_printf (json, ",\"revoked_at_us\":%" G_GINT64_FORMAT,
      info->revoked_at_us);
  g_string_append_c (json, ',');
  append_json_nullable_string (json, "rotated_from_id", info->rotated_from_id);
  g_string_append_c (json, '}');
}

static gchar *
service_credential_build_json (const wyl_service_credential_t *info)
{
  g_autoptr (GString) body = g_string_new ("{\"service_credential\":");
  append_service_credential_json_object (body, info);
  g_string_append_c (body, '}');
  return g_string_free (g_steal_pointer (&body), FALSE);
}

static gboolean
service_credential_request_id_is_valid (const gchar *request_id)
{
  return wyl_request_id_is_canonical (request_id);
}

static gboolean
service_credential_parse_expiry (const gchar *text, gint64 *out_expiry)
{
  if (out_expiry == NULL)
    return FALSE;
  *out_expiry = 0;
  if (text == NULL || text[0] == '\0')
    return FALSE;
  gint64 expiry = 0;
  if (!g_ascii_string_to_signed (text, 10, 0, G_MAXINT64, &expiry, NULL))
    return FALSE;
  *out_expiry = expiry;
  return TRUE;
}

/* Run the built escrow handoff inputs through the daemon handoff module and map
 * its return code onto the service-credential HTTP contract.  Success emits the
 * module's non-secret JSON receipt; the credential material is delivered only
 * through the owner-publication escrow file, never in this response. */
#ifdef WYL_TEST_DAEMON_HTTP
static void
retirement_latch_fault_for_test (WylServiceAuthWriteLease *lease, gpointer data)
{
  WylDaemonHttpContext *ctx = data;
  gboolean fail = FALSE;
  g_mutex_lock (&ctx->lock);
  fail = ctx->fail_next_retirement_latch;
  ctx->fail_next_retirement_latch = FALSE;
  g_mutex_unlock (&ctx->lock);
  if (fail)
    wyl_service_auth_write_lease_test_fail_mark_unavailable_once (lease);
}

static void
retirement_response_checkpoint_for_test (WylDaemonHttpContext *ctx,
    WylDaemonRetirementOperation operation, const gchar *caller_request_id,
    const gchar *decision_request_id, const gchar *response_json)
{
  WylDaemonRetirementResponseCheckpoint *checkpoint = NULL;
  gpointer checkpoint_data = NULL;
  g_mutex_lock (&ctx->lock);
  checkpoint = ctx->retirement_response_checkpoint;
  checkpoint_data = ctx->retirement_response_checkpoint_data;
  g_mutex_unlock (&ctx->lock);
  if (checkpoint != NULL)
    checkpoint (operation, caller_request_id, decision_request_id,
        response_json, checkpoint_data);
}
#endif

static void
service_credential_handoff_emit (SoupServerMessage *msg,
    WylDaemonHttpContext *ctx, WylSession *session, const gchar *actor,
    const gchar *target_tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    const gchar *decision_request_id,
    const WylDaemonServiceCredentialHandoffInputs *inputs)
{
  WylDaemonServiceCredentialHandoffContext hctx = {
    .handle = ctx->handle,
    .session = session,
    .authenticated_actor_subject_id = actor,
    .target_tenant = target_tenant,
    .guard_timestamp = guard_timestamp,
    .guard_loc_class = guard_loc_class,
    .guard_risk = guard_risk,
    .decision_request_id = decision_request_id,
    .operation_root = ctx->operation_root,
    .credential_publication_root = ctx->credential_publication_root,
    .cancellable = NULL,
  };
  /* Issue mints a first credential and has nothing to evict. */
  if (inputs->kind == WYL_SERVICE_CREDENTIAL_OPERATION_ROTATE)
    hctx.registry = ctx->service_auth_registry;
#ifdef WYL_TEST_DAEMON_HTTP
  hctx.rotate_after_write_acquired = ctx->rotate_write_checkpoint;
  hctx.rotate_after_write_acquired_data = ctx->rotate_write_checkpoint_data;
  hctx.publication_override = ctx->publication_override;
  hctx.publication_override_data = ctx->publication_override_data;
#endif

  g_autofree gchar *receipt = NULL;
  wyrelog_error_t rc = wyl_daemon_service_credential_handoff (&hctx, inputs,
          &receipt);
  switch (rc) {
    case WYRELOG_E_OK:
#ifdef WYL_TEST_DAEMON_HTTP
      if (inputs->kind == WYL_SERVICE_CREDENTIAL_OPERATION_ROTATE)
        retirement_response_checkpoint_for_test (ctx,
            WYL_DAEMON_RETIREMENT_CREDENTIAL_ROTATE, inputs->request_id,
            decision_request_id, receipt);
#endif
      attach_request_id_header (msg);
      soup_server_message_set_status (msg, 200, NULL);
      soup_server_message_set_response (msg, "application/json",
          SOUP_MEMORY_COPY, receipt, strlen (receipt));
      return;
    case WYRELOG_E_NOT_FOUND:
    case WYRELOG_E_BUSY:
      set_json_error (msg, 503, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_UNAVAILABLE);
      return;
    case WYRELOG_E_CONFLICT:
      set_json_error (msg, 409, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_CONFLICT);
      return;
    case WYRELOG_E_INVALID:
      set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
      return;
    case WYRELOG_E_AUTH:
      set_json_error (msg, 403, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED);
      return;
    default:
      set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED);
      return;
  }
}

static void
service_credential_issue_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    service_credential_handoff_log_refusal ("wr.service_credential.manage",
        "issue-http-method");
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  /* The escrow handoff writes the secret to an owner-only publication file on
   * the daemon host; only a loopback caller can own that outcome. */
  if (!wyl_daemon_http_message_has_actual_loopback_transport (msg)) {
    service_credential_handoff_log_refusal ("wr.service_credential.manage",
        "issue-loopback-transport");
    set_json_error (msg, 403, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED);
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  g_autoptr (WylSession) session = NULL;
  gint64 guard_timestamp = 0;
  g_autofree gchar *guard_loc_class = NULL;
  gint64 guard_risk = 0;
  if (!service_principal_management_authorize_session (server, msg, query, ctx,
      "wr.service_credential.manage",
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED, NULL, &actor, &session,
      &guard_timestamp, &guard_loc_class, &guard_risk, NULL))
    return;
  const gchar *decision_request_id = ensure_request_id_header (msg);
  if (path == NULL || path[0] != '/') {
    service_credential_handoff_log_refusal ("wr.service_credential.manage",
        "issue-subject-path");
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  const gchar *tail = strchr (path + 1, '/');
  if (tail == NULL || g_strcmp0 (tail, "/credentials") != 0 || tail == path + 1) {
    service_credential_handoff_log_refusal ("wr.service_credential.manage",
        "issue-subject-path");
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  g_autofree gchar *subject = g_strndup (path + 1,
          (gsize) (tail - (path + 1)));
  if (subject == NULL || subject[0] == '\0') {
    service_credential_handoff_log_refusal ("wr.service_credential.manage",
        "issue-subject-path");
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }

  /* destination and expires_at_us are mandatory: the handoff never
   * server-recomputes an expiry, and the escrow target is caller-chosen. */
  static const WylDaemonHttpStrictJsonField fields[] = {
    {"version", 8, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"tenant", 128, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"request_id", WYL_REQUEST_ID_STRING_LEN,
     WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"destination", 256, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"expires_at_us", 32, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
  };
  g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
  gboolean parsed = wyl_daemon_http_request_body_dup_strict_json_object
        (msg, 4096, fields, G_N_ELEMENTS (fields), values);
  if (!parsed || g_strcmp0 (values[0], "1") != 0
      || g_strcmp0 (values[1], lookup_request_tenant (query)) != 0
      || !service_credential_request_id_is_valid (values[2])) {
    service_credential_handoff_log_refusal ("wr.service_credential.manage",
        "issue-payload-shape-and-binding");
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  gint64 expires_at_us = 0;
  if (!service_credential_parse_expiry (values[4], &expires_at_us)
      || expires_at_us <= 0) {
    service_credential_handoff_log_refusal ("wr.service_credential.manage",
        "issue-expiry");
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }

  WylDaemonServiceCredentialHandoffInputs inputs = {
    .kind = WYL_SERVICE_CREDENTIAL_OPERATION_ISSUE,
    .request_id = values[2],
    .subject_id = subject,
    .tenant_id = values[1],
    .destination = values[3],
    .expires_at_us = expires_at_us,
  };
  service_credential_handoff_emit (msg, ctx, session, actor, values[1],
      guard_timestamp, guard_loc_class, guard_risk, decision_request_id,
      &inputs);
}

typedef struct
{
  GString *json;
  gboolean first;
} ServiceCredentialListJsonCtx;

static wyrelog_error_t
append_service_credential_json (const wyl_service_credential_t *info,
    gpointer user_data)
{
  ServiceCredentialListJsonCtx *ctx = user_data;
  if (ctx == NULL || ctx->json == NULL || info == NULL)
    return WYRELOG_E_INVALID;
  if (!ctx->first)
    g_string_append_c (ctx->json, ',');
  ctx->first = FALSE;
  append_service_credential_json_object (ctx->json, info);
  return WYRELOG_E_OK;
}

static void
service_credential_list_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
  if (g_strcmp0 (soup_server_message_get_method (msg), "GET") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  WylServiceAuthReadLease *read_lease = NULL;
  if (!service_principal_management_authorize (server, msg, query, ctx,
      "wr.service_credential.manage",
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED, NULL, &actor, &read_lease))
    return;

  if (path == NULL || path[0] != '/') {
    if (!service_management_read_release (msg, &read_lease,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED))
      return;
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  const gchar *tail = strchr (path + 1, '/');
  if (tail == NULL || g_strcmp0 (tail, "/credentials") != 0) {
    if (!service_management_read_release (msg, &read_lease,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED))
      return;
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  g_autofree gchar *subject = g_strndup (path + 1,
          (gsize) (tail - (path + 1)));
  if (subject == NULL || subject[0] == '\0') {
    if (!service_management_read_release (msg, &read_lease,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED))
      return;
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  const gchar *tenant = lookup_request_tenant (query);
  g_autoptr (GString) body = g_string_new ("{\"service_credentials\":[");
  ServiceCredentialListJsonCtx json_ctx = {.json = body,.first = TRUE };
  wyrelog_error_t rc = wyl_service_credential_foreach (ctx->handle, subject,
          tenant, append_service_credential_json, &json_ctx);
  if (!service_management_read_release (msg, &read_lease,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED))
    return;
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED);
    return;
  }
  g_string_append (body, "]}");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY,
      body->str, body->len);
}

static void
service_credential_get_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  if (g_strcmp0 (soup_server_message_get_method (msg), "GET") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  WylServiceAuthReadLease *read_lease = NULL;
  if (!service_principal_management_authorize (server, msg, query, ctx,
      "wr.service_credential.manage",
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED, NULL, &actor, &read_lease))
    return;
  if (path == NULL || path[0] != '/' || path[1] == '\0'
      || strchr (path + 1, '/') != NULL) {
    if (!service_management_read_release (msg, &read_lease,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED))
      return;
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  const gchar *credential_id = path + 1;
  wyl_service_credential_t credential = { 0 };
  wyrelog_error_t rc = wyl_service_credential_get (ctx->handle, credential_id,
          &credential);
  if (!service_management_read_release (msg, &read_lease,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED)) {
    wyl_service_credential_clear (&credential);
    return;
  }
  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
    return;
  }
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED);
    return;
  }
  if (g_strcmp0 (credential.tenant_id, lookup_request_tenant (query)) != 0) {
    wyl_service_credential_clear (&credential);
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
    return;
  }
  g_autofree gchar *response = service_credential_build_json (&credential);
  wyl_service_credential_clear (&credential);
  if (response == NULL) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED);
    return;
  }
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY,
      response, strlen (response));
}

static void
service_credential_rotate_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  /* The escrow handoff writes the secret to an owner-only publication file on
   * the daemon host; only a loopback caller can own that outcome. */
  if (!wyl_daemon_http_message_has_actual_loopback_transport (msg)) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED);
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  g_autoptr (WylSession) session = NULL;
  gint64 guard_timestamp = 0;
  g_autofree gchar *guard_loc_class = NULL;
  gint64 guard_risk = 0;
  if (!service_principal_management_authorize_session (server, msg, query, ctx,
      "wr.service_credential.manage",
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED, NULL, &actor, &session,
      &guard_timestamp, &guard_loc_class, &guard_risk, NULL))
    return;
  const gchar *decision_request_id = ensure_request_id_header (msg);
  if (path == NULL || path[0] != '/') {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  const gchar *tail = strstr (path + 1, "/rotate");
  if (tail == NULL || tail[7] != '\0' || tail == path + 1
      || !wyl_service_credential_id_is_canonical (path + 1,
      (gsize) (tail - (path + 1)))) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  g_autofree gchar *credential_id = g_strndup (path + 1,
          (gsize) (tail - (path + 1)));
  /* destination and expires_at_us are mandatory: the handoff never
   * server-recomputes an expiry, and the escrow target is caller-chosen. */
  static const WylDaemonHttpStrictJsonField fields[] = {
    {"version", 8, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"request_id", WYL_REQUEST_ID_STRING_LEN,
     WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"destination", 256, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"expires_at_us", 32, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
  };
  g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
  gboolean parsed = wyl_daemon_http_request_body_dup_strict_json_object
        (msg, 4096, fields, G_N_ELEMENTS (fields), values);
  if (!parsed || g_strcmp0 (values[0], "1") != 0
      || !service_credential_request_id_is_valid (values[1])) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  gint64 expires_at_us = 0;
  if (!service_credential_parse_expiry (values[3], &expires_at_us)
      || expires_at_us <= 0) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  wyl_service_credential_t current = { 0 };
  wyrelog_error_t rc = wyl_service_credential_get (ctx->handle, credential_id,
          &current);
  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
    return;
  }
  if (rc != WYRELOG_E_OK) {
    wyl_service_credential_clear (&current);
    set_json_error (msg, rc == WYRELOG_E_INVALID ? 400 : 500,
        rc == WYRELOG_E_INVALID ? WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID
        : WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED);
    return;
  }
  if (g_strcmp0 (current.tenant_id, lookup_request_tenant (query)) != 0) {
    wyl_service_credential_clear (&current);
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
    return;
  }
  guint64 current_generation = current.generation;
  /* The successor is minted for the retired credential's subject; reuse the
   * subject from this pre-check rather than a second store lookup. */
  g_autofree gchar *rotate_subject = g_strdup (current.subject_id);
  wyl_service_credential_clear (&current);

  WylDaemonServiceCredentialHandoffInputs inputs = {
    .kind = WYL_SERVICE_CREDENTIAL_OPERATION_ROTATE,
    .request_id = values[1],
    .subject_id = rotate_subject,
    .old_credential_id = credential_id,
    .expected_generation = current_generation,
    .expected_generation_is_server_derived = TRUE,
    .destination = values[2],
    .expires_at_us = expires_at_us,
  };
  service_credential_handoff_emit (msg, ctx, session, actor,
      lookup_request_tenant (query), guard_timestamp, guard_loc_class,
      guard_risk, decision_request_id, &inputs);
}

static void
service_credential_revoke_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  if (g_strcmp0 (soup_server_message_get_method (msg), "DELETE") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autoptr (WylSession) session = NULL;
  gint64 guard_timestamp = 0;
  g_autofree gchar *guard_loc_class = NULL;
  gint64 guard_risk = 0;
  if (!service_principal_management_authorize_session (server, msg, query, ctx,
      "wr.service_credential.manage",
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED, &auth, &actor, &session,
      &guard_timestamp, &guard_loc_class, &guard_risk, NULL))
    return;
  if (path == NULL || path[0] != '/' || path[1] == '\0'
      || strchr (path + 1, '/') != NULL
      || !wyl_service_credential_id_is_canonical (path + 1,
      strlen (path + 1))) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  static const WylDaemonHttpStrictJsonField fields[] = {
    {"version", 8, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"request_id", WYL_REQUEST_ID_STRING_LEN,
     WYL_DAEMON_HTTP_STRICT_JSON_STRING},
  };
  g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
  if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 1024, fields,
      G_N_ELEMENTS (fields), values)
      || g_strcmp0 (values[0], "1") != 0
      || !service_credential_request_id_is_valid (values[1])) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }

  wyl_service_credential_t current = { 0 };
  wyrelog_error_t rc = wyl_service_credential_get (ctx->handle, path + 1,
          &current);
  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
    return;
  }
  if (rc != WYRELOG_E_OK) {
    wyl_service_credential_clear (&current);
    set_json_error (msg, rc == WYRELOG_E_INVALID ? 400 : 500,
        rc == WYRELOG_E_INVALID ? WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID
        : WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED);
    return;
  }
  if (g_strcmp0 (current.tenant_id, lookup_request_tenant (query)) != 0) {
    wyl_service_credential_clear (&current);
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
    return;
  }
  wyl_service_credential_clear (&current);

  wyl_service_credential_t revoked = { 0 };
  const gchar *decision_request_id = ensure_request_id_header (msg);
  WylManagementReauthorization reauthorization = {
    .ctx = ctx,
    .handle = ctx->handle,
    .session = session,
    .session_id = auth.session_id,
    .actor = actor,
    .expected_session_tenant = WYL_TENANT_DEFAULT,
    .action = "wr.service_credential.manage",
    .target_tenant = lookup_request_tenant (query),
    .decision_request_id = decision_request_id,
    .require_mfa = TRUE,
    .guard_timestamp = guard_timestamp,
    .guard_loc_class = guard_loc_class,
    .guard_risk = guard_risk,
  };
  wyl_service_credential_mutation_authorization_t authorization = {
    .authorize = management_reauthorize_inside_write,
    .data = &reauthorization,
  };
  wyl_service_credential_revoke_runtime_t revoke_runtime = {
    .registry = ctx->service_auth_registry,
    .authorization = &authorization,
  };
  rc = wyl_service_credential_revoke_with_runtime (ctx->handle, path + 1,
          actor, values[1], &revoke_runtime, &revoked);
  if (rc == WYRELOG_E_INVALID) {
    wyl_service_credential_clear (&revoked);
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  if (rc == WYRELOG_E_CONFLICT) {
    wyl_service_credential_clear (&revoked);
    set_json_error (msg, 409, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_CONFLICT);
    return;
  }
  if (rc == WYRELOG_E_AUTH) {
    wyl_service_credential_clear (&revoked);
    set_json_error (msg, 403, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_DENIED);
    return;
  }
  if (rc == WYRELOG_E_NOT_FOUND) {
    wyl_service_credential_clear (&revoked);
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
    return;
  }
  if (rc == WYRELOG_E_BUSY) {
    wyl_service_credential_clear (&revoked);
    set_json_error (msg, 503, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_UNAVAILABLE);
    return;
  }
  if (rc != WYRELOG_E_OK) {
    wyl_service_credential_clear (&revoked);
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED);
    return;
  }
  g_autofree gchar *response = service_credential_build_json (&revoked);
  wyl_service_credential_clear (&revoked);
  if (response == NULL) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_FAILED);
    return;
  }
#ifdef WYL_TEST_DAEMON_HTTP
  retirement_response_checkpoint_for_test (ctx,
      WYL_DAEMON_RETIREMENT_CREDENTIAL_REVOKE, values[1],
      decision_request_id, response);
#endif
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY,
      response, strlen (response));
}

/* libsoup 3.x delivers the full request path (including the registered prefix)
 * to soup_server_add_handler callbacks; strip this dispatcher's own prefix at a
 * path-segment boundary so the sub-handlers see the stripped remainder they
 * were written for. Returns "" for the bare prefix, "/{rest}" for sub-paths,
 * or NULL if `path` is not under `prefix`. */
static const char *
wyl_daemon_http_strip_route_prefix (const char *path, const char *prefix)
{
  if (path == NULL || prefix == NULL || !g_str_has_prefix (path, prefix))
    return NULL;
  const char *rest = path + strlen (prefix);
  if (rest[0] != '\0' && rest[0] != '/')        /* segment-boundary guard */
    return NULL;
  return rest;
}

typedef enum
{
  WYL_SERVICE_PRINCIPAL_ROUTE_UNKNOWN = 0,
  WYL_SERVICE_PRINCIPAL_ROUTE_COLLECTION,
  WYL_SERVICE_PRINCIPAL_ROUTE_DISABLE,
  WYL_SERVICE_PRINCIPAL_ROUTE_CREDENTIALS,
} WylServicePrincipalRoute;

static WylServicePrincipalRoute
service_principal_route_classify (const gchar *path)
{
  if (g_strcmp0 (path, "") == 0)
    return WYL_SERVICE_PRINCIPAL_ROUTE_COLLECTION;
  if (path == NULL || path[0] != '/' || path[1] == '\0')
    return WYL_SERVICE_PRINCIPAL_ROUTE_UNKNOWN;

  const gchar *tail = strchr (path + 1, '/');
  if (tail == NULL || tail == path + 1)
    return WYL_SERVICE_PRINCIPAL_ROUTE_UNKNOWN;
  if (g_strcmp0 (tail, "/disable") == 0)
    return WYL_SERVICE_PRINCIPAL_ROUTE_DISABLE;
  if (g_strcmp0 (tail, "/credentials") == 0)
    return WYL_SERVICE_PRINCIPAL_ROUTE_CREDENTIALS;
  return WYL_SERVICE_PRINCIPAL_ROUTE_UNKNOWN;
}

typedef enum
{
  WYL_SERVICE_CREDENTIAL_ROUTE_UNKNOWN = 0,
  WYL_SERVICE_CREDENTIAL_ROUTE_ITEM,
  WYL_SERVICE_CREDENTIAL_ROUTE_ROTATE,
} WylServiceCredentialRoute;

static WylServiceCredentialRoute
service_credential_route_classify (const gchar *path)
{
  if (path == NULL || path[0] != '/' || path[1] == '\0')
    return WYL_SERVICE_CREDENTIAL_ROUTE_UNKNOWN;

  const gchar *tail = strchr (path + 1, '/');
  if (tail == NULL)
    return WYL_SERVICE_CREDENTIAL_ROUTE_ITEM;
  if (tail != path + 1 && g_strcmp0 (tail, "/rotate") == 0)
    return WYL_SERVICE_CREDENTIAL_ROUTE_ROTATE;
  return WYL_SERVICE_CREDENTIAL_ROUTE_UNKNOWN;
}

static void
service_credential_management_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  path = wyl_daemon_http_strip_route_prefix (path, "/service-credentials");
  /* Defense-in-depth for a security endpoint: unreachable for any request
   * libsoup actually routes here, since libsoup only dispatches to this
   * callback when the registered prefix matches at a segment boundary (so the
   * strip never returns NULL), but guard the credential path anyway. */
  if (path == NULL) {
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_INVALID);
    return;
  }
  WylServiceCredentialRoute route = service_credential_route_classify (path);
  if (route == WYL_SERVICE_CREDENTIAL_ROUTE_UNKNOWN) {
    set_json_error (msg, 404, "not_found");
    return;
  }

  const gchar *method = soup_server_message_get_method (msg);
  if (route == WYL_SERVICE_CREDENTIAL_ROUTE_ITEM
      && g_strcmp0 (method, "GET") == 0) {
    service_credential_get_handler (server, msg, path, query, user_data);
    return;
  }
  if (route == WYL_SERVICE_CREDENTIAL_ROUTE_ITEM
      && g_strcmp0 (method, "DELETE") == 0) {
    service_credential_revoke_handler (server, msg, path, query, user_data);
    return;
  }
  if (route == WYL_SERVICE_CREDENTIAL_ROUTE_ROTATE
      && g_strcmp0 (method, "POST") == 0) {
    service_credential_rotate_handler (server, msg, path, query, user_data);
    return;
  }
  set_json_error (msg, 405, "method_not_allowed");
}

static void
service_principal_create_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autoptr (WylSession) session = NULL;
  gint64 guard_timestamp = 0;
  g_autofree gchar *guard_loc_class = NULL;
  gint64 guard_risk = 0;
  if (!service_principal_management_authorize_session (server, msg, query, ctx,
      "wr.service_principal.manage",
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_DENIED,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED, &auth, &actor, &session,
      &guard_timestamp, &guard_loc_class, &guard_risk, NULL))
    return;

  SoupMessageBody *request_body = soup_server_message_get_request_body (msg);
  if (request_body == NULL || request_body->data == NULL
      || request_body->length <= 0 || request_body->length > 4096) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }

  static const WylDaemonHttpStrictJsonField fields[] = {
    {"subject_id", 128, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"display_name", 256, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
  };
  g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
  if (!wyl_daemon_http_dup_strict_json_object (request_body->data,
      (gsize) request_body->length, fields,
      G_N_ELEMENTS (fields), values)) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }

  const gchar *subject_id = values[0];
  const gchar *display_name = values[1];
  if (subject_id == NULL || display_name == NULL || subject_id[0] == '\0'
      || display_name[0] == '\0') {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }

  wyl_service_principal_t principal = { 0 };
  const gchar *decision_request_id = ensure_request_id_header (msg);
  WylManagementReauthorization reauthorization = {
    .ctx = ctx,
    .handle = ctx->handle,
    .session = session,
    .session_id = auth.session_id,
    .actor = actor,
    .expected_session_tenant = WYL_TENANT_DEFAULT,
    .action = "wr.service_principal.manage",
    .decision_request_id = decision_request_id,
    .require_mfa = TRUE,
    .guard_timestamp = guard_timestamp,
    .guard_loc_class = guard_loc_class,
    .guard_risk = guard_risk,
  };
  wyl_service_credential_mutation_authorization_t authorization = {
    .authorize = management_reauthorize_inside_write,
    .data = &reauthorization,
  };
  wyl_service_principal_create_runtime_t runtime = {
    .authorization = &authorization,
  };
  wyrelog_error_t rc = wyl_service_principal_create_with_runtime (ctx->handle,
          subject_id, display_name, actor, decision_request_id, &runtime,
          &principal);
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }
  if (rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 409, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_EXISTS);
    return;
  }
  if (rc == WYRELOG_E_AUTH) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_DENIED);
    return;
  }
  if (rc == WYRELOG_E_BUSY) {
    set_json_error (msg, 503, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED);
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED);
    return;
  }

  g_autofree gchar *response = service_principal_build_json (&principal);
  wyl_service_principal_clear (&principal);
  if (response == NULL) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED);
    return;
  }

  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, response, strlen (response));
}

static void
service_principal_list_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "GET") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  WylServiceAuthReadLease *read_lease = NULL;
  if (!service_principal_management_authorize (server, msg, query, ctx,
      "wr.service_principal.manage",
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_DENIED,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED, NULL, &actor, &read_lease))
    return;

  g_autoptr (GString) body = g_string_new ("{\"service_principals\":[");
  ServicePrincipalListJsonCtx json_ctx = {
    .json = body,
    .first = TRUE,
  };
  wyrelog_error_t rc = wyl_service_principal_foreach (ctx->handle,
          append_service_principal_json, &json_ctx);
  if (!service_management_read_release (msg, &read_lease,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED))
    return;
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED);
    return;
  }
  g_string_append (body, "]}");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
service_principal_disable_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *subject_id = NULL;
  if (path == NULL || path[0] != '/') {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }
  const gchar *tail = strchr (path + 1, '/');
  if (tail == NULL || g_strcmp0 (tail, "/disable") != 0) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }
  g_autofree gchar *subject_copy = g_strndup (path + 1,
          (gsize) (tail - (path + 1)));
  subject_id = subject_copy;
  if (subject_id == NULL || subject_id[0] == '\0') {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autoptr (WylSession) session = NULL;
  gint64 guard_timestamp = 0;
  g_autofree gchar *guard_loc_class = NULL;
  gint64 guard_risk = 0;
  if (!service_principal_management_authorize_session (server, msg, query, ctx,
      "wr.service_principal.manage",
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_DENIED,
      WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED, &auth, &actor, &session,
      &guard_timestamp, &guard_loc_class, &guard_risk, NULL))
    return;

  static const WylDaemonHttpStrictJsonField fields[] = {
    {"version", 8, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"request_id", WYL_REQUEST_ID_STRING_LEN,
     WYL_DAEMON_HTTP_STRICT_JSON_STRING},
  };
  g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
  if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 1024, fields,
      G_N_ELEMENTS (fields), values)
      || g_strcmp0 (values[0], "1") != 0
      || !wyl_request_id_is_canonical (values[1])) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }

  wyl_service_principal_t principal = { 0 };
  WylServiceRetirementOutcome retirement = { 0 };
  const gchar *decision_request_id = ensure_request_id_header (msg);
  WylManagementReauthorization reauthorization = {
    .ctx = ctx,
    .handle = ctx->handle,
    .session = session,
    .session_id = auth.session_id,
    .actor = actor,
    .expected_session_tenant = WYL_TENANT_DEFAULT,
    .action = "wr.service_principal.manage",
    .decision_request_id = decision_request_id,
    .require_mfa = TRUE,
    .guard_timestamp = guard_timestamp,
    .guard_loc_class = guard_loc_class,
    .guard_risk = guard_risk,
  };
  wyl_service_credential_mutation_authorization_t authorization = {
    .authorize = management_reauthorize_inside_write,
    .data = &reauthorization,
  };
  wyl_service_principal_disable_runtime_t runtime = {
    .registry = ctx->service_auth_registry,
    .authorization = &authorization,
#ifdef WYL_TEST_DAEMON_HTTP
    .before_invalidation = retirement_latch_fault_for_test,
    .data = ctx,
#endif
  };
  wyrelog_error_t rc = wyl_service_principal_disable_keyed_with_runtime
        (ctx->handle, subject_id, actor, values[1],
          WYL_SERVICE_RETIREMENT_RECEIPT_VERSION, &runtime, &retirement,
          &principal);
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }
  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_NOT_FOUND);
    return;
  }
  if (rc == WYRELOG_E_CONFLICT) {
    set_json_error (msg, 409, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_CONFLICT);
    return;
  }
  if (rc == WYRELOG_E_AUTH) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_DENIED);
    return;
  }
  if (rc == WYRELOG_E_BUSY) {
    set_json_error (msg, 503, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED);
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED);
    return;
  }

  g_autofree gchar *response = service_principal_build_json (&principal);
  wyl_service_principal_clear (&principal);
  if (response == NULL) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_FAILED);
    return;
  }

#ifdef WYL_TEST_DAEMON_HTTP
  retirement_response_checkpoint_for_test (ctx,
      WYL_DAEMON_RETIREMENT_PRINCIPAL_DISABLE, values[1],
      decision_request_id, response);
#endif

  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, response, strlen (response));
}

static void
service_principal_management_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  path = wyl_daemon_http_strip_route_prefix (path, "/service-principals");
  /* Defense-in-depth for a security endpoint: unreachable for any request
   * libsoup actually routes here, since libsoup only dispatches to this
   * callback when the registered prefix matches at a segment boundary (so the
   * strip never returns NULL), but guard the principal path anyway. */
  if (path == NULL) {
    set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_PRINCIPAL_INVALID);
    return;
  }
  WylServicePrincipalRoute route = service_principal_route_classify (path);
  if (route == WYL_SERVICE_PRINCIPAL_ROUTE_UNKNOWN) {
    set_json_error (msg, 404, "not_found");
    return;
  }

  const gchar *method = soup_server_message_get_method (msg);
  if (route == WYL_SERVICE_PRINCIPAL_ROUTE_COLLECTION) {
    if (g_strcmp0 (method, "GET") == 0) {
      service_principal_list_handler (server, msg, path, query, user_data);
      return;
    }
    if (g_strcmp0 (method, "POST") == 0) {
      service_principal_create_handler (server, msg, path, query, user_data);
      return;
    }
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  if (route == WYL_SERVICE_PRINCIPAL_ROUTE_DISABLE
      && g_strcmp0 (method, "POST") == 0) {
    service_principal_disable_handler (server, msg, path, query, user_data);
    return;
  }

  if (route == WYL_SERVICE_PRINCIPAL_ROUTE_CREDENTIALS
      && g_strcmp0 (method, "GET") == 0) {
    service_credential_list_handler (server, msg, path, query, user_data);
    return;
  }

  if (route == WYL_SERVICE_PRINCIPAL_ROUTE_CREDENTIALS
      && g_strcmp0 (method, "POST") == 0) {
    service_credential_issue_handler (server, msg, path, query, user_data);
    return;
  }

  set_json_error (msg, 405, "method_not_allowed");
}

#ifdef WYL_HAS_AUDIT
static wyrelog_error_t
reconcile_audit_query_projection (WylHandle *handle)
{
  return wyl_handle_load_policy_store_audit_events (handle);
}
#endif

#ifdef WYL_HAS_AUDIT
/*
 * Session IDs are non-secret identities, distinct from client credentials.
 * Retain the legacy read-time masking as defense in depth for historical,
 * hash-chained rows. Handles remain stable within one daemon context.
 *
 * Two rules, because neither suffices alone:
 *
 *   - structural: session_state and session_fired_delta_* rows carry the
 *     session id as their subject.  wyl_session_login() commits both before
 *     login_handler registers the session, so a read landing in between would
 *     find nothing to match yet.
 *   - value: any other column equal to a registered session id.  Every
 *     other row that carries one -- a decision at a session resource, a
 *     session-scoped arming -- is written by a request that authenticated
 *     through that registration, before this query ran.
 *
 * The registry is snapshotted on the first value, after the query executed,
 * so no row it returned can belong to a session registered later outside
 * the structural rule.  Ids of sessions that are gone are not credentials
 * and stay as stored.  The row id is never rewritten (clients parse it);
 * one colliding with a live session id refuses the whole read.
 */
typedef struct
{
  WylDaemonHttpContext *ctx;
  GHashTable *live_sessions;
} AuditSessionRedactor;

static gchar *
audit_session_handle (WylDaemonHttpContext *ctx, const gchar *session_id)
{
  guint8 digest[8];
  crypto_generichash (digest, sizeof digest, (const guint8 *) session_id,
      strlen (session_id), ctx->audit_session_handle_key,
      sizeof ctx->audit_session_handle_key);
  GString *handle = g_string_new ("session#");
  for (gsize i = 0; i < sizeof digest; i++)
    g_string_append_printf (handle, "%02x", digest[i]);
  return g_string_free (handle, FALSE);
}

static wyrelog_error_t
audit_session_redact (const gchar *column, const gchar *row_action,
    const gchar *value, gchar **out_replacement, gpointer user_data)
{
  AuditSessionRedactor *redactor = user_data;
  if (redactor->live_sessions == NULL) {
    WylDaemonHttpContext *ctx = redactor->ctx;
    redactor->live_sessions = g_hash_table_new_full (g_str_hash, g_str_equal,
            (GDestroyNotify) wyl_sensitive_string_free, NULL);
    g_mutex_lock (&ctx->lock);
    GHashTableIter iter;
    gpointer key = NULL;
    g_hash_table_iter_init (&iter, ctx->sessions_by_id);
    while (g_hash_table_iter_next (&iter, &key, NULL))
      g_hash_table_add (redactor->live_sessions, g_strdup (key));
    g_mutex_unlock (&ctx->lock);
  }

  gboolean live = g_hash_table_contains (redactor->live_sessions, value);
  if (g_strcmp0 (column, "id") == 0)
    return live ? WYRELOG_E_POLICY : WYRELOG_E_OK;
  gboolean structural = g_strcmp0 (column, "subject_id") == 0
      && (g_strcmp0 (row_action, "session_state") == 0
      || g_str_has_prefix (row_action != NULL ? row_action : "",
      "session_fired_delta_"));
  if ((structural || live) && !wyl_audit_is_session_handle (value))
    *out_replacement = audit_session_handle (redactor->ctx, value);
  return WYRELOG_E_OK;
}
#endif

static void
audit_events_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;

  if (!require_method (msg, "GET"))
    return;

#ifdef WYL_HAS_AUDIT
  const gchar *filter = NULL;
  if (query != NULL)
    filter = g_hash_table_lookup (query, "filter");

  WylDaemonHttpContext *ctx = user_data;
  /* This returns the profile-wide audit stream. The store rejects any
   * snapshot combining a default-scope audit reader with incompatible control
   * authority at any scope; every supported mutation validates before commit,
   * and engine open/reload validates before publication. The decision against
   * that published policy snapshot is the request's authorization point, so a
   * later revocation does not cancel an already-authorized in-flight query. */
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.audit.read", WYL_TENANT_DEFAULT, "audit_auth_required",
      "invalid_audit_auth", "audit_denied", "audit_auth_failed", NULL))
    return;

  WylHandle *handle = ctx->handle;
  g_autofree gchar *body = NULL;
  AuditSessionRedactor redactor = {.ctx = ctx };
  wyrelog_error_t rc = reconcile_audit_query_projection (handle);
  if (rc == WYRELOG_E_OK)
    rc = wyl_audit_conn_query_events_json_redacted
          (wyl_handle_get_audit_conn (handle), filter, audit_session_redact,
            &redactor, &body);
  g_clear_pointer (&redactor.live_sessions, g_hash_table_unref);
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, "invalid_filter");
    return;
  }
  if (rc == WYRELOG_E_POLICY) {
    /* A row id equal to a live session id: refuse rather than drop it. */
    set_json_error (msg, 500, "audit_query_failed");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    mark_runtime_audit_degraded (ctx->runtime, rc);
    set_json_error (msg, 500, "audit_query_failed");
    return;
  }
#else
  (void) query;
  (void) user_data;
  const gchar *body = "[]";
#endif

  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body, strlen (body));
}

/*
 * Success for a policy mutation, carrying whether a durable row actually
 * changed (#1033).
 *
 * "ok":true alone told an operator nothing: a revoke naming a mistyped
 * subject answered exactly like one that removed a real grant, which is the
 * direction where believing the wrong thing matters.  Reporting whether the
 * subject is a known principal was the obvious alternative and does not work
 * -- a role grant to a typo creates the very membership row that makes the
 * subject "known", so the follow-up mistyped revoke would report it as
 * known, and any anonymous login materialises a principal row for any name.
 * Whether a row changed is a fact about the store, identical in meaning on
 * every route, and not something a caller can arrange.
 *
 * A separate function rather than a flag on set_json_ok: that one is the
 * terminal WRITE helper for every other handler in the daemon, and its body
 * is frozen.
 */
static void
set_policy_mutation_ok_json (SoupServerMessage *msg, gboolean changed)
{
  if (wyl_daemon_policy_write_finalize_for_response (msg, 200,
      "success") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  g_autofree gchar *body = g_strdup_printf ("{\"ok\":true,\"changed\":%s}",
          changed ? "true" : "false");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body, strlen (body));
}

static void
set_json_ok (SoupServerMessage *msg)
{
  if (wyl_daemon_policy_write_finalize_for_response (msg, 200,
      "success") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  const gchar *body = "{\"ok\":true}";
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body, strlen (body));
}

static gboolean
wyl_daemon_policy_write_prepare_success_response (SoupServerMessage *msg)
{
  if (wyl_daemon_policy_write_finalize_for_response (msg, 200,
      "success") == WYRELOG_E_OK)
    return TRUE;
  set_json_error (msg, 500, "policy_write_cleanup_failed");
  return FALSE;
}

static const gchar *
lookup_required_query_string (GHashTable *query, const gchar *name)
{
  const gchar *value = NULL;
  if (query != NULL)
    value = g_hash_table_lookup (query, name);
  if (value == NULL || value[0] == '\0')
    return NULL;
  return value;
}

typedef struct
{
  GString *json;
  gboolean first;
  wyl_policy_store_t *store;
} TenantListJsonCtx;

static wyrelog_error_t
append_tenant_json (const gchar *tenant_id, gboolean sealed, gpointer user_data)
{
  TenantListJsonCtx *ctx = user_data;
  (void) sealed;
  WylPolicyTenantAuthorityRecord *record = NULL;
  wyrelog_error_t rc = wyl_policy_store_read_tenant_authority (ctx->store, tenant_id, &record);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!ctx->first)
    g_string_append_c (ctx->json, ',');
  ctx->first = FALSE;
  g_string_append (ctx->json, "{\"tenant\":");
  append_json_string (ctx->json, tenant_id);
  g_string_append_printf (ctx->json, ",\"sealed\":%s",
      record->sealed_compatibility ? "true" : "false");
  g_string_append (ctx->json, ",\"owner\":");
  append_json_string (ctx->json, record->owner_subject_id);
  g_string_append (ctx->json, ",");
  append_json_nullable_string (ctx->json, "sealed_by_capacity", record->sealed_by_capacity);
  g_string_append_c (ctx->json, '}');
  wyl_policy_tenant_authority_record_free (record);
  return WYRELOG_E_OK;
}

static void
set_tenant_mutation_json (SoupServerMessage *msg, WylDaemonHttpContext *ctx,
    const gchar *tenant, gboolean changed, const gchar *caller_request_id,
    const gchar *decision_request_id)
{
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return;
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"tenant\":");
  append_json_string (body, tenant);
  g_string_append_printf (body, ",\"changed\":%s}", changed ? "true" : "false");
#ifdef WYL_TEST_DAEMON_HTTP
  if (caller_request_id != NULL)
    retirement_response_checkpoint_for_test (ctx,
        WYL_DAEMON_RETIREMENT_TENANT_SEAL, caller_request_id,
        decision_request_id, body->str);
#else
  (void) ctx;
  (void) caller_request_id;
  (void) decision_request_id;
#endif
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static gboolean
tenant_scope_is_allowed (const gchar *tenant, const gchar *scope)
{
  if (g_strcmp0 (tenant, WYL_TENANT_DEFAULT) == 0)
    return TRUE;
  return g_strcmp0 (tenant, scope) == 0;
}

typedef struct
{
  const gchar *tenant;
  const gchar *creator_subject;
  WylManagementReauthorization *authorization;
  gboolean create;
  const WylPolicyTenantAuthorityRecord *coordinated;
  gboolean *changed;
  gboolean expected_active;
  const WylAuditEvent *audit_event;
  const gchar *audit_id;
#ifdef WYL_TEST_DAEMON_HTTP
  gboolean fail_audit_insert;
  gboolean fail_audit_append;
  gboolean fail_creator_grant;
  gboolean fail_creator_event;
  gboolean fail_creator_receipt_verification;
  gboolean verify_opposite_state;
#endif
} TenantLifecyclePublication;

static wyrelog_error_t
mutate_tenant_lifecycle_publication (wyl_policy_store_t *store, gpointer data)
{
  TenantLifecyclePublication *publication = data;
  if (publication->create && publication->authorization != NULL) {
    if (!management_session_matches_live (publication->authorization->session,
        publication->authorization->session_id, publication->creator_subject,
        WYL_TENANT_DEFAULT, TRUE))
      return WYRELOG_E_AUTH;
    wyl_audit_event_set_deny_reason ((WylAuditEvent *) publication->audit_event,
        publication->authorization->acting_capacity);
  }
  if (!publication->create && publication->authorization != NULL) {
    wyrelog_error_t auth_rc = management_session_matches_live (
      publication->authorization->session, publication->authorization->session_id,
      publication->creator_subject, WYL_TENANT_DEFAULT, TRUE) ? WYRELOG_E_OK : WYRELOG_E_AUTH;
    if (auth_rc != WYRELOG_E_OK)
      return auth_rc;
    WylPolicyTenantAuthorityRecord *record = NULL;
    auth_rc = wyl_policy_store_read_tenant_authority (store, publication->tenant, &record);
    if (auth_rc != WYRELOG_E_OK)
      return auth_rc;
    if (g_strcmp0 (publication->authorization->acting_capacity, "system_admin") != 0
        && (g_strcmp0 (record->owner_subject_id, publication->creator_subject) != 0
        || (record->sealed_compatibility && g_strcmp0 (record->sealed_by_capacity, "owner") != 0))) {
      wyl_policy_tenant_authority_record_free (record);
      return WYRELOG_E_AUTH;
    }
    wyl_audit_event_set_deny_reason ((WylAuditEvent *) publication->audit_event,
        publication->authorization->acting_capacity);
    wyl_audit_event_set_deny_origin ((WylAuditEvent *) publication->audit_event,
        record->sealed_by_capacity);
    wyl_policy_tenant_authority_record_free (record);
  }
  wyrelog_error_t rc = publication->create ?
      wyl_policy_store_create_tenant (store, publication->tenant,
          publication->creator_subject, publication->changed) :
      publication->coordinated != NULL ?
      wyl_policy_store_tenant_lifecycle_coordinated (store, NULL, publication->coordinated,
          FALSE, publication->changed) :
      wyl_policy_store_set_tenant_sealed_full (store, publication->tenant,
          FALSE, publication->changed);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_tenant_is_active (store, publication->tenant,
            &publication->expected_active);
  if (rc != WYRELOG_E_OK || !*publication->changed)
    return rc;

  if (publication->create) {
#ifdef WYL_TEST_DAEMON_HTTP
    if (publication->fail_creator_grant)
      return WYRELOG_E_IO;
#endif
    rc = wyl_policy_store_grant_role_membership (store,
            publication->creator_subject, "wr.system_admin", publication->tenant);
    if (rc != WYRELOG_E_OK)
      return rc;
#ifdef WYL_TEST_DAEMON_HTTP
    if (publication->fail_creator_event)
      return WYRELOG_E_IO;
#endif
    rc = wyl_policy_store_append_role_membership_event (store,
            publication->creator_subject, "wr.system_admin", publication->tenant,
            "grant");
    if (rc != WYRELOG_E_OK)
      return rc;
  }

#ifdef WYL_TEST_DAEMON_HTTP
  if (publication->fail_audit_insert)
    return WYRELOG_E_IO;
#endif

  const WylAuditEvent *event = publication->audit_event;
  gboolean inserted = FALSE;
  rc = wyl_policy_store_record_audit_intention_full (store,
          publication->audit_id, wyl_audit_event_get_created_at_us (event),
          wyl_audit_event_get_subject_id (event),
          wyl_audit_event_get_action (event),
          wyl_audit_event_get_resource_id (event),
          wyl_audit_event_get_deny_reason (event),
          wyl_audit_event_get_deny_origin (event),
          wyl_audit_event_get_request_id (event),
          wyl_audit_event_get_decision (event), &inserted);
#ifdef WYL_TEST_DAEMON_HTTP
  if (rc == WYRELOG_E_OK && publication->fail_audit_append)
    return WYRELOG_E_IO;
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_append_audit_event_full (store,
            publication->audit_id, wyl_audit_event_get_created_at_us (event),
            wyl_audit_event_get_subject_id (event),
            wyl_audit_event_get_action (event),
            wyl_audit_event_get_resource_id (event),
            wyl_audit_event_get_deny_reason (event),
            wyl_audit_event_get_deny_origin (event),
            wyl_audit_event_get_request_id (event),
            wyl_audit_event_get_decision (event), &inserted);
  return rc;
}

static wyrelog_error_t
verify_tenant_lifecycle_symbol_row (WylEngineVerification *verification,
    const gchar *relation, const gchar *const *symbols, gsize ncols,
    gboolean expected)
{
  g_autofree gint64 *row = g_new0 (gint64, ncols);
  for (guint i = 0; i < ncols; i++) {
    wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
            symbols[i], &row[i]);
    if (rc == WYRELOG_E_NOT_FOUND && !expected)
      return WYRELOG_E_OK;
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  gboolean found = FALSE;
  wyrelog_error_t rc = wyl_engine_verification_contains (verification,
          relation, row, ncols, &found);
  if (rc != WYRELOG_E_OK)
    return rc;
  return found == expected ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

/* These projected audit/state relations use column zero as their unique key.
 * Check all rows for that key: a single full-tuple contains() probe cannot
 * detect an additional row carrying a different value. */
static wyrelog_error_t
verify_tenant_lifecycle_keyed_row (WylEngineVerification *verification,
    const gchar *relation, const gchar *const *symbols, gsize ncols,
    gboolean expected)
{
  if (symbols == NULL || ncols == 0)
    return WYRELOG_E_INVALID;
  g_autofree gint64 *row = g_new0 (gint64, ncols);
  if (!expected) {
    wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
            symbols[0], &row[0]);
    if (rc == WYRELOG_E_NOT_FOUND)
      return WYRELOG_E_OK;
    if (rc != WYRELOG_E_OK)
      return rc;
    gboolean absent = FALSE;
    rc = wyl_engine_verification_has_no_keyed_row (verification, relation,
            row[0], &absent);
    if (rc != WYRELOG_E_OK)
      return rc;
    return absent ? WYRELOG_E_OK : WYRELOG_E_POLICY;
  }
  for (gsize i = 0; i < ncols; i++) {
    wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
            symbols[i], &row[i]);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  gboolean exact = FALSE;
  wyrelog_error_t rc = wyl_engine_verification_has_exact_keyed_row
        (verification, relation, row[0], row, ncols, &exact);
  if (rc != WYRELOG_E_OK)
    return rc;
  return exact ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t
verify_tenant_lifecycle_input_row (WylEngineVerification *verification,
    const gchar *relation, const gchar *const *symbols, gsize ncols,
    gboolean expected)
{
  g_autofree gint64 *row = g_new0 (gint64, ncols);
  for (gsize i = 0; i < ncols; i++) {
    wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
            symbols[i], &row[i]);
    if (rc == WYRELOG_E_NOT_FOUND && !expected)
      return WYRELOG_E_OK;
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  gboolean exact = FALSE;
  wyrelog_error_t rc = wyl_engine_verification_has_exact_input_row
        (verification, relation, row, ncols, expected, &exact);
  if (rc != WYRELOG_E_OK)
    return rc;
  return exact ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t
verify_tenant_creator_anchor (WylEngineVerification *verification,
    const gchar *creator_subject, const gchar *tenant,
    gboolean force_receipt_missing)
{
  const gchar *membership[] = {
    creator_subject, "wr.system_admin", tenant,
  };
  gint64 member_row[G_N_ELEMENTS (membership)] = { 0 };
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (guint i = 0; rc == WYRELOG_E_OK && i < G_N_ELEMENTS (membership); i++)
    rc = wyl_engine_verification_lookup_symbol (verification, membership[i],
            &member_row[i]);
  gboolean exact_member = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_has_exact_accepted_member_of (verification,
            member_row, &exact_member);
  if (rc == WYRELOG_E_OK && force_receipt_missing)
    exact_member = FALSE;
  if (rc == WYRELOG_E_OK && !exact_member)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = verify_tenant_lifecycle_symbol_row (verification,
            "effective_member", membership, G_N_ELEMENTS (membership), TRUE);

  static const gchar *permissions[] = {
    "wr.policy.write",
    "wr.policy.grant_role",
  };
  for (guint i = 0; rc == WYRELOG_E_OK && i < G_N_ELEMENTS (permissions); i++) {
    const gchar *permission[] = {
      creator_subject, permissions[i], tenant,
    };
    rc = verify_tenant_lifecycle_symbol_row (verification,
            "has_permission", permission, G_N_ELEMENTS (permission), TRUE);
  }
  return rc;
}

static wyrelog_error_t
verify_active_tenant_publication (WylEngineVerification *verification,
    gpointer data)
{
  TenantLifecyclePublication *publication = data;
  gint64 tenant = 0;
  gint64 active = 0;
  gint64 accepted = 0;
  wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
          publication->tenant, &tenant);
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_lookup_symbol (verification,
#ifdef WYL_TEST_DAEMON_HTTP
            publication->verify_opposite_state ?
            (publication->expected_active ? "closed" : "active") :
#endif
            (publication->expected_active ? "active" : "closed"), &active);
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_get_accepted_session_state (verification,
            tenant, &accepted);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (accepted != active)
    return WYRELOG_E_POLICY;
  if (!*publication->changed)
    return WYRELOG_E_OK;
  if (publication->create) {
    rc = verify_tenant_creator_anchor (verification,
            publication->creator_subject, publication->tenant,
#ifdef WYL_TEST_DAEMON_HTTP
            publication->fail_creator_receipt_verification
#else
            FALSE
#endif
            );
    if (rc != WYRELOG_E_OK)
      return rc;
  }

  gint64 event_row[] = {
    0, wyl_audit_event_get_created_at_us (publication->audit_event), 0,
  };
  rc = wyl_engine_verification_lookup_symbol (verification,
          publication->audit_id, &event_row[0]);
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_lookup_symbol (verification, "allow",
            &event_row[2]);
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean exact_event = FALSE;
  rc = wyl_engine_verification_has_exact_keyed_row (verification,
          "audit_event", event_row[0], event_row, G_N_ELEMENTS (event_row),
          &exact_event);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!exact_event)
    return WYRELOG_E_POLICY;
  gboolean exact_input = FALSE;
  rc = wyl_engine_verification_has_exact_input_row (verification,
          "audit_event_input", event_row, G_N_ELEMENTS (event_row), TRUE,
          &exact_input);
  if (rc != WYRELOG_E_OK || !exact_input)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  g_autofree gchar *audit_id = wyl_audit_event_dup_id_string
        (publication->audit_event);
  rc = wyl_engine_verification_verify_audit_event (verification, audit_id,
          wyl_audit_event_get_created_at_us (publication->audit_event), TRUE,
          wyl_audit_event_get_subject_id (publication->audit_event),
          wyl_audit_event_get_action (publication->audit_event),
          wyl_audit_event_get_resource_id (publication->audit_event),
          wyl_audit_event_get_deny_reason (publication->audit_event),
          wyl_audit_event_get_deny_origin (publication->audit_event),
          wyl_audit_event_get_request_id (publication->audit_event));
  if (rc != WYRELOG_E_OK)
    return rc;
  const gchar *relations[] = {
    "audit_event_subject",
    "audit_event_action",
    "audit_event_resource",
    "audit_event_request_id",
  };
  const gchar *values[] = {
    wyl_audit_event_get_subject_id (publication->audit_event),
    wyl_audit_event_get_action (publication->audit_event),
    wyl_audit_event_get_resource_id (publication->audit_event),
    wyl_audit_event_get_request_id (publication->audit_event),
  };
  for (guint i = 0; i < G_N_ELEMENTS (relations); i++) {
    const gchar *row[] = { publication->audit_id, values[i] };
    g_autofree gchar *input_relation = g_strconcat (relations[i], "_input",
            NULL);
    gint64 input_row[] = { event_row[0], 0 };
    rc = wyl_engine_verification_lookup_symbol (verification, values[i],
            &input_row[1]);
    if (rc == WYRELOG_E_OK)
      rc = wyl_engine_verification_has_exact_input_row (verification,
              input_relation, input_row, G_N_ELEMENTS (input_row), TRUE,
              &exact_input);
    if (rc != WYRELOG_E_OK || !exact_input)
      return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
    rc = verify_tenant_lifecycle_keyed_row (verification, relations[i], row,
            G_N_ELEMENTS (row), TRUE);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  const gchar *optional_audit_relations[] = {
    "audit_event_deny_reason",
    "audit_event_deny_origin",
  };
  for (guint i = 0; i < G_N_ELEMENTS (optional_audit_relations); i++) {
    const gchar *value = i == 0 ? wyl_audit_event_get_deny_reason (publication->audit_event)
        : wyl_audit_event_get_deny_origin (publication->audit_event);
    if (value != NULL) {
      const gchar *row[] = { publication->audit_id, value };
      rc = verify_tenant_lifecycle_keyed_row (verification, optional_audit_relations[i], row, 2, TRUE);
      if (rc != WYRELOG_E_OK)
        return rc;
      continue;
    }
    gboolean absent = FALSE;
    rc = wyl_engine_verification_has_no_keyed_row (verification,
            optional_audit_relations[i], event_row[0], &absent);
    if (rc != WYRELOG_E_OK || !absent)
      return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  }
  return WYRELOG_E_OK;
}

static wyrelog_error_t
verify_absent_tenant_create_publication (WylEngineVerification *verification,
    gpointer data)
{
  TenantLifecyclePublication *publication = data;
  const gchar *tenant_states[][2] = {
    {publication->tenant, "active"},
    {publication->tenant, "closed"},
  };
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (guint i = 0; rc == WYRELOG_E_OK && i < G_N_ELEMENTS (tenant_states); i++) {
    rc = verify_tenant_lifecycle_keyed_row (verification, "session_state",
            tenant_states[i], G_N_ELEMENTS (tenant_states[i]), FALSE);
    if (rc == WYRELOG_E_OK)
      rc = verify_tenant_lifecycle_input_row (verification, "session_state",
              tenant_states[i], G_N_ELEMENTS (tenant_states[i]), FALSE);
  }
  const gchar *membership[] = {
    publication->creator_subject, "wr.system_admin", publication->tenant,
  };
  if (rc == WYRELOG_E_OK)
    rc = verify_tenant_lifecycle_input_row (verification, "member_of",
            membership, G_N_ELEMENTS (membership), FALSE);
  if (rc == WYRELOG_E_OK)
    rc = verify_tenant_lifecycle_symbol_row (verification,
            "effective_member", membership, G_N_ELEMENTS (membership), FALSE);
  static const gchar *permissions[] = {
    "wr.policy.write",
    "wr.policy.grant_role",
  };
  for (guint i = 0; rc == WYRELOG_E_OK && i < G_N_ELEMENTS (permissions); i++) {
    const gchar *permission[] = {
      publication->creator_subject, permissions[i], publication->tenant,
    };
    rc = verify_tenant_lifecycle_symbol_row (verification, "has_permission",
            permission, G_N_ELEMENTS (permission), FALSE);
  }
  gint64 audit_key = 0;
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_lookup_symbol (verification,
            publication->audit_id, &audit_key);
  /* If this publication's audit id was never interned, no row in any of the
   * keyed audit relations can reference it. That is the expected proof for an
   * absent-create repair, whose contract explicitly removes the audit event. */
  if (rc == WYRELOG_E_NOT_FOUND)
    return WYRELOG_E_OK;
  if (rc != WYRELOG_E_OK)
    return rc;
  const gchar *audit_relations[] = {
    "audit_event",
    "audit_event_subject",
    "audit_event_action",
    "audit_event_resource",
    "audit_event_request_id",
    "audit_event_deny_reason",
    "audit_event_deny_origin",
  };
  const gchar *audit_input_relations[] = {
    "audit_event_input",
    "audit_event_subject_input",
    "audit_event_action_input",
    "audit_event_resource_input",
    "audit_event_request_id_input",
    "audit_event_deny_reason_input",
    "audit_event_deny_origin_input",
  };
  for (guint i = 0; i < G_N_ELEMENTS (audit_input_relations); i++) {
    gboolean absent = FALSE;
    rc = wyl_engine_verification_has_no_input_key (verification,
            audit_input_relations[i], audit_key, &absent);
    if (rc != WYRELOG_E_OK || !absent)
      return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  }
  for (guint i = 0; rc == WYRELOG_E_OK
      && i < G_N_ELEMENTS (audit_relations); i++) {
    gboolean absent = FALSE;
    rc = wyl_engine_verification_has_no_keyed_row (verification,
            audit_relations[i], audit_key, &absent);
    if (rc == WYRELOG_E_OK && !absent)
      rc = WYRELOG_E_POLICY;
  }
  return rc;
}

typedef enum
{
  WYL_TENANT_RECOVERY_CLAIM_NONE = 0,
  WYL_TENANT_RECOVERY_CLAIM_MATCHED,
  WYL_TENANT_RECOVERY_CLAIM_BUSY,
  WYL_TENANT_RECOVERY_CLAIM_MISMATCH,
} WylTenantRecoveryClaimResult;

static WylTenantRecoveryDescriptor *
tenant_recovery_descriptor_new (WylHandle *handle,
    WylTenantRecoveryOperation operation, const gchar *tenant,
    const gchar *creator_subject, const WylAuditEvent *event,
    const gchar *audit_id)
{
  if (!WYL_IS_HANDLE (handle) || tenant == NULL || event == NULL
      || audit_id == NULL)
    return NULL;
  if (operation == WYL_TENANT_RECOVERY_CREATE
      && (creator_subject == NULL
      || g_strcmp0 (creator_subject,
      wyl_audit_event_get_subject_id (event)) != 0
      || g_strcmp0 (wyl_audit_event_get_action (event),
      "tenant_create") != 0
      || g_strcmp0 (wyl_audit_event_get_resource_id (event), tenant) != 0))
    return NULL;
  WylTenantRecoveryDescriptor *descriptor =
      g_new0 (WylTenantRecoveryDescriptor, 1);
  descriptor->ref_count = 1;
#ifdef WYL_TEST_DAEMON_HTTP
  g_atomic_int_inc (&tenant_recovery_descriptor_allocations);
#endif
  descriptor->handle = g_object_ref (handle);
  descriptor->operation = operation;
  descriptor->tenant = g_strdup (tenant);
  descriptor->expected_active = operation != WYL_TENANT_RECOVERY_SEAL;
  if (operation == WYL_TENANT_RECOVERY_CREATE)
    descriptor->creator_subject = g_strdup (creator_subject);
  descriptor->audit_id = g_strdup (audit_id);
  descriptor->audit_created_at_us = wyl_audit_event_get_created_at_us (event);
  descriptor->audit_subject = g_strdup (wyl_audit_event_get_subject_id (event));
  descriptor->audit_action = g_strdup (wyl_audit_event_get_action (event));
  descriptor->audit_resource =
      g_strdup (wyl_audit_event_get_resource_id (event));
  descriptor->audit_deny_reason =
      g_strdup (wyl_audit_event_get_deny_reason (event));
  descriptor->audit_deny_origin =
      g_strdup (wyl_audit_event_get_deny_origin (event));
  descriptor->audit_request_id =
      g_strdup (wyl_audit_event_get_request_id (event));
  descriptor->audit_decision = wyl_audit_event_get_decision (event);
  if (descriptor->tenant == NULL || descriptor->audit_id == NULL
      || descriptor->audit_subject == NULL || descriptor->audit_action == NULL
      || descriptor->audit_resource == NULL
      || descriptor->audit_request_id == NULL
      || (operation == WYL_TENANT_RECOVERY_CREATE
      && descriptor->creator_subject == NULL)) {
    tenant_recovery_descriptor_unref (descriptor);
    return NULL;
  }
  return descriptor;
}

typedef struct
{
  WylDaemonHttpContext *ctx;
  guint64 installed_id;
} WylTenantSealRecoveryLatch;

static WylTenantRecoveryDescriptor *
tenant_seal_recovery_descriptor_new (WylHandle *handle,
    const WylTenantSealPublicationRecovery *recovery)
{
  if (!WYL_IS_HANDLE (handle) || recovery == NULL
      || recovery->receipt_version != WYL_SERVICE_RETIREMENT_RECEIPT_VERSION
      || !wyl_policy_store_tenant_id_is_valid (recovery->tenant_id)
      || !wyl_request_id_is_canonical (recovery->request_id)
      || recovery->actor_subject_id == NULL || recovery->audit_id == NULL
      || recovery->audit_created_at_us <= 0
      || recovery->input_fingerprint == NULL
      || recovery->input_fingerprint_len !=
      WYL_SERVICE_RETIREMENT_FINGERPRINT_BYTES
      || !recovery->invalidation_completed)
    return NULL;
  WylTenantRecoveryDescriptor *descriptor =
      g_new0 (WylTenantRecoveryDescriptor, 1);
  descriptor->ref_count = 1;
#ifdef WYL_TEST_DAEMON_HTTP
  g_atomic_int_inc (&tenant_recovery_descriptor_allocations);
#endif
  descriptor->handle = g_object_ref (handle);
  descriptor->operation = WYL_TENANT_RECOVERY_SEAL;
  descriptor->tenant = g_strdup (recovery->tenant_id);
  descriptor->expected_active = FALSE;
  descriptor->audit_id = g_strdup (recovery->audit_id);
  descriptor->audit_created_at_us = recovery->audit_created_at_us;
  descriptor->audit_subject = g_strdup (recovery->actor_subject_id);
  descriptor->audit_action = g_strdup ("tenant_seal");
  descriptor->audit_deny_origin = g_strdup (recovery->acting_capacity);
  descriptor->audit_resource = g_strdup (recovery->tenant_id);
  descriptor->audit_request_id = g_strdup (recovery->request_id);
  descriptor->audit_decision = WYL_DECISION_ALLOW;
  descriptor->receipt_version = recovery->receipt_version;
  descriptor->receipt_request_id = g_strdup (recovery->request_id);
  descriptor->receipt_actor = g_strdup (recovery->actor_subject_id);
  memcpy (descriptor->receipt_fingerprint, recovery->input_fingerprint,
      sizeof descriptor->receipt_fingerprint);
  descriptor->recorded_lifecycle_generation =
      recovery->tenant_lifecycle_generation;
  descriptor->recorded_sealed_generation = recovery->tenant_sealed_generation;
  descriptor->invalidation_completed = recovery->invalidation_completed;
  if (descriptor->tenant == NULL || descriptor->audit_id == NULL
      || descriptor->audit_subject == NULL || descriptor->audit_action == NULL
      || descriptor->audit_resource == NULL
      || descriptor->audit_request_id == NULL
      || descriptor->receipt_request_id == NULL
      || descriptor->receipt_actor == NULL) {
    tenant_recovery_descriptor_unref (descriptor);
    return NULL;
  }
  return descriptor;
}

static wyrelog_error_t
tenant_recovery_install (WylDaemonHttpContext *ctx,
    WylTenantRecoveryDescriptor *descriptor)
{
  if (ctx == NULL || descriptor == NULL || descriptor->handle != ctx->handle)
    return WYRELOG_E_INVALID;
  g_mutex_lock (&ctx->lock);
  wyrelog_error_t rc = ctx->tenant_recovery == NULL
      ? WYRELOG_E_OK : WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK) {
    descriptor->id = human_refresh_next_nonzero (&ctx->next_tenant_recovery_id);
    ctx->tenant_recovery = g_new0 (WylTenantRecoverySlot, 1);
    ctx->tenant_recovery->descriptor = descriptor;
    ctx->tenant_recovery->state = WYL_TENANT_RECOVERY_PENDING;
  }
  g_mutex_unlock (&ctx->lock);
  return rc;
}

typedef enum
{
  WYL_TENANT_CREATE_FAILED_PUBLICATION_FAIL_CLOSED_UNKNOWN = 0,
  WYL_TENANT_CREATE_FAILED_PUBLICATION_INSTALL_ORIGINAL_DESCRIPTOR,
  WYL_TENANT_CREATE_FAILED_PUBLICATION_REPAIR_ABSENT_PAIR,
} WylTenantCreateFailedPublicationEffect;

static WylPolicyTenantCreateBundle
tenant_create_durable_bundle (const TenantLifecyclePublication *publication)
{
  const WylAuditEvent *event = publication->audit_event;
  return (WylPolicyTenantCreateBundle) {
           .tenant_id = publication->tenant,.creator_subject_id =
               publication->creator_subject,.audit_id =
               publication->audit_id,.audit_created_at_us =
               wyl_audit_event_get_created_at_us (event),.audit_subject_id =
               wyl_audit_event_get_subject_id (event),.audit_action =
               wyl_audit_event_get_action (event),.audit_resource_id =
               wyl_audit_event_get_resource_id (event),.audit_deny_reason =
               wyl_audit_event_get_deny_reason (event),.audit_deny_origin =
               wyl_audit_event_get_deny_origin (event),.audit_request_id =
               wyl_audit_event_get_request_id (event),.audit_decision =
               wyl_audit_event_get_decision (event),
  };
}

static wyrelog_error_t
tenant_create_resolve_failed_publication (WylDaemonHttpContext *ctx,
    WylDaemonPolicyWrite *write, WylEngineSession *engine_session,
    TenantLifecyclePublication *publication,
    WylCommittedPublicationStage stage, wyrelog_error_t publication_rc,
    WylTenantCreateFailedPublicationEffect *out_effect)
{
  if (out_effect != NULL)
    *out_effect = WYL_TENANT_CREATE_FAILED_PUBLICATION_FAIL_CLOSED_UNKNOWN;
  if (ctx == NULL || write == NULL || engine_session == NULL
      || publication == NULL || !publication->create
      || publication->audit_event == NULL || publication->audit_id == NULL
      || out_effect == NULL || publication_rc == WYRELOG_E_OK
      || (stage != WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED
      && stage != WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS))
    return WYRELOG_E_INVALID;

  WylPolicyTenantCreateBundleState bundle_state =
      WYL_POLICY_TENANT_CREATE_BUNDLE_ALL_PRESENT;
  wyrelog_error_t classify_rc = WYRELOG_E_OK;
  if (stage == WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS) {
    WylPolicyTenantCreateBundle bundle =
        tenant_create_durable_bundle (publication);
    classify_rc = wyl_policy_store_classify_tenant_create_bundle
          (write->store, &bundle, &bundle_state);
    if (classify_rc != WYRELOG_E_OK) {
      (void) wyl_handle_fail_committed_engine_projection (engine_session,
          classify_rc);
      return classify_rc;
    }
  }

  if (bundle_state == WYL_POLICY_TENANT_CREATE_BUNDLE_ALL_PRESENT) {
    WylTenantRecoveryDescriptor *descriptor =
        tenant_recovery_descriptor_new (ctx->handle,
            WYL_TENANT_RECOVERY_CREATE, publication->tenant,
            publication->creator_subject, publication->audit_event,
            publication->audit_id);
    wyrelog_error_t install_rc = descriptor != NULL
        ? tenant_recovery_install (ctx, descriptor) : WYRELOG_E_NOMEM;
    if (install_rc != WYRELOG_E_OK)
      tenant_recovery_descriptor_unref (descriptor);
    if (install_rc != WYRELOG_E_OK)
      return install_rc;
    *out_effect =
        WYL_TENANT_CREATE_FAILED_PUBLICATION_INSTALL_ORIGINAL_DESCRIPTOR;
    return publication_rc;
  }

  if (bundle_state == WYL_POLICY_TENANT_CREATE_BUNDLE_ALL_ABSENT) {
    if (wyl_handle_engine_pair_is_poisoned (ctx->handle)) {
      guint64 generation = 0;
      wyrelog_error_t repair_rc = wyl_handle_policy_store_capture_generation
            (ctx->handle, write->store, &generation);
      if (repair_rc == WYRELOG_E_OK)
        repair_rc = wyl_engine_session_repair_committed_publication
              (engine_session, write->lease, write->store, generation,
                verify_absent_tenant_create_publication, publication);
      if (repair_rc != WYRELOG_E_OK)
        return repair_rc;
    }
    *out_effect = WYL_TENANT_CREATE_FAILED_PUBLICATION_REPAIR_ABSENT_PAIR;
    return publication_rc;
  }

  (void) wyl_handle_fail_committed_engine_projection (engine_session,
      publication_rc);
  return publication_rc;
}

#ifdef WYL_TEST_DAEMON_HTTP
wyrelog_error_t
wyl_daemon_http_resolve_tenant_create_outcome_for_test (SoupServer *server,
    const WylDaemonTenantCreateOutcomeBundle *bundle,
    WylDaemonTenantCreateOutcomeEffect *out_effect)
{
  if (out_effect != NULL)
    *out_effect = WYL_DAEMON_TENANT_CREATE_OUTCOME_FAIL_CLOSED_UNKNOWN;
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || bundle == NULL
      || !wyl_policy_store_tenant_id_is_valid (bundle->tenant_id)
      || bundle->creator_subject_id == NULL || bundle->audit_id == NULL
      || out_effect == NULL
      || g_strcmp0 (bundle->creator_subject_id,
      bundle->audit_subject_id) != 0
      || g_strcmp0 (bundle->tenant_id, bundle->audit_resource_id) != 0
      || g_strcmp0 (bundle->audit_action, "tenant_create") != 0)
    return WYRELOG_E_INVALID;

  g_autoptr (WylAuditEvent) event = NULL;
  wyrelog_error_t rc = wyl_audit_event_new_from_fields (bundle->audit_id,
          bundle->audit_created_at_us, bundle->audit_subject_id,
          bundle->audit_action, bundle->audit_resource_id,
          bundle->audit_deny_reason, bundle->audit_deny_origin,
          bundle->audit_request_id, bundle->audit_decision, &event);
  if (rc != WYRELOG_E_OK)
    return rc;

  gboolean changed = FALSE;
  TenantLifecyclePublication publication = {
    .tenant = bundle->tenant_id,
    .creator_subject = bundle->creator_subject_id,
    .create = TRUE,
    .changed = &changed,
    .audit_event = event,
    .audit_id = bundle->audit_id,
  };
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  rc = wyl_daemon_policy_write_acquire (ctx, NULL,
          WYL_DAEMON_POLICY_WRITE_OWNER_TENANT, &write);

  g_autoptr (WylEngineSession) engine_session = NULL;
  if (rc == WYRELOG_E_OK) {
    engine_session = wyl_engine_session_acquire (ctx->handle);
    if (engine_session == NULL)
      rc = WYRELOG_E_BUSY;
  }
  WylTenantCreateFailedPublicationEffect effect =
      WYL_TENANT_CREATE_FAILED_PUBLICATION_FAIL_CLOSED_UNKNOWN;
  if (rc == WYRELOG_E_OK) {
    wyrelog_error_t resolved_rc = tenant_create_resolve_failed_publication
          (ctx, &write, engine_session, &publication,
            WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS, WYRELOG_E_IO, &effect);
    rc = resolved_rc == WYRELOG_E_IO ? WYRELOG_E_OK : resolved_rc;
  }
  if (rc == WYRELOG_E_OK) {
    switch (effect) {
      case WYL_TENANT_CREATE_FAILED_PUBLICATION_INSTALL_ORIGINAL_DESCRIPTOR:
        *out_effect =
            WYL_DAEMON_TENANT_CREATE_OUTCOME_INSTALL_ORIGINAL_DESCRIPTOR;
        break;
      case WYL_TENANT_CREATE_FAILED_PUBLICATION_REPAIR_ABSENT_PAIR:
        *out_effect = WYL_DAEMON_TENANT_CREATE_OUTCOME_REPAIR_ABSENT_PAIR;
        break;
      case WYL_TENANT_CREATE_FAILED_PUBLICATION_FAIL_CLOSED_UNKNOWN:
        *out_effect = WYL_DAEMON_TENANT_CREATE_OUTCOME_FAIL_CLOSED_UNKNOWN;
        break;
      default:
        rc = WYRELOG_E_INTERNAL;
        break;
    }
  }
  g_clear_pointer (&engine_session, wyl_engine_session_release);
  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
    rc = wyl_daemon_policy_write_finish_result (&write, rc);
  return rc;
}

#endif

static wyrelog_error_t
tenant_seal_recovery_retain (const WylTenantSealPublicationRecovery *recovery,
    gpointer data)
{
  WylTenantSealRecoveryLatch *latch = data;
  if (latch == NULL || latch->ctx == NULL || latch->installed_id != 0)
    return WYRELOG_E_INVALID;
  WylDaemonHttpContext *ctx = latch->ctx;
  WylTenantRecoveryDescriptor *descriptor =
      tenant_seal_recovery_descriptor_new (ctx->handle, recovery);
  if (descriptor == NULL)
    return WYRELOG_E_NOMEM;
  wyrelog_error_t rc = tenant_recovery_install (ctx, descriptor);
  if (rc == WYRELOG_E_OK) {
    latch->installed_id = descriptor->id;
#ifdef WYL_TEST_DAEMON_HTTP
    void (*checkpoint) (gpointer data) = NULL;
    gpointer checkpoint_data = NULL;
    g_mutex_lock (&ctx->lock);
    checkpoint = ctx->tenant_recovery_install_checkpoint;
    checkpoint_data = ctx->tenant_recovery_install_checkpoint_data;
    ctx->tenant_recovery_install_checkpoint = NULL;
    ctx->tenant_recovery_install_checkpoint_data = NULL;
    g_mutex_unlock (&ctx->lock);
    if (checkpoint != NULL)
      checkpoint (checkpoint_data);
#endif
  } else {
    tenant_recovery_descriptor_unref (descriptor);
  }
  return rc;
}

#ifdef WYL_TEST_DAEMON_HTTP
static void
tenant_seal_recovery_fail_write_release (WylServiceAuthWriteLease *lease,
    gpointer data)
{
  (void) data;
  wyl_service_auth_write_lease_test_fail_release_once (lease);
}
#endif

static void
tenant_seal_recovery_discard (gpointer data)
{
  WylTenantSealRecoveryLatch *latch = data;
  if (latch == NULL || latch->ctx == NULL || latch->installed_id == 0)
    return;
  WylDaemonHttpContext *ctx = latch->ctx;
  WylTenantRecoverySlot *discarded = NULL;
  g_mutex_lock (&ctx->lock);
  if (ctx->tenant_recovery != NULL
      && ctx->tenant_recovery->descriptor->id == latch->installed_id) {
    discarded = ctx->tenant_recovery;
    ctx->tenant_recovery = NULL;
  }
  g_mutex_unlock (&ctx->lock);
  tenant_recovery_slot_free (discarded);
  latch->installed_id = 0;
}

#ifdef WYL_TEST_DAEMON_HTTP
wyrelog_error_t
wyl_daemon_http_seal_tenant_recovery_for_test (SoupServer *server,
    const gchar *tenant, const gchar *request_id)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || tenant == NULL || request_id == NULL)
    return WYRELOG_E_INVALID;
  gboolean test_verify_opposite_state = FALSE;
  gboolean test_fail_write_release = FALSE;
  g_mutex_lock (&ctx->lock);
  test_verify_opposite_state = ctx->fail_next_tenant_seal_verification;
  test_fail_write_release = ctx->fail_next_tenant_seal_write_release;
  ctx->fail_next_tenant_seal_verification = FALSE;
  ctx->fail_next_tenant_seal_write_release = FALSE;
  g_mutex_unlock (&ctx->lock);
  wyl_service_credential_mutation_authorization_t authorization = {
    .authorize = tenant_seal_test_authorize,
  };
  WylTenantSealRecoveryLatch recovery_latch = {
    .ctx = ctx,
  };
  wyl_tenant_seal_runtime_t runtime = {
    .registry = ctx->service_auth_registry,
    .before_write_release = test_fail_write_release
        ? tenant_seal_recovery_fail_write_release : NULL,
    .retain_publication_recovery = tenant_seal_recovery_retain,
    .discard_publication_recovery = tenant_seal_recovery_discard,
    .test_verify_opposite_state = test_verify_opposite_state,
    .authorization = &authorization,
    .data = &recovery_latch,
  };
  WylServiceRetirementOutcome retirement = { 0 };
  return wyl_tenant_seal_keyed_with_runtime (ctx->handle, tenant, "admin",
             request_id, WYL_SERVICE_RETIREMENT_RECEIPT_VERSION, &runtime,
             &retirement);
}
#endif

static WylTenantRecoveryClaimResult
tenant_recovery_claim (WylDaemonHttpContext *ctx,
    WylTenantRecoveryOperation operation, const gchar *tenant,
    guint32 receipt_version, const gchar *receipt_request_id,
    WylTenantRecoveryDescriptor **out_descriptor)
{
  if (out_descriptor != NULL)
    *out_descriptor = NULL;
  if (ctx == NULL || tenant == NULL || out_descriptor == NULL)
    return WYL_TENANT_RECOVERY_CLAIM_MISMATCH;
  g_mutex_lock (&ctx->lock);
  WylTenantRecoverySlot *slot = ctx->tenant_recovery;
  WylTenantRecoveryDescriptor *descriptor =
      slot != NULL ? slot->descriptor : NULL;
  WylTenantRecoveryClaimResult result = WYL_TENANT_RECOVERY_CLAIM_NONE;
  if (descriptor != NULL) {
    gboolean matches = descriptor->handle == ctx->handle
        && descriptor->operation == operation
        && g_strcmp0 (descriptor->tenant, tenant) == 0;
    if (matches && operation == WYL_TENANT_RECOVERY_SEAL)
      matches = descriptor->receipt_version == receipt_version
          && g_strcmp0 (descriptor->receipt_request_id,
              receipt_request_id) == 0;
    if (!matches) {
      result = WYL_TENANT_RECOVERY_CLAIM_MISMATCH;
    } else if (slot->state == WYL_TENANT_RECOVERY_CLAIMED) {
      result = WYL_TENANT_RECOVERY_CLAIM_BUSY;
    } else {
      slot->state = WYL_TENANT_RECOVERY_CLAIMED;
      *out_descriptor = tenant_recovery_descriptor_ref (descriptor);
      result = WYL_TENANT_RECOVERY_CLAIM_MATCHED;
    }
  }
  g_mutex_unlock (&ctx->lock);
  return result;
}

static void
tenant_recovery_finish_claim (WylDaemonHttpContext *ctx,
    WylTenantRecoveryDescriptor *descriptor, gboolean consume)
{
  WylTenantRecoverySlot *consumed = NULL;
  g_mutex_lock (&ctx->lock);
  if (descriptor != NULL && ctx->tenant_recovery != NULL
      && ctx->tenant_recovery->descriptor == descriptor
      && ctx->tenant_recovery->descriptor->id == descriptor->id
      && ctx->tenant_recovery->state == WYL_TENANT_RECOVERY_CLAIMED) {
    if (consume) {
      consumed = ctx->tenant_recovery;
      ctx->tenant_recovery = NULL;
    } else {
      ctx->tenant_recovery->state = WYL_TENANT_RECOVERY_PENDING;
    }
  }
  g_mutex_unlock (&ctx->lock);
  tenant_recovery_slot_free (consumed);
  tenant_recovery_descriptor_unref (descriptor);
}

static gboolean
tenant_recovery_claim_is_current (WylDaemonHttpContext *ctx,
    const WylTenantRecoveryDescriptor *descriptor)
{
  if (ctx == NULL || descriptor == NULL)
    return FALSE;
  if (service_publication_context_lock (ctx) != WYRELOG_E_OK)
    return FALSE;
  gboolean current = ctx->tenant_recovery != NULL
      && ctx->tenant_recovery->descriptor == descriptor
      && ctx->tenant_recovery->descriptor->id == descriptor->id
      && ctx->tenant_recovery->state == WYL_TENANT_RECOVERY_CLAIMED;
  return service_publication_context_unlock (ctx, WYRELOG_E_OK)
         == WYRELOG_E_OK && current;
}

static wyrelog_error_t
verify_tenant_recovery_descriptor (WylEngineVerification *verification,
    gpointer data)
{
  const WylTenantRecoveryDescriptor *descriptor = data;
  gint64 tenant = 0;
  gint64 expected_state = 0;
  gint64 accepted_state = 0;
  wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
          descriptor->tenant, &tenant);
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_lookup_symbol (verification,
            descriptor->expected_active ? "active" : "closed", &expected_state);
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_get_accepted_session_state (verification,
            tenant, &accepted_state);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (accepted_state != expected_state)
    return WYRELOG_E_POLICY;
  if (descriptor->operation == WYL_TENANT_RECOVERY_CREATE) {
    rc = verify_tenant_creator_anchor (verification,
            descriptor->creator_subject, descriptor->tenant, FALSE);
    if (rc != WYRELOG_E_OK)
      return rc;
  }

  gint64 event[3] = { 0, descriptor->audit_created_at_us, 0 };
  rc = wyl_engine_verification_lookup_symbol (verification,
          descriptor->audit_id, &event[0]);
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_lookup_symbol (verification,
            descriptor->audit_decision == WYL_DECISION_ALLOW ? "allow" : "deny",
            &event[2]);
  gboolean exact_event = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_has_exact_keyed_row (verification,
            "audit_event", event[0], event, G_N_ELEMENTS (event),
            &exact_event);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!exact_event)
    return WYRELOG_E_POLICY;
  gboolean exact_input = FALSE;
  rc = wyl_engine_verification_has_exact_input_row (verification,
          "audit_event_input", event, G_N_ELEMENTS (event), TRUE,
          &exact_input);
  if (rc != WYRELOG_E_OK || !exact_input)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  rc = wyl_engine_verification_verify_audit_event (verification,
          descriptor->audit_id, descriptor->audit_created_at_us,
          descriptor->audit_decision == WYL_DECISION_ALLOW,
          descriptor->audit_subject, descriptor->audit_action,
          descriptor->audit_resource, descriptor->audit_deny_reason,
          descriptor->audit_deny_origin, descriptor->audit_request_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  const gchar *relations[] = {
    "audit_event_subject",
    "audit_event_action",
    "audit_event_resource",
    "audit_event_deny_reason",
    "audit_event_deny_origin",
    "audit_event_request_id",
  };
  const gchar *values[] = {
    descriptor->audit_subject,
    descriptor->audit_action,
    descriptor->audit_resource,
    descriptor->audit_deny_reason,
    descriptor->audit_deny_origin,
    descriptor->audit_request_id,
  };
  for (guint i = 0; i < G_N_ELEMENTS (relations); i++) {
    gboolean exact = FALSE;
    g_autofree gchar *input_relation = g_strconcat (relations[i], "_input",
            NULL);
    if (values[i] != NULL) {
      const gchar *row[] = { descriptor->audit_id, values[i] };
      gint64 input_row[] = { event[0], 0 };
      rc = wyl_engine_verification_lookup_symbol (verification, values[i],
              &input_row[1]);
      if (rc == WYRELOG_E_OK)
        rc = wyl_engine_verification_has_exact_input_row (verification,
                input_relation, input_row, G_N_ELEMENTS (input_row), TRUE,
                &exact_input);
      if (rc != WYRELOG_E_OK || !exact_input)
        return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
      rc = verify_tenant_lifecycle_keyed_row (verification, relations[i], row,
              G_N_ELEMENTS (row), TRUE);
    } else {
      rc = wyl_engine_verification_has_no_input_key (verification,
              input_relation, event[0], &exact_input);
      if (rc == WYRELOG_E_OK && !exact_input)
        rc = WYRELOG_E_POLICY;
      if (rc != WYRELOG_E_OK)
        return rc;
      rc = wyl_engine_verification_has_no_keyed_row (verification, relations[i],
              event[0], &exact);
      if (rc == WYRELOG_E_OK && !exact)
        rc = WYRELOG_E_POLICY;
    }
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

typedef struct
{
  const gchar *subject;
  const gchar *tenant;
  guint grant_count;
} WylTenantCreatorGrantProbe;

static wyrelog_error_t
count_tenant_creator_grant_event (const gchar *subject_id,
    const gchar *role_id, const gchar *scope, const gchar *operation,
    gpointer data)
{
  WylTenantCreatorGrantProbe *probe = data;
  if (g_strcmp0 (subject_id, probe->subject) == 0
      && g_strcmp0 (role_id, "wr.system_admin") == 0
      && g_strcmp0 (scope, probe->tenant) == 0
      && g_strcmp0 (operation, "grant") == 0)
    probe->grant_count++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
verify_durable_tenant_creator_anchor (wyl_policy_store_t *store,
    const WylTenantRecoveryDescriptor *descriptor)
{
  gboolean exists = FALSE;
  wyrelog_error_t rc = wyl_policy_store_role_membership_exists (store,
          descriptor->creator_subject, "wr.system_admin", descriptor->tenant,
          &exists);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!exists)
    return WYRELOG_E_POLICY;

  WylTenantCreatorGrantProbe probe = {
    .subject = descriptor->creator_subject,
    .tenant = descriptor->tenant,
  };
  rc = wyl_policy_store_foreach_role_membership_event (store,
          count_tenant_creator_grant_event, &probe);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (probe.grant_count != 1)
    return WYRELOG_E_POLICY;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
tenant_recovery_repair_with_write (WylDaemonHttpContext *ctx,
    WylDaemonPolicyWrite *write, WylTenantRecoveryDescriptor *descriptor)
{
  if (ctx == NULL || write == NULL || descriptor == NULL
      || write->state != WYL_DAEMON_POLICY_WRITE_ACTIVE
      || write->lease == NULL || write->store == NULL
      || descriptor->handle != ctx->handle)
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  gboolean fail_repair = ctx->fail_next_tenant_recovery_repair;
  ctx->fail_next_tenant_recovery_repair = FALSE;
  g_mutex_unlock (&ctx->lock);
  if (fail_repair)
    return WYRELOG_E_INTERNAL;
#endif
  if (descriptor->operation == WYL_TENANT_RECOVERY_SEAL) {
    WylPolicyTenantSealReceiptProof proof = { 0 };
    wyrelog_error_t proof_rc =
        wyl_policy_store_read_exact_tenant_seal_receipt_proof
          (write->store, descriptor->tenant, descriptor->receipt_actor,
            descriptor->receipt_request_id, descriptor->receipt_version, &proof);
    if (proof_rc == WYRELOG_E_OK
        && (proof.receipt_version != descriptor->receipt_version
        || g_strcmp0 (proof.request_id,
        descriptor->receipt_request_id) != 0
        || g_strcmp0 (proof.tenant_id, descriptor->tenant) != 0
        || g_strcmp0 (proof.actor_subject_id,
        descriptor->receipt_actor) != 0
        || sodium_memcmp (proof.input_fingerprint,
        descriptor->receipt_fingerprint,
        sizeof descriptor->receipt_fingerprint) != 0
        || proof.tenant_lifecycle_generation !=
        descriptor->recorded_lifecycle_generation
        || proof.tenant_sealed_generation !=
        descriptor->recorded_sealed_generation
        || g_strcmp0 (proof.audit_id, descriptor->audit_id) != 0
        || g_strcmp0 (proof.acting_capacity[0] ? proof.acting_capacity : NULL,
        descriptor->audit_deny_origin) != 0
        || proof.created_at_us != descriptor->audit_created_at_us
        || !descriptor->invalidation_completed))
      proof_rc = WYRELOG_E_POLICY;
    sodium_memzero (&proof, sizeof proof);
    if (proof_rc != WYRELOG_E_OK)
      return proof_rc;
  } else if (descriptor->operation == WYL_TENANT_RECOVERY_CREATE) {
    wyrelog_error_t proof_rc = verify_durable_tenant_creator_anchor
          (write->store, descriptor);
    if (proof_rc != WYRELOG_E_OK)
      return proof_rc;
  }
  guint64 generation = 0;
  wyrelog_error_t rc = wyl_handle_policy_store_capture_generation
        (ctx->handle, write->store, &generation);
  WylEngineSession *engine_session = NULL;
  if (rc == WYRELOG_E_OK) {
    engine_session = wyl_engine_session_acquire (ctx->handle);
    if (engine_session == NULL)
      rc = WYRELOG_E_BUSY;
  }
  if (rc == WYRELOG_E_OK) {
    wyl_daemon_policy_write_observe_cleanup_resource (write,
        WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE);
    rc = wyl_engine_session_repair_committed_publication (engine_session,
            write->lease, write->store, generation,
            verify_tenant_recovery_descriptor, descriptor);
  }
  if (engine_session != NULL)
    wyl_engine_session_release (engine_session);
  return rc;
}

static wyrelog_error_t
tenant_recovery_attempt_before_authorization (WylDaemonHttpContext *ctx,
    WylTenantRecoveryOperation operation, const gchar *tenant,
    guint32 receipt_version, const gchar *receipt_request_id,
    WylTenantRecoveryClaimResult *out_claim)
{
  WylTenantRecoveryDescriptor *descriptor = NULL;
  WylTenantRecoveryClaimResult claim = tenant_recovery_claim (ctx, operation,
          tenant, receipt_version, receipt_request_id, &descriptor);
  if (out_claim != NULL)
    *out_claim = claim;
  if (claim == WYL_TENANT_RECOVERY_CLAIM_NONE)
    return WYRELOG_E_OK;
  if (claim != WYL_TENANT_RECOVERY_CLAIM_MATCHED)
    return WYRELOG_E_BUSY;

#ifdef WYL_TEST_DAEMON_HTTP
  void (*checkpoint) (gpointer data) = NULL;
  gpointer checkpoint_data = NULL;
  g_mutex_lock (&ctx->lock);
  checkpoint = ctx->tenant_recovery_claim_checkpoint;
  checkpoint_data = ctx->tenant_recovery_claim_checkpoint_data;
  ctx->tenant_recovery_claim_checkpoint = NULL;
  ctx->tenant_recovery_claim_checkpoint_data = NULL;
  g_mutex_unlock (&ctx->lock);
  if (checkpoint != NULL)
    checkpoint (checkpoint_data);
#endif

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, NULL,
          WYL_DAEMON_POLICY_WRITE_OWNER_TENANT, &write);
  if (rc == WYRELOG_E_OK && !tenant_recovery_claim_is_current (ctx, descriptor))
    rc = WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK)
    rc = tenant_recovery_repair_with_write (ctx, &write, descriptor);
  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
    rc = wyl_daemon_policy_write_finish_result (&write, rc);
  tenant_recovery_finish_claim (ctx, descriptor, rc == WYRELOG_E_OK);
  return rc;
}

#ifdef WYL_TEST_DAEMON_HTTP
wyrelog_error_t
wyl_daemon_http_attempt_seal_tenant_recovery_for_test (SoupServer *server,
    const gchar *tenant, const gchar *request_id)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL || !wyl_policy_store_tenant_id_is_valid (tenant)
      || !wyl_request_id_is_canonical (request_id))
    return WYRELOG_E_INVALID;
  return tenant_recovery_attempt_before_authorization (ctx,
             WYL_TENANT_RECOVERY_SEAL, tenant,
             WYL_SERVICE_RETIREMENT_RECEIPT_VERSION, request_id, NULL);
}
#endif

static void
set_policy_mutation_error (SoupServerMessage *msg, wyrelog_error_t rc)
{
  if (rc == WYRELOG_E_SUBJECT_NOT_REGISTERED || rc == WYRELOG_E_LAST_SYSTEM_ADMIN) {
    set_json_error (msg,409,rc == WYRELOG_E_SUBJECT_NOT_REGISTERED ? "subject_not_registered" : "last_system_admin"); return;
  }
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, "invalid_policy_mutation");
    return;
  }
  if (rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 403, "policy_mutation_denied");
    return;
  }
  set_json_error (msg, 500, "policy_mutation_failed");
}

static void
set_policy_transition_error (SoupServerMessage *msg, wyrelog_error_t rc)
{
  if (rc == WYRELOG_E_SUBJECT_NOT_REGISTERED || rc == WYRELOG_E_LAST_SYSTEM_ADMIN) {
    set_json_error (msg,409,rc == WYRELOG_E_SUBJECT_NOT_REGISTERED ? "subject_not_registered" : "last_system_admin"); return;
  }
  if (rc == WYRELOG_E_INVALID || rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 400, "invalid_policy_mutation");
    return;
  }
  set_json_error (msg, 500, "policy_mutation_failed");
}

static gboolean
authorize_tenant_management (SoupServer *server, SoupServerMessage *msg,
    GHashTable *query, WylDaemonHttpContext *ctx, gchar **out_actor)
{
  return authorize_guarded_session_action (server, msg, query, ctx,
             "wr.tenant.manage", WYL_TENANT_DEFAULT, "tenant_auth_required",
             "invalid_tenant_auth", "tenant_denied", "tenant_auth_failed", out_actor);
}

#ifdef WYL_TEST_DAEMON_HTTP
static void
tenant_create_discard_noop_faults_for_test (WylDaemonHttpContext *ctx)
{
  guint discarded = 0;
  g_mutex_lock (&ctx->lock);
  discarded += ctx->fail_next_tenant_lifecycle_audit_insert;
  discarded += ctx->fail_next_tenant_lifecycle_audit_append;
  discarded += ctx->fail_next_tenant_creator_grant;
  discarded += ctx->fail_next_tenant_creator_event;
  discarded += ctx->fail_next_tenant_creator_receipt_verification;
  discarded += ctx->fail_next_tenant_lifecycle_verification;
  ctx->fail_next_tenant_lifecycle_audit_insert = FALSE;
  ctx->fail_next_tenant_lifecycle_audit_append = FALSE;
  ctx->fail_next_tenant_creator_grant = FALSE;
  ctx->fail_next_tenant_creator_event = FALSE;
  ctx->fail_next_tenant_creator_receipt_verification = FALSE;
  ctx->fail_next_tenant_lifecycle_verification = FALSE;
  g_mutex_unlock (&ctx->lock);

  g_mutex_lock (&ctx->lock);
  ctx->tenant_create_noop_fault_discards += discarded;
  g_mutex_unlock (&ctx->lock);
}
#endif

static void
tenant_list_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "GET") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  if (!authorize_tenant_management (server, msg, query, ctx, NULL))
    return;

  g_autoptr (GString) body = g_string_new ("{\"tenants\":[");
  TenantListJsonCtx json_ctx = {
    .json = body,
    .first = TRUE,
    .store = wyl_handle_get_policy_store (ctx->handle),
  };
  wyrelog_error_t rc = wyl_policy_store_foreach_tenant
        (wyl_handle_get_policy_store (ctx->handle), append_tenant_json,
          &json_ctx);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "tenant_query_failed");
    return;
  }
  g_string_append (body, "]}");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void tenant_delete_execute (SoupServer *, SoupServerMessage *, GHashTable *, WylDaemonHttpContext *, const gchar *);

static void
tenant_mutation_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data,
    const gchar *action)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *tenant = lookup_required_query_string (query, "name");
  if (!wyl_policy_store_tenant_id_is_valid (tenant)) {
    set_json_error (msg, 400, "invalid_tenant_request");
    return;
  }

  if (g_strcmp0 (action, "delete") == 0) {
    tenant_delete_execute (server, msg, query, user_data, tenant);
    return;
  }

  if (g_strcmp0 (action, "create") != 0
      && g_strcmp0 (action, "seal") != 0 && g_strcmp0 (action, "unseal") != 0) {
    set_json_error (msg, 501, "tenant_delete_unsupported");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  gboolean sealing = g_strcmp0 (action, "seal") == 0;
  gboolean creating = g_strcmp0 (action, "create") == 0;
  static const WylDaemonHttpStrictJsonField retirement_fields[] = {
    {"version", 8, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"request_id", WYL_REQUEST_ID_STRING_LEN,
     WYL_DAEMON_HTTP_STRICT_JSON_STRING},
  };
  g_auto (GStrv) retirement_values = NULL;
  if (sealing) {
    retirement_values = g_new0 (gchar *, G_N_ELEMENTS (retirement_fields) + 1);
    if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 1024,
        retirement_fields, G_N_ELEMENTS (retirement_fields),
        retirement_values)
        || g_strcmp0 (retirement_values[0], "1") != 0
        || !wyl_request_id_is_canonical (retirement_values[1])) {
      set_json_error (msg, 400, "invalid_tenant_request");
      return;
    }
  }

  WylTenantRecoveryOperation recovery_operation = sealing
      ? WYL_TENANT_RECOVERY_SEAL
      : (creating ? WYL_TENANT_RECOVERY_CREATE : WYL_TENANT_RECOVERY_UNSEAL);
  WylTenantRecoveryClaimResult recovery_claim = WYL_TENANT_RECOVERY_CLAIM_NONE;
  wyrelog_error_t recovery_rc = tenant_recovery_attempt_before_authorization
        (ctx, recovery_operation, tenant,
          sealing ? WYL_SERVICE_RETIREMENT_RECEIPT_VERSION : 0,
          sealing ? retirement_values[1] : NULL, &recovery_claim);
  /* The pending repair blocks every tenant change, and wyctl can say what
   * to do only when the cause is named (#1274): a different change's repair
   * is pending, or this change's repair is running in another request.  A
   * plain busy answer stays tenant_mutation_unavailable. */
  if (recovery_rc != WYRELOG_E_OK) {
    const gchar *code = "tenant_mutation_failed";
    if (recovery_claim == WYL_TENANT_RECOVERY_CLAIM_MISMATCH)
      code = "tenant_repair_pending";
    else if (recovery_claim == WYL_TENANT_RECOVERY_CLAIM_BUSY)
      code = "tenant_repair_in_progress";
    else if (recovery_rc == WYRELOG_E_BUSY)
      code = "tenant_mutation_unavailable";
    set_json_error (msg, recovery_rc == WYRELOG_E_BUSY ? 503 : 500, code);
    return;
  }

  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL;
  g_autoptr (WylSession) session = NULL;
  gint64 guard_timestamp = 0;
  g_autofree gchar *guard_loc_class = NULL;
  gint64 guard_risk = 0;
  if (!authorize_guarded_session_action_extended (server, msg, query, ctx,
      NULL, WYL_TENANT_DEFAULT, "tenant_auth_required",
      "invalid_tenant_auth", "tenant_denied", "tenant_auth_failed",
      &auth, &actor, &session, &guard_timestamp, &guard_loc_class,
      &guard_risk))
    return;

  gboolean changed = FALSE;
  wyrelog_error_t rc = WYRELOG_E_INVALID;
  WylServiceRetirementOutcome retirement = { 0 };
  const gchar *decision_request_id = NULL;
  g_autoptr (WylAuditEvent) lifecycle_audit = NULL;
  g_autofree gchar *lifecycle_audit_id = NULL;
  g_autofree gchar *lifecycle_audit_action = NULL;
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  decision_request_id = ensure_request_id_header (msg);
  WylManagementReauthorization reauthorization = {
    .ctx = ctx,
    .handle = ctx->handle,
    .session = session,
    .session_id = auth.session_id,
    .actor = actor,
    .expected_session_tenant = WYL_TENANT_DEFAULT,
    .action = "wr.tenant.manage",
    .resource_id = WYL_TENANT_DEFAULT,
    .target_tenant = NULL,
    .decision_request_id = decision_request_id,
    .require_mfa = TRUE,
    .owner_tenant = creating ? NULL : tenant,
    .creating_tenant = creating,
    .unsealing = !sealing,
    .guard_timestamp = guard_timestamp,
    .guard_loc_class = guard_loc_class,
    .guard_risk = guard_risk,
  };
  if (sealing) {
    wyl_service_credential_mutation_authorization_t authorization = {
      .authorize = management_reauthorize_inside_write,
      .data = &reauthorization,
    };
    WylTenantSealRecoveryLatch recovery_latch = {
      .ctx = ctx,
    };
#ifdef WYL_TEST_DAEMON_HTTP
    gboolean test_verify_opposite_state = FALSE;
    gboolean test_fail_write_release = FALSE;
    g_mutex_lock (&ctx->lock);
    test_verify_opposite_state = ctx->fail_next_tenant_seal_verification;
    test_fail_write_release = ctx->fail_next_tenant_seal_write_release;
    ctx->fail_next_tenant_seal_verification = FALSE;
    ctx->fail_next_tenant_seal_write_release = FALSE;
    g_mutex_unlock (&ctx->lock);
#endif
    wyl_tenant_seal_runtime_t runtime = {
      .registry = ctx->service_auth_registry,
#ifdef WYL_TEST_DAEMON_HTTP
      .before_write_release = test_fail_write_release
          ? tenant_seal_recovery_fail_write_release : NULL,
#endif
      .retain_publication_recovery = tenant_seal_recovery_retain,
      .discard_publication_recovery = tenant_seal_recovery_discard,
#ifdef WYL_TEST_DAEMON_HTTP
      .test_verify_opposite_state = test_verify_opposite_state,
#endif
      .authorization = &authorization,
      .acting_capacity = &reauthorization.acting_capacity,
      .data = &recovery_latch,
    };
    rc = wyl_tenant_seal_keyed_with_runtime (ctx->handle, tenant, actor,
            retirement_values[1], WYL_SERVICE_RETIREMENT_RECEIPT_VERSION, &runtime,
            &retirement);
    changed = retirement.recorded_transitioned;
  } else {
    rc = wyl_daemon_policy_write_acquire (ctx, msg,
            WYL_DAEMON_POLICY_WRITE_OWNER_TENANT, &write);
    if (rc == WYRELOG_E_OK)
      rc = management_reauthorize_inside_write (&reauthorization, actor);
    WylTenantSealCoordination *coordination = NULL;
    WylPolicyTenantAuthorityRecord *coordinated = NULL;
    WylDurableCommitState coordination_outcome = WYL_DURABLE_COMMIT_NOT_COMMITTED;
    if (rc == WYRELOG_E_OK && !creating) {
      rc = wyl_policy_store_read_tenant_authority (write.store, tenant, &coordinated);
      if (rc == WYRELOG_E_OK)
        rc = wyl_handle_tenant_seal_prepare (ctx->handle, write.lease, tenant, &coordination);
    }
    gboolean tenant_exists = FALSE;
    if (rc == WYRELOG_E_OK && creating)
      rc = wyl_policy_store_tenant_exists (write.store, tenant, &tenant_exists);
    if (rc == WYRELOG_E_OK && tenant_exists
        && g_strcmp0 (reauthorization.acting_capacity, "creator") == 0) {
      WylPolicyTenantAuthorityRecord *record = NULL;
      rc = wyl_policy_store_read_tenant_authority (write.store, tenant, &record);
      if (rc == WYRELOG_E_OK && g_strcmp0 (record->owner_subject_id, actor) != 0)
        rc = WYRELOG_E_AUTH;
      wyl_policy_tenant_authority_record_free (record);
    }
    if (rc == WYRELOG_E_OK && tenant_exists) {
#ifdef WYL_TEST_DAEMON_HTTP
      tenant_create_discard_noop_faults_for_test (ctx);
#endif
      rc = wyl_daemon_policy_write_record_primary (&write, WYRELOG_E_OK);
      if (rc == WYRELOG_E_OK) {
        set_tenant_mutation_json (msg, ctx, tenant, FALSE, NULL, NULL);
        return;
      }
    }

    if (rc == WYRELOG_E_OK) {
      decision_request_id = ensure_request_id_header (msg);
      lifecycle_audit = wyl_audit_event_new ();
      lifecycle_audit_action = g_strdup_printf ("tenant_%s", action);
      wyl_audit_event_set_subject_id (lifecycle_audit, actor);
      wyl_audit_event_set_action (lifecycle_audit, lifecycle_audit_action);
      wyl_audit_event_set_resource_id (lifecycle_audit, tenant);
      wyl_audit_event_set_request_id (lifecycle_audit, decision_request_id);
      wyl_audit_event_set_decision (lifecycle_audit, WYL_DECISION_ALLOW);
      lifecycle_audit_id = wyl_audit_event_dup_id_string (lifecycle_audit);
      if (lifecycle_audit_id == NULL)
        rc = WYRELOG_E_NOMEM;
    }
    TenantLifecyclePublication publication = {
      .tenant = tenant,
      .creator_subject = actor,
      .authorization = &reauthorization,
      .create = creating,
      .coordinated = coordinated,
      .changed = &changed,
      .audit_event = lifecycle_audit,
      .audit_id = lifecycle_audit_id,
    };
#ifdef WYL_TEST_DAEMON_HTTP
    if (rc == WYRELOG_E_OK) {
      g_mutex_lock (&ctx->lock);
      publication.fail_audit_insert =
          ctx->fail_next_tenant_lifecycle_audit_insert;
      publication.fail_audit_append =
          ctx->fail_next_tenant_lifecycle_audit_append;
      publication.fail_creator_grant = ctx->fail_next_tenant_creator_grant;
      publication.fail_creator_event = ctx->fail_next_tenant_creator_event;
      publication.fail_creator_receipt_verification =
          ctx->fail_next_tenant_creator_receipt_verification;
      publication.verify_opposite_state =
          ctx->fail_next_tenant_lifecycle_verification;
      ctx->fail_next_tenant_lifecycle_audit_insert = FALSE;
      ctx->fail_next_tenant_lifecycle_audit_append = FALSE;
      ctx->fail_next_tenant_creator_grant = FALSE;
      ctx->fail_next_tenant_creator_event = FALSE;
      ctx->fail_next_tenant_creator_receipt_verification = FALSE;
      ctx->fail_next_tenant_lifecycle_verification = FALSE;
      g_mutex_unlock (&ctx->lock);
    }
#endif
    if (rc == WYRELOG_E_OK) {
      WylCommittedPublicationStage stage =
          WYL_COMMITTED_PUBLICATION_PRECOMMIT_REJECTED;
      g_autoptr (WylEngineSession) engine_session =
          wyl_engine_session_acquire (ctx->handle);
      if (engine_session == NULL) {
        rc = WYRELOG_E_BUSY;
      } else {
        wyl_daemon_policy_write_observe_cleanup_resource (&write,
            WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE);
#ifdef WYL_TEST_DAEMON_HTTP
        if (creating) {
          g_mutex_lock (&ctx->lock);
          ctx->tenant_create_publication_attempts++;
          g_mutex_unlock (&ctx->lock);
        }
#endif
        rc = wyl_engine_session_run_committed_publication (engine_session,
                mutate_tenant_lifecycle_publication, &publication,
                verify_active_tenant_publication, &publication, NULL, NULL, &stage);
        coordination_outcome = stage == WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED ?
            WYL_DURABLE_COMMIT_COMMITTED : stage == WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS ?
            WYL_DURABLE_COMMIT_UNCERTAIN : WYL_DURABLE_COMMIT_NOT_COMMITTED;
        if (rc != WYRELOG_E_OK && publication.create
            && (stage == WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED
            || stage == WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS)) {
          WylTenantCreateFailedPublicationEffect effect =
              WYL_TENANT_CREATE_FAILED_PUBLICATION_FAIL_CLOSED_UNKNOWN;
          rc = tenant_create_resolve_failed_publication (ctx, &write,
                  engine_session, &publication, stage, rc, &effect);
        } else if (rc != WYRELOG_E_OK
            && stage == WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED && !changed
            && !publication.create) {
          guint64 generation = 0;
          TenantLifecyclePublication repair_publication = publication;
#ifdef WYL_TEST_DAEMON_HTTP
          repair_publication.verify_opposite_state = FALSE;
#endif
          wyrelog_error_t repair_rc =
              wyl_handle_policy_store_capture_generation (ctx->handle,
                  write.store, &generation);
          if (repair_rc == WYRELOG_E_OK)
            repair_rc = wyl_engine_session_repair_committed_publication
                  (engine_session, write.lease, write.store, generation,
                    verify_active_tenant_publication, &repair_publication);
          if (repair_rc != WYRELOG_E_OK)
            rc = repair_rc;
        } else if (rc != WYRELOG_E_OK
            && stage == WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED) {
          WylTenantRecoveryDescriptor *descriptor =
              tenant_recovery_descriptor_new (ctx->handle,
                  recovery_operation, tenant, actor, lifecycle_audit,
                  lifecycle_audit_id);
          wyrelog_error_t install_rc = descriptor != NULL
              ? tenant_recovery_install (ctx, descriptor)
              : WYRELOG_E_NOMEM;
          if (install_rc != WYRELOG_E_OK)
            tenant_recovery_descriptor_unref (descriptor);
          if (install_rc != WYRELOG_E_OK)
            rc = install_rc;
        }
      }
    }
    wyrelog_error_t coordination_rc = wyl_handle_tenant_seal_finish
          (coordination, coordination_outcome);
    wyl_policy_tenant_authority_record_free (coordinated);
    if (coordination_rc != WYRELOG_E_OK || coordination_outcome == WYL_DURABLE_COMMIT_UNCERTAIN) {
      (void) wyl_service_auth_write_lease_mark_unavailable (write.lease, ctx->handle,
          WYL_SERVICE_AUTH_UNAVAILABLE_COORDINATION_INVARIANT);
      rc = WYRELOG_E_INTERNAL;
    }
    if (rc == WYRELOG_E_OK && changed)
      wyl_audit_complete_authoritative_event (ctx->handle, lifecycle_audit);
    if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
      rc = wyl_daemon_policy_write_record_primary (&write, rc);
  }

  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, "invalid_tenant_request");
    return;
  }
  if (rc == WYRELOG_E_CONFLICT) {
    if (retirement.disposition == WYL_SERVICE_RETIREMENT_SUPERSEDED) {
      attach_request_id_header (msg);
      g_autofree gchar *body = g_strdup_printf
            ("{\"error\":\"tenant_seal_superseded\","
              "\"recorded_lifecycle_generation\":%" G_GUINT64_FORMAT ","
              "\"recorded_sealed_generation\":%" G_GUINT64_FORMAT ","
              "\"current_lifecycle_generation\":%" G_GUINT64_FORMAT ","
              "\"current_sealed_generation\":%" G_GUINT64_FORMAT "}",
              retirement.recorded_tenant_lifecycle_generation,
              retirement.recorded_tenant_sealed_generation,
              retirement.current_tenant_lifecycle_generation,
              retirement.current_tenant_sealed_generation);
      soup_server_message_set_status (msg, 409, NULL);
      soup_server_message_set_response (msg, "application/json",
          SOUP_MEMORY_COPY, body, strlen (body));
    } else {
      set_json_error (msg, 409, "tenant_seal_conflict");
    }
    return;
  }
  if (rc == WYRELOG_E_AUTH) {
    set_json_error (msg, 403, "tenant_denied");
    return;
  }
  if (rc == WYRELOG_E_BUSY) {
    set_json_error (msg, 503,
        retirement.disposition ==
        WYL_SERVICE_RETIREMENT_LIFECYCLE_COORDINATION_REQUIRED ?
        "tenant_lifecycle_coordination_required" :
        "tenant_mutation_unavailable");
    return;
  }
  if (rc == WYRELOG_E_AUTH) {
    set_json_error (msg, 403, sealing ? "tenant_seal_denied" : "tenant_unseal_denied");
    return;
  }
  /* A missing tenant is a definite answer that every repeat gets again, not
   * an unknown outcome (#1274).  Only a caller acting as an administrator
   * learns it is missing; one acting as an owner is refused as for any
   * tenant it does not own, so the answer does not reveal which exist. */
  if (rc == WYRELOG_E_NOT_FOUND && !creating) {
    if (g_strcmp0 (reauthorization.acting_capacity, "system_admin") == 0)
      set_json_error (msg, 404, "tenant_not_found");
    else
      set_json_error (msg, 403, "tenant_denied");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "tenant_mutation_failed");
    return;
  }

  set_tenant_mutation_json (msg, ctx, tenant, changed,
      sealing ? retirement_values[1] : NULL, decision_request_id);
}

static gboolean
tenant_actor_authenticate (SoupServer *server, SoupServerMessage *msg,
    GHashTable *query, WylDaemonHttpContext *ctx, const gchar *tenant,
    WylDaemonAuthContext *auth, gchar **actor, WylSession **session,
    gchar **loc, WylManagementReauthorization *authorization)
{
  gint64 timestamp = 0, risk = 0;
  if (!authorize_guarded_session_action_extended (server, msg, query, ctx,
      NULL, WYL_TENANT_DEFAULT, "tenant_auth_required", "invalid_tenant_auth",
      "tenant_denied", "tenant_auth_failed", auth, actor, session, &timestamp,
      loc, &risk))
    return FALSE;
  *authorization = (WylManagementReauthorization) {
    .ctx = ctx, .handle = ctx->handle, .session = *session,
    .session_id = auth->session_id, .actor = *actor,
    .expected_session_tenant = WYL_TENANT_DEFAULT,
    .action = "wr.tenant.manage", .resource_id = WYL_TENANT_DEFAULT,
    .require_mfa = TRUE, .guard_timestamp = timestamp,
    .guard_loc_class = *loc, .guard_risk = risk,
    .decision_request_id = ensure_request_id_header (msg), .owner_tenant = tenant,
  };
  if (!management_session_matches_live (*session, auth->session_id, *actor,
      WYL_TENANT_DEFAULT, TRUE)) {
    set_json_error (msg, 403, "tenant_mfa_required");
    return FALSE;
  }
  return TRUE;
}

static wyrelog_error_t
tenant_delete_authorize (gpointer data, const gchar *actor, gboolean *admin)
{
  WylManagementReauthorization *authorization = data;
  WylDaemonHttpContext *ctx = authorization->ctx;
  g_mutex_lock (&ctx->lock);
  gboolean pending = ctx->tenant_recovery != NULL;
  g_mutex_unlock (&ctx->lock);
  if (pending) return WYRELOG_E_BUSY;
  authorization->ownership_replay = TRUE;
  wyrelog_error_t rc = management_reauthorize_inside_write (authorization, actor);
  if (rc == WYRELOG_E_OK) *admin = g_strcmp0 (authorization->acting_capacity, "system_admin") == 0;
  return rc;
}

static wyrelog_error_t
tenant_delete_validate (gpointer data)
{
  WylManagementReauthorization *a = data;
  return management_session_matches_live (a->session, a->session_id, a->actor,
             WYL_TENANT_DEFAULT, TRUE) ? WYRELOG_E_OK : WYRELOG_E_AUTH;
}

static wyrelog_error_t
user_management_authorize (gpointer data, const gchar *actor, gboolean *admin)
{
  WylManagementReauthorization *a = data;
  wyrelog_error_t rc = management_reauthorize_inside_write (data, actor);
  if (rc == WYRELOG_E_OK) rc = wyl_policy_store_user_require_admin (wyl_handle_get_policy_store (a->handle), actor);
  if (rc == WYRELOG_E_OK) *admin = TRUE;
  return rc;
}

/* Keep authorization and the corresponding registry snapshot in one authority
 * interval. Release it before entering the full preview's tenant lock order. */
static wyrelog_error_t
user_management_snapshot (WylManagementReauthorization *authorization,
    const gchar *request_id, GPtrArray **users, WylUserOperation *prior,
    GPtrArray **children)
{
  WylHandle *handle = authorization->handle;
  WylServiceAuthWriteLease *lease = NULL;
  wyrelog_error_t rc = wyl_service_auth_authority_acquire_write (
    wyl_handle_get_service_auth_authority (handle), handle, NULL, &lease);
  gboolean admin = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = user_management_authorize (authorization, authorization->actor, &admin);
  if (rc == WYRELOG_E_OK && !admin) rc = WYRELOG_E_AUTH;
  if (rc == WYRELOG_E_OK) rc = tenant_delete_validate (authorization);
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  if (rc == WYRELOG_E_OK && users != NULL)
    rc = wyl_policy_store_user_list (store, users);
  else if (rc == WYRELOG_E_OK && request_id != NULL) {
    rc = wyl_policy_store_user_operation_read (store, request_id, prior);
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_user_children (store, request_id, children);
  } else if (rc == WYRELOG_E_OK) rc = WYRELOG_E_NOT_FOUND;
  if (lease != NULL) {
    wyrelog_error_t release_rc = wyl_service_auth_write_lease_release_terminal (&lease);
    if (release_rc != WYRELOG_E_OK) rc = release_rc;
  }
  return rc;
}

static void
user_revoke_daemon_state (gpointer data, const gchar *subject)
{
  WylDaemonHttpContext *ctx = data;
  g_mutex_lock (&ctx->lock);
  GHashTableIter iter;
  gpointer value;
  GHashTable *session_maps[] = {ctx->sessions_by_id, ctx->sessions_by_digest};
  for (gsize i = 0; i < G_N_ELEMENTS (session_maps); i++) {
    g_hash_table_iter_init (&iter, session_maps[i]);
    while (g_hash_table_iter_next (&iter, NULL, &value)) {
      g_autofree gchar *username = wyl_session_dup_username (value);
      if (g_strcmp0 (username, subject) == 0) g_hash_table_iter_remove (&iter);
    }
  }
  g_hash_table_iter_init (&iter, ctx->access_tokens_by_jti);
  while (g_hash_table_iter_next (&iter, NULL, &value)) {
    WylAccessTokenState *token = value;
    if (g_strcmp0 (token->subject, subject) == 0) g_hash_table_iter_remove (&iter);
  }
  g_hash_table_iter_init (&iter, ctx->refresh_tokens_by_token);
  while (g_hash_table_iter_next (&iter, NULL, &value)) {
    WylRefreshTokenState *token = value;
    if (g_strcmp0 (token->subject, subject) == 0) g_hash_table_iter_remove (&iter);
  }
  g_hash_table_iter_init (&iter, ctx->mfa_enroll_challenges);
  while (g_hash_table_iter_next (&iter, NULL, &value)) {
    WylMfaEnrollChallenge *challenge = value;
    if (g_strcmp0 (challenge->subject, subject) == 0 || g_strcmp0 (challenge->actor, subject) == 0)
      g_hash_table_iter_remove (&iter);
  }
  g_mutex_unlock (&ctx->lock);
}

static void
users_handler (SoupServer *server, SoupServerMessage *msg, const char *path,
    GHashTable *query, gpointer user_data)
{
  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylHumanLifecycleLease) lifecycle = wyl_handle_human_lifecycle_acquire (ctx->handle);
  const gchar *method = soup_server_message_get_method (msg);
  gboolean collection = g_strcmp0 (path, "/users") == 0;
  gboolean list = collection && g_strcmp0 (method, "GET") == 0;
  g_autofree gchar *subject = NULL;
  const gchar *action = collection ? "create" : NULL;
  if (!collection) {
    if (!g_str_has_prefix (path, "/users/")) {
      set_json_error (msg, 404, "not_found"); return;
    }
    const gchar *tail = strchr (path + 7, '/');
    if (tail == NULL || (g_strcmp0 (tail, "/disable") && g_strcmp0 (tail, "/delete") && g_strcmp0 (tail, "/delete-preview"))) {
      set_json_error (msg, 404, "not_found"); return;
    }
    subject = g_strndup (path + 7, tail - (path + 7)); action = tail + 1;
  }
  if (!list && g_strcmp0 (method, "POST")) {
    set_json_error (msg, 405, "method_not_allowed"); return;
  }
  gboolean preview = g_strcmp0 (action, "delete-preview") == 0;
  gboolean deleting = g_strcmp0 (action, "delete") == 0;
  const gchar *tenant = query != NULL ? g_hash_table_lookup (query, "tenant") : NULL;
  if (tenant != NULL && g_strcmp0 (tenant, WYL_TENANT_DEFAULT)) {
    set_json_error (msg, 400, "invalid_user_tenant"); return;
  }
  static const WylDaemonHttpStrictJsonField create_fields[] = {
    {"subject",128,WYL_DAEMON_HTTP_STRICT_JSON_STRING}, {"request_id",27,WYL_DAEMON_HTTP_STRICT_JSON_STRING}
  };
  static const WylDaemonHttpStrictJsonField mutation_fields[] = {{"request_id",27,WYL_DAEMON_HTTP_STRICT_JSON_STRING}};
  static const WylDaemonHttpStrictJsonField delete_fields[] = {
    {"request_id",27,WYL_DAEMON_HTTP_STRICT_JSON_STRING}, {"fingerprint",64,WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"confirmation",16,WYL_DAEMON_HTTP_STRICT_JSON_STRING}
  };
  g_auto (GStrv) values = g_new0 (gchar *, 4);
  const gchar *request = NULL, *fingerprint = NULL;
  if (!list && !preview) {
    const WylDaemonHttpStrictJsonField *fields = collection ? create_fields : deleting ? delete_fields : mutation_fields;
    guint count = collection ? G_N_ELEMENTS (create_fields) : deleting ? G_N_ELEMENTS (delete_fields) : G_N_ELEMENTS (mutation_fields);
    if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 1024, fields, count, values)) {
      set_json_error (msg, 400, "invalid_user_request"); return;
    }
    if (collection) subject = g_strdup (values[0]);
    request = values[collection ? 1 : 0];
    if (!wyl_request_id_is_canonical (request) || (deleting && g_strcmp0 (values[2], "delete"))) {
      set_json_error (msg, 400, "invalid_user_request"); return;
    }
    if (deleting) fingerprint = values[1];
  }
  if (!list && !wyl_policy_human_subject_is_valid (subject)) {
    set_json_error (msg, 400, "invalid_user_subject"); return;
  }
  if (ctx->profile != WYL_DAEMON_PROFILE_SYSTEM) {
    set_json_error (msg,403,"user_denied"); return;
  }
  g_auto (WylDaemonAuthContext) auth = {0};
  g_autofree gchar *actor = NULL, *loc = NULL;
  g_autoptr (WylSession) session = NULL;
  WylManagementReauthorization authorization;
  if (!tenant_actor_authenticate (server, msg, query, ctx, WYL_TENANT_DEFAULT,
      &auth, &actor, &session, &loc, &authorization)) return;
  authorization.action = "wr.policy.grant_role";
  authorization.owner_tenant = NULL;
  if (wyl_policy_store_user_require_admin (wyl_handle_get_policy_store (ctx->handle), actor) != WYRELOG_E_OK) {
    set_json_error (msg, 403, "user_denied"); return;
  }
  WylTenantDeleteRuntime runtime = {.authorize=user_management_authorize,.validate=tenant_delete_validate,.data=&authorization};
  g_autoptr (GString) body = g_string_new ("{\"ok\":true");
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (list) {
    g_autoptr (GPtrArray) users = NULL;
    rc = user_management_snapshot (&authorization, NULL, &users, NULL, NULL);
    g_string_append (body, ",\"users\":[");
    for (gsize i = 0; rc == WYRELOG_E_OK && i < users->len; i++) {
      WylHumanUser *user = g_ptr_array_index (users, i);
      g_string_append (body, i ? ",{\"subject\":" : "{\"subject\":"); append_json_string (body, user->subject);
      g_string_append (body, ",\"state\":"); append_json_string (body, user->state);
      g_string_append_printf (body, ",\"created_at_us\":%" G_GINT64_FORMAT ",\"updated_at_us\":%" G_GINT64_FORMAT "}", user->created_at_us,user->updated_at_us);
    }
    g_string_append_c (body, ']');
  } else if (preview) {
    g_auto (WylUserDeletePreview) result = {0};
    const gchar *retry_id = query != NULL ? g_hash_table_lookup (query,"request_id") : NULL;
    g_auto (WylUserOperation) prior = {0};
    if (retry_id != NULL && !wyl_request_id_is_canonical (retry_id)) {
      set_json_error (msg,400,"invalid_user_request"); return;
    }
    g_autoptr (GPtrArray) children = NULL;
    wyrelog_error_t found = user_management_snapshot (&authorization,
            retry_id, NULL, &prior, &children);
    if (found == WYRELOG_E_OK) {
      if (g_strcmp0 (prior.actor,actor) || g_strcmp0 (prior.subject,subject) || g_strcmp0 (prior.action,"delete")) {
        set_json_error (msg,409,"user_request_conflict"); return;
      }
      result.subject = g_strdup (subject); result.fingerprint = g_strdup (prior.fingerprint);
      result.tenants = g_ptr_array_new_with_free_func (g_free);
      result.unsealed = g_strdup (""); result.blockers = g_strdup ("");
      for (gsize i = 0; rc == WYRELOG_E_OK && i < children->len; i++) {
        WylTenantDeleteRecord *child = g_ptr_array_index (children,i);
        g_ptr_array_add (result.tenants,g_strdup (child->tenant));
      }
    } else if (found == WYRELOG_E_NOT_FOUND) rc = wyl_handle_user_preview (ctx->handle, subject, actor, &runtime, &result);
    else rc = found;
    if (rc == WYRELOG_E_OK) {
      g_string_append (body, ",\"subject\":"); append_json_string (body, subject);
      g_string_append (body, ",\"fingerprint\":"); append_json_string (body, result.fingerprint);
      g_string_append_printf (body, ",\"permission_count\":%" G_GUINT64_FORMAT ",\"data_bytes\":%" G_GUINT64_FORMAT ",\"tenants\":[", result.permission_count,result.data_bytes);
      for (gsize i = 0; i < result.tenants->len; i++) {
        if (i) g_string_append_c (body, ','); append_json_string (body, g_ptr_array_index (result.tenants, i));
      }
      g_string_append (body, "],\"unsealed\":"); append_json_string (body, result.unsealed);
      g_string_append (body, ",\"blockers\":"); append_json_string (body, result.blockers);
    }
  } else {
    g_auto (WylUserOperation) result = {0};
    rc = wyl_handle_user_mutate (ctx->handle, subject, actor, action, request, fingerprint, &runtime, &result);
    if (rc != WYRELOG_E_OK) {
      const gchar *error = result.error_code != NULL ? result.error_code : result.committed ? "user_delete_pending"
          : rc == WYRELOG_E_CONFLICT ? "user_request_conflict" : rc == WYRELOG_E_AUTH ? "user_denied" : "user_mutation_failed";
      g_string_assign (body, "{\"error\":"); append_json_string (body, error);
      g_string_append (body, ",\"details\":"); append_json_string (body, result.summary != NULL ? result.summary : ""); g_string_append_c (body, '}');
      attach_request_id_header (msg); soup_server_message_set_status (msg, rc == WYRELOG_E_AUTH ? 403 : 409, NULL);
      soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY, body->str, body->len); return;
    }
    g_string_append (body, ",\"subject\":"); append_json_string (body, subject);
    g_string_append (body, ",\"action\":"); append_json_string (body, action);
    g_string_append (body, ",\"request_id\":"); append_json_string (body, request);
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_AUTH ? 403 : 409, rc == WYRELOG_E_AUTH ? "user_denied" : "user_request_failed"); return;
  }
  g_string_append_c (body, '}'); attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY, body->str, body->len);
}

static void
tenant_delete_execute (SoupServer *server, SoupServerMessage *msg,
    GHashTable *query, WylDaemonHttpContext *ctx, const gchar *tenant)
{
  const gchar *request = lookup_required_query_string (query, "request_id");
  if (!wyl_request_id_is_canonical (request)) {
    set_json_error (msg, 400, "invalid_tenant_request"); return;
  }
  g_auto (WylDaemonAuthContext) auth = {0};
  g_autofree gchar *actor = NULL, *loc = NULL;
  g_autoptr (WylSession) session = NULL;
  WylManagementReauthorization authorization;
  if (!tenant_actor_authenticate (server, msg, query, ctx, tenant, &auth,
      &actor, &session, &loc, &authorization)) return;
  WylTenantDeleteRuntime runtime = {.authorize=tenant_delete_authorize,
                                    .validate=tenant_delete_validate,.data=&authorization};
  g_auto (WylTenantDeleteRecord) result = {0};
  wyrelog_error_t rc = wyl_handle_delete_tenant (ctx->handle, tenant, actor,
          request, &runtime, &result);
  if (rc != WYRELOG_E_OK) {
    const gchar *code = result.error_code != NULL ? result.error_code
        : result.tenant != NULL ? "tenant_delete_pending"
        : rc == WYRELOG_E_AUTH ? "tenant_denied"
        : rc == WYRELOG_E_NOT_FOUND ? "unknown_tenant"
        : rc == WYRELOG_E_CONFLICT ? "tenant_delete_conflict" : "tenant_delete_failed";
    guint status = rc == WYRELOG_E_AUTH ? 403 : rc == WYRELOG_E_NOT_FOUND ? 404
        : result.error_code != NULL || rc == WYRELOG_E_CONFLICT ? 409 : 503;
    if (result.blockers != NULL) {
      attach_request_id_header (msg);
      g_autoptr (GString) body = g_string_new ("{\"error\":");
      append_json_string (body, code); g_string_append (body, ",\"holders\":");
      append_json_string (body, result.blockers); g_string_append_c (body, '}');
      soup_server_message_set_status (msg, status, NULL);
      soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY, body->str, body->len);
    } else set_json_error (msg, status, code);
    return;
  }
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"tenant\":");
  append_json_string (body, tenant);
  g_string_append (body, ",\"deleted\":true,\"request_id\":");
  append_json_string (body, request); g_string_append_c (body, '}');
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY, body->str, body->len);
}

static void
tenant_show_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
  if (g_strcmp0 (soup_server_message_get_method (msg), "GET") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  const gchar *tenant = lookup_required_query_string (query, "name");
  if (!wyl_policy_store_tenant_id_is_valid (tenant)) {
    set_json_error (msg, 400, "invalid_tenant_request");
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL, *loc = NULL;
  g_autoptr (WylSession) session = NULL;
  WylManagementReauthorization authorization;
  if (!tenant_actor_authenticate (server, msg, query, ctx, tenant, &auth,
      &actor, &session, &loc, &authorization))
    return;
  wyrelog_error_t rc = management_reauthorize_inside_write (&authorization, actor);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_NOT_FOUND ? 404 : rc == WYRELOG_E_AUTH ? 403 : 500,
        rc == WYRELOG_E_NOT_FOUND ? "unknown_tenant" : rc == WYRELOG_E_AUTH ? "tenant_denied" : "tenant_query_failed");
    return;
  }
  g_autoptr (GString) body = g_string_new ("{\"tenants\":[");
  TenantListJsonCtx json = { .json = body, .first = TRUE,
                             .store = wyl_handle_get_policy_store (ctx->handle) };
  rc = append_tenant_json (tenant, FALSE, &json);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_NOT_FOUND ? 404 : 500,
        rc == WYRELOG_E_NOT_FOUND ? "unknown_tenant" : "tenant_query_failed");
    return;
  }
  g_string_append (body, "]}");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY, body->str, body->len);
}

/* Verifies an audit row read back from the store, field for field. */
static wyrelog_error_t
verify_stored_audit_event (WylEngineVerification *verification,
    const WylAuditEvent *event)
{
  g_autofree gchar *id = wyl_audit_event_dup_id_string (event);
  return wyl_engine_verification_verify_audit_event (verification, id,
             wyl_audit_event_get_created_at_us (event),
             wyl_audit_event_get_decision (event) == WYL_DECISION_ALLOW,
             wyl_audit_event_get_subject_id (event),
             wyl_audit_event_get_action (event),
             wyl_audit_event_get_resource_id (event),
             wyl_audit_event_get_deny_reason (event),
             wyl_audit_event_get_deny_origin (event),
             wyl_audit_event_get_request_id (event));
}

typedef struct
{
  WylManagementReauthorization *authorization;
  const gchar *tenant;
  const gchar *target;
  const gchar *request_id;
  gboolean changed;
  WylAuditEvent *audit;
  GPtrArray *revocations;
} TenantTransferPublication;

static wyrelog_error_t
mutate_tenant_transfer (wyl_policy_store_t *store, gpointer data)
{
  TenantTransferPublication *publication = data;
  WylManagementReauthorization *authorization = publication->authorization;
  wyrelog_error_t rc = management_session_matches_live (authorization->session,
          authorization->session_id, authorization->actor, WYL_TENANT_DEFAULT, TRUE)
      ? WYRELOG_E_OK : WYRELOG_E_AUTH;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_transfer_tenant_owner (store, publication->tenant,
            authorization->actor, publication->target, publication->request_id,
            g_strcmp0 (authorization->acting_capacity, "system_admin") == 0,
            &publication->changed);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_read_tenant_transfer_audit (store, publication->request_id, &publication->audit);
  g_clear_pointer (&publication->revocations, g_ptr_array_unref);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_data_credential_lifecycle_audits (store,
            publication->request_id, &publication->revocations);
  return rc;
}

static wyrelog_error_t
verify_tenant_transfer (WylEngineVerification *verification, gpointer data)
{
  TenantTransferPublication *publication = data;
  WylAuditEvent *event = publication->audit;
  if (event == NULL)
    return WYRELOG_E_POLICY;
  g_autofree gchar *id = wyl_audit_event_dup_id_string (event);
  wyrelog_error_t rc = wyl_engine_verification_verify_audit_event
        (verification, id, wyl_audit_event_get_created_at_us (event), TRUE,
          wyl_audit_event_get_subject_id (event), "tenant_transfer_owner",
          publication->tenant, wyl_audit_event_get_deny_reason (event),
          publication->target, publication->request_id);
  if (rc == WYRELOG_E_OK && publication->revocations == NULL)
    rc = WYRELOG_E_POLICY;
  for (guint i = 0; rc == WYRELOG_E_OK && i < publication->revocations->len;
      i++)
    rc = verify_stored_audit_event (verification,
            g_ptr_array_index (publication->revocations, i));
  return rc;
}

static void
tenant_transfer_owner_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  const gchar *tenant = lookup_required_query_string (query, "name");
  const gchar *target = lookup_required_query_string (query, "to");
  const gchar *request_id = lookup_required_query_string (query, "request_id");
  if (!wyl_policy_store_tenant_id_is_valid (tenant) || !wyl_request_id_is_canonical (request_id)) {
    set_json_error (msg, 400, "invalid_tenant_request");
    return;
  }
  if (g_str_equal (tenant, WYL_TENANT_DEFAULT)) {
    set_json_error (msg, 403, "tenant_builtin_immutable");
    return;
  }
  if (!wyl_policy_tenant_owner_is_valid (tenant, target)) {
    set_json_error (msg, 400, "invalid_tenant_owner");
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL, *loc = NULL;
  g_autoptr (WylSession) session = NULL;
  WylManagementReauthorization authorization;
  if (!tenant_actor_authenticate (server, msg, query, ctx, tenant, &auth,
      &actor, &session, &loc, &authorization))
    return;
  authorization.ownership_replay = TRUE;
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_TENANT, &write);
  if (rc == WYRELOG_E_OK) {
    g_mutex_lock (&ctx->lock);
    gboolean recovery_pending = ctx->tenant_recovery != NULL;
    g_mutex_unlock (&ctx->lock);
    if (recovery_pending)
      rc = WYRELOG_E_BUSY;
  }
  if (rc == WYRELOG_E_OK)
    rc = management_reauthorize_inside_write (&authorization, actor);
  TenantTransferPublication publication = { .authorization = &authorization,
                                            .tenant = tenant, .target = target, .request_id = request_id };
  if (rc == WYRELOG_E_OK) {
    g_autoptr (WylEngineSession) engine = wyl_engine_session_acquire (ctx->handle);
    if (engine == NULL)
      rc = WYRELOG_E_BUSY;
    else {
      wyl_daemon_policy_write_observe_cleanup_resource (&write,
          WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE);
      WylCommittedPublicationStage stage;
      rc = wyl_engine_session_run_committed_publication (engine,
              mutate_tenant_transfer, &publication, verify_tenant_transfer,
              &publication, NULL, NULL, &stage);
      /* A COMMIT error may have applied the transaction. Only a durable
       * receipt matching the event produced here can prove that outcome. */
      gboolean committed = stage == WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED;
      if (rc != WYRELOG_E_OK && stage == WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS) {
        g_autoptr (WylAuditEvent) durable = NULL;
        if (wyl_policy_store_read_tenant_transfer_audit (write.store,
            request_id, &durable) == WYRELOG_E_OK && publication.audit != NULL) {
          g_autofree gchar *durable_id = wyl_audit_event_dup_id_string (durable);
          g_autofree gchar *expected_id = wyl_audit_event_dup_id_string (publication.audit);
          committed = g_strcmp0 (durable_id, expected_id) == 0;
        }
      }
      if (rc != WYRELOG_E_OK && committed) {
        guint64 generation = 0;
        wyrelog_error_t repair = wyl_handle_policy_store_capture_generation (ctx->handle, write.store, &generation);
        if (repair == WYRELOG_E_OK)
          repair = wyl_engine_session_repair_committed_publication (engine, write.lease,
                  write.store, generation, verify_tenant_transfer, &publication);
        if (repair == WYRELOG_E_OK)
          rc = WYRELOG_E_OK;
      }
    }
  }
  if (rc == WYRELOG_E_OK) {
    for (guint i = 0; i < publication.revocations->len; i++)
      wyl_audit_complete_authoritative_event (ctx->handle,
          g_ptr_array_index (publication.revocations, i));
    wyl_audit_complete_authoritative_event (ctx->handle, publication.audit);
  }
  g_clear_object (&publication.audit);
  g_clear_pointer (&publication.revocations, g_ptr_array_unref);
  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
    rc = wyl_daemon_policy_write_record_primary (&write, rc);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_AUTH ? 403 : rc == WYRELOG_E_CONFLICT ? 409 : rc == WYRELOG_E_NOT_FOUND ? 404 : rc == WYRELOG_E_BUSY ? 503 : 500,
        rc == WYRELOG_E_AUTH ? "tenant_transfer_denied" : rc == WYRELOG_E_CONFLICT ? "tenant_transfer_conflict" : rc == WYRELOG_E_NOT_FOUND ? "unknown_tenant" : "tenant_transfer_failed");
    return;
  }
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return;
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"tenant\":");
  append_json_string (body, tenant);
  g_string_append (body, ",\"owner\":");
  append_json_string (body, target);
  g_string_append_printf (body, ",\"changed\":%s}", publication.changed ? "true" : "false");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY, body->str, body->len);
}

/* Owner-issued data credentials (#1474).  The boundary they implement is
 * docs/service-credential-threat-model.md, "Owner-issued data credentials".
 * The store records actors without authorizing them, so every route below
 * decides who is asking before it calls the store. */
static const gchar *const data_credential_operation_names[] = {
  "query", "infer", "insert", "delete", "update",
};

/* Authenticates a live, MFA-assured human for a data-credential route on the
 * tenant named by ?name=.  A data credential authenticates as itself, never
 * as a human user, so a subject shaped like one is refused whatever
 * authority it appears to hold. */
static gboolean
data_credential_actor_authenticate (SoupServer *server, SoupServerMessage *msg,
    GHashTable *query, WylDaemonHttpContext *ctx, const gchar **out_tenant,
    WylDaemonAuthContext *auth, gchar **actor, WylSession **session,
    gchar **loc, WylManagementReauthorization *authorization)
{
  const gchar *tenant = lookup_required_query_string (query, "name");
  if (!wyl_policy_store_tenant_id_is_valid (tenant)) {
    set_json_error (msg, 400, "invalid_tenant_request");
    return FALSE;
  }
  if (g_str_equal (tenant, WYL_TENANT_DEFAULT)) {
    set_json_error (msg, 403, "tenant_builtin_immutable");
    return FALSE;
  }
  if (!tenant_actor_authenticate (server, msg, query, ctx, tenant, auth,
      actor, session, loc, authorization))
    return FALSE;
  if (g_str_has_prefix (*actor, "wdc_")) {
    set_json_error (msg, 403, "data_credential_denied");
    return FALSE;
  }
  *out_tenant = tenant;
  return TRUE;
}

/* Decides whether the authenticated actor may manage @tenant's data
 * credentials.  With @owner_only only the current owner qualifies, even when
 * the actor also holds SYSTEM authority; otherwise a SYSTEM administrator
 * does too.  A tenant that does not exist is reported only to an
 * administrator (#1274). */
static wyrelog_error_t
data_credential_authorize (WylManagementReauthorization *authorization,
    const gchar *actor, const gchar *tenant, gboolean owner_only)
{
  wyrelog_error_t rc = management_reauthorize_inside_write (authorization,
          actor);
  gboolean admin = rc == WYRELOG_E_OK
      && g_strcmp0 (authorization->acting_capacity, "system_admin") == 0;
  if (rc == WYRELOG_E_NOT_FOUND)
    rc = WYRELOG_E_AUTH;
  if (rc != WYRELOG_E_OK)
    return rc;
  WylPolicyTenantAuthorityRecord *record = NULL;
  rc = wyl_policy_store_read_tenant_authority
        (wyl_handle_get_policy_store (authorization->handle), tenant, &record);
  if (rc == WYRELOG_E_NOT_FOUND && !admin)
    rc = WYRELOG_E_AUTH;
  if (rc == WYRELOG_E_OK
      && g_strcmp0 (record->owner_subject_id, actor) == 0)
    authorization->acting_capacity = "owner";
  else if (rc == WYRELOG_E_OK && (owner_only || !admin))
    rc = WYRELOG_E_AUTH;
  wyl_policy_tenant_authority_record_free (record);
  return rc;
}

static void
set_data_credential_auth_error (SoupServerMessage *msg, wyrelog_error_t rc)
{
  if (rc == WYRELOG_E_AUTH)
    set_json_error (msg, 403, "data_credential_denied");
  else if (rc == WYRELOG_E_NOT_FOUND)
    set_json_error (msg, 404, "tenant_not_found");
  else if (rc == WYRELOG_E_BUSY)
    set_json_error (msg, 503, "data_credential_unavailable");
  else
    set_json_error (msg, 500, "data_credential_failed");
}

static const gchar *
data_credential_state (const WylDataCredentialInfo *info, gint64 now_us)
{
  if (!g_str_equal (info->state, "active"))
    return info->state;
  return info->expires_at_us <= now_us ? "expired" : "active";
}

static void
append_json_nullable_us (GString *json, const gchar *name, gint64 value)
{
  if (value > 0)
    g_string_append_printf (json, "\"%s\":%" G_GINT64_FORMAT, name, value);
  else
    g_string_append_printf (json, "\"%s\":null", name);
}

/* Never carries the secret, salt or verifier: WylDataCredentialInfo has
 * none of them. */
static void
append_data_credential_json (GString *json, const WylDataCredentialInfo *info,
    gint64 now_us)
{
  g_string_append (json, "{\"credential_id\":");
  append_json_string (json, info->credential_id);
  g_string_append (json, ",\"tenant\":");
  append_json_string (json, info->tenant_id);
  g_string_append (json, ",\"issuer\":");
  append_json_string (json, info->issuer_subject_id);
  g_string_append (json, ",\"operations\":[");
  gboolean first = TRUE;
  for (guint i = 0; i < G_N_ELEMENTS (data_credential_operation_names); i++) {
    if ((info->operations & (1u << i)) == 0)
      continue;
    if (!first)
      g_string_append_c (json, ',');
    append_json_string (json, data_credential_operation_names[i]);
    first = FALSE;
  }
  g_string_append (json, "],\"graphs\":[");
  for (guint i = 0; info->graph_ids != NULL && i < info->graph_ids->len; i++) {
    if (i > 0)
      g_string_append_c (json, ',');
    append_json_string (json, g_ptr_array_index (info->graph_ids, i));
  }
  g_string_append_printf (json, "],\"all_graphs\":%s,\"generation\":%"
      G_GUINT64_FORMAT ",\"state\":",
      info->graph_ids == NULL || info->graph_ids->len == 0 ? "true" : "false",
      info->generation);
  append_json_string (json, data_credential_state (info, now_us));
  g_string_append_printf (json, ",\"created_at_us\":%" G_GINT64_FORMAT
      ",\"expires_at_us\":%" G_GINT64_FORMAT ",", info->created_at_us,
      info->expires_at_us);
  append_json_nullable_us (json, "last_used_at_us", info->last_used_at_us);
  g_string_append_c (json, ',');
  append_json_nullable_us (json, "revoked_at_us", info->revoked_at_us);
  g_string_append_c (json, ',');
  append_json_nullable_string (json, "revoked_by", info->revoked_by);
  g_string_append_c (json, ',');
  append_json_nullable_string (json, "revoked_reason", info->revoked_reason);
  g_string_append_c (json, ',');
  append_json_nullable_string (json, "rotated_from", info->rotated_from_id);
  g_string_append_c (json, '}');
}

/* GET /tenants/data-credentials?name=T: the owner or a SYSTEM administrator
 * lists the tenant's credentials, sealed or not. */
static void
tenant_data_credential_list_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
  if (g_strcmp0 (soup_server_message_get_method (msg), "GET") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  const gchar *tenant = NULL;
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL, *loc = NULL;
  g_autoptr (WylSession) session = NULL;
  WylManagementReauthorization authorization;
  if (!data_credential_actor_authenticate (server, msg, query, ctx, &tenant,
      &auth, &actor, &session, &loc, &authorization))
    return;
  wyrelog_error_t rc = data_credential_authorize (&authorization, actor,
          tenant, FALSE);
  g_autoptr (GPtrArray) credentials = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_data_credential_list
          (wyl_handle_get_policy_store (ctx->handle), tenant, &credentials);
  if (rc != WYRELOG_E_OK) {
    set_data_credential_auth_error (msg, rc);
    return;
  }
  gint64 now_us = g_get_real_time ();
  g_autoptr (GString) body = g_string_new ("{\"tenant\":");
  append_json_string (body, tenant);
  g_string_append (body, ",\"credentials\":[");
  for (guint i = 0; i < credentials->len; i++) {
    if (i > 0)
      g_string_append_c (body, ',');
    append_data_credential_json (body, g_ptr_array_index (credentials, i),
        now_us);
  }
  g_string_append (body, "]}");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY,
      body->str, body->len);
}

typedef enum
{
  DATA_CREDENTIAL_ISSUE,
  DATA_CREDENTIAL_ROTATE,
  DATA_CREDENTIAL_REVOKE,
} DataCredentialAction;

typedef struct
{
  WylManagementReauthorization *authorization;
  DataCredentialAction action;
  const gchar *tenant;
  const gchar *request_id;
  const gchar *credential_id;
  guint32 operations;
  const gchar *const *graphs;
  gsize n_graphs;
  gint64 expires_in_us;
  gint64 now_us;
  WylAuditEvent *audit;
  const gchar *audit_id;
  WylDataCredentialInfo info;
  wyl_service_credential_secret_t *secret;
  gboolean changed;
#ifdef WYL_TEST_DAEMON_HTTP
  gboolean fail_audit;
#endif
} DataCredentialPublication;

/* Parses a comma-separated list of operation names into its bit set.  Every
 * name must be known and appear once. */
static gboolean
data_credential_operations_parse (const gchar *csv, guint32 *out)
{
  *out = 0;
  g_auto (GStrv) names = g_strsplit (csv, ",", -1);
  for (guint i = 0; names[i] != NULL; i++) {
    guint bit = G_N_ELEMENTS (data_credential_operation_names);
    for (guint j = 0; j < G_N_ELEMENTS (data_credential_operation_names); j++)
      if (g_str_equal (names[i], data_credential_operation_names[j]))
        bit = j;
    if (bit == G_N_ELEMENTS (data_credential_operation_names)
        || (*out & (1u << bit)) != 0)
      return FALSE;
    *out |= 1u << bit;
  }
  return *out != 0;
}

/* "*" is every graph in the tenant and parses to no names; anything else is
 * a comma-separated list of distinct graph names.  An empty value is
 * refused, so a tenant-wide credential is never an accident. */
static gboolean
data_credential_graphs_parse (const gchar *csv, GStrv *out)
{
  *out = NULL;
  if (g_str_equal (csv, "*")) {
    *out = g_new0 (gchar *, 1);
    return TRUE;
  }
  g_auto (GStrv) graphs = g_strsplit (csv, ",", -1);
  guint n = g_strv_length (graphs);
  if (n == 0 || n > WYL_DATA_CREDENTIAL_MAX_GRAPHS)
    return FALSE;
  for (guint i = 0; i < n; i++) {
    if (graphs[i][0] == '\0' || strlen (graphs[i]) > 255
        || g_str_equal (graphs[i], "*"))
      return FALSE;
    for (guint j = 0; j < i; j++)
      if (g_str_equal (graphs[i], graphs[j]))
        return FALSE;
  }
  *out = g_steal_pointer (&graphs);
  return TRUE;
}

/* Decides every permission behind @operations for the actor in @tenant.
 * Runs under WRITE, which permission changes also take, and before the
 * publication transaction, because each decision writes its own audit. */
static wyrelog_error_t
data_credential_check_issuer_operations
  (WylManagementReauthorization *authorization, const gchar *tenant,
    guint32 operations)
{
  for (guint i = 0; i < G_N_ELEMENTS (data_credential_operation_permissions);
      i++) {
    if ((operations & (1u << i)) == 0)
      continue;
    for (guint j = 0; j < 2; j++) {
      const gchar *permission = data_credential_operation_permissions[i][j];
      if (permission == NULL)
        continue;
      g_autoptr (wyl_decide_req_t) req = wyl_decide_req_new ();
      g_autoptr (wyl_decide_resp_t) resp = wyl_decide_resp_new ();
      if (req == NULL || resp == NULL)
        return WYRELOG_E_NOMEM;
      wyl_decide_req_set_subject_id (req, authorization->actor);
      wyl_decide_req_set_action (req, permission);
      wyl_decide_req_set_resource_id (req, tenant);
      wyl_decide_req_set_guard_context (req, authorization->guard_timestamp,
          authorization->guard_loc_class, authorization->guard_risk);
      wyl_decide_req_set_request_id (req, authorization->decision_request_id);
      wyrelog_error_t rc = wyl_decide (authorization->handle, req, resp);
      if (rc != WYRELOG_E_OK)
        return rc;
      /* An unavailable decision audit is an outage, not a refusal. */
      if (g_strcmp0 (wyl_decide_resp_get_deny_reason (resp),
          "audit_unavailable") == 0)
        return WYRELOG_E_BUSY;
      if (wyl_decide_resp_get_decision (resp) != WYL_DECISION_ALLOW)
        return WYRELOG_E_AUTH;
    }
  }
  return WYRELOG_E_OK;
}

static gchar *
data_credential_audit_summary (const DataCredentialPublication *publication)
{
  const WylDataCredentialInfo *info = &publication->info;
  g_autofree gchar *scope = wyl_policy_store_data_credential_audit_scope
        (info);
  GString *summary = g_string_new (scope);
  g_string_append_printf (summary, ";capacity=%s",
      publication->authorization->acting_capacity);
  if (publication->action == DATA_CREDENTIAL_ROTATE)
    g_string_append_printf (summary, ";rotated_from=%s",
        info->rotated_from_id);
  if (publication->action == DATA_CREDENTIAL_REVOKE)
    g_string_append (summary, ";reason=revoked");
  return g_string_free (summary, FALSE);
}

/* The publication body: the store change and its audit commit together.  A
 * replay, or a revoke of an already revoked credential, writes nothing and
 * reports WYRELOG_E_CANCELLED so the runner rolls the empty transaction
 * back instead of publishing it. */
static wyrelog_error_t
mutate_data_credential_publication (wyl_policy_store_t *store, gpointer data)
{
  DataCredentialPublication *publication = data;
  WylManagementReauthorization *authorization = publication->authorization;
  if (!management_session_matches_live (authorization->session,
      authorization->session_id, authorization->actor, WYL_TENANT_DEFAULT,
      TRUE))
    return WYRELOG_E_AUTH;
  gboolean replayed = FALSE;
  wyrelog_error_t rc;
  if (publication->action == DATA_CREDENTIAL_ISSUE) {
    rc = wyl_policy_store_data_credential_issue (store, publication->tenant,
            authorization->actor, publication->request_id,
            publication->operations, publication->graphs,
            publication->n_graphs, publication->expires_in_us,
            publication->now_us, &publication->info, &publication->secret,
            &replayed);
    publication->changed = !replayed;
  } else if (publication->action == DATA_CREDENTIAL_ROTATE) {
    rc = wyl_policy_store_data_credential_rotate (store, publication->tenant,
            publication->credential_id, authorization->actor,
            publication->request_id, publication->now_us, &publication->info,
            &publication->secret, &replayed);
    publication->changed = !replayed;
  } else {
    rc = wyl_policy_store_data_credential_revoke (store, publication->tenant,
            publication->credential_id, authorization->actor,
            publication->now_us, &publication->info, &publication->changed);
  }
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!publication->changed)
    return WYRELOG_E_CANCELLED;
#ifdef WYL_TEST_DAEMON_HTTP
  if (publication->fail_audit)
    return WYRELOG_E_IO;
#endif
  g_autofree gchar *summary = data_credential_audit_summary (publication);
  wyl_audit_event_set_deny_reason (publication->audit, summary);
  wyl_audit_event_set_deny_origin (publication->audit,
      publication->info.credential_id);
  const WylAuditEvent *event = publication->audit;
  gboolean inserted = FALSE;
  rc = wyl_policy_store_record_audit_intention_full (store,
          publication->audit_id, wyl_audit_event_get_created_at_us (event),
          wyl_audit_event_get_subject_id (event),
          wyl_audit_event_get_action (event),
          wyl_audit_event_get_resource_id (event),
          wyl_audit_event_get_deny_reason (event),
          wyl_audit_event_get_deny_origin (event),
          wyl_audit_event_get_request_id (event),
          wyl_audit_event_get_decision (event), &inserted);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_append_audit_event_full (store,
            publication->audit_id, wyl_audit_event_get_created_at_us (event),
            wyl_audit_event_get_subject_id (event),
            wyl_audit_event_get_action (event),
            wyl_audit_event_get_resource_id (event),
            wyl_audit_event_get_deny_reason (event),
            wyl_audit_event_get_deny_origin (event),
            wyl_audit_event_get_request_id (event),
            wyl_audit_event_get_decision (event), &inserted);
  return rc;
}

static wyrelog_error_t
verify_data_credential_publication (WylEngineVerification *verification,
    gpointer data)
{
  DataCredentialPublication *publication = data;
  const WylAuditEvent *event = publication->audit;
  return wyl_engine_verification_verify_audit_event (verification,
             publication->audit_id, wyl_audit_event_get_created_at_us (event),
             TRUE, wyl_audit_event_get_subject_id (event),
             wyl_audit_event_get_action (event),
             wyl_audit_event_get_resource_id (event),
             wyl_audit_event_get_deny_reason (event),
             wyl_audit_event_get_deny_origin (event),
             wyl_audit_event_get_request_id (event));
}

/* Whether a publication whose COMMIT reported an error applied anyway: the
 * durable credential shows the change only if the transaction did.  For a
 * revoke that is the revocation this transaction wrote, read back into
 * publication->info.  Its time may have been clamped to the credential's
 * creation (#1489), and a lifecycle revocation is clamped the same way, so
 * the route's reason and actor tell the two apart. */
static gboolean
data_credential_publication_committed (wyl_policy_store_t *store,
    const DataCredentialPublication *publication)
{
  if (publication->info.credential_id == NULL)
    return FALSE;
  WylDataCredentialInfo durable = { 0 };
  gboolean committed = wyl_policy_store_data_credential_lookup (store,
          publication->info.credential_id, &durable) == WYRELOG_E_OK
      && (publication->action != DATA_CREDENTIAL_REVOKE
      || (g_strcmp0 (durable.state, "revoked") == 0
      && g_strcmp0 (durable.revoked_reason, "revoked") == 0
      && g_strcmp0 (durable.revoked_by, publication->info.revoked_by) == 0
      && durable.revoked_at_us == publication->info.revoked_at_us));
  wyl_data_credential_info_clear (&durable);
  return committed;
}

/* The only owner of a response that carries a data-credential secret.  The
 * buffer is locked and zeroized when libsoup releases the body. */
typedef struct
{
  WylDaemonHttpContext *ctx;
  gchar *text;
  gsize len;
} WylSensitiveDataCredentialResponse;

static void
wyl_sensitive_data_credential_response_free (gpointer data)
{
  WylSensitiveDataCredentialResponse *response = data;
  if (response == NULL)
    return;
  if (response->text != NULL) {
#ifdef WYL_TEST_DAEMON_HTTP
    static const gchar marker[] = ",\"secret\":\"";
    gboolean secret_seen = g_strstr_len (response->text, response->len,
            marker) != NULL;
#endif
    sodium_memzero (response->text, response->len);
#ifdef WYL_TEST_DAEMON_HTTP
    gboolean all_zero = TRUE;
    for (gsize i = 0; i < response->len; i++)
      all_zero = all_zero && response->text[i] == '\0';
    if (response->ctx != NULL) {
      WylDaemonHttpContext *ctx = response->ctx;
      g_mutex_lock (&ctx->lock);
      ctx->data_credential_response_wipe_count++;
      ctx->data_credential_response_last_secret_seen = secret_seen;
      ctx->data_credential_response_last_all_zero = all_zero;
      g_mutex_unlock (&ctx->lock);
    }
#endif
    sodium_free (response->text);
  }
  wyl_daemon_http_context_unref (response->ctx);
  sodium_memzero (response, sizeof *response);
  g_free (response);
}

/* Sends @prefix followed by the secret as one locked chunk.  The secret is
 * copied once, into that chunk, and never passes through a growable string
 * or a formatter that could leave a copy behind. */
static void
set_data_credential_secret_response (SoupServerMessage *msg,
    WylDaemonHttpContext *ctx, const GString *prefix,
    const wyl_service_credential_secret_t *secret)
{
  static const gchar key[] = ",\"secret\":\"";
  gsize secret_len = 0;
  const gchar *encoded = wyl_service_credential_secret_peek_encoded (secret,
          &secret_len);
  gsize len = prefix->len + sizeof key - 1 + secret_len + 2;
  gchar *text = encoded != NULL ? sodium_malloc (len) : NULL;
  if (text == NULL) {
    set_json_error (msg, 500, "data_credential_failed");
    return;
  }
  memcpy (text, prefix->str, prefix->len);
  memcpy (text + prefix->len, key, sizeof key - 1);
  memcpy (text + prefix->len + sizeof key - 1, encoded, secret_len);
  memcpy (text + len - 2, "\"}", 2);
  WylSensitiveDataCredentialResponse *owner =
      g_new0 (WylSensitiveDataCredentialResponse, 1);
  owner->ctx = wyl_daemon_http_context_ref (ctx);
  owner->text = text;
  owner->len = len;
  GBytes *bytes = g_bytes_new_with_free_func (text, len,
          wyl_sensitive_data_credential_response_free, owner);
  attach_request_id_header (msg);
  SoupMessageHeaders *headers = soup_server_message_get_response_headers (msg);
  soup_message_headers_set_content_type (headers, "application/json", NULL);
  soup_message_headers_replace (headers, "Cache-Control", "no-store");
  soup_server_message_set_status (msg, 200, NULL);
  SoupMessageBody *body = soup_server_message_get_response_body (msg);
  soup_message_body_append_bytes (body, bytes);
  soup_message_body_complete (body);
  g_bytes_unref (bytes);
}

static void
set_data_credential_store_error (SoupServerMessage *msg,
    const DataCredentialPublication *publication, gboolean old_active,
    gboolean over_maximum, wyrelog_error_t rc)
{
  switch (rc) {
    case WYRELOG_E_AUTH:
    case WYRELOG_E_SUBJECT_NOT_REGISTERED:
      set_json_error (msg, 403, "data_credential_denied");
      return;
    case WYRELOG_E_NOT_FOUND:
      if (publication->action == DATA_CREDENTIAL_ISSUE)
        set_json_error (msg, 400, "data_credential_unknown_graph");
      else
        set_json_error (msg, 404, "data_credential_not_found");
      return;
    case WYRELOG_E_INVALID:
      set_json_error (msg, 400, over_maximum ?
          "data_credential_expiry_exceeds_maximum" :
          "invalid_data_credential_request");
      return;
    case WYRELOG_E_CONFLICT:
      set_json_error (msg, 409, publication->action == DATA_CREDENTIAL_ROTATE
          && !old_active ? "data_credential_not_active" :
          "data_credential_request_conflict");
      return;
    case WYRELOG_E_RESOURCE_LIMIT:
      set_json_error (msg, 409, "data_credential_cap_exceeded");
      return;
    case WYRELOG_E_BUSY:
      set_json_error (msg, 503, "data_credential_unavailable");
      return;
    default:
      set_json_error (msg, 500, "data_credential_failed");
      return;
  }
}

static gboolean
tenant_authority_is_sealed (const WylPolicyTenantAuthorityRecord *record)
{
  return record->sealed_compatibility
         || record->lifecycle_state == WYL_POLICY_TENANT_LIFECYCLE_SEALING
         || record->lifecycle_state == WYL_POLICY_TENANT_LIFECYCLE_SEALED
         || record->lifecycle_state == WYL_POLICY_TENANT_LIFECYCLE_UNSEALING;
}

/* Parses the action's JSON body into @publication.  On failure the response
 * is already set. */
static gboolean
data_credential_parse_body (SoupServerMessage *msg,
    DataCredentialPublication *publication, gchar **values, GStrv *graphs)
{
  static const WylDaemonHttpStrictJsonField issue_fields[] = {
    { "request_id", 64, WYL_DAEMON_HTTP_STRICT_JSON_STRING },
    { "operations", 64, WYL_DAEMON_HTTP_STRICT_JSON_STRING },
    { "graphs", 16448, WYL_DAEMON_HTTP_STRICT_JSON_STRING },
    { "expires_in_seconds", 20, WYL_DAEMON_HTTP_STRICT_JSON_INT64 },
  };
  static const WylDaemonHttpStrictJsonField rotate_fields[] = {
    { "credential_id", 64, WYL_DAEMON_HTTP_STRICT_JSON_STRING },
    { "request_id", 64, WYL_DAEMON_HTTP_STRICT_JSON_STRING },
  };
  static const WylDaemonHttpStrictJsonField revoke_fields[] = {
    { "credential_id", 64, WYL_DAEMON_HTTP_STRICT_JSON_STRING },
  };
  if (publication->action == DATA_CREDENTIAL_REVOKE) {
    if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 1024,
        revoke_fields, G_N_ELEMENTS (revoke_fields), values)
        || !wyl_data_credential_id_is_canonical (values[0],
        strlen (values[0]))) {
      set_json_error (msg, 400, "invalid_data_credential_request");
      return FALSE;
    }
    publication->credential_id = values[0];
    return TRUE;
  }
  if (publication->action == DATA_CREDENTIAL_ROTATE) {
    if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 1024,
        rotate_fields, G_N_ELEMENTS (rotate_fields), values)
        || !wyl_data_credential_id_is_canonical (values[0],
        strlen (values[0])) || !wyl_request_id_is_canonical (values[1])) {
      set_json_error (msg, 400, "invalid_data_credential_request");
      return FALSE;
    }
    publication->credential_id = values[0];
    publication->request_id = values[1];
    return TRUE;
  }
  if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 32768,
      issue_fields, G_N_ELEMENTS (issue_fields), values)) {
    /* The parser requires every listed field, so a body that parses
     * without the lifetime is one that only lacks it. */
    gchar *partial[3] = { NULL };
    gboolean lacks_expiry =
        wyl_daemon_http_request_body_dup_strict_json_object (msg, 32768,
            issue_fields, 3, partial);
    wyl_daemon_http_clear_strv (partial, 3);
    set_json_error (msg, 400, lacks_expiry ?
        "data_credential_expiry_required" :
        "invalid_data_credential_request");
    return FALSE;
  }
  gint64 seconds = 0;
  if (!wyl_request_id_is_canonical (values[0])
      || !data_credential_operations_parse (values[1],
      &publication->operations)
      || !data_credential_graphs_parse (values[2], graphs)) {
    set_json_error (msg, 400, "invalid_data_credential_request");
    return FALSE;
  }
  if (!g_ascii_string_to_signed (values[3], 10, 1,
      G_MAXINT64 / G_USEC_PER_SEC, &seconds, NULL)) {
    set_json_error (msg, 400, "data_credential_expiry_invalid");
    return FALSE;
  }
  publication->request_id = values[0];
  publication->graphs = (const gchar * const *) *graphs;
  publication->n_graphs = g_strv_length (*graphs);
  publication->expires_in_us = seconds * G_USEC_PER_SEC;
  return TRUE;
}

static void
set_data_credential_success (SoupServerMessage *msg,
    WylDaemonHttpContext *ctx, const DataCredentialPublication *publication)
{
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"tenant\":");
  append_json_string (body, publication->tenant);
  if (publication->action == DATA_CREDENTIAL_REVOKE
      || !publication->changed) {
    if (publication->action != DATA_CREDENTIAL_REVOKE)
      g_string_append (body, ",\"replayed\":true");
    g_string_append (body, ",\"credential_id\":");
    append_json_string (body, publication->info.credential_id);
    g_string_append (body, ",\"state\":");
    append_json_string (body, data_credential_state (&publication->info,
        publication->now_us));
    if (publication->action == DATA_CREDENTIAL_REVOKE)
      g_string_append_printf (body, ",\"changed\":%s",
          publication->changed ? "true" : "false");
    g_string_append_c (body, '}');
    attach_request_id_header (msg);
    soup_server_message_set_status (msg, 200, NULL);
    soup_server_message_set_response (msg, "application/json",
        SOUP_MEMORY_COPY, body->str, body->len);
    return;
  }
  g_string_append (body, ",\"replayed\":false,\"credential\":");
  append_data_credential_json (body, &publication->info, publication->now_us);
  set_data_credential_secret_response (msg, ctx, body, publication->secret);
}

/* POST /tenants/data-credentials/{issue,rotate,revoke}?name=T.  Issue and
 * rotate are the owner's alone; revoke is also open to a SYSTEM
 * administrator, and to both while the tenant is sealed. */
static void
tenant_data_credential_mutation_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data, const gchar *action_name)
{
  (void) path;
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  DataCredentialPublication publication = {
    .action = g_str_equal (action_name, "issue") ? DATA_CREDENTIAL_ISSUE :
        g_str_equal (action_name, "rotate") ? DATA_CREDENTIAL_ROTATE :
        DATA_CREDENTIAL_REVOKE,
  };
  gchar *values[4] = { NULL };
  g_auto (GStrv) graphs = NULL;
  if (!data_credential_parse_body (msg, &publication, values, &graphs)) {
    wyl_daemon_http_clear_strv (values, G_N_ELEMENTS (values));
    return;
  }
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL, *loc = NULL;
  g_autoptr (WylSession) session = NULL;
  WylManagementReauthorization authorization;
  if (!data_credential_actor_authenticate (server, msg, query, ctx,
      &publication.tenant, &auth, &actor, &session, &loc, &authorization)) {
    wyl_daemon_http_clear_strv (values, G_N_ELEMENTS (values));
    return;
  }
  publication.authorization = &authorization;
  gboolean mutates_secret = publication.action != DATA_CREDENTIAL_REVOKE;
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_DATA_CREDENTIAL, &write);
  if (rc == WYRELOG_E_OK && mutates_secret) {
    g_mutex_lock (&ctx->lock);
    gboolean recovery_pending = ctx->tenant_recovery != NULL;
    g_mutex_unlock (&ctx->lock);
    if (recovery_pending)
      rc = WYRELOG_E_BUSY;
  }
  /* Authority is decided before any store call: the store replays a request
   * id before its own owner check. */
  if (rc == WYRELOG_E_OK)
    rc = data_credential_authorize (&authorization, actor, publication.tenant,
            mutates_secret);
  if (rc != WYRELOG_E_OK) {
    if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
      rc = wyl_daemon_policy_write_record_primary (&write, rc);
    set_data_credential_auth_error (msg, rc);
    wyl_daemon_http_clear_strv (values, G_N_ELEMENTS (values));
    return;
  }
  const gchar *error = NULL;
  guint error_status = 0;
  gboolean old_active = TRUE;
  if (mutates_secret) {
    WylPolicyTenantAuthorityRecord *record = NULL;
    rc = wyl_policy_store_read_tenant_authority (write.store,
            publication.tenant, &record);
    if (rc == WYRELOG_E_OK && tenant_authority_is_sealed (record)) {
      error_status = 409;
      error = WYL_DAEMON_ERR_TENANT_SEALED;
    }
    wyl_policy_tenant_authority_record_free (record);
  }
  if (rc == WYRELOG_E_OK && error == NULL
      && publication.action == DATA_CREDENTIAL_ROTATE) {
    /* Rotation re-checks the issuer requirements of issuance against the
     * operations the old credential carries. */
    WylDataCredentialInfo old = { 0 };
    rc = wyl_policy_store_data_credential_lookup (write.store,
            publication.credential_id, &old);
    if (rc == WYRELOG_E_OK
        && !g_str_equal (old.tenant_id, publication.tenant))
      rc = WYRELOG_E_NOT_FOUND;
    if (rc == WYRELOG_E_OK) {
      publication.operations = old.operations;
      old_active = g_str_equal (data_credential_state (&old,
              g_get_real_time ()), "active");
    }
    wyl_data_credential_info_clear (&old);
  }
  if (rc == WYRELOG_E_OK && error == NULL && mutates_secret) {
    rc = data_credential_check_issuer_operations (&authorization,
            publication.tenant, publication.operations);
    if (rc == WYRELOG_E_AUTH) {
      rc = WYRELOG_E_OK;
      error_status = 403;
      error = "data_credential_operation_denied";
    }
  }
  if (rc == WYRELOG_E_OK && error == NULL && mutates_secret) {
    /* Materializing the key opens its own transaction, so it happens before
     * the publication's. */
    const guint8 *cvk = NULL;
    gsize cvk_len = 0;
    rc = wyl_policy_store_ensure_service_cvk_for_issuance (write.store, &cvk,
            &cvk_len);
    if (rc == WYRELOG_E_POLICY)
      rc = WYRELOG_E_BUSY;
  }
  g_autoptr (WylAuditEvent) audit = NULL;
  g_autofree gchar *audit_id = NULL;
  if (rc == WYRELOG_E_OK && error == NULL) {
    audit = wyl_audit_event_new ();
    wyl_audit_event_set_subject_id (audit, actor);
    wyl_audit_event_set_action (audit,
        publication.action == DATA_CREDENTIAL_ISSUE ? "data_credential_issue" :
        publication.action == DATA_CREDENTIAL_ROTATE ?
        "data_credential_rotate" : "data_credential_revoke");
    wyl_audit_event_set_resource_id (audit, publication.tenant);
    wyl_audit_event_set_request_id (audit, publication.request_id != NULL ?
        publication.request_id : ensure_request_id_header (msg));
    wyl_audit_event_set_decision (audit, WYL_DECISION_ALLOW);
    audit_id = wyl_audit_event_dup_id_string (audit);
    if (audit_id == NULL)
      rc = WYRELOG_E_NOMEM;
    publication.audit = audit;
    publication.audit_id = audit_id;
    publication.now_us = wyl_audit_event_get_created_at_us (audit);
#ifdef WYL_TEST_DAEMON_HTTP
    g_mutex_lock (&ctx->lock);
    publication.fail_audit = ctx->fail_next_data_credential_audit;
    ctx->fail_next_data_credential_audit = FALSE;
    g_mutex_unlock (&ctx->lock);
#endif
  }
  if (rc == WYRELOG_E_OK && error == NULL) {
    g_autoptr (WylEngineSession) engine =
        wyl_engine_session_acquire (ctx->handle);
    if (engine == NULL) {
      rc = WYRELOG_E_BUSY;
    } else {
      wyl_daemon_policy_write_observe_cleanup_resource (&write,
          WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE);
      WylCommittedPublicationStage stage;
      rc = wyl_engine_session_run_committed_publication (engine,
              mutate_data_credential_publication, &publication,
              verify_data_credential_publication, &publication, NULL, NULL,
              &stage);
      gboolean committed = stage == WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED
          || (rc != WYRELOG_E_OK
          && stage == WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS
          && data_credential_publication_committed (write.store,
          &publication));
      if (rc != WYRELOG_E_OK && committed) {
        guint64 generation = 0;
        wyrelog_error_t repair =
            wyl_handle_policy_store_capture_generation (ctx->handle,
                write.store, &generation);
        if (repair == WYRELOG_E_OK)
          repair = wyl_engine_session_repair_committed_publication (engine,
                  write.lease, write.store, generation,
                  verify_data_credential_publication, &publication);
        if (repair == WYRELOG_E_OK)
          rc = WYRELOG_E_OK;
      }
    }
    /* Nothing changed, so nothing was published. */
    if (rc == WYRELOG_E_CANCELLED && !publication.changed)
      rc = WYRELOG_E_OK;
    if (rc == WYRELOG_E_OK && publication.changed)
      wyl_audit_complete_authoritative_event (ctx->handle, audit);
  }
  /* The credential id, never its secret, so the change can be traced. */
  if (rc == WYRELOG_E_OK && error == NULL && publication.changed)
    WYL_LOG_INFO (WYL_LOG_SECTION_POLICY,
        "data_credential_%s tenant=%s credential=%s actor=%s capacity=%s",
        action_name, publication.tenant, publication.info.credential_id,
        actor, authorization.acting_capacity);
  /* The route checked the request's shape, so on issue the store's only
   * remaining refusal is a lifetime beyond the configured maximum.  It is
   * not checked up front: a replay must still succeed after an operator
   * lowers the maximum. */
  gboolean over_maximum = FALSE;
  WylDataCredentialSettings settings = { 0 };
  if (rc == WYRELOG_E_INVALID && publication.action == DATA_CREDENTIAL_ISSUE)
    over_maximum = wyl_policy_store_data_credential_settings_get
          (write.store, &settings) == WYRELOG_E_OK
        && publication.expires_in_us > settings.max_expiry_us;
  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
    (void) wyl_daemon_policy_write_record_primary (&write,
        error != NULL ? WYRELOG_E_AUTH : rc);
  if (rc == WYRELOG_E_OK && error != NULL)
    set_json_error (msg, error_status, error);
  else if (rc != WYRELOG_E_OK)
    set_data_credential_store_error (msg, &publication, old_active,
        over_maximum, rc);
  else if (wyl_daemon_policy_write_prepare_success_response (msg))
    set_data_credential_success (msg, ctx, &publication);
  wyl_service_credential_secret_clear (&publication.secret);
  wyl_data_credential_info_clear (&publication.info);
  wyl_daemon_http_clear_strv (values, G_N_ELEMENTS (values));
}

static void
tenant_data_credential_issue_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  tenant_data_credential_mutation_handler (server, msg, path, query,
      user_data, "issue");
}

static void
tenant_data_credential_rotate_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  tenant_data_credential_mutation_handler (server, msg, path, query,
      user_data, "rotate");
}

static void
tenant_data_credential_revoke_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  tenant_data_credential_mutation_handler (server, msg, path, query,
      user_data, "revoke");
}

static void
tenant_create_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  tenant_mutation_handler (server, msg, path, query, user_data, "create");
}

static void
tenant_seal_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  tenant_mutation_handler (server, msg, path, query, user_data, "seal");
}

static void
tenant_unseal_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  tenant_mutation_handler (server, msg, path, query, user_data, "unseal");
}

static void
tenant_delete_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  tenant_mutation_handler (server, msg, path, query, user_data, "delete");
}

#ifdef WYL_HAS_FACT_STORE
static GHashTable *
copy_query_with_tenant (GHashTable *query, const gchar *tenant)
{
  GHashTable *copy = g_hash_table_new (g_str_hash, g_str_equal);
  if (query != NULL) {
    GHashTableIter iter;
    gpointer key = NULL;
    gpointer value = NULL;
    g_hash_table_iter_init (&iter, query);
    while (g_hash_table_iter_next (&iter, &key, &value))
      g_hash_table_insert (copy, key, value);
  }
  g_hash_table_replace (copy, (gpointer) "tenant", (gpointer) tenant);
  return copy;
}

static gboolean
query_tenant_matches (SoupServerMessage *msg, GHashTable *query,
    const gchar *tenant)
{
  const gchar *declared = query != NULL ? g_hash_table_lookup (query,
          "tenant") : NULL;
  if (declared != NULL && !wyl_policy_store_tenant_id_is_valid (declared)) {
    set_json_error (msg, 400, WYL_DAEMON_ERR_TENANT_INVALID);
    return FALSE;
  }
  if (declared != NULL && g_strcmp0 (declared, tenant) != 0) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_TENANT_DENIED);
    return FALSE;
  }
  return TRUE;
}

static gboolean
parse_uint32_query_param (const gchar *value, guint32 *out_value)
{
  gint64 parsed = 0;
  if (!parse_int64_query_param (value, &parsed) || parsed <= 0 ||
      parsed > G_MAXUINT32)
    return FALSE;
  *out_value = (guint32) parsed;
  return TRUE;
}

static gboolean
fact_http_component_is_valid (const gchar *component)
{
  if (component == NULL)
    return FALSE;
  gsize len = strlen (component);
  if (len == 0 || len > 128)
    return FALSE;
  if (g_strcmp0 (component, ".") == 0 || g_strcmp0 (component, "..") == 0)
    return FALSE;
  for (const gchar * p = component; *p != '\0'; p++) {
    guchar c = (guchar) * p;
    if (g_ascii_isalnum (c) || c == '.' || c == '_' || c == ':' || c == '-')
      continue;
    return FALSE;
  }
  return TRUE;
}

static gboolean
fact_http_customer_name_is_valid (const gchar *name)
{
  return fact_http_component_is_valid (name) &&
         g_strcmp0 (name, "wr") != 0 && !g_str_has_prefix (name, "wr.") &&
         !g_str_has_prefix (name, "__wyrelog.");
}
#endif

typedef struct
{
  GString *json;
  gboolean first;
} GraphListJsonCtx;

static wyrelog_error_t
append_graph_json (const wyl_policy_fact_graph_info_t *info, gpointer user_data)
{
  GraphListJsonCtx *ctx = user_data;
  if (!ctx->first)
    g_string_append_c (ctx->json, ',');
  ctx->first = FALSE;
  g_string_append (ctx->json, "{\"tenant_id\":");
  append_json_string (ctx->json, info->tenant_id);
  g_string_append (ctx->json, ",\"graph_id\":");
  append_json_string (ctx->json, info->graph_id);
  g_string_append_printf (ctx->json,
      ",\"sealed\":%s,\"schema_version\":%u}",
      info->sealed ? "true" : "false", info->schema_version);
  return WYRELOG_E_OK;
}

static void
graphs_list_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "GET") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *tenant = lookup_required_query_string (query, "tenant");
  if (!wyl_policy_store_tenant_id_is_valid (tenant)) {
    set_json_error (msg, 400, "invalid_graph_request");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.graph.manage", tenant, "graph_auth_required",
      "invalid_graph_auth", "graph_denied", "graph_auth_failed", NULL))
    return;

  g_autoptr (GString) body = g_string_new ("{\"graphs\":[");
  GraphListJsonCtx json_ctx = {
    .json = body,
    .first = TRUE,
  };
  wyrelog_error_t rc = wyl_policy_store_foreach_fact_graph
        (wyl_handle_get_policy_store (ctx->handle), tenant, append_graph_json,
          &json_ctx);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "graph_query_failed");
    return;
  }
  g_string_append (body, "]}");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
set_graph_mutation_json (SoupServerMessage *msg, const gchar *tenant,
    const gchar *graph, const gchar *field, gboolean value)
{
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return;
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"tenant_id\":");
  append_json_string (body, tenant);
  g_string_append (body, ",\"graph_id\":");
  append_json_string (body, graph);
  g_string_append_printf (body, ",\"%s\":%s}", field, value ? "true" : "false");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

#ifdef WYL_HAS_FACT_STORE
static void
set_graph_quota_exceeded_json (SoupServerMessage *msg,
    const WylPolicyGraphQuotaStatus *status)
{
  if (status == NULL || !status->has_limit) {
    set_json_error (msg, 500, "fact_quota_status_failed");
    return;
  }
  guint64 observed = status->committed + status->pending;
  if (wyl_daemon_policy_write_finalize_for_response (msg, 429,
      "fact_quota_exceeded") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  g_autoptr (GString) body = g_string_new (
    "{\"error\":\"fact_quota_exceeded\","
    "\"dimension\":\"graph_count\",\"limit\":");
  g_string_append_printf (body, "%" G_GUINT64_FORMAT
      ",\"observed\":%" G_GUINT64_FORMAT "}", status->hard_limit,
      observed);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 429, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
set_schema_quota_exceeded_json (SoupServerMessage *msg,
    const WylPolicyFactSchemaQuotaStatus *status)
{
  if (status == NULL || !status->has_limit) {
    set_json_error (msg, 500, "fact_quota_status_failed");
    return;
  }
  if (wyl_daemon_policy_write_finalize_for_response (msg, 429,
      "fact_quota_exceeded") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  g_autoptr (GString) body = g_string_new (
    "{\"error\":\"fact_quota_exceeded\","
    "\"dimension\":\"schema_count\",\"limit\":");
  g_string_append_printf (body, "%" G_GUINT64_FORMAT
      ",\"observed\":%" G_GUINT64_FORMAT "}", status->hard_limit,
      status->registered);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 429, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
set_fact_write_rate_quota_exceeded_json (SoupServerMessage *msg,
    const WylPolicyFactWriteRateAdmission *admission)
{
  if (admission == NULL || !admission->configured) {
    set_json_error (msg, 500, "fact_quota_status_failed");
    return;
  }
  if (wyl_daemon_policy_write_finalize_for_response (msg, 429,
      "fact_quota_exceeded") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  if (admission->retry_after_us > 0) {
    guint64 retry_after_seconds = (admission->retry_after_us
        + G_USEC_PER_SEC - 1) / G_USEC_PER_SEC;
    g_autofree gchar *retry_after = g_strdup_printf ("%" G_GUINT64_FORMAT,
            retry_after_seconds);
    soup_message_headers_replace (soup_server_message_get_response_headers
          (msg), "Retry-After", retry_after);
  }
  g_autoptr (GString) body = g_string_new (
    "{\"error\":\"fact_quota_exceeded\","
    "\"dimension\":\"write_rate\"}");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 429, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
set_concurrent_open_quota_exceeded_json (SoupServerMessage *msg,
    const WylPolicyFactConcurrentOpenQuotaStatus *status)
{
  if (status == NULL || !status->has_limit) {
    set_json_error (msg, 500, "fact_quota_status_failed");
    return;
  }
  if (wyl_daemon_policy_write_finalize_for_response (msg, 429,
      "fact_quota_exceeded") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  g_autoptr (GString) body = g_string_new (
    "{\"error\":\"fact_quota_exceeded\","
    "\"dimension\":\"concurrent_opens\",\"limit\":");
  g_string_append_printf (body, "%" G_GUINT64_FORMAT
      ",\"observed\":%" G_GUINT64_FORMAT "}", status->hard_limit,
      status->charged);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 429, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
set_fact_logical_quota_exceeded_json (SoupServerMessage *msg)
{
  if (wyl_daemon_policy_write_finalize_for_response (msg, 429,
      "fact_quota_exceeded") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  g_autoptr (GString) body = g_string_new
        ("{\"error\":\"fact_quota_exceeded\","
          "\"dimension\":\"logical_bytes\"}");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 429, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
set_physical_quota_exceeded_json (SoupServerMessage *msg,
    const WylPolicyFactPhysicalQuotaStatus *status)
{
  if (status == NULL || !status->has_limit) {
    set_json_error (msg, 500, "fact_quota_status_failed");
    return;
  }
  if (wyl_daemon_policy_write_finalize_for_response (msg, 429,
      "fact_quota_exceeded") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  guint64 observed = status->committed_bytes + status->pending_bytes
      + status->reconciling_bytes;
  g_autoptr (GString) body = g_string_new (
    "{\"error\":\"fact_quota_exceeded\","
    "\"dimension\":\"physical_bytes\",\"limit\":");
  g_string_append_printf (body, "%" G_GUINT64_FORMAT
      ",\"observed\":%" G_GUINT64_FORMAT "}", status->hard_limit,
      observed);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 429, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}
#endif

static void
graph_create_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *tenant = lookup_required_query_string (query, "tenant");
  const gchar *graph = lookup_required_query_string (query, "graph");
  if (!wyl_policy_store_tenant_id_is_valid (tenant) ||
#ifdef WYL_HAS_FACT_STORE
      !fact_http_customer_name_is_valid (graph)
#else
      graph == NULL
#endif
      ) {
    set_json_error (msg, 400, "invalid_graph_request");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
#ifndef WYL_HAS_FACT_STORE
  (void) ctx;
  set_json_error (msg, 503, "fact_store_disabled");
  return;
#else
  if (ctx->fact_root == NULL || ctx->fact_root[0] == '\0') {
    set_json_error (msg, 503, "fact_store_disabled");
    return;
  }
  g_autofree gchar *actor = NULL;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.graph.manage", tenant, "graph_auth_required",
      "invalid_graph_auth", "graph_denied", "graph_auth_failed", &actor))
    return;

  wyl_policy_fact_graph_create_options_t opts = {
    .tenant_id = tenant,
    .graph_id = graph,
    .fact_root = ctx->fact_root,
    .schema_version = 1,
    .owner_scope = tenant,
  };

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_GRAPH_CREATE, &write);
  gboolean quota_exceeded = FALSE;
  WylPolicyGraphQuotaStatus quota_status = { 0 };
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  /* Crash-safe provisioning create: reserve the graph authority + operation
   * record atomically, then drive the filesystem construction to ACTIVE.  A
   * retry of an in-flight provisioning resumes the same operation idempotently.
   */
  if (rc == WYRELOG_E_OK) {
    gchar op_uuid[WYL_ID_STRING_BUF];
    rc = wyl_policy_store_create_fact_graph_provisioning_with_quota_result
          (write.store, &opts, NULL, op_uuid, &quota_exceeded,
            &quota_status);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_provisioning_recover (write.store, op_uuid,
              ctx->fact_root, NULL);
  }
#else
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_create_fact_graph_with_quota_result (write.store,
            &opts, NULL, &quota_exceeded, &quota_status);
#endif
  if (quota_exceeded) {
    set_graph_quota_exceeded_json (msg, &quota_status);
    return;
  }
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, "invalid_graph_request");
    return;
  }
  if (rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 409, "graph_exists");
    return;
  }
  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, "tenant_invalid");
    return;
  }
  /* BUSY is retryable: a tenant restore between promotion and its receipt
   * fences creation of the tenant's graphs (#1569), and a provisioning
   * recovery answers BUSY while its operation is still resumable. */
  if (rc == WYRELOG_E_BUSY) {
    set_json_error (msg, 503, "graph_mutation_unavailable");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "graph_mutation_failed");
    return;
  }

  (void) actor;
  set_graph_mutation_json (msg, tenant, graph, "created", TRUE);
#endif
}

/* Control-plane record for a fact lifecycle operation -- one that changes what
 * a graph is rather than what it contains.  A sibling of emit_fact_op_audit
 * rather than a generalisation of it: that one is shaped around an append's op
 * and inserted flag, and passing sentinels through it would label a hard
 * delete "fact_retract"/"duplicate", which is a false record rather than a
 * missing one.
 *
 * The audit event offers six string slots and no free field, so batch_id rides
 * in deny_reason and the outcome in deny_origin, exactly as emit_fact_op_audit
 * and emit_datalog_query_audit already do.  The names do not describe what they
 * carry; that is a schema problem shared by every emitter here and not one this
 * change can fix. */
static wyrelog_error_t
emit_fact_lifecycle_audit (WylDaemonHttpContext *ctx, const gchar *actor,
    const gchar *tenant, const gchar *graph, const gchar *action,
    const gchar *batch_id, const gchar *outcome, const gchar *request_id)
{
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  gboolean fail_once = ctx->fail_next_fact_op_audit;
  ctx->fail_next_fact_op_audit = FALSE;
  if (ctx->fact_lifecycle_audit_records != NULL)
    g_ptr_array_add (ctx->fact_lifecycle_audit_records,
        g_strdup_printf ("%s %s %s/%s %s %s%s", actor, action, tenant, graph,
        batch_id != NULL ? batch_id : "", outcome,
        fail_once ? " failed" : ""));
  g_mutex_unlock (&ctx->lock);
  if (fail_once)
    return WYRELOG_E_INTERNAL;
#endif
#ifdef WYL_HAS_AUDIT
  g_autoptr (WylAuditEvent) ev = wyl_audit_event_new ();
  g_autofree gchar *resource = g_strdup_printf ("%s/%s", tenant, graph);
  wyl_audit_event_set_subject_id (ev, actor);
  wyl_audit_event_set_action (ev, action);
  wyl_audit_event_set_resource_id (ev, resource);
  wyl_audit_event_set_deny_reason (ev, batch_id);
  wyl_audit_event_set_deny_origin (ev, outcome);
  wyl_audit_event_set_request_id (ev, request_id);
  wyl_audit_event_set_decision (ev, WYL_DECISION_ALLOW);
  return wyl_audit_emit (ctx->handle, ev);
#else
  (void) ctx;
  (void) actor;
  (void) tenant;
  (void) graph;
  (void) action;
  (void) batch_id;
  (void) outcome;
  (void) request_id;
  return WYRELOG_E_OK;
#endif
}

#ifdef WYL_HAS_FACT_STORE
typedef struct
{
  const gchar *graph_id;
  gboolean found;
  wyl_policy_fact_graph_info_t info;
  gchar *tenant_id;
  gchar *graph_id_copy;
  gchar *storage_uri;
  gchar *storage_path;
  gchar *owner_scope;
} GraphLookupCtx;

static void graph_lookup_clear (GraphLookupCtx *ctx);
static wyrelog_error_t lookup_fact_graph (wyl_policy_store_t *store,
    const gchar *tenant, const gchar *graph, GraphLookupCtx *out);
#endif

static void
graph_seal_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *tenant = lookup_required_query_string (query, "tenant");
  const gchar *graph = lookup_required_query_string (query, "graph");
  if (!wyl_policy_store_tenant_id_is_valid (tenant) ||
#ifdef WYL_HAS_FACT_STORE
      !fact_http_customer_name_is_valid (graph)
#else
      graph == NULL
#endif
      ) {
    set_json_error (msg, 400, "invalid_graph_request");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.graph.manage", tenant, "graph_auth_required",
      "invalid_graph_auth", "graph_denied", "graph_auth_failed", &actor))
    return;

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_GRAPH_SEAL, &write);
#ifdef WYL_HAS_FACT_STORE
  g_auto (WylFactGraphSealOutcome) outcome = { 0 };
#endif
  if (rc == WYRELOG_E_OK) {
#ifdef WYL_HAS_FACT_STORE
    GraphLookupCtx lookup = { 0 };
    rc = lookup_fact_graph (write.store, tenant, graph, &lookup);
    if (rc == WYRELOG_E_OK && !lookup.found)
      rc = WYRELOG_E_NOT_FOUND;
    if (rc == WYRELOG_E_OK) {
      rc = wyl_handle_seal_fact_graph (ctx->handle, write.lease,
              &lookup.info, 50 * 1000, &outcome);
    }
    graph_lookup_clear (&lookup);
#else
    rc = wyl_policy_store_seal_fact_graph (write.store, tenant, graph);
#endif
  }
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, "invalid_graph_request");
    return;
  }
  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (rc == WYRELOG_E_BUSY) {
    set_json_error (msg, 503, "graph_mutation_unavailable");
    return;
  }
  /* The store refuses a graph that is provisioning or degraded before any
   * durable write, and the seal reopens admission, so this is a definite
   * refusal rather than an unknown outcome (#1274). */
  if (rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 409, "graph_not_sealable");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "graph_mutation_failed");
    return;
  }
  /* Sealing is irreversible and closes the graph to append, retract and
   * forget, and it left no control-plane record.  wyl_decide audits the
   * authorization, but with the tenant as the resource -- so its record is
   * identical for every graph in that tenant and for a list call on the same
   * permission, and it says nothing about whether the seal completed.  This
   * names the graph and the outcome.
   *
   * Discarded like the refusal on the forget path: the seal is durable by
   * now, and an audit-store fault must not turn a completed seal into a
   * 500. */
  (void) emit_fact_lifecycle_audit (ctx, actor != NULL ? actor : "", tenant,
      graph, "graph_seal", "", "sealed", ensure_request_id_header (msg));
  set_graph_mutation_json (msg, tenant, graph, "sealed", TRUE);
}

/* Recover a graph a forced restore clear left DEGRADED, or SEALED with a
 * WAL-family name, so a restore can begin again (#1619).  The graph ends
 * SEALED and never serves, so the operation runs under an active or a sealed
 * tenant alike: it is authorized as critical system administration at the
 * default tenant, the way the graph-scope restore authenticates, and no
 * tenant gate applies.  Order: authorization, policy write, registry lookup,
 * then the handle (root writer lease, coordinator).
 *
 * The answer is chosen from the outcome before the return code, and never
 * from the store's own result, which is diagnostics only:
 * - outcome unknown: 500 graph_mutation_failed;
 * - an error after a durable change: 500 graph_mutation_failed, never the
 *   409 that says nothing changed;
 * - a graph the registry does not hold: 404 graph_not_found, the only 404;
 * - BUSY, which is also how the store's STALE reaches here: 503
 *   graph_mutation_unavailable;
 * - a pending restore (CONFLICT): 409 graph_restore_pending;
 * - any other refusal of the graph, nothing durable: 409
 *   graph_not_reconcilable.  A SEALED graph's committed WAL rows may still
 *   have been folded into its main without a lifecycle change;
 * - OK: 200 with state sealed.
 * A failure to take the policy write or read the registry comes before any
 * graph is examined and answers as the seal's does: 503 when retryable,
 * else 500 graph_mutation_failed.
 *
 * Only a durable change is audited, as graph_reconcile.  Its outcome names
 * the path: sealed for a DEGRADED graph validated and sealed, absorbed for a
 * SEALED graph whose WAL was folded, each suffixed _failed when the call
 * then failed (an error or an unknown outcome); a partial fold, which
 * changed the main and was then refused, is absorbed_failed.  The batch slot
 * says engine_not_evicted when the runtime engine was left in place.  A
 * SEALED graph with nothing to fold, or an unchanged replay, emits nothing. */
static void
graph_reconcile_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *tenant = lookup_required_query_string (query, "tenant");
  const gchar *graph = lookup_required_query_string (query, "graph");
  if (!wyl_policy_store_tenant_id_is_valid (tenant) ||
#ifdef WYL_HAS_FACT_STORE
      !fact_http_customer_name_is_valid (graph)
#else
      graph == NULL
#endif
      ) {
    set_json_error (msg, 400, "invalid_graph_request");
    return;
  }

#ifndef WYL_HAS_FACT_STORE
  (void) server;
  (void) user_data;
  set_json_error (msg, 409, "graph_not_reconcilable");
#else
  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  g_autoptr (GHashTable) auth_query = copy_query_with_tenant (query,
          WYL_TENANT_DEFAULT);
  if (!authorize_guarded_session_action (server, msg, auth_query, ctx,
      "wr.sys.admin", WYL_TENANT_DEFAULT, "graph_auth_required",
      "invalid_graph_auth", "graph_denied", "graph_auth_failed", &actor))
    return;

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_GRAPH_RECONCILE, &write);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  gboolean handled = FALSE;
  if (rc == WYRELOG_E_OK) {
    GraphLookupCtx lookup = { 0 };
    rc = lookup_fact_graph (write.store, tenant, graph, &lookup);
    if (rc == WYRELOG_E_OK && !lookup.found)
      rc = WYRELOG_E_NOT_FOUND;
    if (rc == WYRELOG_E_OK) {
      handled = TRUE;
      rc = wyl_handle_reconcile_fact_graph_for_restore (ctx->handle,
              write.lease, &lookup.info, 50 * 1000, &outcome);
    }
    graph_lookup_clear (&lookup);
  }
  if (!handled && rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (!handled) {
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
        rc == WYRELOG_E_BUSY ? "graph_mutation_unavailable"
        : "graph_mutation_failed");
    return;
  }
  gboolean failed = rc != WYRELOG_E_OK || outcome.outcome_unknown;
  /* Discarded like the seal's: the change is durable by now, and an
   * audit-store fault must not change the answer. */
  if (outcome.durable_applied)
    (void) emit_fact_lifecycle_audit (ctx, actor != NULL ? actor : "",
        tenant, graph, "graph_reconcile",
        outcome.engine_evicted ? "" : "engine_not_evicted",
        outcome.validated ? (failed ? "sealed_failed" : "sealed")
        : (failed ? "absorbed_failed" : "absorbed"),
        ensure_request_id_header (msg));
  if (outcome.outcome_unknown
      || (rc != WYRELOG_E_OK && outcome.durable_applied)) {
    set_json_error (msg, 500, "graph_mutation_failed");
    return;
  }
  if (rc == WYRELOG_E_BUSY) {
    set_json_error (msg, 503, "graph_mutation_unavailable");
    return;
  }
  if (rc == WYRELOG_E_CONFLICT) {
    set_json_error (msg, 409, "graph_restore_pending");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 409, "graph_not_reconcilable");
    return;
  }
  set_graph_mutation_json (msg, tenant, graph, "sealed", TRUE);
#endif
}

#ifdef WYL_HAS_FACT_STORE
static void
graph_lookup_clear (GraphLookupCtx *ctx)
{
  g_free (ctx->tenant_id);
  g_free (ctx->graph_id_copy);
  g_free (ctx->storage_uri);
  g_free (ctx->storage_path);
  g_free (ctx->owner_scope);
}

static wyrelog_error_t
lookup_graph_cb (const wyl_policy_fact_graph_info_t *info, gpointer user_data)
{
  GraphLookupCtx *ctx = user_data;
  if (g_strcmp0 (info->graph_id, ctx->graph_id) != 0)
    return WYRELOG_E_OK;
  ctx->found = TRUE;
  ctx->tenant_id = g_strdup (info->tenant_id);
  ctx->graph_id_copy = g_strdup (info->graph_id);
  ctx->storage_uri = g_strdup (info->storage_uri);
  ctx->storage_path = g_strdup (info->storage_path);
  ctx->owner_scope = g_strdup (info->owner_scope);
  ctx->info.tenant_id = ctx->tenant_id;
  ctx->info.graph_id = ctx->graph_id_copy;
  ctx->info.storage_uri = ctx->storage_uri;
  ctx->info.storage_path = ctx->storage_path;
  ctx->info.schema_version = info->schema_version;
  ctx->info.owner_scope = ctx->owner_scope;
  ctx->info.sealed = info->sealed;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
lookup_fact_graph (wyl_policy_store_t *store, const gchar *tenant,
    const gchar *graph, GraphLookupCtx *out)
{
  memset (out, 0, sizeof *out);
  out->graph_id = graph;
  return wyl_policy_store_foreach_fact_graph (store, tenant, lookup_graph_cb,
             out);
}

static void
facts_verify_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
  WylDaemonHttpContext *ctx = user_data;
  if (g_strcmp0 (soup_server_message_get_method (msg), "GET") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  const gchar *tenant = lookup_required_query_string (query, "tenant");
  const gchar *graph = lookup_required_query_string (query, "graph");
  if (!wyl_policy_store_tenant_id_is_valid (tenant)
      || !fact_http_customer_name_is_valid (graph)) {
    set_json_error (msg, 400, "invalid_fact_verify_request");
    return;
  }
  g_autofree gchar *actor = NULL;
  g_auto (WylDaemonAuthContext) auth = { 0 };
  if (!authorize_data_route (server, msg, query, ctx, "wr.fact.read", tenant,
      graph, TRUE, "fact_verify_auth_required", "invalid_fact_verify_auth",
      "fact_verify_denied", "fact_verify_auth_failed", &auth, &actor))
    return;
  (void) actor;
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (ctx->handle);
  GraphLookupCtx lookup = { 0 };
  wyrelog_error_t rc = lookup_fact_graph (policy, tenant, graph, &lookup);
  if (rc == WYRELOG_E_OK && !lookup.found)
    rc = WYRELOG_E_NOT_FOUND;
  guint64 orphan_batches = 0, orphan_rows = 0;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_replay_validate_graph_with_orphan_candidates (policy,
            ctx->fact_root, &lookup.info, &orphan_batches, &orphan_rows);
  if (rc == WYRELOG_E_NOT_FOUND) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (rc == WYRELOG_E_POLICY) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 409, "fact_graph_verification_failed");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 503, "fact_graph_verification_unavailable");
    return;
  }
  graph_lookup_clear (&lookup);
  attach_request_id_header (msg);
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"verified\":true,\"tenant_id\":");
  append_json_string (body, tenant);
  g_string_append (body, ",\"graph_id\":");
  append_json_string (body, graph);
  g_string_append_printf (body,
      ",\"orphan_repair_candidate_batches\":%" G_GUINT64_FORMAT
      ",\"orphan_repair_candidate_rows\":%" G_GUINT64_FORMAT,
      orphan_batches, orphan_rows);
  g_string_append_c (body, '}');
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static gboolean
request_body_dup (SoupServerMessage *msg, gsize max_len, gchar **out_body)
{
  *out_body = NULL;
  SoupMessageBody *body = soup_server_message_get_request_body (msg);
  if (body == NULL || body->length <= 0 || body->data == NULL)
    return FALSE;
  if ((gsize) body->length > max_len)
    return FALSE;
  if (memchr (body->data, '\0', (gsize) body->length) != NULL)
    return FALSE;
  *out_body = g_strndup (body->data, (gsize) body->length);
  return *out_body != NULL;
}

static gboolean
parse_bool_token (const gchar *value, gboolean *out)
{
  if (g_strcmp0 (value, "true") == 0 || g_strcmp0 (value, "1") == 0) {
    *out = TRUE;
    return TRUE;
  }
  if (g_strcmp0 (value, "false") == 0 || g_strcmp0 (value, "0") == 0) {
    *out = FALSE;
    return TRUE;
  }
  return FALSE;
}

static void
schema_columns_clear (wyl_policy_fact_relation_schema_column_t *columns,
    gsize n_columns)
{
  if (columns == NULL)
    return;
  for (gsize i = 0; i < n_columns; i++) {
    g_free ((gchar *) columns[i].column_name);
    g_free ((gchar *) columns[i].column_type);
  }
  g_free (columns);
}

static void
schema_columns_clear_array (GArray **cols)
{
  if (cols == NULL || *cols == NULL)
    return;
  gsize n_columns = (*cols)->len;
  wyl_policy_fact_relation_schema_column_t *columns =
      (wyl_policy_fact_relation_schema_column_t *) g_array_free (*cols,
          FALSE);
  *cols = NULL;
  schema_columns_clear (columns, n_columns);
}

/* g_strsplit removes LF. Only a CR immediately preceding that LF belongs
 * to the terminator; a lone final CR is part of the field. */
static void
tsv_strip_crlf (gchar *line, gboolean followed_by_lf)
{
  gsize length = strlen (line);
  if (followed_by_lf && length > 0 && line[length - 1] == '\r')
    line[length - 1] = '\0';
}

static gboolean
parse_schema_tsv (const gchar *body,
    wyl_policy_fact_relation_schema_column_t **out_columns,
    gsize *out_n_columns)
{
  *out_columns = NULL;
  *out_n_columns = 0;
  g_auto (GStrv) lines = g_strsplit (body, "\n", -1);
  g_autoptr (GArray) cols =
      g_array_new (FALSE, TRUE,
          sizeof (wyl_policy_fact_relation_schema_column_t));

  for (gsize i = 0; lines[i] != NULL; i++) {
    if (lines[i][0] == '\0' && lines[i + 1] == NULL)
      break;
    tsv_strip_crlf (lines[i], lines[i + 1] != NULL);
    if (lines[i][0] == '\0') {
      schema_columns_clear_array (&cols);
      return FALSE;
    }
    if (i == 0 && g_strcmp0 (lines[i], "column_name\tcolumn_type\tnullable\tvisible")
        == 0)
      continue;
    g_auto (GStrv) fields = g_strsplit (lines[i], "\t", 5);
    if (g_strv_length (fields) != 4) {
      schema_columns_clear_array (&cols);
      return FALSE;
    }
    gboolean nullable = FALSE;
    gboolean visible = FALSE;
    if (!parse_bool_token (fields[2], &nullable) ||
        !parse_bool_token (fields[3], &visible)) {
      schema_columns_clear_array (&cols);
      return FALSE;
    }
    wyl_policy_fact_relation_schema_column_t col = {
      .column_name = g_strdup (fields[0]),
      .column_type = g_strdup (fields[1]),
      .nullable = nullable,
      .visible = visible,
    };
    g_array_append_val (cols, col);
  }
  if (cols->len == 0) {
    schema_columns_clear_array (&cols);
    return FALSE;
  }
  *out_n_columns = cols->len;
  *out_columns = (wyl_policy_fact_relation_schema_column_t *)
      g_array_free (g_steal_pointer (&cols), FALSE);
  return TRUE;
}

static void
fact_rows_clear (wyl_fact_row_t *rows, gsize n_rows)
{
  if (rows == NULL)
    return;
  for (gsize i = 0; i < n_rows; i++) {
    for (gsize j = 0; j < rows[i].n_values; j++) {
      if (rows[i].values[j].type == WYL_FACT_VALUE_SYMBOL ||
          rows[i].values[j].type == WYL_FACT_VALUE_STRING)
        g_free ((gchar *) rows[i].values[j].as.text);
    }
    g_free ((wyl_fact_value_t *) rows[i].values);
  }
  g_free (rows);
}

static void
fact_rows_clear_array (GArray **rows)
{
  if (rows == NULL || *rows == NULL)
    return;
  gsize n_rows = (*rows)->len;
  wyl_fact_row_t *row_data = (wyl_fact_row_t *) g_array_free (*rows, FALSE);
  *rows = NULL;
  fact_rows_clear (row_data, n_rows);
}

static gboolean
parse_fact_value (const gchar *text,
    const wyl_policy_fact_relation_schema_column_info_t *column,
    wyl_fact_value_t *out)
{
  if ((text == NULL || text[0] == '\0' || g_strcmp0 (text, "NULL") == 0)
      && column->nullable) {
    if (g_strcmp0 (column->column_type, "string") == 0
        || g_strcmp0 (column->column_type, "symbol") == 0)
      return FALSE;
    out->type = WYL_FACT_VALUE_NULL;
    return TRUE;
  }
  if (g_strcmp0 (column->column_type, "symbol") == 0) {
    out->type = WYL_FACT_VALUE_SYMBOL;
    out->as.text = g_strdup (text);
    return out->as.text != NULL;
  }
  if (g_strcmp0 (column->column_type, "string") == 0) {
    out->type = WYL_FACT_VALUE_STRING;
    out->as.text = g_strdup (text);
    return out->as.text != NULL;
  }
  if (g_strcmp0 (column->column_type, "int64") == 0) {
    gint64 parsed = 0;
    if (!g_ascii_string_to_signed (text, 10, G_MININT64, G_MAXINT64,
        &parsed, NULL))
      return FALSE;
    out->type = WYL_FACT_VALUE_INT64;
    out->as.int64_value = parsed;
    return TRUE;
  }
  if (g_strcmp0 (column->column_type, "bool") == 0) {
    gboolean parsed = FALSE;
    if (!parse_bool_token (text, &parsed))
      return FALSE;
    out->type = WYL_FACT_VALUE_BOOL;
    out->as.bool_value = parsed;
    return TRUE;
  }
  if (g_strcmp0 (column->column_type, "compound_ref") == 0) {
    gint64 parsed = 0;
    if (!g_ascii_string_to_signed (text, 10, G_MININT64, G_MAXINT64,
        &parsed, NULL))
      return FALSE;
    out->type = WYL_FACT_VALUE_COMPOUND_REF;
    out->as.compound_ref = parsed;
    return TRUE;
  }
  return FALSE;
}

static gboolean
line_is_fact_header (gchar **fields,
    const wyl_policy_fact_relation_schema_column_info_t *columns,
    gsize n_columns)
{
  if (g_strv_length (fields) != n_columns)
    return FALSE;
  for (gsize i = 0; i < n_columns; i++) {
    if (g_strcmp0 (fields[i], columns[i].column_name) != 0)
      return FALSE;
  }
  return TRUE;
}

/* Parse a fact TSV body into rows.  With |with_op|, the :update body, each
 * line starts with an op field, "retract" or "assert", and the optional
 * header names that field "op".  The rows come back with every retract row
 * first, each set in the order it arrived, and *out_n_retract counts them;
 * without |with_op| it is always zero. */
static gboolean
parse_fact_tsv (const gchar *body,
    const wyl_policy_fact_relation_schema_column_info_t *columns,
    gsize n_columns, gboolean with_op, wyl_fact_row_t **out_rows,
    gsize *out_n_rows, gsize *out_n_retract)
{
  *out_rows = NULL;
  *out_n_rows = 0;
  *out_n_retract = 0;
  const gsize lead = with_op ? 1 : 0;
  g_auto (GStrv) lines = g_strsplit (body, "\n", -1);
  g_autoptr (GArray) rows = g_array_new (FALSE, TRUE, sizeof (wyl_fact_row_t));
  g_autoptr (GArray) retracts = g_array_new (FALSE, TRUE,
          sizeof (wyl_fact_row_t));
  gboolean first_data = TRUE;

  for (gsize i = 0; lines[i] != NULL; i++) {
    if (lines[i][0] == '\0' && lines[i + 1] == NULL)
      break;
    tsv_strip_crlf (lines[i], lines[i + 1] != NULL);
    if (lines[i][0] == '\0') {
      fact_rows_clear_array (&rows);
      fact_rows_clear_array (&retracts);
      return FALSE;
    }
    g_auto (GStrv) fields = g_strsplit (lines[i], "\t", n_columns + lead + 2);
    if (first_data && (!with_op || g_strcmp0 (fields[0], "op") == 0)
        && line_is_fact_header (fields + lead, columns, n_columns)) {
      first_data = FALSE;
      continue;
    }
    first_data = FALSE;
    if (g_strv_length (fields) != n_columns + lead) {
      fact_rows_clear_array (&rows);
      fact_rows_clear_array (&retracts);
      return FALSE;
    }
    GArray *target = rows;
    if (with_op && g_strcmp0 (fields[0], "retract") == 0) {
      target = retracts;
    } else if (with_op && g_strcmp0 (fields[0], "assert") != 0) {
      fact_rows_clear_array (&rows);
      fact_rows_clear_array (&retracts);
      return FALSE;
    }
    wyl_fact_value_t *values = g_new0 (wyl_fact_value_t, n_columns);
    wyl_fact_row_t row = {
      .values = values,
      .n_values = n_columns,
    };
    for (gsize j = 0; j < n_columns; j++) {
      if (!parse_fact_value (fields[lead + j], &columns[j], &values[j])) {
        for (gsize k = 0; k < n_columns; k++) {
          if (values[k].type == WYL_FACT_VALUE_SYMBOL ||
              values[k].type == WYL_FACT_VALUE_STRING)
            g_free ((gchar *) values[k].as.text);
        }
        g_free (values);
        fact_rows_clear_array (&rows);
        fact_rows_clear_array (&retracts);
        return FALSE;
      }
    }
    g_array_append_val (target, row);
  }
  if (rows->len + retracts->len == 0) {
    fact_rows_clear_array (&rows);
    fact_rows_clear_array (&retracts);
    return FALSE;
  }
  /* The rows move rather than copy: |rows| keeps no ownership of them, so
   * freeing it below frees only its own buffer. */
  const gsize n_retract = retracts->len;
  g_array_append_vals (retracts, rows->data, rows->len);
  g_array_set_size (rows, 0);
  *out_n_retract = n_retract;
  *out_n_rows = retracts->len;
  *out_rows = (wyl_fact_row_t *) g_array_free (g_steal_pointer (&retracts),
          FALSE);
  return TRUE;
}

static wyl_policy_fact_relation_schema_column_t *
copy_schema_columns (const wyl_policy_fact_relation_schema_column_info_t *info,
    gsize n_columns)
{
  wyl_policy_fact_relation_schema_column_t *columns =
      g_new0 (wyl_policy_fact_relation_schema_column_t, n_columns);
  for (gsize i = 0; i < n_columns; i++) {
    columns[i].column_name = g_strdup (info[i].column_name);
    columns[i].column_type = g_strdup (info[i].column_type);
    columns[i].nullable = info[i].nullable;
    columns[i].visible = info[i].visible;
  }
  return columns;
}

/* |outcome| is NULL for a hidden relation, which never refreshes the engine.
 * A visible one reports the post-commit refresh as the fact mutations do
 * (issue #547): the schema is durable either way, so a failed refresh is
 * committed-but-degraded at HTTP 200, never a reason for the client to retry
 * into schema_already_registered. */
static void
set_schema_ok_json (SoupServerMessage *msg, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    const wyl_fact_mutation_outcome_t *outcome)
{
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return;
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"tenant_id\":");
  append_json_string (body, tenant);
  g_string_append (body, ",\"graph_id\":");
  append_json_string (body, graph);
  g_string_append (body, ",\"namespace_id\":");
  append_json_string (body, namespace_id);
  g_string_append (body, ",\"relation_name\":");
  append_json_string (body, relation);
  if (outcome != NULL) {
    const gchar *class_name =
        wyl_fact_mutation_class_name (outcome->mutation_class);
    g_string_append (body, ",\"committed\":true,\"mutation_class\":");
    append_json_string (body, class_name);
    g_string_append (body, ",\"queryable\":");
    g_string_append (body, outcome->engine_queryable ? "true" : "false");
    g_string_append (body, ",\"reconcile\":");
    g_string_append (body,
        outcome->needs_runtime_reconcile ? "true" : "false");
    if (outcome->mutation_class == WYL_FACT_MUTATION_COMMITTED_DEGRADED) {
      g_string_append (body, ",\"degraded_class\":");
      append_json_string (body,
          wyl_fact_graph_replay_class_name (outcome->degraded_class));
    }
    g_string_append_printf (body, ",\"engine_generation\":%" G_GUINT64_FORMAT,
        outcome->engine_generation);
    soup_message_headers_replace (soup_server_message_get_response_headers
          (msg), "X-Wyrelog-Mutation", class_name);
  }
  g_string_append_c (body, '}');
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
schema_register_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  const gchar *tenant = lookup_required_query_string (query, "tenant");
  const gchar *graph = lookup_required_query_string (query, "graph");
  const gchar *namespace_id = lookup_required_query_string (query, "namespace");
  const gchar *relation = lookup_required_query_string (query, "relation");
  guint32 schema_version = 0;
  guint32 max_rows = 0;
  gboolean relation_visible = TRUE;
  const gchar *visible = query != NULL ? g_hash_table_lookup (query,
          "relation_visible") : NULL;
  const gchar *max_rows_text = query != NULL ? g_hash_table_lookup (query,
          "max_rows") : NULL;
  if (!wyl_policy_store_tenant_id_is_valid (tenant) ||
      !fact_http_customer_name_is_valid (graph) ||
      !fact_http_customer_name_is_valid (namespace_id) ||
      !fact_http_customer_name_is_valid (relation) ||
      !parse_uint32_query_param (lookup_required_query_string (query,
      "schema_version"), &schema_version) ||
      (max_rows_text != NULL &&
      !parse_uint32_query_param (max_rows_text, &max_rows)) ||
      (visible != NULL && !parse_bool_token (visible, &relation_visible))) {
    set_json_error (msg, 400, "invalid_schema_request");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.schema.manage", tenant, "schema_auth_required",
      "invalid_schema_auth", "schema_denied", "schema_auth_failed", NULL))
    return;

  g_autoptr (WylFactReplayAdmission) replay_admission = NULL;
  wyrelog_error_t rc = WYRELOG_E_OK;
  /* Only a visible relation is published to the engine.  A hidden one has no
   * post-commit refresh, so it takes no admission and is not refused while
   * another replay holds the graph (#1461). */
  if (relation_visible) {
    rc = wyl_handle_fact_replay_admission_acquire (ctx->handle, tenant, graph,
            NULL, &replay_admission);
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
          "fact_replay_admission_failed");
      return;
    }
  }
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  write.parent_cancellable =
      wyl_handle_fact_replay_admission_get_cancellable (replay_admission);
  rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_SCHEMA_REGISTER, &write);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "schema_register_failed");
    return;
  }

  GraphLookupCtx lookup = { 0 };
  rc = lookup_fact_graph (write.store, tenant, graph, &lookup);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "schema_register_failed");
    return;
  }
  if (!lookup.found) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (lookup.info.sealed) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 409, "graph_sealed");
    return;
  }
  const wyl_policy_fact_graph_info_t replay_info = {
    .tenant_id = tenant,
    .graph_id = graph,
    .schema_version = lookup.info.schema_version,
  };
  graph_lookup_clear (&lookup);

  g_autofree gchar *body = NULL;
  if (!request_body_dup (msg, 1024 * 1024, &body)) {
    set_json_error (msg, 400, "invalid_schema_payload");
    return;
  }
  wyl_policy_fact_relation_schema_column_t *columns = NULL;
  gsize n_columns = 0;
  if (!parse_schema_tsv (body, &columns, &n_columns)) {
    set_json_error (msg, 400, "invalid_schema_payload");
    return;
  }

  gboolean any_schema_exists = FALSE;
  rc = wyl_policy_store_fact_relation_schema_exists (write.store, tenant,
          graph, namespace_id, relation, 0, &any_schema_exists);
  if (rc != WYRELOG_E_OK) {
    schema_columns_clear (columns, n_columns);
    set_json_error (msg, 500, "schema_register_failed");
    return;
  }
  if (any_schema_exists) {
    schema_columns_clear (columns, n_columns);
    set_json_error (msg, 409, "schema_already_registered");
    return;
  }

  wyl_policy_fact_relation_schema_query_t schema_query = {
    .query_name = relation,
    .required_permission_id = "wr.datalog.query",
    .max_rows = max_rows,
  };
  wyl_policy_fact_relation_schema_options_t opts = {
    .tenant_id = tenant,
    .graph_id = graph,
    .namespace_id = namespace_id,
    .relation_name = relation,
    .schema_version = schema_version,
    .relation_visible = relation_visible,
    .columns = columns,
    .n_columns = n_columns,
    .queries = max_rows > 0 ? &schema_query : NULL,
    .n_queries = max_rows > 0 ? 1 : 0,
  };
  gboolean quota_exceeded = FALSE;
  rc = wyl_policy_store_register_fact_relation_schema_with_quota_result
        (write.store, &opts, &quota_exceeded);
  schema_columns_clear (columns, n_columns);
  if (quota_exceeded) {
    WylPolicyFactSchemaQuotaStatus quota_status = { 0 };
    if (wyl_policy_store_get_fact_schema_quota_status (write.store, tenant,
        &quota_status) != WYRELOG_E_OK) {
      set_json_error (msg, 500, "fact_quota_status_failed");
      return;
    }
    set_schema_quota_exceeded_json (msg, &quota_status);
    return;
  }
  if (rc == WYRELOG_E_INVALID || rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 400, "invalid_schema_request");
    return;
  }
  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (rc == WYRELOG_E_CONFLICT) {
    set_json_error (msg, 409, "schema_registration_conflict");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "schema_register_failed");
    return;
  }
  if (!relation_visible) {
    set_schema_ok_json (msg, tenant, graph, namespace_id, relation, NULL);
    return;
  }
  /* Registration is durable. Release the daemon-wide policy WRITE before
   * replaying graph data; retain replay admission through publication. */
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return;
  WylFactGraphRuntimeStatus status = { 0 };
  rc = wyl_handle_refresh_fact_graph_admitted (ctx->handle, replay_admission,
          &replay_info, &status);
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  outcome.engine_queryable = status.queryable;
  outcome.engine_generation = status.engine_generation;
  if (rc == WYRELOG_E_OK) {
    outcome.mutation_class = WYL_FACT_MUTATION_COMMITTED_READY;
  } else if (status.admission == WYL_FACT_GRAPH_ADMISSION_CLOSED) {
    outcome.mutation_class = WYL_FACT_MUTATION_COMMITTED_BARRIER;
    outcome.needs_runtime_reconcile = TRUE;
  } else {
    outcome.mutation_class = WYL_FACT_MUTATION_COMMITTED_DEGRADED;
    outcome.degraded_class = status.last_replay_class;
    outcome.needs_runtime_reconcile = TRUE;
    outcome.needs_durable_reconcile = TRUE;
  }
  wyl_fact_graph_runtime_status_clear (&status);
  set_schema_ok_json (msg, tenant, graph, namespace_id, relation, &outcome);
}

static void
set_rule_pack_rejected_json (SoupServerMessage *msg,
    const wyl_fact_rule_pack_rejection_t *rejection)
{
  if (wyl_daemon_policy_write_finalize_for_response (msg, 400,
      "rule_pack_rejected") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  g_autoptr (GString) body =
      g_string_new ("{\"error\":\"rule_pack_rejected\",\"reason\":");
  append_json_string (body, wyl_fact_rule_pack_reject_name (rejection->reason));
  g_string_append_printf (body, ",\"rule_index\":%u,\"atom_index\":%u",
      rejection->rule_index, rejection->atom_index);
  if (rejection->n_cycle_rules > 0) {
    g_string_append (body, ",\"cycle_rules\":[");
    for (guint i = 0; i < rejection->n_cycle_rules; i++)
      g_string_append_printf (body, "%s%u", i > 0 ? "," : "",
          rejection->cycle_rules[i]);
    g_string_append_c (body, ']');
  }
  g_string_append_c (body, '}');
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 400, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static gchar *
rule_pack_digest_hex (const wyl_policy_fact_rule_pack_info_t *info)
{
  g_autoptr (GString) hex = g_string_new (NULL);
  for (gsize i = 0; i < sizeof info->digest; i++)
    g_string_append_printf (hex, "%02x", info->digest[i]);
  return g_string_free (g_steal_pointer (&hex), FALSE);
}

static void
set_rule_pack_ok_json (SoupServerMessage *msg, const gchar *tenant,
    const gchar *graph, const wyl_policy_fact_rule_pack_info_t *info,
    const gchar *digest_hex, const wyl_fact_mutation_outcome_t *outcome)
{
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return;
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"tenant_id\":");
  append_json_string (body, tenant);
  g_string_append (body, ",\"graph_id\":");
  append_json_string (body, graph);
  g_string_append_printf (body, ",\"pack_version\":%u,\"rule_count\":%"
      G_GSIZE_FORMAT ",\"pack_digest\":\"%s\"", info->pack_version,
      info->n_rules, digest_hex);
  if (outcome != NULL) {
    const gchar *class_name =
        wyl_fact_mutation_class_name (outcome->mutation_class);
    g_string_append (body, ",\"committed\":true,\"mutation_class\":");
    append_json_string (body, class_name);
    g_string_append (body, ",\"queryable\":");
    g_string_append (body, outcome->engine_queryable ? "true" : "false");
    g_string_append (body, ",\"reconcile\":");
    g_string_append (body,
        outcome->needs_runtime_reconcile ? "true" : "false");
    if (outcome->mutation_class == WYL_FACT_MUTATION_COMMITTED_DEGRADED) {
      g_string_append (body, ",\"degraded_class\":");
      append_json_string (body,
          wyl_fact_graph_replay_class_name (outcome->degraded_class));
    }
    g_string_append_printf (body, ",\"engine_generation\":%" G_GUINT64_FORMAT,
        outcome->engine_generation);
    soup_message_headers_replace (soup_server_message_get_response_headers
          (msg), "X-Wyrelog-Mutation", class_name);
  }
  g_string_append_c (body, '}');
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

/* #1213: registers a graph's rule pack.  The body is the pack text; it is
 * checked against the relations the graph's program declares and stored as
 * the graph's next pack version, then published by targeted replay. */
static void
rule_pack_register_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  const gchar *tenant = lookup_required_query_string (query, "tenant");
  const gchar *graph = lookup_required_query_string (query, "graph");
  if (!wyl_policy_store_tenant_id_is_valid (tenant) ||
      !fact_http_customer_name_is_valid (graph)) {
    set_json_error (msg, 400, "invalid_rule_pack_request");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.schema.manage", tenant, "rule_pack_auth_required",
      "invalid_rule_pack_auth", "rule_pack_denied", "rule_pack_auth_failed",
      &actor))
    return;

  g_autoptr (WylFactReplayAdmission) replay_admission = NULL;
  wyrelog_error_t rc = wyl_handle_fact_replay_admission_acquire (ctx->handle,
          tenant, graph, NULL, &replay_admission);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
        "fact_replay_admission_failed");
    return;
  }
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  write.parent_cancellable =
      wyl_handle_fact_replay_admission_get_cancellable (replay_admission);
  rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_RULE_PACK_REGISTER, &write);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "rule_pack_register_failed");
    return;
  }

  GraphLookupCtx lookup = { 0 };
  rc = lookup_fact_graph (write.store, tenant, graph, &lookup);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "rule_pack_register_failed");
    return;
  }
  if (!lookup.found) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (lookup.info.sealed) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 409, "graph_sealed");
    return;
  }
  const wyl_policy_fact_graph_info_t graph_info = {
    .tenant_id = tenant,
    .graph_id = graph,
    .schema_version = lookup.info.schema_version,
  };
  graph_lookup_clear (&lookup);

  g_autofree gchar *body = NULL;
  if (!request_body_dup (msg, 1024 * 1024, &body)) {
    set_json_error (msg, 400, "invalid_rule_pack_payload");
    return;
  }

  wyl_policy_fact_rule_pack_info_t info = { 0 };
  wyl_fact_rule_pack_rejection_t rejection = { 0 };
  rc = wyl_fact_replay_register_rule_pack (write.store, &graph_info, body,
          strlen (body), &info, &rejection);
  if (rc == WYRELOG_E_POLICY
      && rejection.reason != WYL_FACT_RULE_PACK_REJECT_NONE) {
    set_rule_pack_rejected_json (msg, &rejection);
    wyl_fact_rule_pack_rejection_clear (&rejection);
    return;
  }
  wyl_fact_rule_pack_rejection_clear (&rejection);
  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  /* The graph's own relations could not be resolved, e.g. a relation with
   * several registered versions and none activated. */
  if (rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 409, "rule_pack_relations_unresolved");
    return;
  }
  if (rc == WYRELOG_E_RESOURCE_LIMIT) {
    set_json_error (msg, 409, "rule_pack_versions_exhausted");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "rule_pack_register_failed");
    return;
  }
  /* A pack changes what a graph will answer, and wyl_decide's record of the
   * authorization names only the tenant.  This names the graph and the pack
   * stored, as "<version>:<digest>".  Discarded like the seal record: the pack
   * is durable by now. */
  g_autofree gchar *digest_hex = rule_pack_digest_hex (&info);
  g_autofree gchar *pack_identity = g_strdup_printf ("%u:%s",
          info.pack_version, digest_hex);
  (void) emit_fact_lifecycle_audit (ctx, actor != NULL ? actor : "", tenant,
      graph, "rule_pack_register", pack_identity, "registered",
      ensure_request_id_header (msg));
  WylFactGraphRuntimeStatus status = { 0 };
  rc = wyl_handle_refresh_fact_graph_admitted (ctx->handle, replay_admission,
          &graph_info, &status);
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  outcome.engine_queryable = status.queryable;
  outcome.engine_generation = status.engine_generation;
  if (rc == WYRELOG_E_OK) {
    outcome.mutation_class = WYL_FACT_MUTATION_COMMITTED_READY;
  } else if (status.admission == WYL_FACT_GRAPH_ADMISSION_CLOSED) {
    outcome.mutation_class = WYL_FACT_MUTATION_COMMITTED_BARRIER;
    outcome.needs_runtime_reconcile = TRUE;
  } else {
    outcome.mutation_class = WYL_FACT_MUTATION_COMMITTED_DEGRADED;
    outcome.degraded_class = status.last_replay_class;
    outcome.needs_runtime_reconcile = TRUE;
    outcome.needs_durable_reconcile = TRUE;
  }
  wyl_fact_graph_runtime_status_clear (&status);
  set_rule_pack_ok_json (msg, tenant, graph, &info, digest_hex, &outcome);
  wyl_policy_fact_rule_pack_info_clear (&info);
}

typedef struct
{
  const gchar *namespace_id;
  const gchar *relation;
  GArray *versions;
} SchemaVersionScan;

static wyrelog_error_t
collect_schema_version (const gchar *namespace_id, const gchar *relation_name,
    guint32 schema_version, gpointer user_data)
{
  SchemaVersionScan *scan = user_data;
  if (g_strcmp0 (namespace_id, scan->namespace_id) == 0
      && g_strcmp0 (relation_name, scan->relation) == 0)
    g_array_append_val (scan->versions, schema_version);
  return WYRELOG_E_OK;
}

static gint
compare_schema_versions (gconstpointer a, gconstpointer b)
{
  guint32 left = *(const guint32 *) a;
  guint32 right = *(const guint32 *) b;
  return left < right ? -1 : left > right;
}

/* Appends one registered version: its columns in order and the row limit
 * of the relation's own query, which registration names after the
 * relation; a hidden relation registered without max_rows has none. */
static wyrelog_error_t
append_schema_version_json (GString *body, wyl_policy_store_t *store,
    const gchar *tenant, const gchar *graph, const gchar *namespace_id,
    const gchar *relation, guint32 schema_version)
{
  gboolean relation_visible = FALSE;
  wyl_policy_fact_relation_schema_column_info_t *columns = NULL;
  gsize n_columns = 0;
  wyrelog_error_t rc = wyl_policy_store_load_fact_relation_schema_columns
        (store, tenant, graph, namespace_id, relation, schema_version,
          &relation_visible, &columns, &n_columns);
  if (rc != WYRELOG_E_OK)
    return rc;
  guint max_rows = 0;
  wyrelog_error_t limit_rc = wyl_policy_store_load_fact_relation_query_max_rows
        (store, tenant, graph, namespace_id, relation, schema_version,
          relation, &max_rows);
  if (limit_rc != WYRELOG_E_OK && limit_rc != WYRELOG_E_NOT_FOUND) {
    wyl_policy_fact_relation_schema_columns_free (columns, n_columns);
    return limit_rc;
  }
  g_string_append_printf (body, "{\"schema_version\":%u,"
      "\"relation_visible\":%s,\"max_rows\":", schema_version,
      relation_visible ? "true" : "false");
  if (limit_rc == WYRELOG_E_OK)
    g_string_append_printf (body, "%u", max_rows);
  else
    g_string_append (body, "null");
  g_string_append (body, ",\"columns\":[");
  for (gsize i = 0; i < n_columns; i++) {
    if (i > 0)
      g_string_append_c (body, ',');
    g_string_append (body, "{\"column_name\":");
    append_json_string (body, columns[i].column_name);
    g_string_append (body, ",\"column_type\":");
    append_json_string (body, columns[i].column_type);
    g_string_append_printf (body, ",\"nullable\":%s,\"visible\":%s}",
        columns[i].nullable ? "true" : "false",
        columns[i].visible ? "true" : "false");
  }
  g_string_append (body, "]}");
  wyl_policy_fact_relation_schema_columns_free (columns, n_columns);
  return WYRELOG_E_OK;
}

/* #1335: reads back a relation's registered schema, so an operator can
 * confirm what a timed-out or refused registration left.  Guarded like the
 * registration; a read, so it takes no policy write. */
static void
schema_status_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;

  if (!require_method (msg, "GET"))
    return;
  const gchar *tenant = lookup_required_query_string (query, "tenant");
  const gchar *graph = lookup_required_query_string (query, "graph");
  const gchar *namespace_id = lookup_required_query_string (query, "namespace");
  const gchar *relation = lookup_required_query_string (query, "relation");
  if (!wyl_policy_store_tenant_id_is_valid (tenant) ||
      !fact_http_customer_name_is_valid (graph) ||
      !fact_http_customer_name_is_valid (namespace_id) ||
      !fact_http_customer_name_is_valid (relation)) {
    set_json_error (msg, 400, "invalid_schema_request");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.schema.manage", tenant, "schema_auth_required",
      "invalid_schema_auth", "schema_denied", "schema_auth_failed", NULL))
    return;

  wyl_policy_store_t *store = wyl_handle_get_policy_store (ctx->handle);
  GraphLookupCtx lookup = { 0 };
  wyrelog_error_t rc = lookup_fact_graph (store, tenant, graph, &lookup);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "schema_status_failed");
    return;
  }
  gboolean graph_found = lookup.found;
  graph_lookup_clear (&lookup);
  if (!graph_found) {
    set_json_error (msg, 404, "graph_not_found");
    return;
  }

  g_autoptr (GArray) versions = g_array_new (FALSE, FALSE, sizeof (guint32));
  SchemaVersionScan scan = {
    .namespace_id = namespace_id,
    .relation = relation,
    .versions = versions,
  };
  rc = wyl_policy_store_foreach_fact_relation_schema_key (store, tenant, graph,
          collect_schema_version, &scan);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "schema_status_failed");
    return;
  }
  if (versions->len == 0) {
    set_json_error (msg, 404, "schema_not_found");
    return;
  }
  g_array_sort (versions, compare_schema_versions);

  g_autoptr (GString) body = g_string_new ("{\"tenant_id\":");
  append_json_string (body, tenant);
  g_string_append (body, ",\"graph_id\":");
  append_json_string (body, graph);
  g_string_append (body, ",\"namespace_id\":");
  append_json_string (body, namespace_id);
  g_string_append (body, ",\"relation_name\":");
  append_json_string (body, relation);
  g_string_append (body, ",\"schemas\":[");
  for (guint i = 0; i < versions->len; i++) {
    if (i > 0)
      g_string_append_c (body, ',');
    rc = append_schema_version_json (body, store, tenant, graph,
            namespace_id, relation, g_array_index (versions, guint32, i));
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, "schema_status_failed");
      return;
    }
  }
  g_string_append (body, "]}");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

typedef struct
{
  wyl_policy_store_t *store;
  const gchar *tenant;
  const gchar *graph;
  GString *body;
  gchar *namespace_id;
  gchar *relation;
} SchemaPage;

static wyrelog_error_t
append_schema_page_version (const gchar *namespace_id, const gchar *relation,
    guint32 version, gpointer user_data)
{
  SchemaPage *page = user_data;
  if (!fact_http_customer_name_is_valid (namespace_id)
      || !fact_http_customer_name_is_valid (relation))
    return WYRELOG_E_POLICY;

  if (g_strcmp0 (page->namespace_id, namespace_id) != 0
      || g_strcmp0 (page->relation, relation) != 0) {
    if (page->relation != NULL)
      g_string_append (page->body, "]},");
    g_free (page->namespace_id);
    g_free (page->relation);
    page->namespace_id = g_strdup (namespace_id);
    page->relation = g_strdup (relation);
    g_string_append (page->body, "{\"namespace_id\":");
    append_json_string (page->body, namespace_id);
    g_string_append (page->body, ",\"relation_name\":");
    append_json_string (page->body, relation);
    g_string_append (page->body, ",\"schemas\":[");
  } else {
    g_string_append_c (page->body, ',');
  }

  wyrelog_error_t rc = append_schema_version_json (page->body, page->store,
          page->tenant, page->graph, namespace_id, relation, version);
  return rc == WYRELOG_E_NOT_FOUND ? WYRELOG_E_POLICY : rc;
}

static void
schema_list_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
  if (!require_method (msg, "GET"))
    return;

  const gchar *tenant = lookup_required_query_string (query, "tenant");
  const gchar *graph = lookup_required_query_string (query, "graph");
  const gchar *after_namespace = query != NULL ? g_hash_table_lookup (query, "after_namespace") : NULL;
  const gchar *after_relation = query != NULL ? g_hash_table_lookup (query, "after_relation") : NULL;
  const gchar *limit_arg = query != NULL ? g_hash_table_lookup (query, "limit") : NULL;
  guint64 limit = 50;
  if (!wyl_policy_store_tenant_id_is_valid (tenant)
      || !fact_http_customer_name_is_valid (graph)
      || ((after_namespace == NULL) != (after_relation == NULL))
      || (after_namespace != NULL && (!fact_http_customer_name_is_valid (after_namespace)
      || !fact_http_customer_name_is_valid (after_relation)))
      || (limit_arg != NULL && !g_ascii_string_to_unsigned (limit_arg, 10, 1, 100, &limit, NULL))) {
    set_json_error (msg, 400, "invalid_schema_request");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.schema.manage", tenant, "schema_auth_required",
      "invalid_schema_auth", "schema_denied", "schema_auth_failed", NULL))
    return;

  g_autoptr (GString) body = g_string_new ("{\"tenant_id\":");
  append_json_string (body, tenant);
  g_string_append (body, ",\"graph_id\":");
  append_json_string (body, graph);
  g_string_append (body, ",\"relations\":[");
  wyl_policy_store_t *store = wyl_handle_get_policy_store (ctx->handle);
  SchemaPage page = { .store = store, .tenant = tenant, .graph = graph, .body = body };
  gboolean more = FALSE;
  WylPolicyStoreReadSnapshot snapshot = { 0 };
  wyrelog_error_t rc = wyl_policy_store_read_snapshot_begin (store, &snapshot);
  if (rc == WYRELOG_E_OK) {
    rc = wyl_policy_store_foreach_fact_relation_schema_page (store, tenant,
            graph, after_namespace, after_relation, (guint) limit,
            append_schema_page_version, &page, &more);
    wyrelog_error_t finish = wyl_policy_store_read_snapshot_finish (&snapshot);
    if (finish != WYRELOG_E_OK)
      rc = finish;
  }
  g_autofree gchar *last_namespace = page.namespace_id;
  g_autofree gchar *last_relation = page.relation;

  if (rc == WYRELOG_E_NOT_FOUND) {
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500, "schema_list_failed");
    return;
  }

  if (last_relation != NULL)
    g_string_append (body, "]}");
  g_string_append (body, "],\"next\":");
  if (more) {
    g_string_append (body, "{\"after_namespace\":");
    append_json_string (body, last_namespace);
    g_string_append (body, ",\"after_relation\":");
    append_json_string (body, last_relation);
    g_string_append_c (body, '}');
  } else {
    g_string_append (body, "null");
  }
  g_string_append_c (body, '}');
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

typedef enum
{
  FACT_HTTP_OP_APPEND = 0,
  FACT_HTTP_OP_RETRACT,
  FACT_HTTP_OP_FORGET,
  FACT_HTTP_OP_REPAIR,
  FACT_HTTP_OP_UPDATE,
} fact_http_op_t;

#ifdef WYL_HAS_FACT_STORE
#define WYL_FACT_HTTP_STORE_LOG_DOMAIN "wyrelog-fact-http-store"

static void
trace_http_fact_store (const gchar *stage, wyrelog_error_t rc)
{
  g_log (WYL_FACT_HTTP_STORE_LOG_DOMAIN, G_LOG_LEVEL_DEBUG,
      "stage=%s rc=%d", stage, (int) rc);
}

static wyrelog_error_t
resolve_http_fact_db_path (WylDaemonHttpContext *ctx,
    wyl_policy_store_t *policy_store, const gchar *tenant, const gchar *graph,
    gboolean writable, gchar **out_path, gboolean *out_needs_hardening)
{
  *out_path = NULL;
  *out_needs_hardening = FALSE;
  if (policy_store == NULL || ctx->fact_root == NULL
      || ctx->fact_root[0] == '\0')
    return WYRELOG_E_POLICY;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  wyrelog_error_t rc = wyl_policy_store_open_fact_graph_directory
        (policy_store, ctx->fact_root, tenant, graph, FALSE, &directory);
  gint fd = -1;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_directory_open_file (&directory, "facts.duckdb",
            writable, &fd);
  if (rc == WYRELOG_E_NOT_FOUND && writable) {
    /* Only a legacy-unclassified graph may lazily materialize facts.duckdb.  A
     * provisioning or active graph's store is the retained pair built by the
     * provisioning coordinator; a missing file there means an unfinished or
     * damaged provisioning, which must fail closed rather than create a rogue,
     * identity-less nlink-1 store that breaks the pair invariant. */
    WylPolicyGraphAuthorityRecord *authority = NULL;
    wyrelog_error_t auth_rc = wyl_policy_store_read_graph_authority
          (policy_store, tenant, graph, &authority);
    if (auth_rc != WYRELOG_E_OK) {
      rc = auth_rc;
    } else if (authority != NULL && authority->lifecycle_state
        == WYL_POLICY_GRAPH_LIFECYCLE_LEGACY_UNCLASSIFIED) {
      *out_needs_hardening = TRUE;
      rc = WYRELOG_E_OK;
    }
    /* Otherwise rc stays WYRELOG_E_NOT_FOUND: the caller fails closed. */
    wyl_policy_graph_authority_record_free (authority);
  }
  if (rc == WYRELOG_E_OK) {
    *out_path = wyl_fact_graph_directory_descriptive_file (&directory,
            "facts.duckdb");
    if (*out_path == NULL)
      rc = WYRELOG_E_NOMEM;
  }
  if (fd >= 0)
#ifdef G_OS_WIN32
    _close (fd);
#else
    close (fd);
#endif
  wyl_fact_graph_directory_clear (&directory);
  return rc;
}

static wyrelog_error_t
secure_http_fact_db_mode (WylDaemonHttpContext *ctx,
    wyl_policy_store_t *policy_store, const gchar *tenant, const gchar *graph)
{
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  wyrelog_error_t rc = wyl_policy_store_open_fact_graph_directory
        (policy_store, ctx->fact_root, tenant, graph, FALSE, &directory);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_directory_secure_file_mode (&directory, "facts.duckdb");
  wyl_fact_graph_directory_clear (&directory);
  return rc;
}

static wyrelog_error_t
open_http_fact_store (WylDaemonHttpContext *ctx,
    wyl_policy_store_t *policy_store, const gchar *tenant, const gchar *graph,
    wyl_fact_store_t **out_store, gboolean *out_quota_exceeded)
{
  *out_store = NULL;
  wyrelog_error_t rc = WYRELOG_E_OK;
  g_autofree gchar *path = NULL;
  gboolean needs_hardening = FALSE;
  if (out_quota_exceeded != NULL)
    *out_quota_exceeded = FALSE;
  WylFactResourceRecorder *recorder =
      wyl_handle_fact_resource_recorder (ctx->handle);
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  /* A provisioning or active graph is served by the live secure handle on its
   * retained pair; only legacy graphs keep the path open below. */
  WylPolicyGraphAuthorityRecord *authority = NULL;
  if (wyl_policy_store_read_graph_authority (policy_store, tenant, graph,
      &authority) == WYRELOG_E_OK && authority != NULL
      && authority->lifecycle_state
      != WYL_POLICY_GRAPH_LIFECYCLE_LEGACY_UNCLASSIFIED) {
    wyl_policy_graph_authority_record_free (authority);
    return wyl_fact_store_open_provisioned_graph_observed (policy_store,
               ctx->fact_root, tenant, graph, TRUE, recorder,
               out_quota_exceeded, out_store);
  }
  wyl_policy_graph_authority_record_free (authority);
#endif
  rc = resolve_http_fact_db_path (ctx, policy_store, tenant,
          graph, TRUE, &path, &needs_hardening);
  trace_http_fact_store ("resolve", rc);
  if (rc == WYRELOG_E_OK) {
    rc = wyl_fact_store_open_legacy_graph_observed (policy_store, path,
            ctx->fact_root, tenant, graph, TRUE, recorder,
            out_quota_exceeded, out_store);
    trace_http_fact_store ("duckdb-open", rc);
  }
  if (needs_hardening) {
    wyrelog_error_t materialize_rc = rc;
    if (rc == WYRELOG_E_OK)
      materialize_rc = wyl_fact_store_create_schema (*out_store);
    trace_http_fact_store ("materialize-schema", materialize_rc);
    g_clear_pointer (out_store, wyl_fact_store_close);

    wyrelog_error_t harden_rc = secure_http_fact_db_mode (ctx, policy_store,
            tenant, graph);
    trace_http_fact_store ("harden", harden_rc);
    if (harden_rc != WYRELOG_E_OK && harden_rc != WYRELOG_E_NOT_FOUND)
      return harden_rc;
    if (materialize_rc != WYRELOG_E_OK)
      return materialize_rc;
    if (harden_rc != WYRELOG_E_OK)
      return harden_rc;

    /* The creation handoff is re-anchored before the descriptive path is
     * given back to DuckDB.  A replacement or weak ACL fails closed. */
    g_clear_pointer (&path, g_free);
    gboolean still_missing = FALSE;
    rc = resolve_http_fact_db_path (ctx, policy_store, tenant, graph, TRUE,
            &path, &still_missing);
    if (rc == WYRELOG_E_OK && still_missing)
      rc = WYRELOG_E_POLICY;
    trace_http_fact_store ("strict-resolve", rc);
    if (rc == WYRELOG_E_OK) {
      rc = wyl_fact_store_open_legacy_graph_observed (policy_store, path,
              ctx->fact_root, tenant, graph, TRUE, recorder,
              out_quota_exceeded, out_store);
      trace_http_fact_store ("duckdb-reopen", rc);
    }
  }
  return rc;
}
#endif

static gboolean
parse_fact_op_path (const gchar *path, gchar **out_tenant,
    gchar **out_graph, gchar **out_relation, fact_http_op_t *out_op)
{
  *out_tenant = NULL;
  *out_graph = NULL;
  *out_relation = NULL;
  if (out_op != NULL)
    *out_op = FACT_HTTP_OP_APPEND;
  if (path == NULL || !g_str_has_prefix (path, "/facts/"))
    return FALSE;
  const gchar *tail = path + strlen ("/facts/");
  g_auto (GStrv) parts = g_strsplit (tail, "/", 3);
  if (g_strv_length (parts) == 2) {
    /* The graph-level update (#1393): /facts/{tenant}/{graph}:update names
     * no relation, because each row of its body names its own. */
    if (!g_str_has_suffix (parts[1], ":update"))
      return FALSE;
    parts[1][strlen (parts[1]) - strlen (":update")] = '\0';
    if (parts[0][0] == '\0' || parts[1][0] == '\0')
      return FALSE;
    *out_tenant = g_strdup (parts[0]);
    *out_graph = g_strdup (parts[1]);
    if (out_op != NULL)
      *out_op = FACT_HTTP_OP_UPDATE;
    return *out_tenant != NULL && *out_graph != NULL;
  }
  if (g_strv_length (parts) != 3)
    return FALSE;
  fact_http_op_t op = FACT_HTTP_OP_APPEND;
  const gchar *suffix = NULL;
  if (g_str_has_suffix (parts[2], ":append")) {
    op = FACT_HTTP_OP_APPEND;
    suffix = ":append";
  } else if (g_str_has_suffix (parts[2], ":retract")) {
    op = FACT_HTTP_OP_RETRACT;
    suffix = ":retract";
  } else if (g_str_has_suffix (parts[2], ":forget")) {
    op = FACT_HTTP_OP_FORGET;
    suffix = ":forget";
  } else if (g_str_has_suffix (parts[2], ":repair")) {
    op = FACT_HTTP_OP_REPAIR;
    suffix = ":repair";
  } else if (g_str_has_suffix (parts[2], ":update")) {
    op = FACT_HTTP_OP_UPDATE;
    suffix = ":update";
  } else {
    return FALSE;
  }
  parts[2][strlen (parts[2]) - strlen (suffix)] = '\0';
  if (parts[0][0] == '\0' || parts[1][0] == '\0' || parts[2][0] == '\0')
    return FALSE;
  *out_tenant = g_strdup (parts[0]);
  *out_graph = g_strdup (parts[1]);
  *out_relation = g_strdup (parts[2]);
  if (out_op != NULL)
    *out_op = op;
  return *out_tenant != NULL && *out_graph != NULL && *out_relation != NULL;
}

static gboolean
parse_datalog_query_path (const gchar *path, gchar **out_tenant,
    gchar **out_graph)
{
  *out_tenant = NULL;
  *out_graph = NULL;
  if (path == NULL || !g_str_has_prefix (path, "/datalog/") ||
      !g_str_has_suffix (path, "/query"))
    return FALSE;
  const gchar *tail = path + strlen ("/datalog/");
  g_autofree gchar *inner = g_strndup (tail,
          strlen (tail) - strlen ("/query"));
  g_auto (GStrv) parts = g_strsplit (inner, "/", 2);
  if (g_strv_length (parts) != 2 || parts[0][0] == '\0' || parts[1][0] == '\0')
    return FALSE;
  *out_tenant = g_strdup (parts[0]);
  *out_graph = g_strdup (parts[1]);
  return *out_tenant != NULL && *out_graph != NULL;
}

static const gchar *
skip_ascii_spaces (const gchar *p)
{
  while (p != NULL && g_ascii_isspace (*p))
    p++;
  return p;
}

static gchar *
json_dup_simple_string_member (const gchar *json, const gchar *member)
{
  if (json == NULL || member == NULL)
    return NULL;
  g_autofree gchar *needle = g_strdup_printf ("\"%s\"", member);
  const gchar *p = strstr (json, needle);
  if (p == NULL)
    return NULL;
  p += strlen (needle);
  p = skip_ascii_spaces (p);
  if (*p != ':')
    return NULL;
  p = skip_ascii_spaces (p + 1);
  if (*p != '"')
    return NULL;
  p++;
  g_autoptr (GString) value = g_string_new (NULL);
  while (*p != '\0' && *p != '"') {
    if ((guchar) * p < 0x20)
      return NULL;
    if (*p == '\\') {
      p++;
      switch (*p) {
        case '"':
        case '\\':
        case '/':
          g_string_append_c (value, *p++);
          break;
        case 'n':
          g_string_append_c (value, '\n');
          p++;
          break;
        case 'r':
          g_string_append_c (value, '\r');
          p++;
          break;
        case 't':
          g_string_append_c (value, '\t');
          p++;
          break;
        default:
          return NULL;
      }
      continue;
    }
    g_string_append_c (value, *p++);
  }
  if (*p != '"')
    return NULL;
  return g_string_free (g_steal_pointer (&value), FALSE);
}

static gboolean
json_parse_simple_uint_member (const gchar *json, const gchar *member,
    guint *out_value, gboolean *out_present)
{
  if (out_present != NULL)
    *out_present = FALSE;
  if (json == NULL || member == NULL || out_value == NULL)
    return FALSE;
  g_autofree gchar *needle = g_strdup_printf ("\"%s\"", member);
  const gchar *p = strstr (json, needle);
  if (p == NULL)
    return TRUE;
  if (out_present != NULL)
    *out_present = TRUE;
  p += strlen (needle);
  p = skip_ascii_spaces (p);
  if (*p != ':')
    return FALSE;
  p = skip_ascii_spaces (p + 1);
  if (!g_ascii_isdigit (*p))
    return FALSE;
  errno = 0;
  gchar *end = NULL;
  guint64 parsed = g_ascii_strtoull (p, &end, 10);
  if (errno != 0 || end == p || parsed > G_MAXUINT)
    return FALSE;
  *out_value = (guint) parsed;
  return TRUE;
}

static wyrelog_error_t
emit_datalog_query_audit (WylDaemonHttpContext *ctx, const gchar *actor,
    const gchar *issuer, const gchar *tenant, const gchar *graph,
    const gchar *query_name, const gchar *decision, guint row_count,
    gboolean truncated, gboolean stored_only, const gchar *request_id)
{
#ifdef WYL_HAS_AUDIT
  g_autoptr (WylAuditEvent) ev = wyl_audit_event_new ();
  g_autofree gchar *resource = g_strdup_printf ("%s/%s/%s", tenant, graph,
          query_name != NULL ? query_name : "unknown");
  /* A use through a data credential names its issuer (#1475). */
  g_autofree gchar *origin = g_strdup_printf ("rows=%u truncated=%s%s%s%s",
          row_count, truncated ? "true" : "false",
          stored_only ? " mode=stored" : "",
          issuer != NULL ? " issuer=" : "", issuer != NULL ? issuer : "");
  wyl_audit_event_set_subject_id (ev, actor);
  wyl_audit_event_set_action (ev, "datalog_query");
  wyl_audit_event_set_resource_id (ev, resource);
  wyl_audit_event_set_deny_reason (ev, decision);
  wyl_audit_event_set_deny_origin (ev, origin);
  wyl_audit_event_set_request_id (ev, request_id);
  wyl_audit_event_set_decision (ev,
      g_strcmp0 (decision, "allow") == 0 ? WYL_DECISION_ALLOW :
      WYL_DECISION_DENY);
  return wyl_audit_emit (ctx->handle, ev);
#else
  (void) ctx;
  (void) actor;
  (void) issuer;
  (void) tenant;
  (void) graph;
  (void) query_name;
  (void) decision;
  (void) row_count;
  (void) truncated;
  (void) stored_only;
  (void) request_id;
  return WYRELOG_E_OK;
#endif
}

static void
datalog_query_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  g_autofree gchar *tenant = NULL;
  g_autofree gchar *graph = NULL;
  if (!parse_datalog_query_path (path, &tenant, &graph) ||
      !wyl_policy_store_tenant_id_is_valid (tenant) ||
      !fact_http_customer_name_is_valid (graph)) {
    set_json_error (msg, 400, "invalid_datalog_request");
    return;
  }
  if (!query_tenant_matches (msg, query, tenant))
    return;

  WylDaemonHttpContext *ctx = user_data;
  g_autoptr (GHashTable) auth_query = copy_query_with_tenant (query, tenant);
  g_autofree gchar *actor = NULL;
  g_auto (WylDaemonAuthContext) auth = { 0 };
  if (!authorize_data_route (server, msg, auth_query, ctx, "wr.datalog.query",
      tenant, graph, FALSE, "datalog_auth_required", "invalid_datalog_auth",
      "datalog_denied", "datalog_auth_failed", &auth, &actor))
    return;
  const gchar *issuer = data_credential_issuer_of (&auth);

  GraphLookupCtx lookup = { 0 };
  wyrelog_error_t rc = lookup_fact_graph (wyl_handle_get_policy_store
            (ctx->handle), tenant, graph, &lookup);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "datalog_query_failed");
    return;
  }
  if (!lookup.found) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (lookup.info.sealed) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 409, "graph_not_queryable");
    return;
  }
  graph_lookup_clear (&lookup);

  g_autofree gchar *body = NULL;
  gboolean infer = TRUE;
  if (!request_body_dup (msg, 16 * 1024, &body)
      || !wyl_daemon_http_parse_optional_json_bool (body, "infer", &infer)) {
    set_json_error (msg, 400, "invalid_datalog_request");
    return;
  }
  g_autofree gchar *query_atom = json_dup_simple_string_member (body, "query");
  g_autofree gchar *output = json_dup_simple_string_member (body, "output");
  guint limit = 0;
  gboolean limit_present = FALSE;
  if (query_atom == NULL || (output != NULL && g_strcmp0 (output, "json") != 0)
      || !json_parse_simple_uint_member (body, "limit", &limit,
      &limit_present) || (limit_present && limit == 0)) {
    set_json_error (msg, 400, "invalid_datalog_request");
    return;
  }

  const gchar *request_id = ensure_request_id_header (msg);
  g_autofree gchar *json = NULL;
  g_autofree gchar *query_name = NULL;
  gboolean truncated = FALSE;
  guint row_count = 0;
  gboolean inference_required = FALSE;
  const gboolean stored_only = !infer;
  wyl_fact_datalog_query_options_t opts = {
    .tenant_id = tenant,
    .graph_id = graph,
    .query = query_atom,
    .limit = limit,
    .query_id = request_id,
    .stored_only = stored_only,
    .out_inference_required = &inference_required,
  };
  rc = wyl_fact_datalog_query_json (ctx->handle, &opts, &json, &truncated,
          &row_count, &query_name);
  if (inference_required && !stored_only) {
    g_auto (WylDaemonAuthContext) infer_auth = { 0 };
    g_autofree gchar *infer_actor = NULL;
    if (!authorize_data_route (server, msg, auth_query, ctx, "wr.datalog.infer",
        tenant, graph, FALSE, "datalog_auth_required", "invalid_datalog_auth",
        "datalog_inference_denied", "datalog_auth_failed", &infer_auth,
        &infer_actor))
      return;
    opts.allow_inference = TRUE;
    rc = wyl_fact_datalog_query_json (ctx->handle, &opts, &json, &truncated,
            &row_count, &query_name);
  }
  if (rc == WYRELOG_E_INVALID) {
    (void) emit_datalog_query_audit (ctx, actor, issuer, tenant, graph, query_name,
        "invalid", 0, FALSE, stored_only, request_id);
    set_json_error (msg, 400, "invalid_datalog_request");
    return;
  }
  if (rc == WYRELOG_E_POLICY || rc == WYRELOG_E_NOT_FOUND) {
    (void) emit_datalog_query_audit (ctx, actor, issuer, tenant, graph, query_name,
        "deny", 0, FALSE, stored_only, request_id);
    set_json_error (msg, 403, "datalog_relation_denied");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    (void) emit_datalog_query_audit (ctx, actor, issuer, tenant, graph, query_name,
        "failed", 0, FALSE, stored_only, request_id);
    set_json_error (msg, 500, "datalog_query_failed");
    return;
  }
  rc = emit_datalog_query_audit (ctx, actor, issuer, tenant, graph, query_name,
          "allow", row_count, truncated, stored_only, request_id);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "datalog_query_failed");
    return;
  }

  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, json, strlen (json));
}

static wyrelog_error_t
emit_fact_op_audit (WylDaemonHttpContext *ctx, const gchar *actor,
    const gchar *issuer, const gchar *tenant, const gchar *graph,
    const gchar *namespace_id, const gchar *relation, const gchar *batch_id,
    wyl_fact_store_op_t op, gboolean inserted, const gchar *request_id)
{
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  gboolean fail_once = ctx->fail_next_fact_op_audit;
  ctx->fail_next_fact_op_audit = FALSE;
  g_mutex_unlock (&ctx->lock);
  if (fail_once)
    return WYRELOG_E_INTERNAL;
#endif
#ifdef WYL_HAS_AUDIT
  g_autoptr (WylAuditEvent) ev = wyl_audit_event_new ();
  g_autofree gchar *resource = g_strdup_printf ("%s/%s/%s/%s", tenant, graph,
          namespace_id, relation);
  const gchar *action = op == WYL_FACT_STORE_OP_RETRACT ? "fact_retract"
      : op == WYL_FACT_STORE_OP_UPDATE ? "fact_update" : "fact_append";
  wyl_audit_event_set_subject_id (ev, actor);
  wyl_audit_event_set_action (ev, action);
  wyl_audit_event_set_resource_id (ev, resource);
  wyl_audit_event_set_deny_reason (ev, batch_id);
  /* A write through a data credential names its issuer (#1475). */
  g_autofree gchar *origin = g_strdup_printf ("%s%s%s",
          inserted ? "inserted" : "duplicate",
          issuer != NULL ? " issuer=" : "", issuer != NULL ? issuer : "");
  wyl_audit_event_set_deny_origin (ev, origin);
  wyl_audit_event_set_request_id (ev, request_id);
  wyl_audit_event_set_decision (ev, WYL_DECISION_ALLOW);
  return wyl_audit_emit (ctx->handle, ev);
#else
  (void) ctx;
  (void) actor;
  (void) issuer;
  (void) tenant;
  (void) graph;
  (void) namespace_id;
  (void) relation;
  (void) batch_id;
  (void) op;
  (void) inserted;
  (void) request_id;
  return WYRELOG_E_OK;
#endif
}

/* Issue #546: the batch is durably committed but its audit record could not be
 * emitted.  The response must not claim the mutation failed -- acceptance
 * criterion "a committed fact is never reported as uncommitted" -- so it
 * carries "committed":true and the real mutation class alongside the error.
 *
 * It is still a 5xx: an authorization product that cannot record what it did
 * must not answer 200.  The client should retry, and the retry is an
 * idempotent store no-op that normally emits an audit record -- but that
 * record describes a duplicate, not the original insert, because the audit
 * event is per-request and the retry genuinely inserted nothing, and the
 * emission can fail again.  Closing that gap needs a durable audit outbox,
 * which is deliberately not in scope here.  The committed batch stays
 * reconstructible from its durable batch_id and idempotency_key; note the
 * HTTP request id is NOT persisted (the store's request_id column is bound
 * to the idempotency key), so it cannot correlate the 500 the client saw
 * with the durable row.
 */
static void
set_fact_audit_failed_json (SoupServerMessage *msg, const gchar *batch_id,
    gboolean inserted, const wyl_fact_mutation_outcome_t *outcome)
{
  const gchar *class_name =
      wyl_fact_mutation_class_name (outcome->mutation_class);
  wyrelog_error_t cleanup_rc = wyl_daemon_policy_write_finalize_for_response
        (msg, 500, "fact_audit_failed");
  if (cleanup_rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  attach_request_id_header (msg);
  g_autoptr (GString) body = g_string_new ("{\"error\":\"fact_audit_failed\"");
  g_string_append (body, ",\"committed\":true,\"inserted\":");
  g_string_append (body, inserted ? "true" : "false");
  g_string_append (body, ",\"batch_id\":");
  append_json_string (body, batch_id);
  g_string_append (body, ",\"mutation_class\":");
  append_json_string (body, class_name);
  /* A degraded mutation whose audit ALSO failed must not lose the reconcile
   * signal: mirror the fields set_fact_op_json emits so a compound failure
   * tells the client no less than either failure alone would. */
  /* degraded gates the degradation reason only.  Whether the engine needs to
   * catch up is a different question with a different answer for a barrier
   * refusal, so reconcile follows the field that actually means it. */
  gboolean degraded =
      outcome->mutation_class == WYL_FACT_MUTATION_COMMITTED_DEGRADED;
  gboolean reconcile = outcome->needs_runtime_reconcile;
  g_string_append (body, ",\"queryable\":");
  g_string_append (body, outcome->engine_queryable ? "true" : "false");
  g_string_append (body, ",\"reconcile\":");
  g_string_append (body, reconcile ? "true" : "false");
  if (degraded) {
    g_string_append (body, ",\"degraded_class\":");
    append_json_string (body,
        wyl_fact_graph_replay_class_name (outcome->degraded_class));
  }
  /* The deltas too.  A retry no longer reports zero: it restates what the
   * replayed batch consumed, read back from its durable row, so a client
   * that lost its accounting to a crash can settle from this response
   * (#1013).  "inserted" is what distinguishes the replay, so a client that
   * sums these across retries must key on it or it will charge twice.  A
   * logical_byte_delta of -1 means the batch predates the stored cost and it
   * is unrecoverable, never a credit. */
  g_string_append_printf (body,
      ",\"committed_row_delta\":%" G_GINT64_FORMAT
      ",\"logical_byte_delta\":%" G_GINT64_FORMAT
      ",\"engine_generation\":%" G_GUINT64_FORMAT "}",
      outcome->delta.committed_row_delta, outcome->delta.logical_byte_delta,
      outcome->engine_generation);
  /* The real class, never a hardcoded degraded: a successful refresh whose
   * audit failed leaves the engine READY, and telling the client to reconcile
   * a healthy engine would invert the stale-never-healthy guarantee. */
  soup_message_headers_replace (soup_server_message_get_response_headers (msg),
      "X-Wyrelog-Mutation", class_name);
  soup_server_message_set_status (msg, 500, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
set_fact_op_json (SoupServerMessage *msg, const gchar *batch_id,
    gboolean inserted, const wyl_fact_mutation_outcome_t *outcome)
{
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return;
  /* degraded gates the degradation reason only.  Whether the engine needs to
   * catch up is a different question with a different answer for a barrier
   * refusal, so reconcile follows the field that actually means it. */
  gboolean degraded =
      outcome->mutation_class == WYL_FACT_MUTATION_COMMITTED_DEGRADED;
  gboolean reconcile = outcome->needs_runtime_reconcile;
  const gchar *class_name =
      wyl_fact_mutation_class_name (outcome->mutation_class);
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"inserted\":");
  g_string_append (body, inserted ? "true" : "false");
  g_string_append (body, ",\"batch_id\":");
  append_json_string (body, batch_id);
  /* Issue #546: the fact is durably committed on this code path; report
   * whether the graph's engine already reflects it (committed_ready) or a
   * post-commit refresh failed (committed_degraded) so the client can tell the
   * two apart even though both are HTTP 200. */
  g_string_append (body, ",\"committed\":true,\"mutation_class\":");
  append_json_string (body, class_name);
  g_string_append (body, ",\"queryable\":");
  g_string_append (body, outcome->engine_queryable ? "true" : "false");
  g_string_append (body, ",\"reconcile\":");
  g_string_append (body, reconcile ? "true" : "false");
  if (degraded) {
    g_string_append (body, ",\"degraded_class\":");
    append_json_string (body,
        wyl_fact_graph_replay_class_name (outcome->degraded_class));
  }
  g_string_append_printf (body,
      ",\"committed_row_delta\":%" G_GINT64_FORMAT
      ",\"logical_byte_delta\":%" G_GINT64_FORMAT
      ",\"engine_generation\":%" G_GUINT64_FORMAT "}",
      outcome->delta.committed_row_delta, outcome->delta.logical_byte_delta,
      outcome->engine_generation);
  attach_request_id_header (msg);
  soup_message_headers_replace (soup_server_message_get_response_headers (msg),
      "X-Wyrelog-Mutation", class_name);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

static void
set_fact_quota_reconciling_json (SoupServerMessage *msg, const gchar *batch_id,
    const gchar *operation_id, const gchar *payload_digest, gboolean inserted,
    const wyl_fact_mutation_outcome_t *outcome)
{
  if (wyl_daemon_policy_write_finalize_for_response (msg, 202,
      "fact_quota_reconciling") != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  attach_request_id_header (msg);
  const gchar *class_name =
      wyl_fact_mutation_class_name (outcome->mutation_class);
  gboolean degraded =
      outcome->mutation_class == WYL_FACT_MUTATION_COMMITTED_DEGRADED;
  g_autoptr (GString) body = g_string_new
        ("{\"ok\":true,\"committed\":true,\"reconcile\":true,"
          "\"quota_state\":\"reconciling\",\"operation_id\":");
  append_json_string (body, operation_id);
  g_string_append (body, ",\"batch_id\":");
  append_json_string (body, batch_id);
  /* The digest completes the operation identity that
   * /facts/quota/operation-status requires; only the caller that supplied
   * the payload receives it, and only on this response. */
  g_string_append (body, ",\"payload_digest\":");
  append_json_string (body, payload_digest);
  g_string_append (body, ",\"inserted\":");
  g_string_append (body, inserted ? "true" : "false");
  g_string_append (body, ",\"mutation_class\":");
  append_json_string (body, class_name);
  g_string_append (body, ",\"queryable\":");
  g_string_append (body, outcome->engine_queryable ? "true" : "false");
  if (degraded) {
    g_string_append (body, ",\"degraded_class\":");
    append_json_string (body,
        wyl_fact_graph_replay_class_name (outcome->degraded_class));
  }
  g_string_append_printf (body,
      ",\"committed_row_delta\":%" G_GINT64_FORMAT
      ",\"logical_byte_delta\":%" G_GINT64_FORMAT
      ",\"engine_generation\":%" G_GUINT64_FORMAT "}",
      outcome->delta.committed_row_delta, outcome->delta.logical_byte_delta,
      outcome->engine_generation);
  soup_server_message_set_status (msg, 202, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

/* Forget's committed-vs-degraded response (issue #547), mirroring
 * set_fact_op_json.  The hard delete is durably committed once the store
 * returns; a post-commit refresh failure is committed-but-degraded, reported
 * as HTTP 200 with the same X-Wyrelog-Mutation header and body fields (plus
 * rows_purged) so a client can tell ready from degraded. */
/* A forget whose control-plane audit could not be written.  The deletion
 * happened and is durable, so the body says so; only the answer changes.  Uses
 * the finalize path rather than the success preparer, because this is a 500 and
 * the write-authority lock has to reach its error terminal state -- the same
 * distinction set_fact_audit_failed_json makes on the append branch. */
static void
set_fact_forget_audit_failed_json (SoupServerMessage *msg, gsize rows_purged,
    const wyl_fact_mutation_outcome_t *outcome, const gchar *error_code)
{
  wyrelog_error_t cleanup_rc = wyl_daemon_policy_write_finalize_for_response
        (msg, 500, error_code);
  if (cleanup_rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_write_cleanup_failed");
    return;
  }
  attach_request_id_header (msg);
  const gchar *class_name =
      wyl_fact_mutation_class_name (outcome->mutation_class);
  g_autoptr (GString) body = g_string_new ("{\"ok\":false,\"error\":");
  append_json_string (body, error_code);
  /* The rows really are gone.  A client told otherwise would retry a hard
   * delete that already succeeded. */
  g_string_append (body, ",\"purged\":true,\"rows_purged\":");
  g_string_append_printf (body, "%" G_GSIZE_FORMAT, rows_purged);
  g_string_append (body, ",\"mutation_class\":");
  append_json_string (body, class_name);
  g_string_append_c (body, '}');
  soup_server_message_set_status (msg, 500, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY,
      body->str, body->len);
}

static void
set_fact_forget_json (SoupServerMessage *msg, gsize rows_purged,
    const wyl_fact_mutation_outcome_t *outcome)
{
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return;
  /* degraded gates the degradation reason only.  Whether the engine needs to
   * catch up is a different question with a different answer for a barrier
   * refusal, so reconcile follows the field that actually means it. */
  gboolean degraded =
      outcome->mutation_class == WYL_FACT_MUTATION_COMMITTED_DEGRADED;
  gboolean reconcile = outcome->needs_runtime_reconcile;
  const gchar *class_name =
      wyl_fact_mutation_class_name (outcome->mutation_class);
  g_autoptr (GString) body = g_string_new ("{\"ok\":true,\"rows_purged\":");
  g_string_append_printf (body, "%" G_GSIZE_FORMAT, rows_purged);
  g_string_append (body, ",\"committed\":true,\"mutation_class\":");
  append_json_string (body, class_name);
  g_string_append (body, ",\"queryable\":");
  g_string_append (body, outcome->engine_queryable ? "true" : "false");
  g_string_append (body, ",\"reconcile\":");
  g_string_append (body, reconcile ? "true" : "false");
  if (degraded) {
    g_string_append (body, ",\"degraded_class\":");
    append_json_string (body,
        wyl_fact_graph_replay_class_name (outcome->degraded_class));
  }
  g_string_append_printf (body,
      ",\"engine_generation\":%" G_GUINT64_FORMAT "}",
      outcome->engine_generation);
  attach_request_id_header (msg);
  soup_message_headers_replace (soup_server_message_get_response_headers (msg),
      "X-Wyrelog-Mutation", class_name);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body->str, body->len);
}

/* One relation's part of a graph-level update (#1393), built from the body
 * rows that name the relation. */
typedef struct
{
  gchar *relation;
  guint32 schema_version;
  gboolean relation_visible;
  wyl_policy_fact_relation_schema_column_info_t *loaded;
  gsize n_loaded;
  wyl_policy_fact_relation_schema_column_t *schema_columns;
  GArray *retract_rows;
  GArray *assert_rows;
  wyl_fact_row_t *rows;
  gsize n_rows;
  gsize n_retract_rows;
  gchar *batch_id;
  gchar *idempotency_key;
} FactGraphUpdatePart;

static void
fact_graph_update_part_free (gpointer data)
{
  FactGraphUpdatePart *part = data;
  if (part == NULL)
    return;
  g_free (part->relation);
  if (part->loaded != NULL)
    wyl_policy_fact_relation_schema_columns_free (part->loaded,
        part->n_loaded);
  schema_columns_clear (part->schema_columns, part->n_loaded);
  fact_rows_clear_array (&part->retract_rows);
  fact_rows_clear_array (&part->assert_rows);
  fact_rows_clear (part->rows, part->n_rows);
  g_free (part->batch_id);
  g_free (part->idempotency_key);
  g_free (part);
}

/* Parse a graph-level update body (#1393).  Every line is
 *   op \t relation \t schema_version \t <the relation's columns>
 * with op "retract" or "assert", and there is no header.  The rows of one
 * relation, at the one version its rows name, are one part; the parts are
 * in the order the relations first appear, and within a part every retract
 * row precedes every assert row, each set in arrival order.  A relation's
 * columns are its registered schema at that version, loaded through
 * |policy|.
 *
 * Returns FALSE with *out_schema_missing clear for a malformed body and set
 * for a relation, or a version of it, the graph does not have; any other
 * failure is *out_rc. */
static gboolean
parse_fact_graph_update_tsv (wyl_policy_store_t *policy, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *body,
    GPtrArray **out_parts, gboolean *out_schema_missing,
    wyrelog_error_t *out_rc)
{
  *out_parts = NULL;
  *out_schema_missing = FALSE;
  *out_rc = WYRELOG_E_OK;
  g_autoptr (GPtrArray) parts = g_ptr_array_new_with_free_func
        (fact_graph_update_part_free);
  g_auto (GStrv) lines = g_strsplit (body, "\n", -1);
  for (gsize i = 0; lines[i] != NULL; i++) {
    if (lines[i][0] == '\0' && lines[i + 1] == NULL)
      break;
    tsv_strip_crlf (lines[i], lines[i + 1] != NULL);
    if (lines[i][0] == '\0')
      return FALSE;
    /* The three leading fields first; the columns are split once the
     * relation, and so their number, is known. */
    g_auto (GStrv) head = g_strsplit (lines[i], "\t", 4);
    if (g_strv_length (head) != 4)
      return FALSE;
    const gboolean retracts = g_strcmp0 (head[0], "retract") == 0;
    if (!retracts && g_strcmp0 (head[0], "assert") != 0)
      return FALSE;
    if (!fact_http_customer_name_is_valid (head[1]))
      return FALSE;
    guint32 schema_version = 0;
    if (!parse_uint32_query_param (head[2], &schema_version))
      return FALSE;
    FactGraphUpdatePart *part = NULL;
    for (guint j = 0; j < parts->len; j++) {
      FactGraphUpdatePart *candidate = g_ptr_array_index (parts, j);
      if (g_strcmp0 (candidate->relation, head[1]) == 0) {
        part = candidate;
        break;
      }
    }
    if (part == NULL) {
      part = g_new0 (FactGraphUpdatePart, 1);
      g_ptr_array_add (parts, part);
      part->relation = g_strdup (head[1]);
      part->schema_version = schema_version;
      part->retract_rows = g_array_new (FALSE, TRUE, sizeof (wyl_fact_row_t));
      part->assert_rows = g_array_new (FALSE, TRUE, sizeof (wyl_fact_row_t));
      wyrelog_error_t rc = wyl_policy_store_load_fact_relation_schema_columns
            (policy, tenant, graph, namespace_id, part->relation,
              schema_version, &part->relation_visible, &part->loaded,
              &part->n_loaded);
      if (rc == WYRELOG_E_NOT_FOUND) {
        *out_schema_missing = TRUE;
        return FALSE;
      }
      if (rc != WYRELOG_E_OK) {
        *out_rc = rc;
        return FALSE;
      }
    } else if (part->schema_version != schema_version) {
      /* One relation is at one version in one update. */
      return FALSE;
    }
    g_auto (GStrv) fields = g_strsplit (head[3], "\t",
            (gint) part->n_loaded + 1);
    if (g_strv_length (fields) != part->n_loaded)
      return FALSE;
    wyl_fact_value_t *values = g_new0 (wyl_fact_value_t, part->n_loaded);
    wyl_fact_row_t row = {
      .values = values,
      .n_values = part->n_loaded,
    };
    for (gsize j = 0; j < part->n_loaded; j++) {
      if (!parse_fact_value (fields[j], &part->loaded[j], &values[j])) {
        for (gsize k = 0; k < part->n_loaded; k++) {
          if (values[k].type == WYL_FACT_VALUE_SYMBOL ||
              values[k].type == WYL_FACT_VALUE_STRING)
            g_free ((gchar *) values[k].as.text);
        }
        g_free (values);
        return FALSE;
      }
    }
    g_array_append_val (retracts ? part->retract_rows : part->assert_rows,
        row);
  }
  if (parts->len == 0)
    return FALSE;
  for (guint j = 0; j < parts->len; j++) {
    FactGraphUpdatePart *part = g_ptr_array_index (parts, j);
    /* The rows move rather than copy: the arrays keep no ownership of them,
     * so freeing them frees only their own buffers. */
    part->n_retract_rows = part->retract_rows->len;
    g_array_append_vals (part->retract_rows, part->assert_rows->data,
        part->assert_rows->len);
    g_array_set_size (part->assert_rows, 0);
    part->n_rows = part->retract_rows->len;
    part->rows = (wyl_fact_row_t *) g_array_free (g_steal_pointer
              (&part->retract_rows), FALSE);
  }
  *out_parts = g_steal_pointer (&parts);
  return TRUE;
}

/* The relations of a graph-level update, joined with ',', in part order:
 * the audit record's resource names every relation the update touched. */
static gchar *
fact_graph_update_relations (GPtrArray *parts)
{
  g_autoptr (GString) joined = g_string_new (NULL);
  for (guint i = 0; i < parts->len; i++) {
    const FactGraphUpdatePart *part = g_ptr_array_index (parts, i);
    if (i > 0)
      g_string_append_c (joined, ',');
    g_string_append (joined, part->relation);
  }
  return g_string_free (g_steal_pointer (&joined), FALSE);
}

/* A fresh reservation can be cancelled if this call did not commit.
 * A reused pending reservation may protect an earlier durable commit, so
 * releasing it also requires a successful lookup that found no batch. */
static gboolean
fact_logical_quota_can_cancel
  (const WylPolicyFactLogicalOperationStatus *status,
    const wyl_fact_commit_delta_t *delta)
{
  return status->state == WYL_POLICY_FACT_LOGICAL_OPERATION_PENDING
         && delta->error_evidence != WYL_FACT_COMMIT_MAY_HAVE_APPLIED
         && (!status->replay || delta->error_evidence ==
         WYL_FACT_COMMIT_BATCH_ABSENT);
}

/* The graph-level update's path from a found, unsealed graph to its answer
 * (#1393): the body's parts are schema-checked, charged to the logical quota
 * as one operation, committed through wyl_handle_commit_fact_graph_update
 * and recorded as one fact_update audit event naming every relation.  The
 * caller owns |graph_info| and clears it after this returns. */
static void
facts_graph_update_commit (SoupServerMessage *msg, WylDaemonHttpContext *ctx,
    wyl_policy_store_t *policy, const wyl_policy_fact_graph_info_t *graph_info,
    WylFactReplayAdmission *replay_admission, const gchar *auth_tenant,
    const gchar *actor, const gchar *issuer, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *batch_id,
    const gchar *idempotency_key)
{
  const gchar *fail_code = "fact_update_failed";
  g_autofree gchar *body = NULL;
  if (!request_body_dup (msg, 1024 * 1024, &body)) {
    set_json_error (msg, 400, "invalid_fact_payload");
    return;
  }
  g_autoptr (GPtrArray) parts = NULL;
  gboolean schema_missing = FALSE;
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (!parse_fact_graph_update_tsv (policy, tenant, graph, namespace_id, body,
      &parts, &schema_missing, &rc)) {
    if (schema_missing)
      set_json_error (msg, 404, "fact_schema_not_found");
    else if (rc != WYRELOG_E_OK)
      set_json_error (msg, 500, fail_code);
    else
      set_json_error (msg, 400, "invalid_fact_payload");
    return;
  }

  /* Each part against its own relation's schema, and the parts the store
   * commits: a part's batch is named for the update and the relation. */
  g_autofree wyl_policy_fact_relation_schema_options_t *schemas =
      g_new0 (wyl_policy_fact_relation_schema_options_t, parts->len);
  g_autofree wyl_fact_store_batch_t *batches =
      g_new0 (wyl_fact_store_batch_t, parts->len);
  g_autofree wyl_fact_store_update_part_t *store_parts =
      g_new0 (wyl_fact_store_update_part_t, parts->len);
  for (guint i = 0; i < parts->len; i++) {
    FactGraphUpdatePart *part = g_ptr_array_index (parts, i);
    part->schema_columns = copy_schema_columns (part->loaded, part->n_loaded);
    part->batch_id = g_strdup_printf ("%s#%s", batch_id, part->relation);
    part->idempotency_key = g_strdup_printf ("%s#%s", idempotency_key,
            part->relation);
    schemas[i] = (wyl_policy_fact_relation_schema_options_t) {
      .tenant_id = tenant,
      .graph_id = graph,
      .namespace_id = namespace_id,
      .relation_name = part->relation,
      .schema_version = part->schema_version,
      .relation_visible = part->relation_visible,
      .columns = part->schema_columns,
      .n_columns = part->n_loaded,
    };
    const wyl_fact_batch_t validation_batch = {
      .tenant_id = tenant,
      .graph_id = graph,
      .namespace_id = namespace_id,
      .relation_name = part->relation,
      .schema_version = part->schema_version,
      .rows = part->rows,
      .n_rows = part->n_rows,
    };
    rc = wyl_fact_schema_validate_batch (policy, &validation_batch, NULL);
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, 400, "invalid_fact_payload");
      return;
    }
    batches[i] = (wyl_fact_store_batch_t) {
      .batch_id = part->batch_id,
      .tenant_id = tenant,
      .graph_id = graph,
      .namespace_id = namespace_id,
      .relation_name = part->relation,
      .schema_version = part->schema_version,
      .source = "http",
      .request_id = idempotency_key,
      .idempotency_key = part->idempotency_key,
      .op = WYL_FACT_STORE_OP_UPDATE,
      .rows = part->rows,
      .n_rows = part->n_rows,
      .n_retract_rows = part->n_retract_rows,
    };
    store_parts[i] = (wyl_fact_store_update_part_t) {
      .schema = &schemas[i],
      .batch = &batches[i],
    };
  }

  WylPolicyFactWriteRateAdmission rate_admission = { 0 };
  rc = wyl_policy_store_admit_fact_write_rate (policy, auth_tenant,
          &rate_admission);
  if (rc != WYRELOG_E_OK) {
    if (rc == WYRELOG_E_POLICY)
      set_fact_write_rate_quota_exceeded_json (msg, &rate_admission);
    else
      set_json_error (msg, 500, "fact_quota_admission_failed");
    return;
  }

  g_autoptr (wyl_fact_store_t) fact_store = NULL;
  gboolean concurrent_open_quota_exceeded = FALSE;
  rc = open_http_fact_store (ctx, policy, tenant, graph, &fact_store,
          &concurrent_open_quota_exceeded);
  if (concurrent_open_quota_exceeded) {
    WylPolicyFactConcurrentOpenQuotaStatus quota_status = { 0 };
    if (wyl_policy_store_get_fact_concurrent_open_quota (policy, tenant,
        &quota_status) != WYRELOG_E_OK)
      set_json_error (msg, 500, "fact_quota_status_failed");
    else
      set_concurrent_open_quota_exceeded_json (msg, &quota_status);
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_POLICY ? 409 : 500,
        rc == WYRELOG_E_POLICY ? "fact_batch_conflict" : fail_code);
    return;
  }
  rc = wyl_fact_store_create_schema (fact_store);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, fail_code);
    return;
  }

  /* One logical quota operation for the whole update: every row of every
   * part, keyed by the update's own batch_id and the digest that identifies
   * the update as a whole. */
  const gchar *request_id = ensure_request_id_header (msg);
  g_autofree gchar *payload_digest = wyl_fact_store_update_group_digest
        (store_parts, parts->len);
  guint64 requested_rows = 0;
  guint64 requested_bytes = 0;
  for (guint i = 0; payload_digest != NULL && i < parts->len; i++) {
    guint64 part_bytes = 0;
    if (wyl_fact_store_batch_logical_bytes (&schemas[i], &batches[i],
        &part_bytes) != WYRELOG_E_OK
        || requested_bytes > G_MAXUINT64 - part_bytes) {
      g_clear_pointer (&payload_digest, g_free);
      break;
    }
    requested_rows += batches[i].n_rows;
    requested_bytes += part_bytes;
  }
  if (payload_digest == NULL) {
    set_json_error (msg, 400, "invalid_fact_payload");
    return;
  }
  const WylPolicyFactLogicalQuotaOperation logical_quota_operation = {
    .tenant_id = tenant,
    .graph_id = graph,
    .batch_id = batch_id,
    .request_id = idempotency_key,
    .payload_digest = payload_digest,
  };
  WylPolicyFactLogicalOperationStatus logical_quota_status = { 0 };
  rc = wyl_policy_store_reserve_fact_logical_quota (policy,
          &logical_quota_operation, requested_rows, requested_bytes,
          &logical_quota_status);
  if (rc != WYRELOG_E_OK) {
    if (rc == WYRELOG_E_POLICY)
      set_fact_logical_quota_exceeded_json (msg);
    else
      set_json_error (msg, rc == WYRELOG_E_CONFLICT ? 409 : 500,
          rc == WYRELOG_E_CONFLICT ? "fact_batch_conflict" :
          "fact_quota_admission_failed");
    return;
  }
  gboolean inserted = FALSE;
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
#ifdef WYL_TEST_DAEMON_HTTP
#ifdef WYL_TEST_HANDLE_SEAMS
  rc = run_next_fact_store_setup_for_test (ctx, fact_store);
#endif
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_commit_fact_graph_update (ctx->handle, &fact_store,
            store_parts, parts->len, graph_info, replay_admission, &inserted,
            &outcome);
  g_clear_pointer (&fact_store, wyl_fact_store_close);
  wyrelog_error_t logical_quota_settle_rc = WYRELOG_E_OK;
  if (rc == WYRELOG_E_OK) {
    WylPolicyFactLogicalOperationStatus settled = { 0 };
    for (guint attempt = 0;
        attempt <= WYL_FACT_LOGICAL_QUOTA_SETTLE_BUSY_RETRIES; attempt++) {
      logical_quota_settle_rc = wyl_policy_store_settle_fact_logical_quota
            (policy, &logical_quota_operation,
              (guint64) MAX (outcome.delta.committed_row_delta, 0),
              outcome.delta.logical_byte_delta, &settled);
      if (logical_quota_settle_rc != WYRELOG_E_BUSY
          || attempt == WYL_FACT_LOGICAL_QUOTA_SETTLE_BUSY_RETRIES)
        break;
      g_usleep (WYL_FACT_LOGICAL_QUOTA_SETTLE_BUSY_DELAY_US <<
          MIN (attempt, 6u));
    }
  } else if (fact_logical_quota_can_cancel (&logical_quota_status,
      &outcome.delta)) {
    WylPolicyFactLogicalOperationStatus cancelled = { 0 };
    wyrelog_error_t cancel_rc = wyl_policy_store_cancel_fact_logical_quota
          (policy, &logical_quota_operation, TRUE, &cancelled);
    if (cancel_rc != WYRELOG_E_OK)
      logical_quota_settle_rc = cancel_rc;
  }
  /* The audit result stays separate from the commit result, as on the
   * single-relation path (#546). */
  wyrelog_error_t audit_rc = WYRELOG_E_OK;
  if (rc == WYRELOG_E_OK) {
    g_autofree gchar *relations = fact_graph_update_relations (parts);
    audit_rc = emit_fact_op_audit (ctx, actor, issuer, tenant, graph,
            namespace_id,
            relations, batch_id, WYL_FACT_STORE_OP_UPDATE, inserted,
            request_id);
#ifdef WYL_HAS_AUDIT
    mark_runtime_audit_degraded (ctx->runtime, audit_rc);
#endif
  }

  if (outcome.mutation_class == WYL_FACT_MUTATION_COMMIT_UNCONFIRMED) {
    set_json_error (msg, 500, fail_code);
    return;
  }
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  if (rc == WYRELOG_E_POLICY && outcome.delta.quota_exceeded) {
    WylPolicyFactPhysicalQuotaStatus physical_status = { 0 };
    if (wyl_policy_store_get_fact_physical_quota_status (policy, tenant,
        &physical_status) != WYRELOG_E_OK)
      set_json_error (msg, 500, "fact_quota_status_failed");
    else
      set_physical_quota_exceeded_json (msg, &physical_status);
    return;
  }
#endif
  if (rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 409, "fact_batch_conflict");
    return;
  }
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, "invalid_fact_payload");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, fail_code);
    return;
  }
  if (logical_quota_settle_rc != WYRELOG_E_OK) {
    set_fact_quota_reconciling_json (msg, batch_id, idempotency_key,
        payload_digest, inserted, &outcome);
    return;
  }
  if (audit_rc != WYRELOG_E_OK) {
    set_fact_audit_failed_json (msg, batch_id, inserted, &outcome);
    return;
  }
  set_fact_op_json (msg, batch_id, inserted, &outcome);
}

/* POST /facts/{tenant}/{graph}:update (#1393): one update across several
 * relations of a graph.  The request is :update's -- the same query
 * parameters but schema_version, which every body row carries for its own
 * relation -- under wr.fact.update, through the same admission, write
 * ownership and graph checks; facts_graph_update_commit does the rest. */
static void
facts_graph_update_handler (SoupServer *server, SoupServerMessage *msg,
    const gchar *method, GHashTable *query, gpointer user_data,
    const gchar *tenant, const gchar *graph)
{
  if (g_strcmp0 (method, "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  if (!query_tenant_matches (msg, query, tenant))
    return;
  const gchar *namespace_id = lookup_required_query_string (query, "namespace");
  const gchar *batch_id = lookup_required_query_string (query, "batch_id");
  const gchar *idempotency_key = lookup_required_query_string (query,
          "idempotency_key");
  if (!fact_http_customer_name_is_valid (namespace_id) || batch_id == NULL
      || idempotency_key == NULL) {
    set_json_error (msg, 400, "invalid_fact_request");
    return;
  }
  const gchar *op_param =
      query != NULL ? g_hash_table_lookup (query, "op") : NULL;
  if (op_param != NULL && g_strcmp0 (op_param, "update") != 0) {
    set_json_error (msg, 400, "invalid_fact_request");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  g_autoptr (GHashTable) auth_query = copy_query_with_tenant (query, tenant);
  g_auto (WylDaemonAuthContext) auth_context = { 0 };
  g_autofree gchar *actor = NULL;
  if (!authorize_data_route (server, msg, auth_query, ctx, "wr.fact.update",
      tenant, graph, FALSE, "fact_auth_required", "invalid_fact_auth",
      "fact_denied", "fact_auth_failed", &auth_context, &actor))
    return;

  g_autoptr (WylFactReplayAdmission) replay_admission = NULL;
  wyrelog_error_t rc = wyl_handle_fact_replay_admission_acquire
        (ctx->handle, tenant, graph, NULL, &replay_admission);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
        "fact_replay_admission_failed");
    return;
  }
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  write.parent_cancellable =
      wyl_handle_fact_replay_admission_get_cancellable (replay_admission);
  rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_FACT_PUBLICATION, &write);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "fact_update_failed");
    return;
  }
  GraphLookupCtx lookup = { 0 };
  rc = lookup_fact_graph (write.store, tenant, graph, &lookup);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "fact_update_failed");
    return;
  }
  if (!lookup.found) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (lookup.info.sealed) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 409, "graph_sealed");
    return;
  }
  wyl_daemon_policy_write_observe_cleanup_resource (&write,
      WYL_DAEMON_POLICY_WRITE_OBSERVED_FACT_STORE);
  facts_graph_update_commit (msg, ctx, write.store, &lookup.info,
      replay_admission, auth_context.tenant, actor,
      data_credential_issuer_of (&auth_context), tenant, graph, namespace_id,
      batch_id, idempotency_key);
  graph_lookup_clear (&lookup);
}

/* The 200 answer from a terminal restore receipt.  A receipt whose terminal
 * proof was forced (#1594) also carries X-Wyrelog-Restore-Terminal-Proof:
 * forced, so whether it was forced is read from the durable receipt alone;
 * the body is the same either way. */
static void
set_restore_receipt_response (SoupServerMessage *msg,
    const WylPolicyOfflineRestoreReceipt *receipt, gboolean graph_scope,
    const gchar *tenant_id, const gchar *graph_id,
    const gchar *operation_uuid)
{
  g_autoptr (GString) response = g_string_new ("{\"scope\":");
  append_json_string (response, graph_scope ? "graph" : "tenant");
  g_string_append (response, ",\"tenant_id\":");
  append_json_string (response, tenant_id);
  g_string_append (response, ",\"graph_id\":");
  if (graph_scope) append_json_string (response, graph_id);
  else g_string_append (response, "null");
  g_string_append (response, ",\"operation_uuid\":");
  append_json_string (response, operation_uuid);
  g_string_append_printf (response,
      ",\"revision\":%" G_GUINT64_FORMAT
      ",\"graph_count\":%u,\"publication_eligible\":false"
      ",\"state\":\"%s\",\"failure_code\":null}",
      receipt->final_revision, receipt->graph_count,
      receipt->terminal_state);
  if (receipt->terminal_proof_forced)
    soup_message_headers_replace (soup_server_message_get_response_headers
          (msg), "X-Wyrelog-Restore-Terminal-Proof", "forced");
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, response->str, response->len);
}

static void
facts_route_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  const gchar *method = soup_server_message_get_method (msg);

  if (path != NULL && g_str_has_prefix (path, "/facts/restore/")) {
    /* Restore is dispatched here because the /facts prefix handler is shared
     * with the legacy fact mutation surface. The restore body is a closed
     * string-only object so duplicate, missing, mistyped and unknown members
     * all fail in the common strict decoder. */
    static const WylDaemonHttpStrictJsonField fields[] = {
      {"scope", 8, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
      {"tenant_id", 128, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
      {"graph_id", 128, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
      {"bundle_path", 4096, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
      {"trusted_manifest_sha256", 64, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
      {"operation_uuid", WYL_ID_STRING_LEN, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
      {"expected_revision", 20, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
      {"confirmed", 5, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    };
    g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
    if (g_strcmp0 (method, "POST") != 0) {
      set_json_error (msg, 405, "method_not_allowed");
      return;
    }
    if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 16 * 1024,
        fields, G_N_ELEMENTS (fields), values)) {
      set_json_error (msg, 400, "restore_invalid_request");
      return;
    }
    const gchar *operation = path + strlen ("/facts/restore/");
    gboolean dry_run = g_strcmp0 (operation, "dry-run") == 0;
    gboolean begin = g_strcmp0 (operation, "begin") == 0;
    gboolean prepare = g_strcmp0 (operation, "prepare") == 0;
    gboolean commit = g_strcmp0 (operation, "commit") == 0;
    gboolean resume = g_strcmp0 (operation, "resume") == 0;
    gboolean aborting = g_strcmp0 (operation, "abort") == 0;
    gboolean status = g_strcmp0 (operation, "status") == 0;
    gboolean force_clear = g_strcmp0 (operation, "force-clear") == 0;
    gboolean graph_scope = g_strcmp0 (values[0], "graph") == 0;
    wyl_id_t operation_id = WYL_ID_NIL;
    /* force-clear is tenant only, consumes no bundle and must name none. */
    if ((!dry_run && !begin && !prepare && !commit && !resume && !aborting
        && !status && !force_clear) || (graph_scope ? values[2][0] == '\0'
        : g_strcmp0 (values[0], "tenant") != 0 || values[2][0] != '\0')
        || (force_clear && (graph_scope || values[3][0] != '\0'
        || values[4][0] != '\0'))
        || !wyl_policy_store_tenant_id_is_valid (values[1])
        || (!status && !aborting && !resume && !force_clear
        && (values[3][0] == '\0' || strlen (values[4]) != 64))
        || ((!dry_run) && (strlen (values[5]) != WYL_ID_STRING_LEN
        || wyl_id_parse (values[5], &operation_id) != WYRELOG_E_OK))
        || ((begin || commit || force_clear)
        && g_strcmp0 (values[7], "true") != 0)
        || (!begin && !commit && !force_clear
        && g_strcmp0 (values[7], "false") != 0)) {
      set_json_error (msg, 400, "restore_invalid_request");
      return;
    }
    guint64 expected_revision = 0;
    if (values[6][0] != '\0') {
      errno = 0;
      gchar *end = NULL;
      expected_revision = g_ascii_strtoull (values[6], &end, 10);
      if (errno != 0 || end == values[6] || *end != '\0'
          || expected_revision >= G_MAXINT64) {
        set_json_error (msg, 400, "restore_invalid_request");
        return;
      }
    }
    if ((prepare || commit || resume || aborting || force_clear)
        && (values[6][0] == '\0' || expected_revision == 0)) {
      set_json_error (msg, 400, "restore_invalid_request");
      return;
    }
    /* Restore targets are sealed by definition.  Human bearer tokens cannot
     * authenticate as that destination tenant, so both restore scopes use the
     * active control-plane tenant for session authentication.  Graph
     * authorization is still evaluated against the destination resource. */
    const gchar *auth_tenant = WYL_TENANT_DEFAULT;
    if (!query_tenant_matches (msg, query, auth_tenant))
      return;
    WylDaemonHttpContext *ctx = user_data;
    g_autofree gchar *actor = NULL;
    if (graph_scope) {
      g_autoptr (GHashTable) auth_query = copy_query_with_tenant (query,
              auth_tenant);
      if (!authorize_guarded_session_action (server, msg, auth_query, ctx,
          "wr.graph.manage", WYL_TENANT_DEFAULT, "restore_auth_required",
          "restore_invalid_auth", "restore_denied", "restore_auth_failed",
          &actor))
        return;
    } else if (!authorize_guarded_session_action (server, msg, query, ctx,
        /* A forced clear waives the terminal proof: the critical system
         * administration permission, not tenant management alone. */
        force_clear ? "wr.sys.admin" : "wr.tenant.manage",
        WYL_TENANT_DEFAULT, "restore_auth_required",
        "restore_invalid_auth", "restore_denied", "restore_auth_failed",
        &actor))
      return;

    g_auto (WylDaemonPolicyWrite) write = { 0 };
    wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
            WYL_DAEMON_POLICY_WRITE_OWNER_FACT_RESTORE, &write);
    WylFactGraphRuntimeManager *runtime = NULL;
    WylFactReplayScheduler *scheduler = NULL;
    if (rc == WYRELOG_E_OK) {
      runtime = wyl_handle_fact_graph_runtime_ref (ctx->handle);
      scheduler = wyl_handle_fact_replay_scheduler_ref (ctx->handle);
      if (runtime == NULL || scheduler == NULL || ctx->fact_root == NULL)
        rc = WYRELOG_E_NOT_FOUND;
    }
    WylFactRootWriterLeaseBorrowScope root_lease_scope = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = wyl_handle_fact_root_writer_lease_borrow_scope_begin
            (ctx->handle, &root_lease_scope);
    guint8 digest[32] = { 0 };
    WylFactOfflineBackupBundle *bundle = NULL;
    if (rc == WYRELOG_E_OK && !status && !aborting && !resume && !force_clear) {
      if (sodium_hex2bin (digest, sizeof digest, values[4], strlen (values[4]),
          NULL, NULL, NULL) != 0)
        rc = WYRELOG_E_INVALID;
      else
        rc = wyl_fact_offline_backup_bundle_open (values[3], digest, &bundle);
    }
    WylFactOfflineRestoreJournal journal = { 0 };
    guint response_graph_count = 0;
    gboolean response_publication_eligible = FALSE;
    WylFactOfflineRestoreScope scope = graph_scope
        ? WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH
        : WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT;
    if (rc == WYRELOG_E_OK && (status || aborting || prepare || commit || resume
        || force_clear))
      rc = wyl_fact_offline_restore_journal_store_load (write.store,
              values[5], &journal);
    if (rc == WYRELOG_E_NOT_FOUND && (status || aborting || resume
        || force_clear)) {
      WylPolicyOfflineRestoreReceipt *receipt = NULL;
      rc = wyl_policy_store_offline_restore_receipt_lookup (write.store,
              values[5], &receipt);
      gboolean exact_scope = receipt != NULL
          && receipt->scope == (graph_scope
              ? WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH
              : WYL_POLICY_OFFLINE_RESTORE_SCOPE_TENANT)
          && g_strcmp0 (receipt->tenant_id, values[1]) == 0
          && g_strcmp0 (receipt->selected_graph_id,
              graph_scope ? values[2] : NULL) == 0;
      gboolean terminal_matches_operation = receipt != NULL
          && (g_strcmp0 (receipt->terminal_state, "committed") == 0
              ? (status || resume || force_clear)
              : g_strcmp0 (receipt->terminal_state, "aborted") == 0
          && (status || resume || aborting));
      if (rc == WYRELOG_E_OK && exact_scope && terminal_matches_operation) {
        if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
          rc = wyl_daemon_policy_write_finish_result (&write, WYRELOG_E_OK);
        if (rc == WYRELOG_E_OK)
          set_restore_receipt_response (msg, receipt, graph_scope, values[1],
              values[2], values[5]);
        else
          set_json_error (msg, 500, "policy_write_cleanup_failed");
        wyl_policy_offline_restore_receipt_free (receipt);
        sodium_memzero (digest, sizeof digest);
        if (root_lease_scope.active) {
          wyrelog_error_t scope_end_rc =
              wyl_handle_fact_root_writer_lease_borrow_scope_end
                (&root_lease_scope);
          if (scope_end_rc != WYRELOG_E_OK)
            g_error ("restore root lease borrow scope did not close: %d",
                scope_end_rc);
        }
        if (runtime != NULL) wyl_fact_graph_runtime_manager_unref (runtime);
        if (scheduler != NULL) wyl_fact_replay_scheduler_unref (scheduler);
        return;
      }
      wyl_policy_offline_restore_receipt_free (receipt);
      rc = rc == WYRELOG_E_OK ? WYRELOG_E_NOT_FOUND : rc;
    }
    if (rc == WYRELOG_E_OK && (status || aborting || prepare || commit || resume
        || force_clear) && (journal.scope != scope
        || g_strcmp0 (journal.tenant_id, values[1]) != 0
        || g_strcmp0 (journal.selected_graph_id,
        graph_scope ? values[2] : NULL) != 0))
      rc = WYRELOG_E_NOT_FOUND;
    gboolean replacement_reserved = FALSE;
    if (rc == WYRELOG_E_OK && status && graph_scope
        && journal.decision == WYL_FACT_OFFLINE_RESTORE_DECISION_NONE) {
      WylPolicyGraphRestoreReplacementRecord *replacement = NULL;
      rc = wyl_policy_store_graph_restore_replacement_load (write.store,
              journal.operation_uuid, &replacement);
      if (rc == WYRELOG_E_NOT_FOUND)
        rc = WYRELOG_E_OK;
      else if (rc == WYRELOG_E_OK)
        replacement_reserved = g_strcmp0 (replacement->tenant_id, journal.tenant_id) == 0
            && g_strcmp0 (replacement->graph_id, journal.selected_graph_id) == 0
            && replacement->journal_revision == journal.revision
            && replacement->attempt == 0 && g_strcmp0 (replacement->phase, "reserved") == 0;
      wyl_policy_graph_restore_replacement_record_free (replacement);
    }
    if (rc == WYRELOG_E_OK && (prepare || commit || resume || aborting
        || force_clear) && journal.revision != expected_revision)
      rc = WYRELOG_E_CONFLICT;
    if (rc == WYRELOG_E_OK && (dry_run || begin)) {
      WylFactOfflineRestoreDryRunReport report = { 0 };
      rc = wyl_fact_offline_restore_dry_run (write.store, ctx->fact_root,
              runtime, bundle, scope, graph_scope ? values[2] : NULL, &report);
      if (rc == WYRELOG_E_OK) {
        response_graph_count = report.graphs != NULL ? report.graphs->len : 0;
        response_publication_eligible = report.publication_eligible;
      }
      wyl_fact_offline_restore_dry_run_report_clear (&report);
    }
    if (rc == WYRELOG_E_OK && begin)
      rc = wyl_fact_offline_restore_begin_run (write.store, ctx->fact_root,
              runtime, bundle, scope, graph_scope ? values[2] : NULL, values[5],
              TRUE, 30 * G_USEC_PER_SEC, &journal);
    if (journal.graphs != NULL)
      response_graph_count = journal.graphs->len;
    if (journal.lifecycle_handoff_complete)
      response_publication_eligible = TRUE;
    if (rc == WYRELOG_E_OK && prepare) {
      wyl_fact_offline_restore_journal_clear (&journal);
      rc = wyl_fact_offline_restore_prepare_run (write.store, ctx->fact_root,
              runtime, scheduler, bundle, values[5], expected_revision,
              30 * G_USEC_PER_SEC, write.cancellable, &journal);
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
      } else if (journal.version == WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION) {
        wyl_fact_offline_restore_journal_clear (&journal);
        rc = wyl_fact_offline_restore_graph_commit_resume_run (write.store,
                ctx->fact_root, runtime, values[5], expected_revision,
                30 * G_USEC_PER_SEC, &journal);
        if (rc == WYRELOG_E_OK) {
          guint64 selected_revision = journal.revision;
          wyl_fact_offline_restore_journal_clear (&journal);
          rc = wyl_fact_offline_restore_graph_commit_select_resume_run (
            write.store, ctx->fact_root, runtime, values[5],
            selected_revision, 30 * G_USEC_PER_SEC, &journal);
        }
        if (rc == WYRELOG_E_OK) {
          WylFactOfflineRestoreJournal finalized = { 0 };
          rc = wyl_fact_offline_restore_graph_selected_finalize_resume_run (
            write.store, ctx->fact_root, runtime, &journal,
            30 * G_USEC_PER_SEC, &finalized);
          if (rc == WYRELOG_E_OK) {
            wyl_fact_offline_restore_journal_clear (&journal);
            rc = wyl_fact_offline_restore_graph_selected_promote_resume_run (
              write.store, ctx->fact_root, runtime, &finalized,
              30 * G_USEC_PER_SEC, &journal);
          }
          wyl_fact_offline_restore_journal_clear (&finalized);
        }
      } else if (journal.version == WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION) {
        WylFactOfflineRestoreJournal finalized = { 0 };
        WylFactOfflineRestoreJournalGraph *graph = journal.graphs != NULL
            && journal.graphs->len == 1
            ? g_ptr_array_index (journal.graphs, 0) : NULL;
        if (graph != NULL && graph->transition_state
            == WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED)
          rc = wyl_fact_offline_restore_graph_commit_finalized_prove_terminal (
            write.store, ctx->fact_root, runtime, &journal,
            30 * G_USEC_PER_SEC, &finalized);
        else
          rc = wyl_fact_offline_restore_graph_selected_finalize_resume_run (
            write.store, ctx->fact_root, runtime, &journal,
            30 * G_USEC_PER_SEC, &finalized);
        if (rc == WYRELOG_E_OK) {
          wyl_fact_offline_restore_journal_clear (&journal);
          rc = wyl_fact_offline_restore_graph_selected_promote_resume_run (
            write.store, ctx->fact_root, runtime, &finalized,
            30 * G_USEC_PER_SEC, &journal);
        }
        wyl_fact_offline_restore_journal_clear (&finalized);
      } else {
        rc = WYRELOG_E_OK;
      }
    }
    if (rc == WYRELOG_E_OK && aborting) {
      if (journal.decision == WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT)
        rc = WYRELOG_E_POLICY;
      else {
        wyl_fact_offline_restore_journal_clear (&journal);
        rc = wyl_fact_offline_restore_rollback_recover_run (write.store,
                ctx->fact_root, runtime, values[5], 30 * G_USEC_PER_SEC, &journal);
        if (rc == WYRELOG_E_OK)
          rc = wyl_fact_offline_restore_rollback_release_run (write.store,
                  ctx->fact_root, runtime, values[5], journal.revision,
                  30 * G_USEC_PER_SEC);
      }
    }
    /* force-clear answers from the receipt, which alone says whether the
     * terminal proof was forced; a force the store committed before its
     * eviction or decode failed is committed too, so it answers 200.  The
     * force records its own audit events, with this actor and request id,
     * in the transaction that commits it (#1622), so nothing is emitted
     * here; the audit replay, before every audit query and at every open,
     * delivers them. */
    WylPolicyOfflineRestoreReceipt *cleared = NULL;
    gboolean forced = FALSE;
    if (rc == WYRELOG_E_OK && force_clear) {
      WylFactOfflineRestoreJournal finished = { 0 };
      const WylPolicyTenantForceAudit audit = {
        .actor_subject_id = actor,
        .request_id = ensure_request_id_header (msg),
      };
      rc = wyl_fact_offline_restore_tenant_commit_v8_force_clear (write.store,
              ctx->fact_root, runtime, values[5], expected_revision,
              30 * G_USEC_PER_SEC, &audit, &forced, &finished);
      wyl_fact_offline_restore_journal_clear (&finished);
      if (rc == WYRELOG_E_OK || forced) {
        rc = wyl_policy_store_offline_restore_receipt_lookup (write.store,
                values[5], &cleared);
        if (rc != WYRELOG_E_OK || cleared == NULL
            || g_strcmp0 (cleared->terminal_state, "committed") != 0)
          rc = WYRELOG_E_IO;
      }
    }
    /* Some transition primitives use BUSY for both an active worker and a
     * stale compare-and-swap. Reload once so the wire contract keeps those
     * cases distinct even when another request won the race after our first
     * journal read. */
    if (rc == WYRELOG_E_BUSY && expected_revision != 0
        && (prepare || commit || resume || aborting || force_clear)) {
      WylFactOfflineRestoreJournal latest = { 0 };
      if (wyl_fact_offline_restore_journal_store_load (write.store, values[5],
          &latest) == WYRELOG_E_OK && latest.revision != expected_revision)
        rc = WYRELOG_E_CONFLICT;
      wyl_fact_offline_restore_journal_clear (&latest);
    }
    if (runtime != NULL) wyl_fact_graph_runtime_manager_unref (runtime);
    if (scheduler != NULL) wyl_fact_replay_scheduler_unref (scheduler);
    wyl_fact_offline_backup_bundle_free (bundle);
    if (root_lease_scope.active) {
      wyrelog_error_t scope_end_rc =
          wyl_handle_fact_root_writer_lease_borrow_scope_end
            (&root_lease_scope);
      if (scope_end_rc != WYRELOG_E_OK)
        g_error ("restore root lease borrow scope did not close: %d",
            scope_end_rc);
    }
    if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
      rc = wyl_daemon_policy_write_finish_result (&write, rc);
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, rc == WYRELOG_E_CONFLICT ? 409
          : rc == WYRELOG_E_AUTH || rc == WYRELOG_E_POLICY ? 403
          : rc == WYRELOG_E_NOT_FOUND ? 404
          : rc == WYRELOG_E_CANCELLED || rc == WYRELOG_E_BUSY ? 409 : 500,
          rc == WYRELOG_E_CONFLICT ? "restore_conflict"
          : rc == WYRELOG_E_BUSY ? "restore_in_progress"
          : rc == WYRELOG_E_NOT_FOUND ? "restore_not_found"
          : rc == WYRELOG_E_CANCELLED ? "restore_cancelled"
          : rc == WYRELOG_E_AUTH || rc == WYRELOG_E_POLICY ? "restore_refused"
          : "restore_operation_failed");
      wyl_policy_offline_restore_receipt_free (cleared);
      wyl_fact_offline_restore_journal_clear (&journal);
      sodium_memzero (digest, sizeof digest);
      return;
    }
    if (cleared != NULL) {
      set_restore_receipt_response (msg, cleared, FALSE, values[1], NULL,
          values[5]);
      wyl_policy_offline_restore_receipt_free (cleared);
      wyl_fact_offline_restore_journal_clear (&journal);
      sodium_memzero (digest, sizeof digest);
      return;
    }
    gboolean all_preflighted = journal.graphs != NULL
        && journal.graphs->len > 0;
    for (guint i = 0; all_preflighted && i < journal.graphs->len; i++) {
      WylFactOfflineRestoreJournalGraph *graph =
          g_ptr_array_index (journal.graphs, i);
      all_preflighted = graph->replay_preflighted;
    }
    const gchar *state_name = dry_run ? "eligible"
        : begin ? "preparing" : aborting ? "aborted"
        : journal.decision == WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
        && journal.lifecycle_handoff_complete ? "committed"
        : journal.lifecycle_handoff_complete ? "active"
        : journal.decision == WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT
            ? "committing"
        : journal.decision == WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK
            ? "aborting"
        : all_preflighted ? "prepared"
        : journal.version < WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION
            ? "preparing" : "prepared";
    g_autoptr (GString) response = g_string_new ("{\"scope\":");
    append_json_string (response, graph_scope ? "graph" : "tenant");
    g_string_append (response, ",\"tenant_id\":"); append_json_string (response, values[1]);
    g_string_append (response, ",\"graph_id\":");
    if (graph_scope) append_json_string (response, values[2]); else g_string_append (response, "null");
    g_string_append (response, ",\"operation_uuid\":");
    if (dry_run) g_string_append (response, "null"); else append_json_string (response, values[5]);
    g_string_append_printf (response, ",\"revision\":%" G_GUINT64_FORMAT
        ",\"graph_count\":%u,\"publication_eligible\":%s,\"state\":",
        journal.revision, response_graph_count,
        response_publication_eligible ? "true" : "false");
    append_json_string (response, state_name);
    g_string_append (response, ",\"failure_code\":null}");
    if (replacement_reserved)
      soup_message_headers_replace (soup_server_message_get_response_headers (msg),
          "X-Wyrelog-Restore-Replacement", "reserved");
    attach_request_id_header (msg);
    soup_server_message_set_status (msg, 200, NULL);
    soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY,
        response->str, response->len);
    wyl_fact_offline_restore_journal_clear (&journal);
    sodium_memzero (digest, sizeof digest);
    return;
  }

  g_autofree gchar *tenant = NULL;
  g_autofree gchar *graph = NULL;
  g_autofree gchar *relation = NULL;
  fact_http_op_t op = FACT_HTTP_OP_APPEND;
  if (!parse_fact_op_path (path, &tenant, &graph, &relation, &op) ||
      !wyl_policy_store_tenant_id_is_valid (tenant) ||
      !fact_http_customer_name_is_valid (graph) ||
      (relation != NULL && !fact_http_customer_name_is_valid (relation))) {
    set_json_error (msg, 400, "invalid_fact_request");
    return;
  }
  if (relation == NULL) {
    facts_graph_update_handler (server, msg, method, query, user_data, tenant,
        graph);
    return;
  }

  /* :forget uses DELETE; :append/:retract/:update/:repair use POST. */
  if (op == FACT_HTTP_OP_FORGET) {
    if (g_strcmp0 (method, "DELETE") != 0) {
      set_json_error (msg, 405, "method_not_allowed");
      return;
    }
  } else {
    if (g_strcmp0 (method, "POST") != 0) {
      set_json_error (msg, 405, "method_not_allowed");
      return;
    }
  }

  if (!query_tenant_matches (msg, query, tenant))
    return;

  /* --- :forget and :repair branch --- */
  if (op == FACT_HTTP_OP_FORGET || op == FACT_HTTP_OP_REPAIR) {
    const gchar *namespace_id =
        lookup_required_query_string (query, "namespace");
    guint32 schema_version = 0;
    if (!fact_http_customer_name_is_valid (namespace_id) ||
        !parse_uint32_query_param (lookup_required_query_string (query,
        "schema_version"), &schema_version)) {
      set_json_error (msg, 400, "invalid_fact_request");
      return;
    }

    WylDaemonHttpContext *ctx = user_data;
    g_autoptr (GHashTable) auth_query = copy_query_with_tenant (query, tenant);
    g_autofree gchar *actor = NULL;
    if (!authorize_guarded_session_action (server, msg, auth_query, ctx,
        op == FACT_HTTP_OP_FORGET ? "wr.fact.forget" : "wr.fact.repair",
        tenant, "fact_auth_required", "invalid_fact_auth", "fact_denied",
        "fact_auth_failed", &actor))
      return;
    /* Mint one request identity after authorization and before any durable
     * work.  Every branch of this operation, including sealed refusal and the
     * durable fact-store ledger, must use this exact value. */
    const gchar *request_id = ensure_request_id_header (msg);
    if (request_id == NULL || request_id[0] == '\0') {
      set_json_error (msg, 500, "request_id_unavailable");
      return;
    }

    g_autoptr (WylFactReplayAdmission) replay_admission = NULL;
    wyrelog_error_t rc = wyl_handle_fact_replay_admission_acquire
          (ctx->handle, tenant, graph, NULL, &replay_admission);
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
          "fact_replay_admission_failed");
      return;
    }
    g_auto (WylDaemonPolicyWrite) write = { 0 };
    write.parent_cancellable =
        wyl_handle_fact_replay_admission_get_cancellable (replay_admission);
    rc = wyl_daemon_policy_write_acquire (ctx, msg,
            WYL_DAEMON_POLICY_WRITE_OWNER_FACT_FORGET, &write);
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, op == FACT_HTTP_OP_REPAIR ?
          "fact_orphan_repair_failed" : "fact_forget_failed");
      return;
    }

    g_autofree gchar *body = NULL;
    if (!request_body_dup (msg, 4096, &body)) {
      set_json_error (msg, 400, "invalid_fact_request");
      return;
    }
    g_autofree gchar *batch_id = json_dup_simple_string_member (body,
            "batch_id");
    g_autofree gchar *operator_id = json_dup_simple_string_member (body,
            "operator");
    g_autofree gchar *reason = json_dup_simple_string_member (body, "reason");
    if (batch_id == NULL || operator_id == NULL || reason == NULL ||
        batch_id[0] == '\0' || operator_id[0] == '\0' || reason[0] == '\0') {
      set_json_error (msg, 400, "invalid_fact_request");
      return;
    }

    GraphLookupCtx lookup = { 0 };
    rc = lookup_fact_graph (write.store, tenant, graph, &lookup);
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, "fact_forget_failed");
      return;
    }
    if (!lookup.found) {
      graph_lookup_clear (&lookup);
      set_json_error (msg, 404, "graph_not_found");
      return;
    }
    /* A sealed graph refuses appends; it must refuse hard deletes too.  This
     * mirrors the append branch's gate and sits before the schema load and
     * before any destructive step, so a sealed graph is never opened for
     * forget. */
    if (lookup.info.sealed) {
      /* Record the refusal.  An authorized principal attempting a hard delete
       * on a sealed graph is security-relevant, and this is the only refusal
       * on this route worth emitting: it is the one reachable solely after
       * authentication and a passing authorization, so it cannot be driven by
       * an unauthenticated caller the way the 400s and 405s ahead of it can.
       *
       * The result is discarded deliberately.  Folding it in would let an
       * audit-store fault turn a correct 409 into a 500 -- the same shape of
       * mistake as reporting a committed batch failed, one refusal class
       * over. */
      (void) emit_fact_lifecycle_audit (ctx, actor != NULL ? actor : "",
          tenant, graph,
          op == FACT_HTTP_OP_REPAIR ? "fact_orphan_repair" : "fact_forget",
          batch_id, "refused_sealed",
          request_id);
      graph_lookup_clear (&lookup);
      set_json_error (msg, 409, "graph_sealed");
      return;
    }

    gboolean relation_visible = FALSE;
    wyl_policy_fact_relation_schema_column_info_t *loaded = NULL;
    gsize n_loaded = 0;
    rc = wyl_policy_store_load_fact_relation_schema_columns
          (write.store, tenant, graph, namespace_id,
            relation, schema_version, &relation_visible, &loaded, &n_loaded);
    if (rc != WYRELOG_E_OK) {
      graph_lookup_clear (&lookup);
      set_json_error (msg, rc == WYRELOG_E_NOT_FOUND ? 404 : 500,
          rc == WYRELOG_E_NOT_FOUND ? "fact_schema_not_found" :
          "fact_forget_failed");
      return;
    }

    wyl_policy_fact_relation_schema_column_t *schema_columns =
        copy_schema_columns (loaded, n_loaded);
    wyl_policy_fact_relation_schema_options_t schema = {
      .tenant_id = tenant,
      .graph_id = graph,
      .namespace_id = namespace_id,
      .relation_name = relation,
      .schema_version = schema_version,
      .relation_visible = relation_visible,
      .columns = schema_columns,
      .n_columns = n_loaded,
    };
    g_autoptr (wyl_fact_store_t) fact_store = NULL;
    gboolean concurrent_open_quota_exceeded = FALSE;
    rc = open_http_fact_store (ctx, write.store, tenant, graph, &fact_store,
            &concurrent_open_quota_exceeded);
    if (concurrent_open_quota_exceeded) {
      WylPolicyFactConcurrentOpenQuotaStatus quota_status = { 0 };
      if (wyl_policy_store_get_fact_concurrent_open_quota (write.store, tenant,
          &quota_status) != WYRELOG_E_OK)
        set_json_error (msg, 500, "fact_quota_status_failed");
      else
        set_concurrent_open_quota_exceeded_json (msg, &quota_status);
      graph_lookup_clear (&lookup);
      wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
      schema_columns_clear (schema_columns, n_loaded);
      return;
    }
    if (rc == WYRELOG_E_OK)
      wyl_daemon_policy_write_observe_cleanup_resource (&write,
          WYL_DAEMON_POLICY_WRITE_OBSERVED_FACT_STORE);
    gsize rows_purged = 0;
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_store_create_schema (fact_store);
    if (rc == WYRELOG_E_OK && op == FACT_HTTP_OP_REPAIR) {
      guint64 repaired_rows = 0;
      rc = wyl_fact_store_repair_orphaned_forget (fact_store, &schema,
              batch_id, operator_id, reason, actor, request_id,
              &repaired_rows);
      rows_purged = (gsize) repaired_rows;
    } else if (rc == WYRELOG_E_OK) {
      const wyl_fact_store_forget_options_t fopts = {
        .batch_id = batch_id,
        .authenticated_actor_subject_id = actor,
        .request_id = request_id,
        .operator_annotation = operator_id,
        .operator_id = operator_id,
        .reason = reason,
      };
      rc = wyl_fact_store_forget (fact_store, &schema, &fopts, &rows_purged);
    }
    g_clear_pointer (&fact_store, wyl_fact_store_close);
    wyl_fact_mutation_outcome_t outcome;
    wyl_fact_mutation_outcome_init (&outcome);
    if (rc == WYRELOG_E_OK) {
      /* The delete is durably committed.  Refresh ONLY this graph (issue #546
       * isolation); a post-commit refresh failure is committed-but-degraded,
       * never a commit failure, so it stays HTTP 200 and no sibling graph's
       * generation is touched (issue #547 outcome contract). */
      WylFactGraphRuntimeStatus status = { 0 };
      wyrelog_error_t refresh_rc =
          wyl_handle_refresh_fact_graph_admitted (ctx->handle,
              replay_admission, &lookup.info, &status);
      outcome.engine_queryable = status.queryable;
      outcome.engine_generation = status.engine_generation;
      if (refresh_rc == WYRELOG_E_OK) {
        outcome.mutation_class = WYL_FACT_MUTATION_COMMITTED_READY;
      } else if (status.admission == WYL_FACT_GRAPH_ADMISSION_CLOSED) {
        /* Refused by the barrier.  Mirrors the append and retract path in
         * wyl_handle_commit_fact_mutation; see the outcome contract. */
        outcome.mutation_class = WYL_FACT_MUTATION_COMMITTED_BARRIER;
        outcome.needs_runtime_reconcile = TRUE;
      } else {
        outcome.mutation_class = WYL_FACT_MUTATION_COMMITTED_DEGRADED;
        outcome.degraded_class = status.last_replay_class;
        outcome.needs_runtime_reconcile = TRUE;
        outcome.needs_durable_reconcile = TRUE;
      }
      wyl_fact_graph_runtime_status_clear (&status);
    }

    graph_lookup_clear (&lookup);
    wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
    schema_columns_clear (schema_columns, n_loaded);
    if (rc == WYRELOG_E_NOT_FOUND) {
      set_json_error (msg, 404, op == FACT_HTTP_OP_REPAIR ?
          "fact_orphan_repair_candidate_not_found" : "fact_batch_not_found");
      return;
    }
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, op == FACT_HTTP_OP_REPAIR ?
          "fact_orphan_repair_failed" : "fact_forget_failed");
      return;
    }
    const gchar *forget_request_id = request_id;
    /* Emitted after every rc-derived return above, and into its own local.
     * Folding an audit result into the operation result is what let a durably
     * committed batch be reported as a failed append on the other branch; the
     * same mistake here would report a completed hard delete as failed, which
     * is worse -- the rows are gone either way and only the answer changes. */
    wyrelog_error_t forget_audit_rc = emit_fact_lifecycle_audit (ctx,
            actor != NULL ? actor : "", tenant, graph,
            op == FACT_HTTP_OP_REPAIR ? "fact_orphan_repair" : "fact_forget",
            batch_id, "purged", forget_request_id);
    if (forget_audit_rc != WYRELOG_E_OK) {
      set_fact_forget_audit_failed_json (msg, rows_purged, &outcome,
          op == FACT_HTTP_OP_REPAIR ? "fact_orphan_repair_audit_failed" :
          "fact_forget_audit_failed");
      return;
    }
    set_fact_forget_json (msg, rows_purged, &outcome);
    return;
  }

  /* --- :append / :retract / :update branch --- */
  const gchar *namespace_id = lookup_required_query_string (query, "namespace");
  const gchar *batch_id = lookup_required_query_string (query, "batch_id");
  const gchar *idempotency_key = lookup_required_query_string (query,
          "idempotency_key");
  guint32 schema_version = 0;
  if (!fact_http_customer_name_is_valid (namespace_id) || batch_id == NULL ||
      idempotency_key == NULL ||
      !parse_uint32_query_param (lookup_required_query_string (query,
      "schema_version"), &schema_version)) {
    set_json_error (msg, 400, "invalid_fact_request");
    return;
  }
  const gchar *op_param =
      query != NULL ? g_hash_table_lookup (query, "op") : NULL;
  if (op_param != NULL) {
    const gchar *expected_op = op == FACT_HTTP_OP_RETRACT ? "retract"
        : op == FACT_HTTP_OP_UPDATE ? "update" : "assert";
    if (g_strcmp0 (op_param, expected_op) != 0) {
      set_json_error (msg, 400, "invalid_fact_request");
      return;
    }
  }

  WylDaemonHttpContext *ctx = user_data;
  g_autoptr (GHashTable) auth_query = copy_query_with_tenant (query, tenant);
  g_auto (WylDaemonAuthContext) auth_context = { 0 };
  g_autofree gchar *actor = NULL;
  if (!authorize_data_route (server, msg, auth_query, ctx,
      op == FACT_HTTP_OP_RETRACT ? "wr.fact.retract"
      : op == FACT_HTTP_OP_UPDATE ? "wr.fact.update" : "wr.fact.append",
      tenant, graph, FALSE, "fact_auth_required", "invalid_fact_auth",
      "fact_denied", "fact_auth_failed", &auth_context, &actor))
    return;

  const gchar *fail_code = op == FACT_HTTP_OP_RETRACT ? "fact_retract_failed"
      : op == FACT_HTTP_OP_UPDATE ? "fact_update_failed" : "fact_append_failed";
  g_autoptr (WylFactReplayAdmission) replay_admission = NULL;
  wyrelog_error_t rc = wyl_handle_fact_replay_admission_acquire
        (ctx->handle, tenant, graph, NULL, &replay_admission);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
        "fact_replay_admission_failed");
    return;
  }
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  write.parent_cancellable =
      wyl_handle_fact_replay_admission_get_cancellable (replay_admission);
  rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_FACT_PUBLICATION, &write);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, fail_code);
    return;
  }
  GraphLookupCtx lookup = { 0 };
  rc = lookup_fact_graph (write.store, tenant, graph, &lookup);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, fail_code);
    return;
  }
  if (!lookup.found) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 404, "graph_not_found");
    return;
  }
  if (lookup.info.sealed) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, 409, "graph_sealed");
    return;
  }

  gboolean relation_visible = FALSE;
  wyl_policy_fact_relation_schema_column_info_t *loaded = NULL;
  gsize n_loaded = 0;
  rc = wyl_policy_store_load_fact_relation_schema_columns
        (write.store, tenant, graph, namespace_id,
          relation, schema_version, &relation_visible, &loaded, &n_loaded);
  if (rc != WYRELOG_E_OK) {
    graph_lookup_clear (&lookup);
    set_json_error (msg, rc == WYRELOG_E_NOT_FOUND ? 404 : 500,
        rc == WYRELOG_E_NOT_FOUND ? "fact_schema_not_found" : fail_code);
    return;
  }

  g_autofree gchar *body = NULL;
  if (!request_body_dup (msg, 1024 * 1024, &body)) {
    graph_lookup_clear (&lookup);
    wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
    set_json_error (msg, 400, "invalid_fact_payload");
    return;
  }
  wyl_fact_row_t *rows = NULL;
  gsize n_rows = 0;
  gsize n_retract_rows = 0;
  if (!parse_fact_tsv (body, loaded, n_loaded, op == FACT_HTTP_OP_UPDATE,
      &rows, &n_rows, &n_retract_rows)) {
    graph_lookup_clear (&lookup);
    wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
    set_json_error (msg, 400, "invalid_fact_payload");
    return;
  }

  wyl_policy_fact_relation_schema_column_t *schema_columns =
      copy_schema_columns (loaded, n_loaded);
  wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = tenant,
    .graph_id = graph,
    .namespace_id = namespace_id,
    .relation_name = relation,
    .schema_version = schema_version,
    .relation_visible = relation_visible,
    .columns = schema_columns,
    .n_columns = n_loaded,
  };
  wyl_fact_batch_t validation_batch = {
    .tenant_id = tenant,
    .graph_id = graph,
    .namespace_id = namespace_id,
    .relation_name = relation,
    .schema_version = schema_version,
    .rows = rows,
    .n_rows = n_rows,
  };
  rc = wyl_fact_schema_validate_batch (write.store, &validation_batch, NULL);
  if (rc != WYRELOG_E_OK) {
    graph_lookup_clear (&lookup);
    wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
    schema_columns_clear (schema_columns, n_loaded);
    fact_rows_clear (rows, n_rows);
    set_json_error (msg, 400, "invalid_fact_payload");
    return;
  }

  WylPolicyFactWriteRateAdmission rate_admission = { 0 };
  rc = wyl_policy_store_admit_fact_write_rate (write.store, auth_context.tenant,
          &rate_admission);
  if (rc == WYRELOG_E_POLICY || rc != WYRELOG_E_OK) {
    graph_lookup_clear (&lookup);
    wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
    schema_columns_clear (schema_columns, n_loaded);
    fact_rows_clear (rows, n_rows);
    if (rc == WYRELOG_E_POLICY)
      set_fact_write_rate_quota_exceeded_json (msg, &rate_admission);
    else
      set_json_error (msg, 500, "fact_quota_admission_failed");
    return;
  }

  g_autoptr (wyl_fact_store_t) fact_store = NULL;
  gboolean concurrent_open_quota_exceeded = FALSE;
  rc = open_http_fact_store (ctx, write.store, tenant, graph, &fact_store,
          &concurrent_open_quota_exceeded);
  if (concurrent_open_quota_exceeded) {
    WylPolicyFactConcurrentOpenQuotaStatus quota_status = { 0 };
    if (wyl_policy_store_get_fact_concurrent_open_quota (write.store, tenant,
        &quota_status) != WYRELOG_E_OK)
      set_json_error (msg, 500, "fact_quota_status_failed");
    else
      set_concurrent_open_quota_exceeded_json (msg, &quota_status);
    graph_lookup_clear (&lookup);
    wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
    schema_columns_clear (schema_columns, n_loaded);
    fact_rows_clear (rows, n_rows);
    return;
  }
  if (rc != WYRELOG_E_OK) {
    graph_lookup_clear (&lookup);
    wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
    schema_columns_clear (schema_columns, n_loaded);
    fact_rows_clear (rows, n_rows);
    set_json_error (msg, rc == WYRELOG_E_POLICY ? 409 : 500,
        rc == WYRELOG_E_POLICY ? "fact_batch_conflict" : fail_code);
    return;
  }
  if (rc == WYRELOG_E_OK)
    wyl_daemon_policy_write_observe_cleanup_resource (&write,
        WYL_DAEMON_POLICY_WRITE_OBSERVED_FACT_STORE);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_store_create_schema (fact_store);
  gboolean inserted = FALSE;
  const gchar *request_id = ensure_request_id_header (msg);
  wyl_fact_store_op_t store_op = (op == FACT_HTTP_OP_RETRACT) ?
      WYL_FACT_STORE_OP_RETRACT : WYL_FACT_STORE_OP_ASSERT;
  if (op == FACT_HTTP_OP_UPDATE)
    store_op = WYL_FACT_STORE_OP_UPDATE;
  wyl_fact_store_batch_t batch = {
    .batch_id = batch_id,
    .tenant_id = tenant,
    .graph_id = graph,
    .namespace_id = namespace_id,
    .relation_name = relation,
    .schema_version = schema_version,
    .source = "http",
    .request_id = idempotency_key,
    .idempotency_key = idempotency_key,
    .op = store_op,
    .rows = rows,
    .n_rows = n_rows,
    .n_retract_rows = n_retract_rows,
  };
  g_autofree gchar *payload_digest =
      wyl_fact_store_batch_content_hash (&schema, &batch);
  guint64 requested_bytes = 0;
  if (payload_digest == NULL
      || wyl_fact_store_batch_logical_bytes (&schema, &batch,
      &requested_bytes) != WYRELOG_E_OK) {
    graph_lookup_clear (&lookup);
    wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
    schema_columns_clear (schema_columns, n_loaded);
    fact_rows_clear (rows, n_rows);
    set_json_error (msg, 400, "invalid_fact_payload");
    return;
  }
  const WylPolicyFactLogicalQuotaOperation logical_quota_operation = {
    .tenant_id = tenant,
    .graph_id = graph,
    .batch_id = batch_id,
    .request_id = idempotency_key,
    .payload_digest = payload_digest,
  };
  WylPolicyFactLogicalOperationStatus logical_quota_status = { 0 };
  rc = wyl_policy_store_reserve_fact_logical_quota (write.store,
          &logical_quota_operation, n_rows, requested_bytes,
          &logical_quota_status);
  if (rc != WYRELOG_E_OK) {
    graph_lookup_clear (&lookup);
    wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
    schema_columns_clear (schema_columns, n_loaded);
    fact_rows_clear (rows, n_rows);
    if (rc == WYRELOG_E_POLICY)
      set_fact_logical_quota_exceeded_json (msg);
    else
      set_json_error (msg, rc == WYRELOG_E_CONFLICT ? 409 : 500,
          rc == WYRELOG_E_CONFLICT ? "fact_batch_conflict" :
          "fact_quota_admission_failed");
    return;
  }
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  /* One internal entry point owns commit-then-refresh ordering and consumes
   * fact_store (issue #546); see wyl_handle_commit_fact_mutation. */
#ifdef WYL_TEST_DAEMON_HTTP
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK)
    rc = run_next_fact_store_setup_for_test (ctx, fact_store);
#endif
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_commit_fact_mutation (ctx->handle, &fact_store, &schema,
            &batch, &lookup.info, replay_admission, &inserted, &outcome);
  g_clear_pointer (&fact_store, wyl_fact_store_close);
  wyrelog_error_t logical_quota_settle_rc = WYRELOG_E_OK;
  if (rc == WYRELOG_E_OK) {
    WylPolicyFactLogicalOperationStatus settled = { 0 };
    for (guint attempt = 0;
        attempt <= WYL_FACT_LOGICAL_QUOTA_SETTLE_BUSY_RETRIES; attempt++) {
      logical_quota_settle_rc = wyl_policy_store_settle_fact_logical_quota
            (write.store, &logical_quota_operation,
              (guint64) MAX (outcome.delta.committed_row_delta, 0),
              outcome.delta.logical_byte_delta, &settled);
      if (logical_quota_settle_rc != WYRELOG_E_BUSY
          || attempt == WYL_FACT_LOGICAL_QUOTA_SETTLE_BUSY_RETRIES)
        break;
      g_usleep (WYL_FACT_LOGICAL_QUOTA_SETTLE_BUSY_DELAY_US <<
          MIN (attempt, 6u));
    }
  } else if (fact_logical_quota_can_cancel (&logical_quota_status,
      &outcome.delta)) {
    WylPolicyFactLogicalOperationStatus cancelled = { 0 };
    wyrelog_error_t cancel_rc = wyl_policy_store_cancel_fact_logical_quota
          (write.store, &logical_quota_operation, TRUE, &cancelled);
    if (cancel_rc != WYRELOG_E_OK)
      logical_quota_settle_rc = cancel_rc;
  }
  /* Issue #546: the audit result is kept SEPARATE from the commit result.
   * Folding it into |rc| let a durably committed batch be reported as a 409
   * conflict, a 400 invalid payload, or a 500 append failure, depending on
   * what wyl_audit_emit returned -- all three of which claim the mutation did
   * not happen. */
  wyrelog_error_t audit_rc = WYRELOG_E_OK;
  if (rc == WYRELOG_E_OK) {
    audit_rc = emit_fact_op_audit (ctx, actor,
            data_credential_issuer_of (&auth_context), tenant, graph,
            namespace_id,
            relation, batch_id, store_op, inserted, request_id);
    /* The response already tells this one client the audit was lost.  Tell
     * the operator too: the mutation is durable and its audit record is not,
     * which is the condition readiness reports.  Fact append and retract were
     * the only mutation paths leaving it unreported -- the decide path fails
     * closed on an audit failure, and forget writes its evidence inside the
     * deletion transaction. */
#ifdef WYL_HAS_AUDIT
    mark_runtime_audit_degraded (ctx->runtime, audit_rc);
#endif
  }

  graph_lookup_clear (&lookup);
  wyl_policy_fact_relation_schema_columns_free (loaded, n_loaded);
  schema_columns_clear (schema_columns, n_loaded);
  fact_rows_clear (rows, n_rows);
  if (outcome.mutation_class == WYL_FACT_MUTATION_COMMIT_UNCONFIRMED) {
    set_json_error (msg, 500, fail_code);
    return;
  }
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  if (rc == WYRELOG_E_POLICY && outcome.delta.quota_exceeded) {
    WylPolicyFactPhysicalQuotaStatus physical_status = { 0 };
    if (wyl_policy_store_get_fact_physical_quota_status (write.store, tenant,
        &physical_status) != WYRELOG_E_OK)
      set_json_error (msg, 500, "fact_quota_status_failed");
    else
      set_physical_quota_exceeded_json (msg, &physical_status);
    return;
  }
#endif
  if (rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 409, "fact_batch_conflict");
    return;
  }
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, "invalid_fact_payload");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, fail_code);
    return;
  }
  if (logical_quota_settle_rc != WYRELOG_E_OK) {
    set_fact_quota_reconciling_json (msg, batch_id, idempotency_key,
        payload_digest, inserted, &outcome);
    return;
  }
  if (audit_rc != WYRELOG_E_OK) {
    set_fact_audit_failed_json (msg, batch_id, inserted, &outcome);
    return;
  }
  set_fact_op_json (msg, batch_id, inserted, &outcome);
}
#else
static void
schema_register_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;
  (void) query;
  (void) user_data;
  set_json_error (msg, 503, "fact_store_disabled");
}

static void
rule_pack_register_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;
  (void) query;
  (void) user_data;
  set_json_error (msg, 503, "fact_store_disabled");
}

static void
schema_status_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;
  (void) query;
  (void) user_data;
  set_json_error (msg, 503, "fact_store_disabled");
}

static void
schema_list_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;
  (void) query;
  (void) user_data;
  set_json_error (msg, 503, "fact_store_disabled");
}

static void
facts_route_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;
  (void) query;
  (void) user_data;
  set_json_error (msg, 503, "fact_store_disabled");
}

static void
datalog_query_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) msg;
  (void) path;
  (void) query;
  (void) user_data;
  set_json_error (msg, 503, "fact_store_disabled");
}
#endif

static gboolean
ensure_policy_permission_exists (SoupServerMessage *msg,
    wyl_policy_store_t *store, const gchar *perm)
{
  gboolean exists = FALSE;
  wyrelog_error_t rc =
      wyl_policy_store_permission_exists (store, perm, &exists);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_mutation_failed");
    return FALSE;
  }
  if (!exists) {
    set_json_error (msg, 400, "invalid_policy_mutation");
    return FALSE;
  }
  return TRUE;
}

static gboolean
ensure_permission_transition_event (SoupServerMessage *msg, const gchar *event)
{
  if (wyl_perm_event_from_name (event) == WYL_PERM_EVENT_LAST_) {
    set_json_error (msg, 400, "invalid_policy_mutation");
    return FALSE;
  }
  return TRUE;
}

static gboolean
ensure_policy_role_exists (SoupServerMessage *msg, wyl_policy_store_t *store,
    const gchar *role)
{
  gboolean exists = FALSE;
  wyrelog_error_t rc = wyl_policy_store_role_exists (store, role, &exists);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "policy_mutation_failed");
    return FALSE;
  }
  if (!exists) {
    set_json_error (msg, 400, "invalid_policy_mutation");
    return FALSE;
  }
  return TRUE;
}

/*
 * Shape of a policy-mutation subject.
 *
 * The permission, role and transition event each get checked against their
 * catalogue before a mutation lands; the subject never was, so any nonempty
 * byte string wrote a durable row -- spaces, path separators, high bytes and
 * all (#1033).  That is not an identifier under any reading, and the rows are
 * keyed on it forever.
 *
 * This is the whole rule, not a sample: 1 to 128 bytes, each one ASCII
 * alphanumeric or exactly one of . _ : - and nothing else.  Every byte at or
 * above 0x80 is refused, as is every control byte, space and slash.  "." and
 * ".." are refused outright because a store key that reads as a path
 * traversal helps nobody.  A svc: subject must additionally satisfy the
 * service-subject grammar the service paths already enforce.
 *
 * Deliberately not wyl_policy_store_tenant_id_is_valid: that one is a
 * denylist with no length cap and admits quotes, backslashes and high bytes.
 * This is bootstrap_admin_subject_is_valid's rule with the minimum length
 * relaxed from 3, which is a bootstrap-flag floor with no bearing here.
 *
 * An embedded NUL cannot reach this function: percent-decoding truncates
 * "x%00y" to "x" before the handler runs, so the daemon acts on a different
 * subject than the operator named.  That is a seam defect, not a shape one,
 * and it is recorded on #1033 rather than papered over with a check here
 * that could never fire.
 */
static gboolean
policy_subject_id_is_valid (const gchar *subject)
{
  if (subject == NULL)
    return FALSE;
  gsize len = strlen (subject);
  if (len < 1 || len > 128)
    return FALSE;
  if (g_strcmp0 (subject, ".") == 0 || g_strcmp0 (subject, "..") == 0)
    return FALSE;
  for (const gchar *p = subject; *p != '\0'; p++) {
    guchar c = (guchar) *p;
    if (g_ascii_isalnum (c))
      continue;
    if (c == '.' || c == '_' || c == ':' || c == '-')
      continue;
    return FALSE;
  }
  if (g_str_has_prefix (subject, "svc:")
      && !wyl_policy_service_subject_is_valid (subject, len))
    return FALSE;
  return TRUE;
}


static void
direct_permission_mutation_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data, gboolean grant)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *subject = lookup_required_query_string (query, "subject");
  const gchar *perm = lookup_required_query_string (query, "perm");
  const gchar *scope = lookup_required_query_string (query, "scope");
  if (subject == NULL || perm == NULL || scope == NULL
      || !policy_subject_id_is_valid (subject)) {
    set_json_error (msg, 400, "invalid_policy_mutation");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  /* #1322: the bootstrap MFA bypass is a wr.login.skip_mfa grant at the
   * synthetic scope "login", which is not a tenant and where no role ever
   * confers authority.  Authorizing its revoke at that scope refused every
   * operator, so the persisted bypass of a subject that never enrolled TOTP
   * could not be removed.  Revoking it is authorized where the system
   * administrator's authority lives instead.  Every other mutation at
   * "login", granting the bypass included, is still authorized at the
   * target scope and so stays refused. */
  const gchar *authority_scope = scope;
  if (!grant && g_strcmp0 (perm, "wr.login.skip_mfa") == 0
      && g_strcmp0 (scope, "login") == 0)
    authority_scope = WYL_TENANT_DEFAULT;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.policy.write", authority_scope, "policy_auth_required",
      "invalid_policy_auth", "policy_denied", "policy_auth_failed", &actor))
    return;
  if (!tenant_scope_is_allowed (lookup_request_tenant (query), scope)) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_TENANT_DENIED);
    return;
  }

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_DIRECT_PERMISSION, &write);
  if (rc != WYRELOG_E_OK) {
    set_policy_mutation_error (msg, rc);
    return;
  }

  if (!ensure_policy_permission_exists (msg, write.store, perm))
    return;

  /* Observed either side of the mutation rather than inferred from `grant`:
   * a grant of a permission already held changes nothing, and a revoke of
   * one never held changes nothing, and those are exactly the cases an
   * operator needs told apart from the ones that did something (#1033). */
  gboolean existed_before = FALSE;
  (void) wyl_policy_store_direct_permission_exists (write.store, subject,
      perm, scope, &existed_before);

  if (grant) {
    g_autoptr (wyl_grant_req_t) req = wyl_grant_req_new ();
    wyl_grant_req_set_subject_id (req, subject);
    wyl_grant_req_set_action (req, perm);
    wyl_grant_req_set_resource_id (req, scope);
    wyl_grant_req_set_actor_id (req, actor);
    wyl_grant_req_set_request_id (req, ensure_request_id_header (msg));
    rc = wyl_perm_grant (ctx->handle, req);
  } else {
    g_autoptr (wyl_revoke_req_t) req = wyl_revoke_req_new ();
    wyl_revoke_req_set_subject_id (req, subject);
    wyl_revoke_req_set_action (req, perm);
    wyl_revoke_req_set_resource_id (req, scope);
    wyl_revoke_req_set_actor_id (req, actor);
    wyl_revoke_req_set_request_id (req, ensure_request_id_header (msg));
    rc = wyl_perm_revoke (ctx->handle, req);
  }
  if (rc == WYRELOG_E_OK)
    wyl_daemon_policy_write_observe_cleanup_resource (&write,
        WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE);
  if (rc != WYRELOG_E_OK) {
    set_policy_mutation_error (msg, rc);
    return;
  }

  gboolean exists_after = FALSE;
  (void) wyl_policy_store_direct_permission_exists (write.store, subject,
      perm, scope, &exists_after);
  set_policy_mutation_ok_json (msg, existed_before != exists_after);
}

static void
policy_permission_grant_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  direct_permission_mutation_handler (server, msg, path, query, user_data,
      TRUE);
}

static void
policy_permission_revoke_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  direct_permission_mutation_handler (server, msg, path, query, user_data,
      FALSE);
}

static void
policy_permission_transition_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *subject = lookup_required_query_string (query, "subject");
  const gchar *perm = lookup_required_query_string (query, "perm");
  const gchar *scope = lookup_required_query_string (query, "scope");
  const gchar *event = lookup_required_query_string (query, "event");
  if (subject == NULL || perm == NULL || scope == NULL || event == NULL
      || !policy_subject_id_is_valid (subject)) {
    set_json_error (msg, 400, "invalid_policy_mutation");
    return;
  }
  if (!ensure_permission_transition_event (msg, event))
    return;

  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autoptr (WylSession) session = NULL;
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  g_autofree gchar *guard_loc_class = NULL;
  if (!authorize_guarded_session_action_extended (server, msg, query, ctx,
      "wr.policy.write", scope, "policy_auth_required",
      "invalid_policy_auth", "policy_denied", "policy_auth_failed", &auth,
      NULL, &session, &guard_timestamp, &guard_loc_class, &guard_risk))
    return;
  if (!tenant_scope_is_allowed (lookup_request_tenant (query), scope)) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_TENANT_DENIED);
    return;
  }
  /* #1320: a guard-catalogue permission (wr.audit.read, wr.policy.write and
   * the rest of wyl-permission-scope.c) is decided by its holder's grants and
   * the request guard; armed/3 never reads its state.  Arming or disarming
   * one would report a change that does not exist, so refuse both. */
  if (wyl_perm_arm_rule_lookup (perm) != NULL) {
    set_json_error (msg, 400, "permission_not_armable");
    return;
  }

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_PERMISSION_TRANSITION, &write);
  if (rc != WYRELOG_E_OK) {
    set_policy_transition_error (msg, rc);
    return;
  }

  if (!ensure_policy_permission_exists (msg, write.store, perm))
    return;

  /* Both FSM edges into armed (dormant + grant and cooldown + reset) cross
   * this public mutation boundary.  The guard tuple is client asserted and is
   * not evidence of MFA.  Reauthorize the caller, never the target subject,
   * after obtaining the write lease so a session revoked while queued cannot
   * arm authority.  Keep this before target lookup, transition audit creation,
   * and the state/ledger mutation. */
  if (g_strcmp0 (event, "grant") == 0 || g_strcmp0 (event, "reset") == 0) {
    wyrelog_error_t reauth_rc = WYRELOG_E_AUTH;
    if (!auth.service_authenticated) {
      WylManagementReauthorization reauthorization = {
        .ctx = ctx,
        .handle = ctx->handle,
        .session = session,
        .session_id = auth.session_id,
        .actor = auth.actor,
        .expected_session_tenant = auth.tenant,
        .action = "wr.policy.write",
        .resource_id = scope,
        .target_tenant = NULL,
        .decision_request_id = ensure_request_id_header (msg),
        .require_mfa = TRUE,
        .guard_timestamp = guard_timestamp,
        .guard_loc_class = guard_loc_class,
        .guard_risk = guard_risk,
      };
      reauth_rc = management_reauthorize_inside_write (&reauthorization,
              auth.actor);
    }
    if (reauth_rc != WYRELOG_E_OK) {
      if (reauth_rc == WYRELOG_E_AUTH || reauth_rc == WYRELOG_E_POLICY)
        set_json_error (msg, 403, "policy_denied");
      else
        set_policy_transition_error (msg, reauth_rc);
      return;
    }
  }

  g_autoptr (WylAuditEvent) audit_event = NULL;
  g_autofree gchar *audit_action = NULL;

  audit_event = wyl_audit_event_new ();
  wyl_audit_event_set_subject_id (audit_event, auth.actor);
  audit_action = g_strdup_printf ("permission_state.%s", event);
  wyl_audit_event_set_action (audit_event, audit_action);
  wyl_audit_event_set_resource_id (audit_event, perm);
  wyl_audit_event_set_deny_reason (audit_event, event);
  g_autofree gchar *audit_scope = wyl_audit_scope_handle (ctx->handle, scope);
  wyl_audit_event_set_deny_origin (audit_event, audit_scope);
  wyl_audit_event_set_request_id (audit_event, ensure_request_id_header (msg));
  wyl_audit_event_set_decision (audit_event, WYL_DECISION_ALLOW);

  rc = wyl_handle_apply_permission_state_transition
        (ctx->handle, subject, perm, scope, event, audit_event, NULL);
  if (rc == WYRELOG_E_OK)
    wyl_daemon_policy_write_observe_cleanup_resource (&write,
        WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE);
  if (rc != WYRELOG_E_OK) {
    set_policy_transition_error (msg, rc);
    return;
  }

  /* Unconditionally true here, and that is not a shortcut.  The state
   * machine refuses a transition that would not move -- a second grant on an
   * already armed state answers invalid_policy_mutation above -- so reaching
   * this line means the state moved.  A test pins that, because the claim is
   * about the FSM rather than about this function (#1033). */
  set_policy_mutation_ok_json (msg, TRUE);
}

static void
role_membership_mutation_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data, gboolean grant)
{
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *subject = lookup_required_query_string (query, "subject");
  const gchar *role = lookup_required_query_string (query, "role");
  const gchar *scope = lookup_required_query_string (query, "scope");
  if (subject == NULL || role == NULL || scope == NULL
      || !policy_subject_id_is_valid (subject)) {
    set_json_error (msg, 400, "invalid_policy_mutation");
    return;
  }

  WylDaemonHttpContext *ctx = user_data;
  g_autofree gchar *actor = NULL;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.policy.grant_role", scope, "policy_auth_required",
      "invalid_policy_auth", "policy_denied", "policy_auth_failed", &actor))
    return;
  if (!tenant_scope_is_allowed (lookup_request_tenant (query), scope)) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_TENANT_DENIED);
    return;
  }

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_ROLE_MEMBERSHIP, &write);
  if (rc != WYRELOG_E_OK) {
    set_policy_mutation_error (msg, rc);
    return;
  }

  if (!ensure_policy_role_exists (msg, write.store, role))
    return;

  /* Same reading as the direct-permission path: what changed, not what was
   * asked for (#1033). */
  gboolean existed_before = FALSE;
  (void) wyl_policy_store_role_membership_exists (write.store, subject, role,
      scope, &existed_before);

  if (grant) {
    g_autoptr (wyl_role_grant_req_t) req = wyl_role_grant_req_new ();
    wyl_role_grant_req_set_subject_id (req, subject);
    wyl_role_grant_req_set_role_id (req, role);
    wyl_role_grant_req_set_scope (req, scope);
    wyl_role_grant_req_set_actor_id (req, actor);
    wyl_role_grant_req_set_request_id (req, ensure_request_id_header (msg));
    rc = wyl_role_grant (ctx->handle, req);
  } else {
    g_autoptr (wyl_role_revoke_req_t) req = wyl_role_revoke_req_new ();
    wyl_role_revoke_req_set_subject_id (req, subject);
    wyl_role_revoke_req_set_role_id (req, role);
    wyl_role_revoke_req_set_scope (req, scope);
    wyl_role_revoke_req_set_actor_id (req, actor);
    wyl_role_revoke_req_set_request_id (req, ensure_request_id_header (msg));
    rc = wyl_role_revoke (ctx->handle, req);
  }
  if (rc == WYRELOG_E_OK)
    wyl_daemon_policy_write_observe_cleanup_resource (&write,
        WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE);
  if (rc != WYRELOG_E_OK) {
    set_policy_mutation_error (msg, rc);
    return;
  }

  gboolean exists_after = FALSE;
  (void) wyl_policy_store_role_membership_exists (write.store, subject, role,
      scope, &exists_after);
  set_policy_mutation_ok_json (msg, existed_before != exists_after);
}

static void
policy_role_grant_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  role_membership_mutation_handler (server, msg, path, query, user_data, TRUE);
}

static void
policy_role_revoke_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  role_membership_mutation_handler (server, msg, path, query, user_data, FALSE);
}

static gchar *
mfa_enroll_build_otpauth_uri (const gchar *subject, const gchar *secret)
{
  g_autofree gchar *subject_encoded = g_uri_escape_string (subject, NULL,
          FALSE);
  return g_strdup_printf ("otpauth://totp/wyrelog:%s?secret=%s&issuer="
             "wyrelog&algorithm=SHA1&digits=6&period=30", subject_encoded, secret);
}

static gboolean
mfa_enroll_authorize (SoupServer *server, SoupServerMessage *msg,
    GHashTable *query, WylDaemonHttpContext *ctx,
    WylDaemonAuthContext *out_auth)
{
  const gchar *bearer = lookup_bearer_token (msg);
  if (bearer == NULL || bearer[0] == '\0' ||
      (query != NULL && g_hash_table_contains (query, "session_token"))) {
    set_json_error (msg, 401, "mfa_enroll_auth_required");
    attach_bearer_challenge (msg, NULL);
    return FALSE;
  }
  g_autofree gchar *actor = NULL;
  if (!authorize_guarded_session_action (server, msg, query, ctx,
      "wr.policy.write", WYL_TENANT_DEFAULT, "mfa_enroll_auth_required",
      "invalid_mfa_enroll_request", "mfa_enroll_denied",
      "mfa_enroll_failed", &actor))
    return FALSE;
  const gchar *tenant_error = NULL;
  if (resolve_bearer_session (server, ctx, bearer, out_auth,
      &tenant_error, WYL_DAEMON_BEARER_ADMIT_PRINCIPALS, FALSE) != WYRELOG_E_OK ||
      g_strcmp0 (actor, out_auth->actor) != 0) {
    set_json_error (msg, 401, "mfa_enroll_auth_required");
    attach_bearer_challenge (msg, "invalid_token");
    return FALSE;
  }
  return TRUE;
}

/* The same identity rule the confirm step applies (#1259): a principal
 * state, a role membership or a direct permission, never a service
 * principal. */
static gboolean
mfa_enroll_subject_exists (wyl_policy_store_t *store, const gchar *subject)
{
  gboolean found = FALSE;
  if (subject == NULL || subject[0] == '\0' || strlen (subject) > 256)
    return FALSE;
  return wyl_policy_store_subject_has_human_identity (store, subject, &found)
         == WYRELOG_E_OK && found;
}

static wyrelog_error_t
verify_mfa_symbol_row (WylEngineVerification *verification,
    const gchar *relation, const gchar *const *symbols, gsize ncols,
    gboolean expected)
{
  g_autofree gint64 *row = g_new0 (gint64, ncols);
  for (gsize i = 0; i < ncols; i++) {
    wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
            symbols[i], &row[i]);
    if (rc == WYRELOG_E_NOT_FOUND && !expected)
      return WYRELOG_E_OK;
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  gboolean found = FALSE;
  wyrelog_error_t rc = wyl_engine_verification_contains (verification,
          relation, row, ncols, &found);
  if (rc != WYRELOG_E_OK)
    return rc;
  return found == expected ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t
verify_mfa_keyed_row (WylEngineVerification *verification,
    const gchar *relation, const gchar *const *symbols, gsize ncols,
    gboolean expected)
{
  if (symbols == NULL || ncols == 0)
    return WYRELOG_E_INVALID;
  g_autofree gint64 *row = g_new0 (gint64, ncols);
  if (!expected) {
    wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
            symbols[0], &row[0]);
    if (rc == WYRELOG_E_NOT_FOUND)
      return WYRELOG_E_OK;
    if (rc != WYRELOG_E_OK)
      return rc;
    gboolean absent = FALSE;
    rc = wyl_engine_verification_has_no_keyed_row (verification, relation,
            row[0], &absent);
    if (rc != WYRELOG_E_OK)
      return rc;
    return absent ? WYRELOG_E_OK : WYRELOG_E_POLICY;
  }
  for (gsize i = 0; i < ncols; i++) {
    wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
            symbols[i], &row[i]);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  gboolean exact = FALSE;
  wyrelog_error_t rc = wyl_engine_verification_has_exact_keyed_row
        (verification, relation, row[0], row, ncols, &exact);
  if (rc != WYRELOG_E_OK)
    return rc;
  return exact ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t
verify_mfa_accepted_input_row (WylEngineVerification *verification,
    const gchar *relation, const gchar *const *symbols, gsize ncols,
    gboolean expected)
{
  g_autofree gint64 *row = g_new0 (gint64, ncols);
  for (gsize i = 0; i < ncols; i++) {
    wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
            symbols[i], &row[i]);
    if (rc == WYRELOG_E_NOT_FOUND && !expected)
      return WYRELOG_E_OK;
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  gboolean exact = FALSE;
  wyrelog_error_t rc = wyl_engine_verification_has_exact_input_row
        (verification, relation, row, ncols, expected, &exact);
  if (rc != WYRELOG_E_OK)
    return rc;
  return exact ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t
verify_mfa_audit_event (WylEngineVerification *verification,
    const gchar *id, gint64 created_at_us, const gchar *subject,
    const gchar *action, const gchar *resource, const gchar *deny_reason,
    const gchar *origin, const gchar *request_id)
{
  return wyl_engine_verification_verify_audit_event (verification, id,
             created_at_us, TRUE, subject, action, resource, deny_reason, origin,
             request_id);
}

static wyrelog_error_t
verify_mfa_enrollment_publication (WylEngineVerification *verification,
    gpointer data)
{
  WylMfaEnrollmentMutation *mutation = data;
  wyrelog_error_t rc = verify_mfa_audit_event (verification,
          mutation->enrollment_audit_id,
          mutation->enrollment_audit_created_at_us, mutation->actor,
          mutation->reset_mode ? "mfa_reset" : "mfa_enrolled",
          mutation->enrollment->id_uuidv7, NULL, mutation->audit_origin,
          mutation->request_id);
  if (rc != WYRELOG_E_OK || !mutation->skip_mfa_revoked)
    return rc;

  rc = verify_mfa_audit_event (verification, mutation->revocation_audit_id,
          mutation->revocation_audit_created_at_us, mutation->actor,
          "mfa_skip_mfa_revoked", mutation->enrollment->subject_id,
          NULL, mutation->audit_origin, mutation->request_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  const gchar *permission[] = {
    mutation->enrollment->subject_id,
    "wr.login.skip_mfa",
    "login",
  };
  rc = verify_mfa_accepted_input_row (verification, "direct_permission",
          permission,
          G_N_ELEMENTS (permission), FALSE);
  if (rc != WYRELOG_E_OK)
    return rc;
  const gchar *skip_mfa[] = { mutation->enrollment->subject_id };
  rc = verify_mfa_symbol_row (verification, "login_skip_mfa_authz", skip_mfa,
          G_N_ELEMENTS (skip_mfa), FALSE);
  if (rc != WYRELOG_E_OK)
    return rc;
  const gchar *state[] = {
    mutation->enrollment->subject_id,
    "wr.login.skip_mfa",
    "login",
    "dormant",
  };
  rc = verify_mfa_accepted_input_row (verification, "perm_state", state,
          G_N_ELEMENTS (state), TRUE);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (mutation->permission_state_event_id <= 0)
    return WYRELOG_E_POLICY;
  const gchar *state_event_symbols[] = {
    mutation->enrollment->subject_id, "wr.login.skip_mfa", "login", "revoke",
    "armed", "dormant",
  };
  gint64 state_event_row[] = { mutation->permission_state_event_id,
                               0, 0, 0, 0, 0, 0 };
  for (guint i = 0; i < G_N_ELEMENTS (state_event_symbols); i++) {
    rc = wyl_engine_verification_lookup_symbol (verification,
            state_event_symbols[i], &state_event_row[i + 1]);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  gboolean exact_state_event = FALSE;
  rc = wyl_engine_verification_has_exact_input_row (verification,
          "perm_state_event", state_event_row,
          G_N_ELEMENTS (state_event_row), TRUE, &exact_state_event);
  if (rc != WYRELOG_E_OK || !exact_state_event)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  return verify_mfa_symbol_row (verification, "perm_state", state,
             G_N_ELEMENTS (state), TRUE);
}

static gboolean
mfa_enroll_request_body_dup (SoupServerMessage *msg, gsize max_len,
    gchar **out_body)
{
  *out_body = NULL;
  SoupMessageBody *body = soup_server_message_get_request_body (msg);
  if (body == NULL || body->length <= 0 || body->data == NULL ||
      (gsize) body->length > max_len)
    return FALSE;
  *out_body = g_strndup (body->data, (gsize) body->length);
  return *out_body != NULL;
}

static const gchar *
mfa_enroll_skip_spaces (const gchar *cursor)
{
  while (cursor != NULL && g_ascii_isspace (*cursor))
    cursor++;
  return cursor;
}

static gboolean
mfa_enroll_parse_json_string (const gchar **cursor, gchar **out)
{
  const gchar *p = mfa_enroll_skip_spaces (*cursor);
  if (*p++ != '"')
    return FALSE;
  g_autoptr (GString) value = g_string_new (NULL);
  while (*p != '\0' && *p != '"') {
    if ((guchar) * p < 0x20)
      return FALSE;
    if (*p == '\\') {
      p++;
      if (*p != '"' && *p != '\\' && *p != '/')
        return FALSE;
    }
    g_string_append_c (value, *p++);
  }
  if (*p++ != '"')
    return FALSE;
  *cursor = p;
  *out = g_string_free (g_steal_pointer (&value), FALSE);
  return TRUE;
}

static gboolean
mfa_enroll_parse_json_object (const gchar *json, const gchar **names,
    gchar **values, gsize n_members)
{
  for (gsize i = 0; i < n_members; i++)
    values[i] = NULL;
  const gchar *p = mfa_enroll_skip_spaces (json);
  if (*p++ != '{')
    return FALSE;
  for (gsize parsed = 0; parsed < n_members; parsed++) {
    g_autofree gchar *key = NULL;
    g_autoptr (WylSensitiveChar) value = NULL;
    if (!mfa_enroll_parse_json_string (&p, &key))
      goto fail;
    p = mfa_enroll_skip_spaces (p);
    if (*p++ != ':' || !mfa_enroll_parse_json_string (&p, &value))
      goto fail;
    gsize slot = n_members;
    for (gsize i = 0; i < n_members; i++) {
      if (g_strcmp0 (key, names[i]) == 0) {
        slot = i;
        break;
      }
    }
    if (slot == n_members || values[slot] != NULL)
      goto fail;
    values[slot] = g_steal_pointer (&value);
    p = mfa_enroll_skip_spaces (p);
    if (parsed + 1 < n_members) {
      if (*p++ != ',')
        goto fail;
    } else if (*p++ != '}') {
      goto fail;
    }
  }
  if (*mfa_enroll_skip_spaces (p) == '\0')
    return TRUE;

fail:
  for (gsize i = 0; i < n_members; i++) {
    wyl_sensitive_string_free (values[i]);
    values[i] = NULL;
  }
  return FALSE;
}

#ifdef WYL_HAS_FACT_STORE
static const gchar *skip_ascii_spaces (const gchar * p);
static gboolean request_body_dup (SoupServerMessage * msg, gsize max_len,
    gchar ** out_body);

typedef struct
{
  gchar *request_id;
  gchar *operation;
  gchar *subject;
  gchar *tenant;
  gchar *old_credential_id;
} WylServiceCredentialOperationReconcileRequest;

static void
service_credential_operation_reconcile_request_clear
  (WylServiceCredentialOperationReconcileRequest * request)
{
  if (request == NULL)
    return;
  g_free (request->request_id);
  g_free (request->operation);
  g_free (request->subject);
  g_free (request->tenant);
  g_free (request->old_credential_id);
  memset (request, 0, sizeof (*request));
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylServiceCredentialOperationReconcileRequest,
    service_credential_operation_reconcile_request_clear);

static gboolean
service_credential_operation_reconcile_request_id_is_canonical
  (const gchar * value)
{
  return wyl_request_id_is_canonical (value);
}

static gboolean
service_credential_operation_reconcile_parse_json_string
  (const gchar ** cursor, gchar ** out)
{
  const gchar *p = skip_ascii_spaces (*cursor);
  if (*p++ != '"')
    return FALSE;
  g_autoptr (GString) value = g_string_new (NULL);
  while (*p != '\0' && *p != '"') {
    if ((guchar) * p < 0x20)
      return FALSE;
    if (*p == '\\') {
      p++;
      switch (*p) {
        case '"':
        case '\\':
        case '/':
          g_string_append_c (value, *p++);
          break;
        case 'n':
          g_string_append_c (value, '\n');
          p++;
          break;
        case 'r':
          g_string_append_c (value, '\r');
          p++;
          break;
        case 't':
          g_string_append_c (value, '\t');
          p++;
          break;
        default:
          return FALSE;
      }
      continue;
    }
    g_string_append_c (value, *p++);
  }
  if (*p != '"')
    return FALSE;
  p++;
  *cursor = p;
  *out = g_string_free (g_steal_pointer (&value), FALSE);
  return TRUE;
}

static gboolean
service_credential_operation_reconcile_parse_json_uint
  (const gchar ** cursor, guint * out)
{
  const gchar *p = skip_ascii_spaces (*cursor);
  if (!g_ascii_isdigit (*p))
    return FALSE;
  errno = 0;
  gchar *end = NULL;
  guint64 parsed = g_ascii_strtoull (p, &end, 10);
  if (errno != 0 || end == p || parsed > G_MAXUINT)
    return FALSE;
  *cursor = end;
  *out = (guint) parsed;
  return TRUE;
}

static gboolean
service_credential_operation_reconcile_parse_target_issue
  (const gchar ** cursor, gchar ** out_subject, gchar ** out_tenant)
{
  g_autofree gchar *key = NULL;
  if (!service_credential_operation_reconcile_parse_json_string (cursor, &key)
      || g_strcmp0 (key, "subject") != 0)
    return FALSE;
  const gchar *p = skip_ascii_spaces (*cursor);
  if (*p++ != ':')
    return FALSE;
  *cursor = p;
  if (!service_credential_operation_reconcile_parse_json_string (cursor,
      out_subject))
    return FALSE;
  p = skip_ascii_spaces (*cursor);
  if (*p++ != ',')
    return FALSE;
  *cursor = p;
  g_clear_pointer (&key, g_free);
  if (!service_credential_operation_reconcile_parse_json_string (cursor, &key)
      || g_strcmp0 (key, "tenant") != 0)
    return FALSE;
  p = skip_ascii_spaces (*cursor);
  if (*p++ != ':')
    return FALSE;
  *cursor = p;
  return service_credential_operation_reconcile_parse_json_string (cursor,
             out_tenant);
}

static gboolean
service_credential_operation_reconcile_parse_target_rotate
  (const gchar ** cursor, gchar ** out_old_credential_id)
{
  g_autofree gchar *key = NULL;
  if (!service_credential_operation_reconcile_parse_json_string (cursor, &key)
      || g_strcmp0 (key, "old_credential_id") != 0)
    return FALSE;
  const gchar *p = skip_ascii_spaces (*cursor);
  if (*p++ != ':')
    return FALSE;
  *cursor = p;
  return service_credential_operation_reconcile_parse_json_string (cursor,
             out_old_credential_id);
}

static gboolean
service_credential_operation_reconcile_parse_request
  (const gchar * json, WylServiceCredentialOperationReconcileRequest * out)
{
  if (json == NULL || out == NULL)
    return FALSE;
  service_credential_operation_reconcile_request_clear (out);

  const gchar *p = skip_ascii_spaces (json);
  if (*p++ != '{')
    return FALSE;

  g_autofree gchar *key = NULL;
  g_autofree gchar *operation = NULL;
  guint version = 0;

  if (!service_credential_operation_reconcile_parse_json_string (&p, &key)
      || g_strcmp0 (key, "version") != 0)
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != ':')
    return FALSE;
  if (!service_credential_operation_reconcile_parse_json_uint (&p, &version)
      || version != 1)
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != ',')
    return FALSE;

  g_clear_pointer (&key, g_free);
  if (!service_credential_operation_reconcile_parse_json_string (&p, &key)
      || g_strcmp0 (key, "request_id") != 0)
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != ':')
    return FALSE;
  if (!service_credential_operation_reconcile_parse_json_string (&p,
      &out->request_id) ||
      !service_credential_operation_reconcile_request_id_is_canonical
        (out->request_id))
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != ',')
    return FALSE;

  g_clear_pointer (&key, g_free);
  if (!service_credential_operation_reconcile_parse_json_string (&p, &key)
      || g_strcmp0 (key, "operation") != 0)
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != ':')
    return FALSE;
  if (!service_credential_operation_reconcile_parse_json_string (&p,
      &operation))
    return FALSE;
  if (g_strcmp0 (operation, "issue") != 0 &&
      g_strcmp0 (operation, "rotate") != 0)
    return FALSE;
  out->operation = g_steal_pointer (&operation);
  p = skip_ascii_spaces (p);
  if (*p++ != ',')
    return FALSE;

  g_clear_pointer (&key, g_free);
  if (!service_credential_operation_reconcile_parse_json_string (&p, &key)
      || g_strcmp0 (key, "target") != 0)
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != ':')
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != '{')
    return FALSE;

  if (g_strcmp0 (out->operation, "issue") == 0) {
    if (!service_credential_operation_reconcile_parse_target_issue (&p,
        &out->subject, &out->tenant))
      return FALSE;
    if (out->subject == NULL || out->subject[0] == '\0' ||
        out->tenant == NULL || out->tenant[0] == '\0' ||
        !wyl_policy_service_subject_is_valid (out->subject,
        strlen (out->subject)) ||
        !wyl_policy_store_tenant_id_is_valid (out->tenant))
      return FALSE;
  } else {
    if (!service_credential_operation_reconcile_parse_target_rotate (&p,
        &out->old_credential_id))
      return FALSE;
    if (out->old_credential_id == NULL || out->old_credential_id[0] == '\0' ||
        !wyl_service_credential_id_is_canonical (out->old_credential_id,
        strlen (out->old_credential_id)))
      return FALSE;
  }

  p = skip_ascii_spaces (p);
  if (*p++ != '}')
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != '}')
    return FALSE;
  if (*skip_ascii_spaces (p) != '\0')
    return FALSE;
  return TRUE;
}

static const gchar *service_credential_operation_reconcile_result_state_string
  (WylServiceCredentialFenceResultState state)
{
  switch (state) {
    case WYL_SERVICE_CREDENTIAL_FENCE_RESULT_COMMITTED:
      return "committed";
    case WYL_SERVICE_CREDENTIAL_FENCE_RESULT_NOT_COMMITTED_TERMINAL:
      return "not_committed_terminal";
    case WYL_SERVICE_CREDENTIAL_FENCE_RESULT_CONFLICT:
      return "conflict";
    default:
      return "failed";
  }
}

static gchar *service_credential_operation_reconcile_build_response
  (const WylServiceCredentialOperationReconcileRequest * request,
    const WylServiceCredentialFenceResult * result)
{
  g_autoptr (GString) body = g_string_new ("{\"version\":1,\"request_id\":");
  append_json_string (body, request->request_id);
  g_string_append (body, ",\"operation\":");
  append_json_string (body, request->operation);
  g_string_append (body, ",\"target\":{");
  if (g_strcmp0 (request->operation, "issue") == 0) {
    g_string_append (body, "\"subject\":");
    append_json_string (body, request->subject);
    g_string_append (body, ",\"tenant\":");
    append_json_string (body, request->tenant);
  } else {
    g_string_append (body, "\"old_credential_id\":");
    append_json_string (body, request->old_credential_id);
  }
  g_string_append (body, "},\"status\":");
  append_json_string (body,
      service_credential_operation_reconcile_result_state_string
        (result->state));
  if (result->state == WYL_SERVICE_CREDENTIAL_FENCE_RESULT_COMMITTED) {
    g_string_append (body, ",\"credential_id\":");
    append_json_string (body, result->successor_credential_id);
    g_string_append_printf (body, ",\"generation\":%" G_GUINT64_FORMAT,
        result->successor_generation);
  }
  g_string_append_c (body, '}');
  return g_string_free (g_steal_pointer (&body), FALSE);
}

static wyrelog_error_t service_credential_id_matches_target
  (wyl_policy_store_t * store, const gchar * credential_id,
    const gchar * target_tenant, gboolean * out_matches);

static gboolean
service_credential_operation_reconcile_execute (SoupServer *server,
    SoupServerMessage *msg, GHashTable *query, WylDaemonHttpContext *ctx)
{
  if (ctx->profile != WYL_DAEMON_PROFILE_SYSTEM) {
    set_json_error (msg, 403,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_DENIED);
    return FALSE;
  }
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL;
  g_autoptr (WylSession) session = NULL;
  gint64 guard_timestamp = 0;
  g_autofree gchar *guard_loc_class = NULL;
  gint64 guard_risk = 0;
  if (!service_principal_management_authorize_session (server, msg, query, ctx,
      "wr.service_credential.manage",
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_INVALID,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_DENIED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED,
      &auth, &actor, &session, &guard_timestamp, &guard_loc_class,
      &guard_risk, NULL))
    return FALSE;
  const gchar *target_tenant = lookup_request_tenant (query);

  g_autofree gchar *body = NULL;
  if (!request_body_dup (msg, 4096, &body)) {
    set_json_error (msg, 400,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_INVALID);
    return FALSE;
  }

  g_auto (WylServiceCredentialOperationReconcileRequest) request = { 0 };
  if (!service_credential_operation_reconcile_parse_request (body, &request)) {
    set_json_error (msg, 400,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_INVALID);
    return FALSE;
  }

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_OPERATION_RECONCILE, &write);
  if (rc != WYRELOG_E_OK) {
    guint status = (rc == WYRELOG_E_BUSY) ? 503 : 500;
    set_json_error (msg, status, (rc == WYRELOG_E_BUSY)
        ? WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_UNAVAILABLE
        : WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED);
    return FALSE;
  }

  WylManagementReauthorization reauthorization = {
    .ctx = ctx,
    .handle = ctx->handle,
    .session = session,
    .session_id = auth.session_id,
    .actor = actor,
    .expected_session_tenant = WYL_TENANT_DEFAULT,
    .action = "wr.service_credential.manage",
    .target_tenant = target_tenant,
    .decision_request_id = ensure_request_id_header (msg),
    .require_mfa = TRUE,
    .guard_timestamp = guard_timestamp,
    .guard_loc_class = guard_loc_class,
    .guard_risk = guard_risk,
  };
  rc = management_reauthorize_inside_write (&reauthorization, actor);
  if (rc != WYRELOG_E_OK) {
    if (rc == WYRELOG_E_AUTH || rc == WYRELOG_E_POLICY)
      set_json_error (msg, 403,
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_DENIED);
    else if (rc == WYRELOG_E_NOT_FOUND)
      set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
    else
      set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
          rc == WYRELOG_E_BUSY ?
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_UNAVAILABLE :
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED);
    return FALSE;
  }

  gboolean target_matches = FALSE;
  if (g_strcmp0 (request.operation, "issue") == 0) {
    target_matches = g_strcmp0 (request.tenant, target_tenant) == 0;
    if (!target_matches) {
      set_json_error (msg, 400,
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_INVALID);
      return FALSE;
    }
  } else {
    rc = service_credential_id_matches_target (write.store,
            request.old_credential_id, target_tenant, &target_matches);
    if (rc == WYRELOG_E_NOT_FOUND || (rc == WYRELOG_E_OK && !target_matches)) {
      set_json_error (msg, 404, WYL_DAEMON_ERR_SERVICE_CREDENTIAL_NOT_FOUND);
      return FALSE;
    }
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
          rc == WYRELOG_E_BUSY ?
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_UNAVAILABLE :
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED);
      return FALSE;
    }
  }

  g_autoptr (WylServiceAuthorityTransaction) txn = NULL;
  rc = wyl_policy_store_service_authority_transaction_begin (write.store,
          ctx->handle, write.lease, &txn);
  if (rc != WYRELOG_E_OK) {
    guint status = (rc == WYRELOG_E_BUSY) ? 503 : 500;
    set_json_error (msg, status, (rc == WYRELOG_E_BUSY)
        ? WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_UNAVAILABLE
        : WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED);
    return FALSE;
  }
  wyl_daemon_policy_write_observe_cleanup_resource (&write,
      WYL_DAEMON_POLICY_WRITE_OBSERVED_TRANSACTION);

  g_autoptr (WylServiceAuthorityCommitEvidence) evidence = NULL;
  rc = wyl_policy_store_service_authority_prepare_commit_evidence (txn,
          write.store, &evidence);
  if (rc != WYRELOG_E_OK) {
    guint status = (rc == WYRELOG_E_BUSY) ? 503 : 500;
    g_clear_pointer (&txn, wyl_policy_store_service_authority_transaction_free);
    set_json_error (msg, status, (rc == WYRELOG_E_BUSY)
        ? WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_UNAVAILABLE
        : WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED);
    return FALSE;
  }

  WylServiceCredentialFenceResult fence = { 0 };
  WylServiceCredentialFenceOperation operation =
      g_strcmp0 (request.operation, "issue") == 0 ?
      WYL_SERVICE_CREDENTIAL_FENCE_OP_ISSUE :
      WYL_SERVICE_CREDENTIAL_FENCE_OP_ROTATE;
  rc = wyl_policy_store_reconcile_service_credential_operation_fence (txn,
          write.store, NULL, operation, request.request_id, request.subject,
          request.tenant, request.old_credential_id, &fence);
  if (rc != WYRELOG_E_OK) {
    guint status = (rc == WYRELOG_E_BUSY) ? 503 : 500;
    g_clear_pointer (&txn, wyl_policy_store_service_authority_transaction_free);
    set_json_error (msg, status, (rc == WYRELOG_E_BUSY)
        ? WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_UNAVAILABLE
        : WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED);
    return FALSE;
  }

  rc = wyl_policy_store_service_authority_transaction_commit (txn);
  if (rc != WYRELOG_E_OK) {
    guint status = (rc == WYRELOG_E_BUSY) ? 503 : 500;
    g_clear_pointer (&txn, wyl_policy_store_service_authority_transaction_free);
    set_json_error (msg, status, (rc == WYRELOG_E_BUSY)
        ? WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_UNAVAILABLE
        : WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED);
    return FALSE;
  }

  if (fence.state == WYL_SERVICE_CREDENTIAL_FENCE_RESULT_CONFLICT) {
    g_clear_pointer (&txn, wyl_policy_store_service_authority_transaction_free);
    set_json_error (msg, 409, WYL_DAEMON_ERR_OPERATION_REQUEST_CONFLICT);
    return TRUE;
  }

  g_autofree gchar *response =
      service_credential_operation_reconcile_build_response (&request, &fence);
  if (response == NULL) {
    g_clear_pointer (&txn, wyl_policy_store_service_authority_transaction_free);
    set_json_error (msg, 500,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECONCILE_FAILED);
    return FALSE;
  }

  g_clear_pointer (&txn, wyl_policy_store_service_authority_transaction_free);
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return FALSE;
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, response, strlen (response));
  return TRUE;
}

static void
service_credential_operation_reconcile_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  (void) path;
  WylDaemonHttpContext *ctx = user_data;
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  (void) service_credential_operation_reconcile_execute (server, msg, query,
      ctx);
}

/* Stable wire strings for the durable operation state and kind.  Status output
 * reports each record's authoritative .state field; it never infers state from
 * filesystem layout. */
static const gchar *service_credential_operation_state_string
  (WylServiceCredentialOperationState state)
{
  switch (state) {
    case WYL_SERVICE_CREDENTIAL_OPERATION_PREPARED:
      return "prepared";
    case WYL_SERVICE_CREDENTIAL_OPERATION_SERVER_COMMITTED:
      return "server_committed";
    case WYL_SERVICE_CREDENTIAL_OPERATION_PUBLICATION_PLANNED:
      return "publication_planned";
    case WYL_SERVICE_CREDENTIAL_OPERATION_PUBLICATION_PREPARED:
      return "publication_prepared";
    case WYL_SERVICE_CREDENTIAL_OPERATION_FILE_PUBLISHED:
      return "file_published";
    case WYL_SERVICE_CREDENTIAL_OPERATION_CLEANUP_REQUIRED:
      return "cleanup_required";
    case WYL_SERVICE_CREDENTIAL_OPERATION_OPERATOR_ACTION_REQUIRED:
      return "operator_action_required";
    case WYL_SERVICE_CREDENTIAL_OPERATION_TERMINAL:
      return "terminal";
    default:
      return "unknown";
  }
}

static const gchar *service_credential_operation_kind_string
  (WylServiceCredentialOperationKind kind)
{
  return kind == WYL_SERVICE_CREDENTIAL_OPERATION_ROTATE ? "rotate" : "issue";
}

/* Resolve an operation's authoritative target tenant without deriving scope
 * from its subject string. ISSUE journals carry tenant_id directly; ROTATE
 * journals inherit scope only from the old credential stored in the pinned
 * policy snapshot. */
static wyrelog_error_t
service_credential_id_matches_target (wyl_policy_store_t *store,
    const gchar *credential_id, const gchar *target_tenant,
    gboolean *out_matches)
{
  if (store == NULL || credential_id == NULL || target_tenant == NULL
      || out_matches == NULL)
    return WYRELOG_E_INVALID;
  *out_matches = FALSE;

  wyl_policy_service_credential_info_t credential = { 0 };
  wyrelog_error_t rc = wyl_policy_store_lookup_service_credential_by_id
        (store, credential_id, &credential);
  if (rc == WYRELOG_E_OK)
    *out_matches = g_strcmp0 (credential.tenant_id, target_tenant) == 0;
  wyl_policy_service_credential_info_clear (&credential);
  return rc;
}

static wyrelog_error_t
service_credential_operation_record_matches_target (wyl_policy_store_t *store,
    const WylServiceCredentialOperationRecord *record,
    const gchar *target_tenant, gboolean *out_matches)
{
  if (store == NULL || record == NULL || target_tenant == NULL
      || out_matches == NULL)
    return WYRELOG_E_INVALID;
  *out_matches = FALSE;

  if (record->kind == WYL_SERVICE_CREDENTIAL_OPERATION_ISSUE) {
    if (record->tenant_id == NULL)
      return WYRELOG_E_INVALID;
    *out_matches = g_strcmp0 (record->tenant_id, target_tenant) == 0;
    return WYRELOG_E_OK;
  }
  if (record->kind != WYL_SERVICE_CREDENTIAL_OPERATION_ROTATE
      || record->old_credential_id == NULL)
    return WYRELOG_E_INVALID;
  return service_credential_id_matches_target (store,
             record->old_credential_id, target_tenant, out_matches);
}

static const gchar *service_credential_operation_recovery_string
  (WylServiceCredentialOperationRecoveryOutcome outcome)
{
  switch (outcome) {
    case WYL_SERVICE_CREDENTIAL_OPERATION_RECOVERY_PENDING:
      return "pending";
    case WYL_SERVICE_CREDENTIAL_OPERATION_RECOVERY_TERMINAL_NO_COMMIT:
      return "terminal_no_commit";
    case WYL_SERVICE_CREDENTIAL_OPERATION_RECOVERY_CONFLICT:
      return "conflict";
    case WYL_SERVICE_CREDENTIAL_OPERATION_RECOVERY_SERVER_COMMITTED:
      return "server_committed";
    case WYL_SERVICE_CREDENTIAL_OPERATION_RECOVERY_SERVER_COMMITTED_REPLAY:
      return "server_committed_replay";
    default:
      return "unknown";
  }
}

/* Strict non-secret allow-list serializer shared by the status and recover
 * responses.  It emits ONLY the fields listed below; escrow_id, binding
 * digests, stage_identity/basename, parent_identity, actor_subject_id,
 * reservation_id, publication_receipt_id and every remediation field are
 * deliberately never serialized. */
static void
service_credential_operation_append_record_json (GString *body,
    const WylServiceCredentialOperationRecord *record)
{
  g_string_append (body, "{\"request_id\":");
  append_json_string (body, record->request_id);
  g_string_append (body, ",\"operation\":");
  append_json_string (body,
      service_credential_operation_kind_string (record->kind));
  g_string_append (body, ",\"state\":");
  append_json_string (body,
      service_credential_operation_state_string (record->state));
  g_string_append (body, ",\"destination\":");
  append_json_string (body, record->destination);
  g_string_append (body, ",\"successor_credential_id\":");
  if (record->successor_credential_id != NULL
      && record->successor_credential_id[0] != '\0')
    append_json_string (body, record->successor_credential_id);
  else
    g_string_append (body, "null");
  g_string_append_printf (body,
      ",\"expected_generation\":%" G_GUINT64_FORMAT
      ",\"successor_generation\":%" G_GUINT64_FORMAT
      ",\"created_at_us\":%" G_GINT64_FORMAT
      ",\"updated_at_us\":%" G_GINT64_FORMAT
      ",\"expires_at_us\":%" G_GINT64_FORMAT "}",
      record->expected_generation, record->successor_generation,
      record->created_at_us, record->updated_at_us, record->expires_at_us);
}

static gboolean
service_credential_operation_status_execute (SoupServer *server,
    SoupServerMessage *msg, GHashTable *query, WylDaemonHttpContext *ctx)
{
  if (ctx->profile != WYL_DAEMON_PROFILE_SYSTEM) {
    set_json_error (msg, 403,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_DENIED);
    return FALSE;
  }
  WylServiceAuthReadLease *read_lease = NULL;
  if (!service_principal_management_authorize (server, msg, query, ctx,
      "wr.service_credential.manage",
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_INVALID,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_DENIED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_FAILED,
      NULL, NULL, &read_lease))
    return FALSE;

  const gchar *target_tenant = lookup_request_tenant (query);
  wyl_policy_store_t *store = NULL;
  wyrelog_error_t rc = wyl_service_auth_read_lease_get_policy_store
        (read_lease, ctx->handle, &store);
  if (rc != WYRELOG_E_OK) {
    if (!service_management_read_release (msg, &read_lease,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_FAILED))
      return FALSE;
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
        rc == WYRELOG_E_BUSY ?
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_UNAVAILABLE :
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_FAILED);
    return FALSE;
  }

  g_autoptr (GString) out = g_string_new ("{\"version\":1,\"operations\":[");

  /* An unconfigured operation surface lists nothing rather than erroring: an
   * opt-out deployment has no durable operations to report. */
  if (ctx->operation_root != NULL && ctx->operation_root[0] != '\0') {
    WylServiceCredentialOperationStorage storage =
        WYL_SERVICE_CREDENTIAL_OPERATION_STORAGE_INIT;
    WylServiceCredentialOperationRootAnchor anchor =
        WYL_SERVICE_CREDENTIAL_OPERATION_ROOT_ANCHOR_INIT;
    WylServiceCredentialOperationStatusList list = { 0 };
    gboolean storage_opened = FALSE;
    rc = wyl_service_credential_operation_storage_open
          (ctx->operation_root, &storage);
    if (rc == WYRELOG_E_OK) {
      storage_opened = TRUE;
      rc = wyl_service_credential_operation_storage_capture_anchor (&storage,
              &anchor);
    }
    if (rc == WYRELOG_E_OK)
      rc = wyl_service_credential_operation_coordinator_status_list (&storage,
              &anchor, NULL, &list);
    if (rc == WYRELOG_E_OK) {
      gboolean first = TRUE;
      for (gsize i = 0; i < list.n_entries; i++) {
        const WylServiceCredentialOperationRecord *record =
            &list.entries[i].record;
        gboolean target_matches = FALSE;
        wyrelog_error_t match_rc =
            service_credential_operation_record_matches_target (store,
                record, target_tenant, &target_matches);
        /* A rotate whose old credential has disappeared is indistinguishable
         * from an operation outside this target and is therefore omitted. */
        if (match_rc == WYRELOG_E_NOT_FOUND)
          continue;
        if (match_rc != WYRELOG_E_OK) {
          rc = match_rc;
          break;
        }
        if (!target_matches)
          continue;
        if (!first)
          g_string_append_c (out, ',');
        first = FALSE;
        service_credential_operation_append_record_json (out, record);
      }
    }
    wyl_service_credential_operation_status_list_clear (&list);
    if (storage_opened)
      wyl_service_credential_operation_storage_clear (&storage);
    wyl_service_credential_operation_root_anchor_clear (&anchor);
    if (rc != WYRELOG_E_OK) {
      if (!service_management_read_release (msg, &read_lease,
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_FAILED))
        return FALSE;
      guint status;
      const gchar *err;
      switch (rc) {
        case WYRELOG_E_CANCELLED:
        case WYRELOG_E_BUSY:
          status = 503;
          err = WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_UNAVAILABLE;
          break;
        case WYRELOG_E_INVALID:
          status = 400;
          err = WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_INVALID;
          break;
        default:
          status = 500;
          err = WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_FAILED;
          break;
      }
      set_json_error (msg, status, err);
      return FALSE;
    }
  }

  g_string_append (out, "]}");
  if (!service_management_read_release (msg, &read_lease,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_STATUS_FAILED))
    return FALSE;
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY,
      out->str, out->len);
  return TRUE;
}

static void
service_credential_operation_status_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  WylDaemonHttpContext *ctx = user_data;
  /* libsoup routes on longest-prefix.  The bare collection handler owns ONLY
   * "/service-credential-operations": "/reconcile" and "/recover" carry their
   * own more-specific handlers, so anything else under this prefix is unknown
   * and must 404 rather than be silently served. */
  if (g_strcmp0 (path, "/service-credential-operations") != 0) {
    set_json_error (msg, 404, "not_found");
    return;
  }
  if (g_strcmp0 (soup_server_message_get_method (msg), "GET") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  (void) service_credential_operation_status_execute (server, msg, query, ctx);
}

/* Parses {"version":"1","request_id":"<canonical id>"}.  The request_id string
 * is returned unvalidated; the caller applies the canonical KSUID check. */
static gboolean
service_credential_operation_recover_parse_request (const gchar *json,
    gchar **out_request_id)
{
  if (json == NULL || out_request_id == NULL)
    return FALSE;
  *out_request_id = NULL;
  const gchar *p = skip_ascii_spaces (json);
  if (*p++ != '{')
    return FALSE;

  g_autofree gchar *key = NULL;
  g_autofree gchar *version = NULL;
  if (!service_credential_operation_reconcile_parse_json_string (&p, &key)
      || g_strcmp0 (key, "version") != 0)
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != ':')
    return FALSE;
  if (!service_credential_operation_reconcile_parse_json_string (&p, &version)
      || g_strcmp0 (version, "1") != 0)
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != ',')
    return FALSE;

  g_clear_pointer (&key, g_free);
  g_autofree gchar *request_id = NULL;
  if (!service_credential_operation_reconcile_parse_json_string (&p, &key)
      || g_strcmp0 (key, "request_id") != 0)
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != ':')
    return FALSE;
  if (!service_credential_operation_reconcile_parse_json_string (&p,
      &request_id))
    return FALSE;
  p = skip_ascii_spaces (p);
  if (*p++ != '}')
    return FALSE;
  if (*skip_ascii_spaces (p) != '\0')
    return FALSE;
  *out_request_id = g_steal_pointer (&request_id);
  return TRUE;
}

static gboolean
service_credential_operation_recover_execute (SoupServer *server,
    SoupServerMessage *msg, GHashTable *query, WylDaemonHttpContext *ctx)
{
  if (ctx->profile != WYL_DAEMON_PROFILE_SYSTEM) {
    set_json_error (msg, 403,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_DENIED);
    return FALSE;
  }
  g_auto (WylDaemonAuthContext) auth = { 0 };
  g_autofree gchar *actor = NULL;
  g_autoptr (WylSession) session = NULL;
  gint64 guard_timestamp = 0;
  g_autofree gchar *guard_loc_class = NULL;
  gint64 guard_risk = 0;
  if (!service_principal_management_authorize_session (server, msg, query, ctx,
      "wr.service_credential.manage",
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_INVALID,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_DENIED,
      WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_FAILED,
      &auth, &actor, &session, &guard_timestamp, &guard_loc_class,
      &guard_risk, NULL))
    return FALSE;

  const gchar *target_tenant = lookup_request_tenant (query);

  g_autofree gchar *body = NULL;
  if (!request_body_dup (msg, 4096, &body)) {
    set_json_error (msg, 400,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_INVALID);
    return FALSE;
  }
  g_autofree gchar *request_id = NULL;
  if (!service_credential_operation_recover_parse_request (body, &request_id)
      || !wyl_service_credential_operation_coordinator_request_id_is_valid
        (request_id)) {
    set_json_error (msg, 400,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_INVALID);
    return FALSE;
  }

  /* An unconfigured operation surface has nothing to recover. */
  if (ctx->operation_root == NULL || ctx->operation_root[0] == '\0') {
    set_json_error (msg, 404,
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_NOT_FOUND);
    return FALSE;
  }

  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_OPERATION_RECOVER, &write);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
        rc == WYRELOG_E_BUSY ?
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_UNAVAILABLE :
        WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_FAILED);
    return FALSE;
  }

  WylManagementReauthorization reauthorization = {
    .ctx = ctx,
    .handle = ctx->handle,
    .session = session,
    .session_id = auth.session_id,
    .actor = actor,
    .expected_session_tenant = WYL_TENANT_DEFAULT,
    .action = "wr.service_credential.manage",
    .target_tenant = target_tenant,
    .decision_request_id = ensure_request_id_header (msg),
    .require_mfa = TRUE,
    .guard_timestamp = guard_timestamp,
    .guard_loc_class = guard_loc_class,
    .guard_risk = guard_risk,
  };
  rc = management_reauthorize_inside_write (&reauthorization, actor);
  if (rc != WYRELOG_E_OK) {
    if (rc == WYRELOG_E_AUTH || rc == WYRELOG_E_POLICY)
      set_json_error (msg, 403,
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_DENIED);
    else if (rc == WYRELOG_E_NOT_FOUND)
      set_json_error (msg, 404,
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_NOT_FOUND);
    else
      set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
          rc == WYRELOG_E_BUSY ?
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_UNAVAILABLE :
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_FAILED);
    return FALSE;
  }

  WylServiceCredentialOperationStorage storage =
      WYL_SERVICE_CREDENTIAL_OPERATION_STORAGE_INIT;
  WylServiceCredentialOperationRootAnchor anchor =
      WYL_SERVICE_CREDENTIAL_OPERATION_ROOT_ANCHOR_INIT;
  WylServiceCredentialOperationCoordinatorLock lock =
      WYL_SERVICE_CREDENTIAL_OPERATION_COORDINATOR_LOCK_INIT;
  WylServiceCredentialOperationRecord probe =
      WYL_SERVICE_CREDENTIAL_OPERATION_RECORD_INIT;
  WylServiceCredentialOperationRecord record =
      WYL_SERVICE_CREDENTIAL_OPERATION_RECORD_INIT;
  WylServiceCredentialOperationRecoveryOutcome outcome =
      WYL_SERVICE_CREDENTIAL_OPERATION_RECOVERY_PENDING;
  gboolean storage_opened = FALSE;
  gboolean lock_acquired = FALSE;
  rc = wyl_service_credential_operation_storage_open
        (ctx->operation_root, &storage);
  if (rc == WYRELOG_E_OK) {
    storage_opened = TRUE;
    wyl_daemon_policy_write_observe_cleanup_resource (&write,
        WYL_DAEMON_POLICY_WRITE_OBSERVED_OPERATION_STORAGE);
    rc = wyl_service_credential_operation_storage_capture_anchor (&storage,
            &anchor);
  }

  /* Resolve the operation target while the service WRITE lease is held but
   * before acquiring the operation lifecycle lock or checkpointing. Unknown,
   * unreadable, and cross-target records collapse to one uniform 404. */
  if (rc == WYRELOG_E_OK) {
    wyrelog_error_t probe_rc =
        wyl_service_credential_operation_coordinator_load (&storage, &anchor,
            request_id, &probe);
    gboolean target_matches = FALSE;
    if (probe_rc == WYRELOG_E_OK)
      probe_rc = service_credential_operation_record_matches_target
            (write.store, &probe, target_tenant, &target_matches);
    wyl_service_credential_operation_record_clear (&probe);
    if (probe_rc != WYRELOG_E_OK || !target_matches) {
      set_json_error (msg, 404,
          WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_NOT_FOUND);
      if (storage_opened)
        wyl_service_credential_operation_storage_clear (&storage);
      wyl_service_credential_operation_root_anchor_clear (&anchor);
      return FALSE;
    }
  }

  if (rc == WYRELOG_E_OK) {
    rc = wyl_service_credential_operation_coordinator_lock_acquire (&storage,
            &anchor, request_id, &lock);
    if (rc == WYRELOG_E_OK) {
      lock_acquired = TRUE;
      wyl_daemon_policy_write_observe_cleanup_resource (&write,
          WYL_DAEMON_POLICY_WRITE_OBSERVED_OPERATION_LOCK);
    }
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_service_credential_operation_coordinator_recover (&storage,
            &anchor, write.store, NULL, request_id,
            g_get_real_time (), &outcome, &record);
  if (lock_acquired)
    wyl_service_credential_operation_coordinator_lock_release (&storage,
        &anchor, &lock);

  g_autoptr (GString) out = NULL;
  if (rc == WYRELOG_E_OK) {
    out = g_string_new (NULL);
    service_credential_operation_append_record_json (out, &record);
    /* Splice the classified recovery outcome into the operation object. */
    g_string_truncate (out, out->len - 1);
    g_string_append (out, ",\"recovery\":");
    append_json_string (out,
        service_credential_operation_recovery_string (outcome));
    g_string_append_c (out, '}');
  }

  wyl_service_credential_operation_record_clear (&record);
  if (storage_opened)
    wyl_service_credential_operation_storage_clear (&storage);
  wyl_service_credential_operation_root_anchor_clear (&anchor);
  rc = wyl_daemon_policy_write_record_primary (&write, rc);

  gboolean served = FALSE;
  if (rc == WYRELOG_E_OK) {
    if (!wyl_daemon_policy_write_prepare_success_response (msg))
      return FALSE;
    attach_request_id_header (msg);
    soup_server_message_set_status (msg, 200, NULL);
    soup_server_message_set_response (msg, "application/json",
        SOUP_MEMORY_COPY, out->str, out->len);
    served = TRUE;
  } else {
    guint status;
    const gchar *err;
    switch (rc) {
      case WYRELOG_E_NOT_FOUND:
        status = 404;
        err = WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_NOT_FOUND;
        break;
      case WYRELOG_E_INVALID:
        status = 400;
        err = WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_INVALID;
        break;
      case WYRELOG_E_POLICY:
        status = 403;
        err = WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_DENIED;
        break;
      case WYRELOG_E_CANCELLED:
      case WYRELOG_E_BUSY:
        status = 503;
        err = WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_UNAVAILABLE;
        break;
      default:
        status = 500;
        err = WYL_DAEMON_ERR_SERVICE_CREDENTIAL_OPERATION_RECOVER_FAILED;
        break;
    }
    set_json_error (msg, status, err);
  }
  return served;
}

static void
service_credential_operation_recover_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  WylDaemonHttpContext *ctx = user_data;
  /* libsoup routes on longest-prefix.  This handler owns ONLY the exact
   * "/service-credential-operations/recover"; any deeper subpath is unknown
   * and must 404 rather than be silently served. */
  if (g_strcmp0 (path, "/service-credential-operations/recover") != 0) {
    set_json_error (msg, 404, "not_found");
    return;
  }
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  (void) service_credential_operation_recover_execute (server, msg, query, ctx);
}
#endif /* WYL_HAS_FACT_STORE */

static void
mfa_enroll_start_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylHumanLifecycleLease) lifecycle = wyl_handle_human_lifecycle_acquire (ctx->handle);
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  ctx->mfa_enroll_start_handler_entries++;
  g_mutex_unlock (&ctx->lock);
#endif
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  g_auto (WylDaemonAuthContext) auth = { 0 };
  if (!mfa_enroll_authorize (server, msg, query, ctx, &auth))
    return;
  g_autofree gchar *body = NULL;
  if (!mfa_enroll_request_body_dup (msg, 4096, &body)) {
    set_json_error (msg, 400, "invalid_mfa_enroll_request");
    return;
  }
  const gchar *member_names[] = { "subject" };
  gchar *member_values[1] = { NULL };
  if (!mfa_enroll_parse_json_object (body, member_names, member_values, 1)) {
    set_json_error (msg, 400, "invalid_mfa_enroll_request");
    return;
  }
  g_autofree gchar *subject = member_values[0];
  if (subject[0] == '\0') {
    set_json_error (msg, 400, "invalid_mfa_enroll_request");
    return;
  }
  if (!mfa_enroll_subject_exists (wyl_handle_get_policy_store (ctx->handle),
      subject)) {
    set_json_error (msg, 404, "mfa_enroll_subject_not_found");
    return;
  }

  WylMfaEnrollChallenge *challenge = g_new0 (WylMfaEnrollChallenge, 1);
  if (new_token_id_string (&challenge->challenge) != WYRELOG_E_OK ||
      wyl_totp_generate_seed (challenge->secret, sizeof challenge->secret,
      NULL) != WYRELOG_E_OK) {
    wyl_mfa_enroll_challenge_free (challenge);
    set_json_error (msg, 500, "mfa_enroll_failed");
    return;
  }
  challenge->session_id = g_strdup (auth.session_id);
  challenge->actor = g_strdup (auth.actor);
  challenge->subject = g_strdup (subject);
  challenge->expires_at_monotonic_us = g_get_monotonic_time () +
      WYL_DAEMON_MFA_ENROLL_TTL_SECONDS * G_USEC_PER_SEC;
  g_autoptr (WylSensitiveChar) base32 = NULL;
  if (wyl_totp_base32_encode (challenge->secret, sizeof challenge->secret,
      &base32, NULL) != WYRELOG_E_OK) {
    wyl_mfa_enroll_challenge_free (challenge);
    set_json_error (msg, 500, "mfa_enroll_failed");
    return;
  }
  g_autoptr (WylSensitiveChar) uri = mfa_enroll_build_otpauth_uri (subject,
          base32);
  g_autofree gchar *challenge_id = g_strdup (challenge->challenge);
  g_mutex_lock (&ctx->lock);
  WylMfaChallengePrune prune = {
    .actor = auth.actor,
    .session_id = auth.session_id,
    .now_monotonic_us = g_get_monotonic_time (),
  };
  g_hash_table_foreach_remove (ctx->mfa_enroll_challenges,
      wyl_mfa_enroll_challenge_should_remove, &prune);
  g_hash_table_replace (ctx->mfa_enroll_challenges,
      g_strdup (challenge->challenge), challenge);
  g_mutex_unlock (&ctx->lock);

  g_autoptr (GString) response = g_string_new ("{\"challenge\":");
  append_json_string (response, challenge_id);
  g_string_append (response, ",\"otpauth_uri\":");
  append_json_string (response, uri);
  g_string_append (response, ",\"secret_base32\":");
  append_json_string (response, base32);
  g_string_append_c (response, '}');
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY,
      response->str, response->len);
  sodium_memzero (response->str, response->len);
}

static void
mfa_enroll_confirm_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylHumanLifecycleLease) lifecycle = wyl_handle_human_lifecycle_acquire (ctx->handle);
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  ctx->mfa_enroll_confirm_handler_entries++;
  g_mutex_unlock (&ctx->lock);
#endif
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  g_auto (WylDaemonAuthContext) auth = { 0 };
  if (!mfa_enroll_authorize (server, msg, query, ctx, &auth))
    return;
  g_autoptr (WylSensitiveChar) body = NULL;
  if (!mfa_enroll_request_body_dup (msg, 4096, &body)) {
    set_json_error (msg, 400, "invalid_mfa_enroll_request");
    return;
  }
  const gchar *member_names[] = { "challenge", "code" };
  gchar *member_values[2] = { NULL, NULL };
  if (!mfa_enroll_parse_json_object (body, member_names, member_values, 2)) {
    set_json_error (msg, 400, "invalid_mfa_enroll_request");
    return;
  }
  g_autofree gchar *challenge_id = member_values[0];
  g_autoptr (WylSensitiveChar) code_text = member_values[1];
  if (strlen (challenge_id) > 128 || !mfa_code_is_well_formed (code_text)) {
    set_json_error (msg, 400, "invalid_mfa_enroll_request");
    return;
  }

  gpointer stolen_key = NULL;
  WylMfaEnrollChallenge *challenge = NULL;
  gboolean challenge_authorized = FALSE;
  g_mutex_lock (&ctx->lock);
  challenge = g_hash_table_lookup (ctx->mfa_enroll_challenges, challenge_id);
  if (challenge != NULL && challenge->expires_at_monotonic_us <=
      g_get_monotonic_time ()) {
    g_hash_table_remove (ctx->mfa_enroll_challenges, challenge_id);
    challenge = NULL;
  } else if (challenge != NULL &&
      g_strcmp0 (challenge->session_id, auth.session_id) == 0 &&
      g_strcmp0 (challenge->actor, auth.actor) == 0) {
    challenge_authorized = TRUE;
    g_hash_table_steal_extended (ctx->mfa_enroll_challenges, challenge_id,
        &stolen_key, (gpointer *) &challenge);
  }
  g_mutex_unlock (&ctx->lock);
  g_free (stolen_key);
  if (!challenge_authorized) {
    set_json_error (msg, 401, "invalid_mfa_enroll_challenge");
    return;
  }
  guint code = (guint) g_ascii_strtoull (code_text, NULL, 10);
  guint64 matched_step = 0;
  gint64 now = g_get_real_time () / G_USEC_PER_SEC;
  if (!wyl_totp_code_matches (challenge->secret, sizeof challenge->secret,
      now, code, &matched_step, NULL)) {
    wyl_mfa_enroll_challenge_free (challenge);
    set_json_error (msg, 401, "invalid_mfa_enroll_code");
    return;
  }

  wyrelog_error_t rc = WYRELOG_E_INTERNAL;
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  WylTotpEnrollment enrollment = { 0 };
  enrollment.subject_id = g_strdup (challenge->subject);
  memcpy (enrollment.secret, challenge->secret, sizeof enrollment.secret);
  enrollment.last_verified_step = (gint64) matched_step;
  enrollment.enrolled_at = now;
  WylMfaEnrollmentMutation mutation = {
    .enrollment = &enrollment,
    .actor = auth.actor,
    .request_id = ensure_request_id_header (msg),
    .audit_origin = "wyrelogd",
    .require_existing_subject = TRUE,
    .reject_existing_enrollment = TRUE,
  };
  rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_MFA_CONFIRM, &write);
  if (rc == WYRELOG_E_OK) {
    g_autoptr (WylEngineSession) engine_session =
        wyl_engine_session_acquire (ctx->handle);
    if (engine_session == NULL)
      rc = WYRELOG_E_BUSY;
    else {
      wyl_daemon_policy_write_observe_cleanup_resource (&write,
          WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE);
      rc = wyl_engine_session_run_committed_publication (engine_session,
              wyl_mfa_enrollment_mutate, &mutation,
              verify_mfa_enrollment_publication, &mutation, NULL, NULL, NULL);
    }
    g_clear_pointer (&engine_session, wyl_engine_session_release);
  }
  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
    rc = wyl_daemon_policy_write_record_primary (&write, rc);
#ifdef WYL_HAS_AUDIT
  if (rc == WYRELOG_E_OK) {
    wyrelog_error_t mirror_rc =
        wyl_handle_load_policy_store_audit_events (ctx->handle);
    mark_runtime_audit_degraded (ctx->runtime, mirror_rc);
  }
#endif
  wyl_mfa_enrollment_mutation_clear (&mutation);
  wyl_totp_enrollment_clear (&enrollment);
  wyl_mfa_enroll_challenge_free (challenge);
  if (rc != WYRELOG_E_OK) {
    guint status = rc == WYRELOG_E_NOT_FOUND ? 404 :
        rc == WYRELOG_E_CONFLICT ? 409 : 500;
    const gchar *error = rc == WYRELOG_E_NOT_FOUND ?
        "mfa_enroll_subject_not_found" : rc == WYRELOG_E_CONFLICT ?
        "mfa_already_enrolled" : "mfa_enroll_failed";
    set_json_error (msg, status, error);
    return;
  }
  set_json_ok (msg);
}

static void
login_handler (SoupServer *server, SoupServerMessage *msg, const char *path,
    GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;

  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylHumanLifecycleLease) lifecycle = wyl_handle_human_lifecycle_acquire (ctx->handle);
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  ctx->login_handler_entries++;
  g_mutex_unlock (&ctx->lock);
#endif

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *username = NULL;
  const gchar *tenant = WYL_TENANT_DEFAULT;
  const gchar *skip_mfa = NULL;
  const gchar *password = NULL;
  if (query != NULL) {
    username = g_hash_table_lookup (query, "username");
    if (g_hash_table_contains (query, "tenant"))
      tenant = g_hash_table_lookup (query, "tenant");
    skip_mfa = g_hash_table_lookup (query, "skip_mfa");
    password = g_hash_table_lookup (query, "password");
  }
  if (username == NULL || username[0] == '\0') {
    set_json_error (msg, 400, "invalid_login_request");
    return;
  }
  if (tenant == NULL || tenant[0] == '\0' || !tenant_is_active (ctx, tenant)) {
    set_json_error (msg, 400, tenant_is_known (ctx, tenant) ?
        WYL_DAEMON_ERR_TENANT_SEALED : WYL_DAEMON_ERR_TENANT_INVALID);
    return;
  }
  if (password != NULL) {
    set_json_error (msg, 400, "invalid_login_request");
    return;
  }
  gboolean skip_mfa_requested = FALSE;
  if (skip_mfa != NULL) {
    if (g_strcmp0 (skip_mfa, "true") == 0 || g_strcmp0 (skip_mfa, "1") == 0)
      skip_mfa_requested = TRUE;
    else if (g_strcmp0 (skip_mfa, "false") != 0
        && g_strcmp0 (skip_mfa, "0") != 0) {
      set_json_error (msg, 400, "invalid_login_request");
      return;
    }
  }
  if (skip_mfa_requested
      && !wyl_daemon_http_message_has_actual_loopback_transport (msg)) {
    set_json_error (msg, 403, "login_denied");
    return;
  }
  WylHandle *handle = ctx->handle;
  g_autoptr (wyl_login_req_t) login = wyl_login_req_new ();
  wyl_login_req_set_username (login, username);
  wyl_login_req_set_tenant (login, tenant);
  wyl_login_req_set_skip_mfa (login, skip_mfa_requested);
  wyl_login_req_set_request_id (login, ensure_request_id_header (msg));

  g_autoptr (WylSession) session = NULL;
  wyrelog_error_t rc = wyl_session_login (handle, login, &session);
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, "invalid_login_request");
    return;
  }
  if (rc == WYRELOG_E_POLICY) {
    set_json_error (msg, 403, "login_denied");
    return;
  }
  if (rc != WYRELOG_E_OK || session == NULL) {
    set_json_error (msg, 500, "login_failed");
    return;
  }

  g_autofree gchar *session_id = wyl_session_dup_id_string (session);
  g_autoptr (WylSensitiveChar) session_token = new_session_token ();
  g_autofree gchar *session_tenant = wyl_session_dup_tenant (session);
  if (session_id == NULL) {
    set_json_error (msg, 500, "login_failed");
    return;
  }
  if (session_tenant == NULL || session_tenant[0] == '\0') {
    set_json_error (msg, 500, "login_failed");
    return;
  }
  const gchar *principal_state =
      skip_mfa_requested ? "authenticated" : "mfa_required";
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *refresh_token = NULL;
  if (skip_mfa_requested) {
    rc = issue_login_access_token (ctx, session_id, session, username,
            session_tenant, principal_state, &access_token);
    if (rc == WYRELOG_E_OK)
      rc = issue_refresh_token (ctx, session, session_id, username,
              session_tenant, &refresh_token);
    if (rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, "login_failed");
      return;
    }
  }

  if (!wyl_daemon_http_context_store_session (ctx, session_token, session)) {
    set_json_error (msg, 500, "login_failed");
    return;
  }

  g_autofree gchar *body = build_login_json (session_token, username,
          session_tenant, principal_state, access_token, refresh_token);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body, strlen (body));
}

/*
 * Exactly six ASCII digits 0-9.  Returns FALSE for NULL, any other
 * length, any non-digit byte, leading sign, or whitespace.  The
 * validator (commit 3) re-checks this with strnlen for defense in
 * depth; this is the HTTP-layer's first-line shape gate so the
 * route can emit invalid_mfa_request without ever touching the
 * policy store or the session registry.
 */
static gboolean
mfa_code_is_well_formed (const gchar *code)
{
  if (code == NULL)
    return FALSE;
  for (gsize i = 0; i < 6; i++) {
    if (code[i] < '0' || code[i] > '9')
      return FALSE;
  }
  return code[6] == '\0';
}

/*
 * Look up the current principal_state for |subject_id| in the
 * handle-owned policy store.  Returns NULL when the subject has no
 * principal_state row (a fail-closed signal: the caller may not
 * proceed without an explicit row).  Caller frees the returned string
 * with g_free / g_autofree.
 *
 * Issue #331 commit 5: migrated off the historical foreach-based two-
 * step lookup (which iterated the entire principal_states table) onto
 * the single-row accessor wyl_policy_store_get_principal_state.  The
 * accessor distinguishes "no row" (out_found=FALSE, returns OK) from
 * "iteration error" (returns non-OK) via the explicit |out_found|
 * boolean, so we surface the same NULL-on-miss-or-fault semantics to
 * the caller without ambiguity.
 */
static gchar *
mfa_lookup_principal_state (WylHandle *handle, const gchar *subject_id)
{
  if (handle == NULL || subject_id == NULL || subject_id[0] == '\0')
    return NULL;
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  if (store == NULL)
    return NULL;
  gchar *state = NULL;
  gboolean found = FALSE;
  if (wyl_policy_store_get_principal_state (store, subject_id, &state,
      &found) != WYRELOG_E_OK) {
    g_clear_pointer (&state, g_free);
    return NULL;
  }
  if (!found) {
    /* Defensive: get_principal_state already wrote NULL on miss, but
     * the contract is "NULL on no-row" and we want a single belt-and-
     * braces clear here too. */
    g_clear_pointer (&state, g_free);
    return NULL;
  }
  return state;
}

static void
mfa_verify_handler (SoupServer *server, SoupServerMessage *msg,
    const char *path, GHashTable *query, gpointer user_data)
{
  (void) path;
  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylHumanLifecycleLease) lifecycle = wyl_handle_human_lifecycle_acquire (ctx->handle);
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  ctx->mfa_verify_handler_entries++;
  g_mutex_unlock (&ctx->lock);
#endif

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *session_token = NULL;
  const gchar *code = NULL;
  /* MFA proofs and their challenge token are credentials. Keep both out of
   * request targets (which commonly reach access logs) and accept exactly a
   * strict JSON object in the request body. */
  if (query != NULL && g_hash_table_size (query) != 0) {
    set_json_error (msg, 400, "invalid_mfa_request");
    return;
  }
  SoupMessageHeaders *request_headers =
      soup_server_message_get_request_headers (msg);
  const gchar *content_type = soup_message_headers_get_one (request_headers,
          "Content-Type");
  g_autofree gchar *media_type = content_type != NULL
      ? g_ascii_strdown (content_type, -1) : NULL;
  if (media_type == NULL ||
      !(g_str_has_prefix (media_type, "application/json") &&
      (media_type[16] == '\0' || media_type[16] == ';' ||
      g_ascii_isspace (media_type[16])))) {
    set_json_error (msg, 400, "invalid_mfa_request");
    return;
  }
  static const WylDaemonHttpStrictJsonField fields[] = {
    {"session_token", WYL_SESSION_TOKEN_LENGTH,
     WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    {"code", 6, WYL_DAEMON_HTTP_STRICT_JSON_STRING},
  };
  g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
  if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 1024,
      fields, G_N_ELEMENTS (fields), values)) {
    set_json_error (msg, 400, "invalid_mfa_request");
    return;
  }
  g_autoptr (WylSensitiveChar) owned_session_token =
      g_steal_pointer (&values[0]);
  g_autoptr (WylSensitiveChar) owned_code = g_steal_pointer (&values[1]);
  session_token = owned_session_token;
  code = owned_code;

  /*
   * F5 (enumeration): a missing or empty session_token funnels into
   * the same uniform mfa_auth_required surface that any non-resolving
   * token uses below.  An unauthenticated probe must not be able to
   * distinguish "no token" from "wrong token" from "stale token".
   */
  if (session_token == NULL || session_token[0] == '\0') {
    set_json_error (msg, 401, "mfa_auth_required");
    return;
  }

  /*
   * F2 (secret echo): the code is shape-validated before any policy
   * store work, and never logged, audited, or echoed in the response
   * body.  set_json_error emits only the error code.
   */
  if (!mfa_code_is_well_formed (code)) {
    set_json_error (msg, 400, "invalid_mfa_request");
    return;
  }

  g_autoptr (WylSession) session =
      wyl_daemon_http_ref_session (server, session_token);
  if (session == NULL) {
    set_json_error (msg, 401, "mfa_auth_required");
    return;
  }

  g_autofree gchar *username = wyl_session_dup_username (session);
  g_autofree gchar *session_tenant = wyl_session_dup_tenant (session);
  if (username == NULL || username[0] == '\0' || session_tenant == NULL ||
      session_tenant[0] == '\0') {
    set_json_error (msg, 401, "mfa_auth_required");
    return;
  }

  /*
   * Tenant gate.  Mirror /auth/login: if the session's tenant has
   * been sealed (or, defensively, removed) between login and verify,
   * fail closed with the canonical tenant-gate code.
   */
  if (!tenant_is_active (ctx, session_tenant)) {
    set_json_error (msg, 400, tenant_is_known (ctx, session_tenant) ?
        WYL_DAEMON_ERR_TENANT_SEALED : WYL_DAEMON_ERR_TENANT_INVALID);
    return;
  }

  /*
   * Principal-state gate.  The session's authoritative principal_state
   * lives in the policy store keyed by subject_id.  We require the
   * subject to be in mfa_required to proceed.  Three cases:
   *   - locked   -> 429 mfa_locked (issue #331 spec).
   *   - other    -> 401 mfa_auth_required, uniform (F5).
   *   - mfa_required -> proceed below.
   * Note: this lookup is the only place an unauthenticated probe can
   * influence behaviour via the session_token, and the leak surface is
   * already bounded by the live-session gate above.
   */
  g_autofree gchar *principal_state =
      mfa_lookup_principal_state (ctx->handle, username);
  if (g_strcmp0 (principal_state, "locked") == 0) {
    set_json_error (msg, 429, "mfa_locked");
    return;
  }
  gint64 local_reauth_epoch = 0;
  gboolean local_reauth_epoch_found = FALSE;
  if (g_strcmp0 (principal_state, "authenticated") == 0)
    (void) wyl_policy_store_get_principal_authn_epoch
      (wyl_handle_get_policy_store (ctx->handle), username,
        &local_reauth_epoch, &local_reauth_epoch_found);
  gboolean local_reauth = g_strcmp0 (principal_state, "authenticated") == 0
      && wyl_session_reauth_pending_private (session)
      && wyl_session_reauth_expected_epoch_private (session) > 0
      && local_reauth_epoch_found
      && local_reauth_epoch ==
      wyl_session_reauth_expected_epoch_private (session);
  if (g_strcmp0 (principal_state, "mfa_required") != 0 && !local_reauth) {
    set_json_error (msg, 401, "mfa_auth_required");
    return;
  }

  /*
   * Resolve the validator the daemon installed on this handle.  The
   * route refuses to mint tokens if no validator has been registered
   * - a misconfigured daemon must fail closed rather than fail open.
   */
  gpointer validator_user_data = NULL;
  WylMfaValidator validator =
      wyl_handle_get_mfa_validator (ctx->handle, &validator_user_data);
  if (validator == NULL) {
    set_json_error (msg, 500, "mfa_verify_failed");
    return;
  }

  /*
   * Drive the proof-bearing FSM primitive.  The boundary binds the verify
   * to THE session's subject (F5 cross-session takeover defense): we never
   * accept a subject query parameter here, and the validator only sees the
   * session-derived username.  On success, the FSM is advanced to
   * AUTHENTICATED before we return, mirroring login_handler's order.
   *
   * The PUBLISHING boundary, not the public wyl_session_mfa_verify_with_proof:
   * the registered validator consumes the proof and publishes the principal
   * transition in one transaction (issue #751), so the boundary must not
   * drive a second transition afterwards.
   */
  wyrelog_error_t rc = wyl_session_mfa_verify_with_publishing_validator
        (ctx->handle, session, code, validator, validator_user_data);
  if (rc == WYRELOG_E_INVALID) {
    set_json_error (msg, 400, "invalid_mfa_request");
    return;
  }
  if (rc == WYRELOG_E_POLICY) {
    /*
     * The validator funnels enrollment-missing, wrong-code, and
     * replay through the same WYRELOG_E_POLICY (commit 3 contract).
     * The HTTP layer differentiates enrollment_required vs
     * mfa_invalid by inspecting the totp_enrollment row separately
     * (issue #331 decision 7).  This is the only place the
     * enrollment-vs-no-enrollment bit is surfaced to the caller.
     */
    wyl_policy_store_t *store = wyl_handle_get_policy_store (ctx->handle);
    if (store == NULL) {
      set_json_error (msg, 500, "mfa_verify_failed");
      return;
    }
    WylTotpEnrollment enr = { 0 };
    gboolean found = FALSE;
    wyrelog_error_t lookup_rc =
        wyl_policy_store_totp_enrollment_lookup (store, username, &enr,
            &found);
    wyl_totp_enrollment_clear (&enr);
    if (lookup_rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, "mfa_verify_failed");
      return;
    }
    if (found) {
      /* A wrong code can itself cross the durable lockout threshold.
       * Report that newly locked state on this request, not only on the
       * next request's pre-validation state check.  A failed/missing
       * state lookup remains a generic failure and never guesses that the
       * principal is locked. */
      g_autofree gchar *failed_state =
          mfa_lookup_principal_state (ctx->handle, username);
      if (failed_state == NULL) {
        set_json_error (msg, 500, "mfa_verify_failed");
        return;
      }
      if (g_strcmp0 (failed_state, "locked") == 0) {
        set_json_error (msg, 429, "mfa_locked");
        return;
      }
    }
    set_json_error (msg, 401, found ? "mfa_invalid" : "enrollment_required");
    return;
  }
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "mfa_verify_failed");
    return;
  }

  /*
   * FSM has advanced to AUTHENTICATED.  Mint access + refresh tokens
   * in the same order as login_handler's skip_mfa path so the wire
   * shape is identical between "login with skip_mfa" and "login then
   * verify".  Store the session-token registry row only after both
   * tokens succeed.
   */
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *refresh_token = NULL;
  g_autofree gchar *session_id = wyl_session_dup_id_string (session);
  rc = issue_login_access_token (ctx, session_id, session, username,
          session_tenant, "authenticated", &access_token);
  if (rc == WYRELOG_E_OK)
    rc = issue_refresh_token (ctx, session, session_id, username,
            session_tenant, &refresh_token);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "mfa_verify_failed");
    return;
  }
  if (!wyl_daemon_http_context_store_session (ctx, session_token, session)) {
    set_json_error (msg, 500, "mfa_verify_failed");
    return;
  }

  g_autofree gchar *body = build_login_json (session_token, username,
          session_tenant, "authenticated", access_token, refresh_token);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body, strlen (body));
}

static gint64
human_refresh_now_locked (WylDaemonHttpContext *ctx)
{
#ifndef WYL_TEST_DAEMON_HTTP
  (void) ctx;
#endif
#ifdef WYL_TEST_DAEMON_HTTP
  if (ctx->refresh_clock_injected)
    return ctx->refresh_clock_now;
#endif
  return g_get_real_time () / G_USEC_PER_SEC;
}

#ifdef WYL_TEST_DAEMON_HTTP
static gboolean
human_refresh_test_latch_reach (WylDaemonHttpContext *ctx,
    WylDaemonRefreshPhase phase)
{
  WylHumanRefreshTestLatch *latch = &ctx->refresh_latch;
  g_autoptr (GMutexLocker) locker = g_mutex_locker_new (&latch->mutex);
  if (!latch->armed || latch->phase != phase) {
    return TRUE;
  }
  guint64 generation = latch->generation;
  latch->entered = TRUE;
  g_cond_broadcast (&latch->changed);
  gint64 deadline = g_get_monotonic_time () + 10 * G_USEC_PER_SEC;
  while (latch->armed && latch->generation == generation && !latch->released)
    if (!g_cond_wait_until (&latch->changed, &latch->mutex, deadline)) {
      latch->armed = FALSE;
      g_cond_broadcast (&latch->changed);
      return FALSE;
    }
  gboolean released = latch->generation == generation && latch->released;
  return released;
}

static gboolean
human_refresh_test_fault_take (WylDaemonHttpContext *ctx,
    WylDaemonRefreshFault fault)
{
  g_mutex_lock (&ctx->lock);
  gboolean taken = ctx->refresh_fault == fault;
  if (taken)
    ctx->refresh_fault = WYL_DAEMON_REFRESH_FAULT_NONE;
  g_mutex_unlock (&ctx->lock);
  return taken;
}
#endif

static wyrelog_error_t
prepare_human_access_candidate (WylHumanRefreshClaim *claim,
    gint64 issued_at, WylHumanAccessCandidate *candidate)
{
  WylDaemonHttpContext *ctx = claim->ctx;
#ifdef WYL_TEST_DAEMON_HTTP
  if (human_refresh_test_fault_take (ctx,
      WYL_DAEMON_REFRESH_FAULT_ACCESS_PREPARE))
    return WYRELOG_E_INTERNAL;
#endif
  guint8 secret[WYL_DAEMON_JWT_KEY_LEN];
  g_mutex_lock (&ctx->lock);
  gboolean current = ctx->access_token_secret_ready
      && ctx->auth_epoch == claim->auth_epoch
      && ctx->key_epoch == claim->key_epoch
      && g_strcmp0 (ctx->access_token_key_id, claim->key_id) == 0;
  if (current) {
    memcpy (secret, ctx->access_token_secret, sizeof secret);
  }
  g_mutex_unlock (&ctx->lock);
  if (!current)
    return WYRELOG_E_POLICY;

  g_autofree gchar *jti = NULL;
  wyrelog_error_t rc = new_token_id_string (&jti);
  if (rc != WYRELOG_E_OK) {
    sodium_memzero (secret, sizeof secret);
    return rc;
  }
#ifdef WYL_TEST_DAEMON_HTTP
  g_atomic_int_inc ((gint *) &ctx->refresh_access_id_successes);
#endif
  if (issued_at > G_MAXINT64 - WYL_JWT_ACCESS_TTL_SECONDS) {
    sodium_memzero (secret, sizeof secret);
    return WYRELOG_E_INVALID;
  }
  wyl_jwt_issue_input_t input = {
    .key_id = claim->key_id,
    .jti = jti,
    .subject = claim->subject,
    .issuer = WYL_DAEMON_JWT_ISSUER,
    .audience = WYL_DAEMON_JWT_AUDIENCE,
    .tenant = claim->tenant,
    .principal_state_at_issue = "authenticated",
    .session_id = claim->session_id,
    /* Issue #752: the rotated access token inherits the same live-session
     * authentication epoch.  claim->session is the session the refresh flow
     * already matched (human_session_matches).  If the principal was
     * superseded by a newer authentication, this stamped epoch is now behind
     * the durable watermark, so the rotated token is rejected fail-closed at
     * the decision-time epoch gate (resolve_bearer_session). */
    .authn_epoch = wyl_session_authn_epoch_load_private (claim->session),
    .issued_at = issued_at,
    .ttl_seconds = WYL_JWT_ACCESS_TTL_SECONDS,
  };
#ifdef WYL_TEST_DAEMON_HTTP
  g_atomic_int_inc ((gint *) &ctx->refresh_jwt_sign_attempts);
#endif
  rc = wyl_jwt_sign_hs256 (&input, secret, sizeof secret, &candidate->token);
#ifdef WYL_TEST_DAEMON_HTTP
  if (rc == WYRELOG_E_OK)
    g_atomic_int_inc ((gint *) &ctx->refresh_jwt_sign_successes);
#endif
  sodium_memzero (secret, sizeof secret);
  if (rc != WYRELOG_E_OK)
    return rc;

  candidate->cache_token = g_strdup (candidate->token);
  candidate->map_key = g_strdup (jti);
  candidate->state = g_new0 (WylAccessTokenState, 1);
  candidate->state->jti = g_steal_pointer (&jti);
  candidate->state->session_id = g_strdup (claim->session_id);
  candidate->state->subject = g_strdup (claim->subject);
  candidate->state->tenant = g_strdup (claim->tenant);
  candidate->state->key_id = g_strdup (claim->key_id);
  candidate->state->issued_at = issued_at;
  candidate->state->expires_at = issued_at + WYL_JWT_ACCESS_TTL_SECONDS;
  candidate->state->auth_method = WYL_SESSION_AUTH_METHOD_HUMAN;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
prepare_human_refresh_candidate (WylHumanRefreshClaim *claim,
    gint64 issued_at, WylHumanRefreshCandidate *candidate)
{
#ifdef WYL_TEST_DAEMON_HTTP
  if (human_refresh_test_fault_take (claim->ctx,
      WYL_DAEMON_REFRESH_FAULT_REFRESH_PREPARE))
    return WYRELOG_E_INTERNAL;
#endif
  if (issued_at > G_MAXINT64 - WYL_DAEMON_REFRESH_TTL_SECONDS)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = new_token_id_string (&candidate->token);
  if (rc != WYRELOG_E_OK)
    return rc;
#ifdef WYL_TEST_DAEMON_HTTP
  WylDaemonHttpContext *ctx = claim->ctx;
  g_atomic_int_inc ((gint *) &ctx->refresh_token_id_successes);
  g_mutex_lock (&ctx->lock);
  g_ptr_array_add (ctx->refresh_generated_ids, g_strdup (candidate->token));
  g_mutex_unlock (&ctx->lock);
#endif
  candidate->cache_token = g_strdup (candidate->token);
  candidate->map_key = g_strdup (candidate->token);
  candidate->state = g_new0 (WylRefreshTokenState, 1);
  candidate->state->token = g_strdup (candidate->token);
  candidate->state->session_id = g_strdup (claim->session_id);
  candidate->state->subject = g_strdup (claim->subject);
  candidate->state->tenant = g_strdup (claim->tenant);
  candidate->state->issued_at = issued_at;
  candidate->state->expires_at = issued_at + WYL_DAEMON_REFRESH_TTL_SECONDS;
  candidate->state->auth_method = WYL_SESSION_AUTH_METHOD_HUMAN;
  return WYRELOG_E_OK;
}

static gboolean
human_refresh_candidates_publishable_at (const WylHumanAccessCandidate *access,
    const WylHumanRefreshCandidate *refresh, gint64 committed_at)
{
  return access != NULL && access->state != NULL && access->token != NULL
         && access->map_key != NULL && access->state->jti != NULL
         && refresh != NULL && refresh->state != NULL
         && refresh->token != NULL && refresh->map_key != NULL
         && refresh->state->token != NULL
         && committed_at >= refresh->state->issued_at
         && committed_at < access->state->expires_at
         && committed_at < refresh->state->expires_at;
}

static WylHumanRefreshDecision
human_refresh_classify_locked (WylRefreshTokenState *state,
    gboolean exact_current, guint64 epoch, gint64 now,
    WylHumanRefreshResult **result)
{
  g_assert (result != NULL && *result == NULL);
  if (!exact_current || state == NULL || state->epoch != epoch)
    return WYL_HUMAN_REFRESH_DECISION_DENY;
  if (state->consumed) {
    if (now <= state->consumed_at + WYL_DAEMON_REFRESH_GRACE_SECONDS
        && state->successor != NULL) {
      *result = wyl_human_refresh_result_ref (state->successor);
      return WYL_HUMAN_REFRESH_DECISION_COMMITTED_GRACE;
    }
    return WYL_HUMAN_REFRESH_DECISION_REUSE;
  }
  return !state->rotating ? WYL_HUMAN_REFRESH_DECISION_AVAILABLE
      : WYL_HUMAN_REFRESH_DECISION_DENY;
}

#ifdef WYL_TEST_DAEMON_HTTP
gboolean
wyl_daemon_http_test_human_refresh_classifier (SoupServer *server)
{
  WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
  if (ctx == NULL)
    return FALSE;
  guint refresh_before, access_before;
  gint access_ids = g_atomic_int_get
        ((gint *) &ctx->refresh_access_id_successes);
  gint refresh_ids = g_atomic_int_get
        ((gint *) &ctx->refresh_token_id_successes);
  g_mutex_lock (&ctx->lock);
  refresh_before = g_hash_table_size (ctx->refresh_tokens_by_token);
  access_before = g_hash_table_size (ctx->access_tokens_by_jti);
  g_mutex_unlock (&ctx->lock);

  const guint64 epoch = 7;
  const gint64 now = 1000;
  WylRefreshTokenState state = {
    .epoch = epoch,
    .expires_at = now + 100,
  };
  WylHumanRefreshResult *result = NULL;
  gboolean ok = human_refresh_classify_locked (&state, TRUE, epoch,
          now, &result) == WYL_HUMAN_REFRESH_DECISION_AVAILABLE && result == NULL;
  state.rotating = TRUE;
  if (ok)
    ok = human_refresh_classify_locked (&state, TRUE, epoch, now,
            &result) == WYL_HUMAN_REFRESH_DECISION_DENY && result == NULL;

  state.rotating = FALSE;
  state.consumed = TRUE;
  state.consumed_at = now;
  state.successor = g_new0 (WylHumanRefreshResult, 1);
  state.successor->ref_count = 1;
  state.successor->access_token = g_strdup ("retained-access");
  state.successor->refresh_token = g_strdup ("retained-refresh");
  WylHumanRefreshResult *owner = state.successor;
  if (ok)
    ok = human_refresh_classify_locked (&state, TRUE, epoch, now,
            &result) == WYL_HUMAN_REFRESH_DECISION_COMMITTED_GRACE
        && result == owner && g_atomic_int_get (&owner->ref_count) == 2;
  state.successor = NULL;
  wyl_human_refresh_result_unref (owner);
  if (ok)
    ok = result != NULL
        && g_strcmp0 (result->access_token, "retained-access") == 0
        && g_strcmp0 (result->refresh_token, "retained-refresh") == 0
        && g_atomic_int_get (&result->ref_count) == 1;
  g_clear_pointer (&result, wyl_human_refresh_result_unref);

  if (ok)
    ok = human_refresh_classify_locked (&state, TRUE, epoch,
            now + WYL_DAEMON_REFRESH_GRACE_SECONDS + 1,
            &result) == WYL_HUMAN_REFRESH_DECISION_REUSE && result == NULL;
  state.consumed = FALSE;
  if (ok)
    ok = human_refresh_classify_locked (&state, FALSE, epoch, now,
            &result) == WYL_HUMAN_REFRESH_DECISION_DENY
        && human_refresh_classify_locked (&state, TRUE, epoch + 1, now,
            &result) == WYL_HUMAN_REFRESH_DECISION_DENY;

  WylAccessTokenState access_state = {
    .jti = (gchar *) "access-jti",
    .expires_at = now + 10,
  };
  WylRefreshTokenState refresh_state = {
    .token = (gchar *) "refresh-token",
    .issued_at = now,
    .expires_at = now + 20,
  };
  WylHumanAccessCandidate access_candidate = {
    .token = (gchar *) "access",
    .map_key = (gchar *) "access-jti",
    .state = &access_state,
  };
  WylHumanRefreshCandidate refresh_candidate = {
    .token = (gchar *) "refresh",
    .map_key = (gchar *) "refresh-token",
    .state = &refresh_state,
  };
  if (ok)
    ok = human_refresh_candidates_publishable_at (&access_candidate,
            &refresh_candidate, now + 9);
  access_state.expires_at = now + 9;
  if (ok)
    ok = !human_refresh_candidates_publishable_at (&access_candidate,
            &refresh_candidate, now + 9);
  access_state.expires_at = now + 10;
  refresh_state.expires_at = now + 9;
  if (ok)
    ok = !human_refresh_candidates_publishable_at (&access_candidate,
            &refresh_candidate, now + 9);
  refresh_state.expires_at = now + 20;
  refresh_state.issued_at = now + 10;
  if (ok)
    ok = !human_refresh_candidates_publishable_at (&access_candidate,
            &refresh_candidate, now + 9);

  g_mutex_lock (&ctx->lock);
  ok = ok && refresh_before == g_hash_table_size (ctx->refresh_tokens_by_token)
      && access_before == g_hash_table_size (ctx->access_tokens_by_jti)
      && access_ids == g_atomic_int_get
        ((gint *) &ctx->refresh_access_id_successes)
      && refresh_ids == g_atomic_int_get
        ((gint *) &ctx->refresh_token_id_successes);
  g_mutex_unlock (&ctx->lock);
  guint64 wrapping_counter = G_MAXUINT64;
  ok = ok && human_refresh_next_nonzero (&wrapping_counter) == G_MAXUINT64
      && human_refresh_next_nonzero (&wrapping_counter) == 1
      && wrapping_counter == 2;
  return ok;
}
#endif

static gboolean
human_refresh_dispatch_owned (WylDaemonHttpContext *ctx)
{
  gboolean owned = g_main_context_is_owner (ctx->dispatch_context);
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  if (owned)
    ctx->refresh_dispatch_owned++;
  else
    ctx->refresh_dispatch_wrong++;
  g_mutex_unlock (&ctx->lock);
#endif
  return owned;
}

static void
refresh_handler (SoupServer *server, SoupServerMessage *msg, const char *path,
    GHashTable *query, gpointer user_data)
{
  (void) path;

  WylDaemonHttpContext *ctx = user_data;
  g_auto (WylHumanLifecycleLease) lifecycle = wyl_handle_human_lifecycle_acquire (ctx->handle);
  gboolean dispatch_owned = human_refresh_dispatch_owned (ctx);
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  ctx->refresh_handler_entries++;
  g_mutex_unlock (&ctx->lock);
#endif
  if (!dispatch_owned) {
    set_json_error (msg, 503, "server_unavailable");
    return;
  }
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *query_token = query != NULL
      ? g_hash_table_lookup (query, "refresh_token") : NULL;
  if (query_token != NULL && query_token[0] == '\0')
    query_token = NULL;

  /*
   * #1030: the refresh token belongs in the body.  In a URL it reaches shell
   * history, /proc/<pid>/cmdline for any curl-style caller, and any proxy or
   * client log -- and it is the longest-lived credential this path issues.
   * The query form is retained for callers that already exist.
   *
   * The body is inspected for length before it is parsed, because the parser
   * cannot distinguish "no body was sent" from "a body was sent and would not
   * parse" -- it answers FALSE to both.  A request using the query form sends
   * no body, so treating every FALSE as a refusal would reject the very form
   * this keeps working; treating every FALSE as absence would silently
   * downgrade a client whose JSON was merely malformed onto the channel this
   * change exists to get the token out of.  Only a body that is present and
   * unparseable is a refusal.
   */
  g_autoptr (WylSensitiveChar) body_token = NULL;
  SoupMessageBody *request_body = soup_server_message_get_request_body (msg);
  if (request_body != NULL && request_body->length > 0) {
    static const WylDaemonHttpStrictJsonField fields[] = {
      {"refresh_token", WYL_ID_STRING_BUF - 1,
       WYL_DAEMON_HTTP_STRICT_JSON_STRING},
    };
    g_auto (GStrv) values = g_new0 (gchar *, G_N_ELEMENTS (fields) + 1);
    if (!wyl_daemon_http_request_body_dup_strict_json_object (msg, 1024,
        fields, G_N_ELEMENTS (fields), values) || values[0][0] == '\0') {
      set_json_error (msg, 400, "invalid_refresh_request");
      return;
    }
    /* Out of the plain array and into a wiping cleanup: on success the array
     * is freed by g_strfreev, which does not zero.  The parser's own failure
     * path zeroes what it frees. */
    body_token = g_steal_pointer (&values[0]);
  }

  /*
   * Both channels carrying a credential is unresolvable, not an occasion to
   * pick a winner.  If a proxy logged the query token while the daemon
   * honoured the body token, the log names a credential that was never used.
   * The two values are not compared: comparing secrets buys nothing here.
   */
  if (body_token != NULL && query_token != NULL) {
    set_json_error (msg, 400, "invalid_refresh_request");
    return;
  }
  const gchar *refresh_token = body_token != NULL ? body_token : query_token;
  if (refresh_token == NULL) {
    set_json_error (msg, 400, "invalid_refresh_request");
    return;
  }

  g_autofree gchar *session_id = NULL;
  g_autofree gchar *subject = NULL;
  g_autofree gchar *tenant = NULL;
  g_autofree gchar *key_id = NULL;
  guint64 predecessor_epoch = 0, auth_epoch = 0, key_epoch = 0;
  g_mutex_lock (&ctx->lock);
  gint64 observed_at = human_refresh_now_locked (ctx);
  WylRefreshTokenState *state = g_hash_table_lookup
        (ctx->refresh_tokens_by_token, refresh_token);
  if (ctx->shutting_down || state == NULL || state->revoked
      || observed_at >= state->expires_at
      || state->auth_method != WYL_SESSION_AUTH_METHOD_HUMAN
      || wyl_policy_subject_has_service_prefix (state->subject)) {
    g_mutex_unlock (&ctx->lock);
    set_json_error (msg, 401, "refresh_auth_required");
    return;
  }
  session_id = g_strdup (state->session_id);
  subject = g_strdup (state->subject);
  tenant = g_strdup (state->tenant);
  key_id = g_strdup (ctx->access_token_key_id);
  predecessor_epoch = state->epoch;
  auth_epoch = ctx->auth_epoch;
  key_epoch = ctx->key_epoch;
  g_mutex_unlock (&ctx->lock);

  g_autoptr (WylSession) session = wyl_daemon_http_ref_session_by_id (server,
          session_id);
  if (!human_session_matches (ctx, session, session_id, subject, tenant)
      || (!wyl_daemon_http_message_has_actual_loopback_transport (msg)
      && !wyl_session_is_mfa_assured_private (session))) {
    set_json_error (msg, 401, "refresh_auth_required");
    return;
  }

  g_autoptr (WylHumanRefreshResult) replay = NULL;
  gboolean reuse = FALSE;
  gboolean claimed = FALSE;
  WylHumanRefreshClaim claim = {
    .ctx = ctx,
    .session = session,
    .predecessor = refresh_token,
    .session_id = session_id,
    .subject = subject,
    .tenant = tenant,
    .key_id = key_id,
    .predecessor_epoch = predecessor_epoch,
    .auth_epoch = auth_epoch,
    .key_epoch = key_epoch,
  };
#ifdef WYL_TEST_DAEMON_HTTP
  if (!human_refresh_test_latch_reach (ctx, WYL_DAEMON_REFRESH_BEFORE_CLAIM)) {
    set_json_error (msg, 500, "refresh_failed");
    return;
  }
#endif
  g_mutex_lock (&ctx->lock);
  gint64 claim_at = human_refresh_now_locked (ctx);
  state = g_hash_table_lookup (ctx->refresh_tokens_by_token, refresh_token);
  gboolean exact_current = state != NULL && state->epoch == predecessor_epoch
      && !state->revoked && !ctx->shutting_down
      && claim_at < state->expires_at
      && state->auth_method == WYL_SESSION_AUTH_METHOD_HUMAN
      && g_strcmp0 (state->session_id, session_id) == 0
      && g_strcmp0 (state->subject, subject) == 0
      && g_strcmp0 (state->tenant, tenant) == 0
      && ctx->auth_epoch == auth_epoch && ctx->key_epoch == key_epoch
      && g_strcmp0 (ctx->access_token_key_id, key_id) == 0
      && g_hash_table_lookup (ctx->sessions_by_id, session_id) == session
      && !g_hash_table_contains (ctx->revoked_session_ids, session_id);
  WylHumanRefreshDecision decision = human_refresh_classify_locked (state,
          exact_current, predecessor_epoch, claim_at, &replay);
  if (decision == WYL_HUMAN_REFRESH_DECISION_AVAILABLE) {
    claim.claim_epoch = human_refresh_next_nonzero (&ctx->next_refresh_claim);
    state->rotating = TRUE;
    state->rotation_claim = claim.claim_epoch;
    claim.predecessor_state = state;
    claimed = TRUE;
  } else if (decision == WYL_HUMAN_REFRESH_DECISION_REUSE) {
    state->revoked = TRUE;
    reuse = TRUE;
  }
  g_mutex_unlock (&ctx->lock);

  if (reuse) {
    wyl_daemon_http_context_revoke_session_access_tokens (ctx, session_id);
    wyl_daemon_http_context_revoke_session_refresh_tokens (ctx, session_id);
    set_json_error (msg, 401, "refresh_reuse_detected");
    return;
  }
  if (replay != NULL) {
    g_autofree gchar *body = build_login_json (NULL, subject, tenant,
            "authenticated", replay->access_token, replay->refresh_token);
    attach_request_id_header (msg);
    soup_server_message_set_status (msg, 200, NULL);
    soup_server_message_set_response (msg, "application/json",
        SOUP_MEMORY_COPY, body, strlen (body));
    return;
  }
  if (!claimed) {
    set_json_error (msg, 401, "refresh_auth_required");
    return;
  }
#ifdef WYL_TEST_DAEMON_HTTP
  gboolean test_latch_ok = human_refresh_test_latch_reach (ctx,
          WYL_DAEMON_REFRESH_AFTER_CLAIM);
#endif

  g_mutex_lock (&ctx->lock);
  gint64 issued_at = human_refresh_now_locked (ctx);
  g_mutex_unlock (&ctx->lock);
  g_auto (WylHumanAccessCandidate) access = { 0 };
  g_auto (WylHumanRefreshCandidate) refresh = { 0 };
  wyrelog_error_t rc = WYRELOG_E_OK;
#ifdef WYL_TEST_DAEMON_HTTP
  if (!test_latch_ok)
    rc = WYRELOG_E_INTERNAL;
#endif
  if (rc == WYRELOG_E_OK)
    rc = prepare_human_access_candidate (&claim, issued_at, &access);
#ifdef WYL_TEST_DAEMON_HTTP
  if (!human_refresh_test_latch_reach (ctx,
      WYL_DAEMON_REFRESH_AFTER_ACCESS_PREPARE))
    rc = WYRELOG_E_INTERNAL;
#endif
  if (rc == WYRELOG_E_OK)
    rc = prepare_human_refresh_candidate (&claim, issued_at, &refresh);
#ifdef WYL_TEST_DAEMON_HTTP
  if (!human_refresh_test_latch_reach (ctx,
      WYL_DAEMON_REFRESH_AFTER_REFRESH_PREPARE))
    rc = WYRELOG_E_INTERNAL;
#endif
  g_autoptr (WylHumanRefreshResult) result = NULL;
#ifdef WYL_TEST_DAEMON_HTTP
  if (rc == WYRELOG_E_OK && human_refresh_test_fault_take (ctx,
      WYL_DAEMON_REFRESH_FAULT_RESULT_PREPARE))
    rc = WYRELOG_E_INTERNAL;
#endif
  if (rc == WYRELOG_E_OK)
    result = wyl_human_refresh_result_new_take
          (g_steal_pointer (&access.cache_token),
            g_steal_pointer (&refresh.cache_token));
#ifdef WYL_TEST_DAEMON_HTTP
  if (!human_refresh_test_latch_reach (ctx,
      WYL_DAEMON_REFRESH_BEFORE_PUBLICATION))
    rc = WYRELOG_E_INTERNAL;
  if (rc == WYRELOG_E_OK && human_refresh_test_fault_take (ctx,
      WYL_DAEMON_REFRESH_FAULT_PREPUBLICATION))
    rc = WYRELOG_E_INTERNAL;
#endif
  gboolean session_live = human_session_matches (ctx, session, session_id,
          subject, tenant);
  gboolean published = FALSE;
  gboolean shutting_down = FALSE;
  gboolean retryable_failure = FALSE;
  g_mutex_lock (&ctx->lock);
#ifdef WYL_TEST_DAEMON_HTTP
  if (rc == WYRELOG_E_OK && ctx->fail_next_refresh_publication) {
    ctx->fail_next_refresh_publication = FALSE;
    rc = WYRELOG_E_INTERNAL;
  }
#endif
  gint64 committed_at = human_refresh_now_locked (ctx);
  state = g_hash_table_lookup (ctx->refresh_tokens_by_token, refresh_token);
  WylSession *owner = g_hash_table_lookup (ctx->sessions_by_id, session_id);
  gboolean same_claim = state == claim.predecessor_state
      && state != NULL && state->epoch == predecessor_epoch
      && state->rotating && state->rotation_claim == claim.claim_epoch;
  shutting_down = ctx->shutting_down;
  gboolean exact = same_claim && !shutting_down && !state->consumed
      && !state->revoked && committed_at < state->expires_at
      && state->auth_method == WYL_SESSION_AUTH_METHOD_HUMAN
      && g_strcmp0 (state->session_id, session_id) == 0
      && g_strcmp0 (state->subject, subject) == 0
      && g_strcmp0 (state->tenant, tenant) == 0 && owner == session
      && ctx->auth_epoch == auth_epoch && ctx->key_epoch == key_epoch
      && g_strcmp0 (ctx->access_token_key_id, key_id) == 0
      && !g_hash_table_contains (ctx->revoked_session_ids, session_id);
  retryable_failure = exact && session_live;
  /* HUMAN_REFRESH_PUBLICATION_BEGIN */
  if (rc == WYRELOG_E_OK && result != NULL && session_live && exact
      && human_refresh_candidates_publishable_at (&access, &refresh,
      committed_at)
      && !g_hash_table_contains (ctx->access_tokens_by_jti, access.state->jti)
      && !g_hash_table_contains (ctx->refresh_tokens_by_token,
      refresh.state->token)) {
    refresh.state->epoch = human_refresh_next_nonzero
          (&ctx->next_refresh_epoch);
    gchar *access_key = g_steal_pointer (&access.map_key);
    gchar *refresh_key = g_steal_pointer (&refresh.map_key);
    WylAccessTokenState *access_state = g_steal_pointer (&access.state);
    WylRefreshTokenState *refresh_state = g_steal_pointer (&refresh.state);
    WylHumanRefreshResult *committed = g_steal_pointer (&result);
    g_hash_table_insert (ctx->access_tokens_by_jti, access_key, access_state);
    g_hash_table_insert (ctx->refresh_tokens_by_token, refresh_key,
        refresh_state);
    state->successor = committed;
    state->consumed_at = committed_at;
    state->consumed = TRUE;
    state->rotating = FALSE;
    state->rotation_claim = 0;
    published = TRUE;
#ifdef WYL_TEST_DAEMON_HTTP
    g_atomic_int_inc ((gint *) &ctx->refresh_publications);
#endif
    /* HUMAN_REFRESH_PUBLICATION_END */
  } else if (same_claim) {
    state->rotating = FALSE;
    state->rotation_claim = 0;
  }
  g_mutex_unlock (&ctx->lock);

  if (!published) {
    if (shutting_down)
      set_json_error (msg, 503, "server_shutting_down");
    else if (retryable_failure)
      set_json_error (msg, 500, "refresh_failed");
    else
      set_json_error (msg, 401, "refresh_auth_required");
    return;
  }
#ifdef WYL_TEST_DAEMON_HTTP
  (void) human_refresh_test_latch_reach (ctx,
      WYL_DAEMON_REFRESH_AFTER_PUBLICATION);
  if (human_refresh_test_fault_take (ctx,
      WYL_DAEMON_REFRESH_FAULT_RESPONSE_BUILD)) {
    set_json_error (msg, 500, "refresh_response_failed");
    return;
  }
#endif
  g_autofree gchar *body = build_login_json (NULL, subject, tenant,
          "authenticated", access.token, refresh.token);
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body, strlen (body));
}

static void
logout_handler (SoupServer *server, SoupServerMessage *msg, const char *path,
    GHashTable *query, gpointer user_data)
{
  (void) path;

  WylDaemonHttpContext *ctx = user_data;
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  ctx->logout_handler_entries++;
  g_mutex_unlock (&ctx->lock);
#endif

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *session_token = NULL;
  if (query != NULL)
    session_token = g_hash_table_lookup (query, "session_token");
  gboolean has_session_token = session_token != NULL
      && session_token[0] != '\0';
  const gchar *bearer_token = lookup_bearer_token (msg);
  gboolean has_bearer_token = bearer_token != NULL && bearer_token[0] != '\0';
  if (!has_session_token && !has_bearer_token) {
    set_json_error (msg, 401, "logout_auth_required");
    attach_bearer_challenge (msg, NULL);
    return;
  }
  if (has_session_token && bearer_token != NULL) {
    set_json_error (msg, 400, "invalid_logout_auth");
    return;
  }
  if (bearer_token != NULL && !has_bearer_token) {
    set_json_error (msg, 401, "logout_auth_required");
    attach_bearer_challenge (msg, NULL);
    return;
  }

  g_auto (WylDaemonAuthContext) bearer_auth = { 0 };
  if (has_bearer_token) {
    const gchar *auth_tenant_error = NULL;
    wyrelog_error_t auth_rc = resolve_bearer_session (server, ctx,
            bearer_token, &bearer_auth, &auth_tenant_error, WYL_DAEMON_BEARER_ADMIT_PRINCIPALS, FALSE);
    if (auth_rc != WYRELOG_E_OK) {
      set_auth_failure_error (msg, auth_tenant_error, "logout_auth_required");
      attach_bearer_challenge (msg, "invalid_token");
      return;
    }
  }

  g_autoptr (WylSession) session =
      has_bearer_token ?
      wyl_daemon_http_ref_session_by_id (server, bearer_auth.session_id) :
      wyl_daemon_http_ref_session (server, session_token);
  if (session == NULL) {
    set_json_error (msg, 401, "logout_auth_required");
    attach_bearer_challenge (msg, NULL);
    return;
  }

  /*
   * Revoke refresh tokens FIRST so a concurrent /auth/refresh that
   * lands during teardown cannot rotate the refresh into a fresh
   * access/refresh pair bound to the now-being-killed session;
   * each revoke takes ctx->lock internally, so the window between
   * the two passes cannot mint a new refresh through the same
   * session_id (the rotation path will see a revoked refresh and
   * fail before issuing a new access token).
   *
   * Then revoke any access tokens already minted. After both
   * snapshot-walks complete, mark the session as revoked so the
   * store paths refuse any token state that an /auth/refresh which
   * already passed the lock-protected revoked-state check could
   * still try to insert after our snapshots ran. Returning to the
   * caller before token revocation completes would leave a replay
   * window during which a captured access token still resolves
   * against the registry; the order here closes that window.
   *
   * Drive the FSM through the public logout primitive (which
   * resolves the integer sid, runs the FSM transition, emits the
   * canonical session-state audit row, and tombstones the
   * handle's session registry) so HTTP and the core API converge
   * on a single FSM call site.
   */
  g_autofree gchar *session_id = wyl_session_dup_id_string (session);
  wyl_daemon_http_context_revoke_session_refresh_tokens (ctx, session_id);
  wyl_daemon_http_context_revoke_session_access_tokens (ctx, session_id);
  wyl_daemon_http_context_mark_session_revoked (ctx, session_id);

  const gchar *request_id = ensure_request_id_header (msg);
  wyrelog_error_t rc = wyl_session_logout_with_request_id (ctx->handle,
          wyl_session_get_id (session), request_id);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, 500, "logout_failed");
    return;
  }

  if (!wyl_daemon_http_context_remove_session (ctx, session_id)) {
    set_json_error (msg, 401, "logout_auth_required");
    attach_bearer_challenge (msg, NULL);
    return;
  }

  const gchar *body = "{\"ok\":true}";
  attach_request_id_header (msg);
  soup_server_message_set_status (msg, 200, NULL);
  soup_server_message_set_response (msg, "application/json",
      SOUP_MEMORY_COPY, body, strlen (body));
}

typedef struct
{
  gboolean found;
} DecideServiceCredentialOwnership;

static wyrelog_error_t
decide_service_credential_ownership_cb
  (const wyl_policy_service_credential_info_t *credential, gpointer user_data)
{
  DecideServiceCredentialOwnership *ownership = user_data;
  if (credential == NULL || ownership == NULL)
    return WYRELOG_E_INVALID;
  ownership->found = TRUE;
  return WYRELOG_E_OK;
}

static void
decide_handler (SoupServer *server, SoupServerMessage *msg, const char *path,
    GHashTable *query, gpointer user_data)
{
  (void) server;
  (void) path;

  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }

  const gchar *user = NULL;
  const gchar *perm = NULL;
  const gchar *session_token = NULL;
  const gchar *guard_timestamp = NULL;
  const gchar *guard_loc_class = NULL;
  const gchar *guard_risk = NULL;
  if (query != NULL) {
    user = g_hash_table_lookup (query, "user");
    perm = g_hash_table_lookup (query, "perm");
    session_token = g_hash_table_lookup (query, "session_token");
    guard_timestamp = g_hash_table_lookup (query, "guard_timestamp");
    guard_loc_class = g_hash_table_lookup (query, "guard_loc_class");
    guard_risk = g_hash_table_lookup (query, "guard_risk");
  }
  if (user == NULL || perm == NULL || session_token == NULL) {
    set_json_error (msg, 400, "invalid_decide_request");
    return;
  }
  WylDaemonHttpContext *ctx = user_data;
  const gchar *tenant = lookup_request_tenant (query);
  if (tenant == NULL || tenant[0] == '\0' || !tenant_is_active (ctx, tenant)) {
    set_json_error (msg, 400, tenant_is_known (ctx, tenant) ?
        WYL_DAEMON_ERR_TENANT_SEALED : WYL_DAEMON_ERR_TENANT_INVALID);
    return;
  }
  gboolean has_guard_context =
      guard_timestamp != NULL || guard_loc_class != NULL || guard_risk != NULL;
  if (has_guard_context &&
      (guard_timestamp == NULL || guard_loc_class == NULL ||
      guard_risk == NULL)) {
    set_json_error (msg, 400, "invalid_decide_request");
    return;
  }
  const gchar *bearer_token = lookup_bearer_token (msg);
  if (bearer_token == NULL || bearer_token[0] == '\0') {
    set_json_error (msg, 401, "decide_auth_required");
    attach_bearer_challenge (msg, NULL);
    return;
  }
  g_auto (WylDaemonAuthContext) auth = { 0 };
  const gchar *auth_tenant_error = NULL;
  wyrelog_error_t auth_rc = resolve_bearer_session (server, ctx,
          bearer_token, &auth, &auth_tenant_error, WYL_DAEMON_BEARER_ADMIT_PRINCIPALS, TRUE);
  if (auth_rc != WYRELOG_E_OK) {
    set_auth_failure_error (msg, auth_tenant_error, "decide_auth_required");
    attach_bearer_challenge (msg, "invalid_token");
    return;
  }
  const gchar *tenant_error = NULL;
  guint tenant_status = decide_request_tenant_gate (ctx,
          lookup_request_tenant (query), auth.tenant, &tenant_error);
  if (tenant_status != 0) {
    decide_reply_finish (msg, ctx, &auth, tenant_status, tenant_error, NULL);
    return;
  }
  gboolean cross_subject_service_query = g_str_has_prefix (user, "svc:")
      && !auth.service_authenticated && g_strcmp0 (auth.actor, user) != 0;
  if (g_strcmp0 (auth.actor, user) != 0 && !cross_subject_service_query) {
    decide_reply_finish (msg, ctx, &auth, 403, "decide_denied", NULL);
    return;
  }

  g_autofree gchar *session_scope = NULL;
  if (g_str_has_prefix (session_token, WYL_SESSION_TOKEN_PREFIX)) {
    g_autoptr (WylSession) target =
        wyl_daemon_http_ref_session (server, session_token);
    if (target == NULL) {
      decide_reply_finish (msg, ctx, &auth, 400, "invalid_decide_request", NULL);
      return;
    }
    session_scope = wyl_session_dup_id_string (target);
  }
  const gchar *resource_id = session_scope != NULL ? session_scope : session_token;

  WylHandle *handle = ctx->handle;
  if (cross_subject_service_query) {
    /* Only a human bearer holding the service-principal management permission
     * may inspect a service subject.  Check the caller at the same policy
     * scope carried by session_token, before evaluating or exposing the target
     * decision.  Service bearers and non-service subjects remain self-only. */
    g_autoptr (wyl_decide_req_t) authority_req = wyl_decide_req_new ();
    g_autoptr (wyl_decide_resp_t) authority_resp = wyl_decide_resp_new ();
    if (authority_req == NULL || authority_resp == NULL) {
      decide_reply_finish (msg, ctx, &auth, 500, "decide_failed", NULL);
      return;
    }
    wyl_decide_req_set_subject_id (authority_req, auth.actor);
    wyl_decide_req_set_action (authority_req,
        "wr.service_principal.manage");
    wyl_decide_req_set_resource_id (authority_req, resource_id);
    wyl_decide_req_set_request_id (authority_req,
        ensure_request_id_header (msg));
    if (has_guard_context) {
      gint64 timestamp = 0;
      gint64 risk = 0;
      if (!parse_int64_query_param (guard_timestamp, &timestamp) ||
          !parse_int64_query_param (guard_risk, &risk) || timestamp < 0 ||
          risk < 0 || risk > 100 ||
          !wyl_guard_loc_class_is_valid (guard_loc_class)) {
        decide_reply_finish (msg, ctx, &auth, 400, "invalid_decide_request",
            NULL);
        return;
      }
      wyl_decide_req_set_guard_context (authority_req, timestamp,
          guard_loc_class, risk);
    }
    wyrelog_error_t authority_rc = wyl_decide (handle, authority_req,
            authority_resp);
    if (authority_rc != WYRELOG_E_OK) {
      decide_reply_finish (msg, ctx, &auth, 500, "decide_failed", NULL);
      return;
    }
    if (wyl_decide_resp_get_decision (authority_resp) != WYL_DECISION_ALLOW) {
      decide_reply_finish (msg, ctx, &auth, 403, "decide_denied", NULL);
      return;
    }
    if (!wyl_policy_service_subject_is_valid (user, strlen (user))) {
      decide_reply_finish (msg, ctx, &auth, 400, "invalid_decide_request",
          NULL);
      return;
    }
    wyl_policy_service_principal_info_t target_principal = { 0 };
    wyl_policy_store_t *policy_store = wyl_handle_get_policy_store (handle);
    wyrelog_error_t target_rc = wyl_policy_store_lookup_service_principal (
      policy_store, user, &target_principal);
    if (target_rc != WYRELOG_E_OK && target_rc != WYRELOG_E_NOT_FOUND) {
      wyl_policy_service_principal_info_clear (&target_principal);
      decide_reply_finish (msg, ctx, &auth, 500, "decide_failed", NULL);
      return;
    }
    if (target_rc == WYRELOG_E_NOT_FOUND || target_principal.state == NULL
        || !g_str_equal (target_principal.state, "active")) {
      wyl_policy_service_principal_info_clear (&target_principal);
      decide_reply_finish (msg, ctx, &auth, 403, "decide_denied", NULL);
      return;
    }
    const gchar *target_tenant = lookup_request_tenant (query);
    if (target_tenant == NULL)
      target_tenant = auth.tenant;
    DecideServiceCredentialOwnership ownership = { 0 };
    wyrelog_error_t ownership_rc = wyl_policy_store_foreach_service_credential
          (policy_store, user, target_tenant,
            decide_service_credential_ownership_cb, &ownership);
    if (ownership_rc != WYRELOG_E_OK) {
      wyl_policy_service_principal_info_clear (&target_principal);
      decide_reply_finish (msg, ctx, &auth, 500, "decide_failed", NULL);
      return;
    }
    if (!ownership.found) {
      wyl_policy_service_principal_info_clear (&target_principal);
      decide_reply_finish (msg, ctx, &auth, 403, "decide_denied", NULL);
      return;
    }
    wyl_policy_service_principal_info_clear (&target_principal);
  }

  g_autoptr (wyl_decide_req_t) req = wyl_decide_req_new ();
  g_autoptr (wyl_decide_resp_t) resp = wyl_decide_resp_new ();
  wyl_decide_req_set_subject_id (req, user);
  wyl_decide_req_set_action (req, perm);
  wyl_decide_req_set_resource_id (req, resource_id);
  wyl_decide_req_set_request_id (req, ensure_request_id_header (msg));
  if (has_guard_context) {
    gint64 timestamp = 0;
    gint64 risk = 0;
    if (!parse_int64_query_param (guard_timestamp, &timestamp) ||
        !parse_int64_query_param (guard_risk, &risk) || timestamp < 0 ||
        risk < 0 || risk > 100 ||
        !wyl_guard_loc_class_is_valid (guard_loc_class)) {
      decide_reply_finish (msg, ctx, &auth, 400, "invalid_decide_request",
          NULL);
      return;
    }
    wyl_decide_req_set_guard_context (req, timestamp, guard_loc_class, risk);
  }
  /* #740 WALL 1: pass the validated service-bearer signal; FALSE for
   * human/session-token bearers so nothing is asserted for them. */
  wyl_decide_req_set_service_bearer_authenticated (req,
      auth.service_authenticated);

  wyrelog_error_t rc = WYRELOG_E_OK;
#ifdef WYL_TEST_DAEMON_HTTP
  g_mutex_lock (&ctx->lock);
  gboolean fail_handoff = ctx->fail_next_decide_authority_handoff;
  ctx->fail_next_decide_authority_handoff = FALSE;
  g_mutex_unlock (&ctx->lock);
  if (fail_handoff)
    rc = WYRELOG_E_INTERNAL;
  else
#endif
  rc = decide_authenticated_request (handle, req,
          auth.service_authenticated, auth.actor, auth.tenant,
          &auth.service_lease, resp);
  if (rc == WYRELOG_E_INVALID) {
    decide_reply_finish (msg, ctx, &auth, 400, "invalid_decide_request",
        NULL);
    return;
  }
  if (rc != WYRELOG_E_OK) {
    decide_reply_finish (msg, ctx, &auth, 500, "decide_failed", NULL);
    return;
  }

  g_autofree gchar *body = build_decide_json (resp);
  decide_reply_finish (msg, ctx, &auth, 200, NULL, body);
}

/* The two service-management permissions armed by the self-arm route, in a
 * fixed order so the deterministic audit ids and the bundle slots are stable
 * across retries. */
static const gchar *const self_arm_managed_perms[] = {
  "wr.service_principal.manage",
  "wr.service_credential.manage",
};

typedef enum
{
  SELF_ARM_OUTCOME_OK = 0,
  SELF_ARM_OUTCOME_CONTRADICTION,
} SelfArmOutcome;

typedef enum
{
  SELF_ARM_CLASS_COMPLETE = 0,  /* armed + grant present: verify only */
  SELF_ARM_CLASS_REPAIR,        /* dormant/NULL + grant present: arm only */
  SELF_ARM_CLASS_FULL,          /* dormant/NULL + grant absent: grant + arm */
  SELF_ARM_CLASS_CONTRADICTORY, /* armed w/o grant, or firing/cooldown/other */
} SelfArmPermClass;

typedef struct
{
  const gchar *perm;
  WylAuditEvent *audit_event;
  gchar audit_id[WYL_ID_STRING_BUF];
  gint64 event_id;
} SelfArmPerm;

typedef struct
{
  wyl_policy_store_t *store;
  const gchar *actor;
  const gchar *scope;
  const gchar *request_id;
  SelfArmPerm perms[G_N_ELEMENTS (self_arm_managed_perms)];
  SelfArmOutcome outcome;
#ifdef WYL_TEST_DAEMON_HTTP
  guint fault_perm;
  WylDaemonSelfArmRowFault fault_row;
  gboolean verify_fail;
#endif
} SelfArmBundle;

/* Derives a UUIDv7-shaped audit id from (actor, perm, scope, event_id, action).
 * The permission-state-event id makes the id unique per real arm cycle: a
 * genuine revoke-then-re-arm at the same scope writes a new state event whose
 * strictly-increasing AUTOINCREMENT id yields a new, distinct audit id, so the
 * new authoritative row no longer collides with the prior cycle's row.  A
 * same-attempt retry never reaches this path (it reclassifies COMPLETE and
 * appends nothing), so response-loss dedup is preserved by classification.
 * new_from_fields requires an id that wyl_id_parse accepts, so the version and
 * variant nibbles are forced onto the SHA-256 digest of the key. */
static gboolean
self_arm_derive_audit_id (const gchar *actor, const gchar *perm,
    const gchar *scope, gint64 event_id, gchar out[WYL_ID_STRING_BUF])
{
  g_autofree gchar *key = g_strdup_printf (
    "%s|%s|%s|%" G_GINT64_FORMAT "|permission_state.grant",
    actor, perm, scope, event_id);
  g_autofree gchar *digest = g_compute_checksum_for_string (G_CHECKSUM_SHA256,
          key, -1);
  if (digest == NULL || strlen (digest) < 32)
    return FALSE;
  gchar hex[33];
  memcpy (hex, digest, 32);
  hex[32] = '\0';
  hex[12] = '7';                /* RFC 9562 version 7 */
  hex[16] = '8';                /* RFC 9562 variant 10xx */
  g_snprintf (out, WYL_ID_STRING_BUF, "%.8s-%.4s-%.4s-%.4s-%.12s", hex,
      hex + 8, hex + 12, hex + 16, hex + 20);
  return TRUE;
}

static wyrelog_error_t
self_arm_append_audit (wyl_policy_store_t *store, const SelfArmPerm *perm)
{
  if (perm->audit_event == NULL)
    return WYRELOG_E_OK;
  gboolean inserted = FALSE;
  return wyl_policy_store_append_audit_event_full (store, perm->audit_id,
             wyl_audit_event_get_created_at_us (perm->audit_event),
             wyl_audit_event_get_subject_id (perm->audit_event),
             wyl_audit_event_get_action (perm->audit_event),
             wyl_audit_event_get_resource_id (perm->audit_event),
             wyl_audit_event_get_deny_reason (perm->audit_event),
             wyl_audit_event_get_deny_origin (perm->audit_event),
             wyl_audit_event_get_request_id (perm->audit_event),
             wyl_audit_event_get_decision (perm->audit_event), &inserted);
}

/* Classifies (actor, perm, scope) from durable state so the bundle can decide
 * exactly which rows to write.  NULL/"dormant" perm_state is treated as
 * dormant (matching the permission-scope FSM). */
static wyrelog_error_t
self_arm_classify_perm (wyl_policy_store_t *store, const gchar *actor,
    const gchar *perm, const gchar *scope, SelfArmPermClass *out_class)
{
  gboolean has_grant = FALSE;
  wyrelog_error_t rc = wyl_policy_store_direct_permission_exists (store, actor,
          perm, scope, &has_grant);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *state = NULL;
  rc = wyl_policy_store_get_permission_state_for_publication (store, actor,
          perm, scope, &state);
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean armed = state != NULL && g_strcmp0 (state, "armed") == 0;
  gboolean dormant = state == NULL || g_strcmp0 (state, "dormant") == 0;
  if (armed)
    *out_class =
        has_grant ? SELF_ARM_CLASS_COMPLETE : SELF_ARM_CLASS_CONTRADICTORY;
  else if (dormant)
    *out_class = has_grant ? SELF_ARM_CLASS_REPAIR : SELF_ARM_CLASS_FULL;
  else
    *out_class = SELF_ARM_CLASS_CONTRADICTORY;  /* firing / cooldown / other */
  return WYRELOG_E_OK;
}

static wyrelog_error_t
self_arm_mutate_one (wyl_policy_store_t *store, SelfArmBundle *bundle,
    guint index, SelfArmPermClass klass)
{
  SelfArmPerm *perm = &bundle->perms[index];
  wyrelog_error_t rc = WYRELOG_E_OK;
#ifdef WYL_TEST_DAEMON_HTTP
#define SELF_ARM_ROW_FAULT(row) \
  (bundle->fault_row == (row) && bundle->fault_perm == (index))
#else
#define SELF_ARM_ROW_FAULT(row) (FALSE)
#endif
  if (klass == SELF_ARM_CLASS_COMPLETE)
    return WYRELOG_E_OK;        /* verify-only: both tuples already durable */
  if (klass == SELF_ARM_CLASS_FULL) {
    if (SELF_ARM_ROW_FAULT (WYL_DAEMON_SELF_ARM_ROW_FAULT_GRANT))
      return WYRELOG_E_IO;
    rc = wyl_policy_store_grant_direct_permission (store, bundle->actor,
            perm->perm, bundle->scope);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (SELF_ARM_ROW_FAULT (WYL_DAEMON_SELF_ARM_ROW_FAULT_DIRECT_EVENT))
      return WYRELOG_E_IO;
    rc = wyl_policy_store_append_direct_permission_event (store, bundle->actor,
            perm->perm, bundle->scope, "grant");
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  /* REPAIR and FULL both arm dormant --grant--> armed. */
  if (SELF_ARM_ROW_FAULT (WYL_DAEMON_SELF_ARM_ROW_FAULT_SET_STATE))
    return WYRELOG_E_IO;
  rc = wyl_policy_store_set_permission_state (store, bundle->actor, perm->perm,
          bundle->scope, "armed");
  if (rc != WYRELOG_E_OK)
    return rc;
  if (SELF_ARM_ROW_FAULT (WYL_DAEMON_SELF_ARM_ROW_FAULT_STATE_EVENT))
    return WYRELOG_E_IO;
  rc = wyl_policy_store_append_permission_state_event (store, bundle->actor,
          perm->perm, bundle->scope, "grant", "dormant", "armed", &perm->event_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  /* Build the authoritative audit id + event HERE, folding in the just-written
   * state-event id, so a genuine re-arm gets a distinct row.  This runs only on
   * the REPAIR/FULL append path (COMPLETE returned above), inside the same
   * committed-publication transaction, so a build failure rolls the bundle
   * back cleanly. */
  if (!self_arm_derive_audit_id (bundle->actor, perm->perm, bundle->scope,
      perm->event_id, perm->audit_id)
      || wyl_audit_event_new_from_fields (perm->audit_id, g_get_real_time (),
      bundle->actor, "permission_state.grant", perm->perm, "grant",
      bundle->scope, bundle->request_id, WYL_DECISION_ALLOW,
      &perm->audit_event) != WYRELOG_E_OK)
    return WYRELOG_E_INTERNAL;
  if (SELF_ARM_ROW_FAULT (WYL_DAEMON_SELF_ARM_ROW_FAULT_AUDIT))
    return WYRELOG_E_IO;
  rc = self_arm_append_audit (store, perm);
#undef SELF_ARM_ROW_FAULT
  return rc;
}

/* Single crash-safe publication body: classify BOTH perms first, reject any
 * illegal partial as a contradiction (clean precommit rollback), otherwise
 * write the union of the rows both perms need in this one transaction. */
static wyrelog_error_t
mutate_self_arm_bundle (wyl_policy_store_t *store, gpointer data)
{
  SelfArmBundle *bundle = data;
  bundle->store = store;
  SelfArmPermClass klass[G_N_ELEMENTS (bundle->perms)];
  for (guint i = 0; i < G_N_ELEMENTS (bundle->perms); i++) {
    bundle->perms[i].event_id = -1;
    wyrelog_error_t rc = self_arm_classify_perm (store, bundle->actor,
            bundle->perms[i].perm, bundle->scope, &klass[i]);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  for (guint i = 0; i < G_N_ELEMENTS (bundle->perms); i++) {
    if (klass[i] == SELF_ARM_CLASS_CONTRADICTORY) {
      bundle->outcome = SELF_ARM_OUTCOME_CONTRADICTION;
      return WYRELOG_E_POLICY;  /* write nothing; caller poisons after rollback */
    }
  }
  for (guint i = 0; i < G_N_ELEMENTS (bundle->perms); i++) {
    wyrelog_error_t rc = self_arm_mutate_one (store, bundle, i, klass[i]);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

/* Verifies BOTH authority tuples (has_permission/3 and perm_state/4 armed) for
 * both perms, regardless of noop/repair/full, so an idempotent no-op verifies
 * identically to a fresh arm. */
typedef struct
{
  gint64 event_id;
  const gchar *subject;
  const gchar *perm;
  const gchar *scope;
  gboolean found;
} SelfArmStateEventProbe;

static wyrelog_error_t
self_arm_state_event_probe (gint64 event_id, const gchar *subject,
    const gchar *perm, const gchar *scope, const gchar *event,
    const gchar *from_state, const gchar *to_state, gpointer user_data)
{
  SelfArmStateEventProbe *probe = user_data;
  if (event_id == probe->event_id
      && g_strcmp0 (subject, probe->subject) == 0
      && g_strcmp0 (perm, probe->perm) == 0
      && g_strcmp0 (scope, probe->scope) == 0
      && g_strcmp0 (event, "grant") == 0
      && g_strcmp0 (from_state, "dormant") == 0
      && g_strcmp0 (to_state, "armed") == 0)
    probe->found = TRUE;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
verify_self_arm_bundle (WylEngineVerification *verification, gpointer data)
{
  SelfArmBundle *bundle = data;
#ifdef WYL_TEST_DAEMON_HTTP
  if (bundle->verify_fail)
    return WYRELOG_E_POLICY;
#endif
  if (bundle->store == NULL)
    return WYRELOG_E_INTERNAL;
  for (guint i = 0; i < G_N_ELEMENTS (bundle->perms); i++) {
    const gchar *perm = bundle->perms[i].perm;
    gboolean exists = FALSE;
    wyrelog_error_t rc = wyl_policy_store_direct_permission_exists
          (bundle->store, bundle->actor, perm, bundle->scope, &exists);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (!exists)
      return WYRELOG_E_POLICY;
    const gchar *direct_symbols[] = { bundle->actor, perm, bundle->scope };
    rc = verify_tenant_lifecycle_input_row (verification,
            "direct_permission", direct_symbols,
            G_N_ELEMENTS (direct_symbols), TRUE);
    if (rc != WYRELOG_E_OK)
      return rc;
    rc = wyl_policy_store_permission_state_is (bundle->store, bundle->actor,
            perm, bundle->scope, "armed", &exists);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (!exists)
      return WYRELOG_E_POLICY;
    if (bundle->perms[i].event_id > 0) {
      SelfArmStateEventProbe probe = {
        .event_id = bundle->perms[i].event_id,
        .subject = bundle->actor,
        .perm = perm,
        .scope = bundle->scope,
      };
      rc = wyl_policy_store_foreach_permission_state_event (bundle->store,
              self_arm_state_event_probe, &probe);
      if (rc != WYRELOG_E_OK)
        return rc;
      if (!probe.found)
        return WYRELOG_E_POLICY;
      gint64 state_event_row[] = { bundle->perms[i].event_id, 0, 0, 0, 0, 0, 0 };
      const gchar *state_event_symbols[] = {
        bundle->actor, perm, bundle->scope, "grant", "dormant", "armed",
      };
      for (guint column = 0; column < G_N_ELEMENTS (state_event_symbols);
          column++) {
        rc = wyl_engine_verification_lookup_symbol (verification,
                state_event_symbols[column], &state_event_row[column + 1]);
        if (rc != WYRELOG_E_OK)
          return rc;
      }
      gboolean exact_state_event = FALSE;
      rc = wyl_engine_verification_has_exact_input_row (verification,
              "perm_state_event", state_event_row,
              G_N_ELEMENTS (state_event_row), TRUE, &exact_state_event);
      if (rc != WYRELOG_E_OK || !exact_state_event)
        return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
      rc = verify_mfa_audit_event (verification, bundle->perms[i].audit_id,
              wyl_audit_event_get_created_at_us
                (bundle->perms[i].audit_event), bundle->actor,
              "permission_state.grant", perm, "grant", bundle->scope,
              bundle->request_id);
      if (rc != WYRELOG_E_OK)
        return rc;
    }
    const gchar *has_syms[] = { bundle->actor, perm, bundle->scope };
    rc = verify_tenant_lifecycle_symbol_row (verification,
            "has_permission", has_syms, G_N_ELEMENTS (has_syms), TRUE);
    if (rc != WYRELOG_E_OK)
      return rc;
    const gchar *state_syms[] = { bundle->actor, perm, bundle->scope, "armed" };
    rc = verify_tenant_lifecycle_input_row (verification, "perm_state",
            state_syms, G_N_ELEMENTS (state_syms), TRUE);
    if (rc != WYRELOG_E_OK)
      return rc;
    rc = verify_tenant_lifecycle_symbol_row (verification, "perm_state",
            state_syms, G_N_ELEMENTS (state_syms), TRUE);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

/* POST /service-management-authority/arm
 *
 * Lets an already-verified, live-MFA SYSTEM admin self-arm the
 * service-credential management authority at ITS OWN session_id, closing the
 * gap where that authority was previously reachable only through internal
 * test-seams.
 *
 * Security controls (the guard triple is NOT one of them -- it is
 * client-asserted, same semantics as wr.policy.write): SYSTEM profile +
 * loopback + bearer(tenant=default) + a live human MFA-assured session (shared
 * front door) + the wr.system_admin-only wr.service.self_authorize eligibility
 * decide. Service tokens can never reach this path: the human-only session
 * gate rejects them and the mutation layer independently rejects
 * service-prefix subjects. The armed scope is auth.session_id ONLY and the
 * subject is auth.actor ONLY -- no query/body/header can steer either. */
static void
service_management_authority_arm_handler (SoupServer *server,
    SoupServerMessage *msg, const char *path, GHashTable *query,
    gpointer user_data)
{
  (void) path;
  if (g_strcmp0 (soup_server_message_get_method (msg), "POST") != 0) {
    set_json_error (msg, 405, "method_not_allowed");
    return;
  }
  WylDaemonHttpContext *ctx = user_data;

  g_auto (WylDaemonAuthContext) auth = { 0 };
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  g_autofree gchar *guard_loc_class = NULL;
  if (!service_management_front_door (server, msg, query, ctx,
      "wr.service.self_authorize",
      WYL_DAEMON_ERR_SERVICE_AUTHORITY_AUTH_REQUIRED,
      WYL_DAEMON_ERR_SERVICE_AUTHORITY_INVALID,
      WYL_DAEMON_ERR_SERVICE_AUTHORITY_DENIED, &auth, &guard_timestamp,
      &guard_loc_class, &guard_risk))
    return;

  /* Human + MFA gate: the same shared predicate the management authorize path
   * enforces. Service sessions are rejected here. */
  g_autoptr (WylSession) session = wyl_daemon_http_ref_session_by_id (server,
          auth.session_id);
  if (!management_session_matches_live (session, auth.session_id, auth.actor,
      WYL_TENANT_DEFAULT, TRUE)) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_SERVICE_AUTHORITY_DENIED);
    return;
  }

  /* Eligibility: allow(actor, wr.service.self_authorize, __wr_default). Only
   * wr.system_admin carries this permission (SoD). The global
   * session_state("__wr_default","active") bootstrap anchor makes __wr_default
   * a valid decision scope for any system_admin holder. */
  {
    g_autoptr (wyl_decide_req_t) req = wyl_decide_req_new ();
    g_autoptr (wyl_decide_resp_t) resp = wyl_decide_resp_new ();
    if (req == NULL || resp == NULL) {
      set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_AUTHORITY_FAILED);
      return;
    }
    wyl_decide_req_set_subject_id (req, auth.actor);
    wyl_decide_req_set_action (req, "wr.service.self_authorize");
    wyl_decide_req_set_resource_id (req, WYL_TENANT_DEFAULT);
    wyl_decide_req_set_guard_context (req, guard_timestamp, guard_loc_class,
        guard_risk);
    wyl_decide_req_set_request_id (req, ensure_request_id_header (msg));
    wyrelog_error_t decide_rc = wyl_decide (ctx->handle, req, resp);
    if (decide_rc == WYRELOG_E_INVALID) {
      set_json_error (msg, 400, WYL_DAEMON_ERR_SERVICE_AUTHORITY_INVALID);
      return;
    }
    if (decide_rc != WYRELOG_E_OK) {
      set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_AUTHORITY_FAILED);
      return;
    }
    if (wyl_decide_resp_get_decision (resp) != WYL_DECISION_ALLOW) {
      set_json_error (msg, 403, WYL_DAEMON_ERR_SERVICE_AUTHORITY_DENIED);
      return;
    }
  }

  const gchar *const scope = auth.session_id;
  const gchar *const request_id = ensure_request_id_header (msg);

  /* One WRITE lease held across BOTH perms as a single atomic publication. */
  g_auto (WylDaemonPolicyWrite) write = { 0 };
  wyrelog_error_t rc = wyl_daemon_policy_write_acquire (ctx, msg,
          WYL_DAEMON_POLICY_WRITE_OWNER_SELF_ARM, &write);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
        WYL_DAEMON_ERR_SERVICE_AUTHORITY_FAILED);
    return;
  }

  /* Fail-closed if the pair is already poisoned: a partial-authority pair must
   * be reconciled, never extended with more authority. */
  if (wyl_handle_engine_pair_is_poisoned (ctx->handle)) {
    set_json_error (msg, 500, WYL_DAEMON_ERR_SERVICE_AUTHORITY_FAILED);
    return;
  }

  /* Decisive per-session liveness INSIDE the write section, before any durable
  * work: the atomic WylSession accessor + durable tenant session_state + the
  * eligibility decide, composed by the shared reauthorization primitive. A
  * logout that wins the race is observed here fail-closed with zero writes. */
  WylManagementReauthorization reauth = {
    .ctx = ctx,
    .handle = ctx->handle,
    .session = session,
    .session_id = auth.session_id,
    .actor = auth.actor,
    .expected_session_tenant = WYL_TENANT_DEFAULT,
    .action = "wr.service.self_authorize",
    .resource_id = WYL_TENANT_DEFAULT,
    .target_tenant = NULL,
    .decision_request_id = request_id,
    .require_mfa = TRUE,
    .guard_timestamp = guard_timestamp,
    .guard_loc_class = guard_loc_class,
    .guard_risk = guard_risk,
  };
  if (management_reauthorize_inside_write (&reauth, auth.actor)
      != WYRELOG_E_OK) {
    set_json_error (msg, 403, WYL_DAEMON_ERR_SERVICE_AUTHORITY_DENIED);
    return;
  }

  /* The authoritative per-perm audit id + event are built inside the bundle
   * mutation (folding the just-written state-event id), so a genuine re-arm at
   * this scope records a distinct row while a same-attempt retry appends
   * nothing.  Here we only seed the fixed identity of each slot. */
  SelfArmBundle bundle = {
    .actor = auth.actor,
    .scope = scope,
    .request_id = request_id,
    .outcome = SELF_ARM_OUTCOME_OK,
  };
  for (guint i = 0; i < G_N_ELEMENTS (self_arm_managed_perms); i++) {
    bundle.perms[i].perm = self_arm_managed_perms[i];
    bundle.perms[i].event_id = -1;
    bundle.perms[i].audit_event = NULL;
  }
#ifdef WYL_TEST_DAEMON_HTTP
  gboolean verify_fail_persistent = FALSE;
  g_mutex_lock (&ctx->lock);
  bundle.fault_perm = ctx->fail_next_self_arm_fault_perm;
  bundle.fault_row = ctx->fail_next_self_arm_row_fault;
  bundle.verify_fail = ctx->fail_next_self_arm_verify;
  verify_fail_persistent = ctx->fail_next_self_arm_verify_persistent;
  ctx->fail_next_self_arm_fault_perm = 0;
  ctx->fail_next_self_arm_row_fault = WYL_DAEMON_SELF_ARM_ROW_FAULT_NONE;
  ctx->fail_next_self_arm_verify = FALSE;
  ctx->fail_next_self_arm_verify_persistent = FALSE;
  g_mutex_unlock (&ctx->lock);
#endif

  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (ctx->handle);
  if (engine_session == NULL) {
    rc = WYRELOG_E_BUSY;
  } else {
    wyl_daemon_policy_write_observe_cleanup_resource (&write,
        WYL_DAEMON_POLICY_WRITE_OBSERVED_ENGINE);
    WylCommittedPublicationStage stage =
        WYL_COMMITTED_PUBLICATION_PRECOMMIT_REJECTED;
    rc = wyl_engine_session_run_committed_publication (engine_session,
            mutate_self_arm_bundle, &bundle, verify_self_arm_bundle, &bundle, NULL,
            NULL, &stage);
    if (bundle.outcome == SELF_ARM_OUTCOME_CONTRADICTION) {
      /* mutate found a lone/illegal partial and forced a clean precommit
       * rollback (pair preserved, not poisoned).  Poison the retained pair so
       * no one-permission authority can be evaluated until an exact reconcile
       * republishes both tuples.  Never repair a contradiction. */
      rc = wyl_handle_fail_committed_engine_projection (engine_session,
              WYRELOG_E_POLICY);
    } else if (rc != WYRELOG_E_OK
        && (stage == WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED
        || stage == WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS)) {
      /* Post-commit reconcile/verify uncertainty: the durable bundle IS
       * committed but the projection is poisoned.  Repair re-verifies BOTH
       * tuples against durable; a repair fault leaves the pair poisoned so
       * neither permission authorizes (never exactly-one-usable). */
      guint64 generation = 0;
      SelfArmBundle repair_bundle = bundle;
#ifdef WYL_TEST_DAEMON_HTTP
      repair_bundle.verify_fail = verify_fail_persistent;
#endif
      wyrelog_error_t repair_rc = wyl_handle_policy_store_capture_generation
            (ctx->handle, write.store, &generation);
      if (repair_rc == WYRELOG_E_OK)
        repair_rc = wyl_engine_session_repair_committed_publication
              (engine_session, write.lease, write.store, generation,
                verify_self_arm_bundle, &repair_bundle);
      rc = repair_rc;
    }
  }
  g_clear_pointer (&engine_session, wyl_engine_session_release);
#ifdef WYL_HAS_AUDIT
  if (rc == WYRELOG_E_OK)
    for (guint i = 0; i < G_N_ELEMENTS (bundle.perms); i++)
      if (bundle.perms[i].audit_event != NULL)
        (void) wyl_audit_mirror_event (ctx->handle,
            bundle.perms[i].audit_event);
#endif
  for (guint i = 0; i < G_N_ELEMENTS (bundle.perms); i++)
    g_clear_object (&bundle.perms[i].audit_event);

  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)
    rc = wyl_daemon_policy_write_record_primary (&write, rc);
  if (rc != WYRELOG_E_OK) {
    set_json_error (msg, rc == WYRELOG_E_BUSY ? 503 : 500,
        WYL_DAEMON_ERR_SERVICE_AUTHORITY_FAILED);
    return;
  }
  /* Terminal WRITE-lease release BEFORE the success is staged: a release
   * failure is surfaced fail-closed (500) and no 200 is emitted. */
  if (!wyl_daemon_policy_write_prepare_success_response (msg))
    return;
  set_json_ok (msg);
}

typedef enum
{
  WYL_REMOTE_ROUTE_DENIED,
  WYL_REMOTE_ROUTE_PUBLIC,
  WYL_REMOTE_ROUTE_BEARER,
} WylRemoteRoute;

#ifdef WYL_HAS_FACT_STORE
static gboolean
remote_datalog_query_path (const gchar *path)
{
  g_autofree gchar *tenant = NULL;
  g_autofree gchar *graph = NULL;
  return parse_datalog_query_path (path, &tenant, &graph)
         && wyl_policy_store_tenant_id_is_valid (tenant)
         && fact_http_customer_name_is_valid (graph);
}

static gboolean
remote_fact_write_path (const gchar *path, gboolean allow_update)
{
  g_autofree gchar *tenant = NULL;
  g_autofree gchar *graph = NULL;
  g_autofree gchar *relation = NULL;
  fact_http_op_t op;
  if (g_str_has_prefix (path, "/facts/restore/")
      || !parse_fact_op_path (path, &tenant, &graph, &relation, &op)
      || !wyl_policy_store_tenant_id_is_valid (tenant)
      || !fact_http_customer_name_is_valid (graph))
    return FALSE;
  if (relation == NULL)
    return allow_update && op == FACT_HTTP_OP_UPDATE;
  return fact_http_customer_name_is_valid (relation)
         && (op == FACT_HTTP_OP_APPEND || op == FACT_HTTP_OP_RETRACT
         || (allow_update && op == FACT_HTTP_OP_UPDATE));
}
#endif

static WylRemoteRoute
remote_human_route (const gchar *method, const gchar *path)
{
  static const gchar *public_get[] = { "/healthz", "/readyz", "/profile/status" };
  static const gchar *public_post[] = {
    "/auth/login", "/auth/mfa/verify", "/auth/refresh",
  };
  static const gchar *bearer_get[] = {
    "/users", "/tenants", "/tenants/show", "/graphs", "/facts/status",
    "/facts/schema/status", "/facts/schema/list",
  };
  static const gchar *bearer_post[] = {
    "/auth/logout", "/auth/mfa/enroll/start", "/auth/mfa/enroll/confirm",
    "/users", "/tenants/create", "/tenants/seal", "/tenants/unseal",
    "/tenants/transfer-owner", "/tenants/delete",
    "/graphs/create", "/graphs/seal", "/graphs/reconcile",
    "/facts/schema/register",
    "/facts/rule-pack/register", "/decide", "/policy/permissions/grant",
    "/policy/permissions/transition", "/policy/permissions/revoke",
    "/policy/roles/grant", "/policy/roles/revoke",
  };

  if (path == NULL)
    return WYL_REMOTE_ROUTE_DENIED;
  if (g_strcmp0 (method, "GET") == 0) {
    for (gsize i = 0; i < G_N_ELEMENTS (public_get); i++)
      if (g_str_equal (path, public_get[i]))
        return WYL_REMOTE_ROUTE_PUBLIC;
    for (gsize i = 0; i < G_N_ELEMENTS (bearer_get); i++)
      if (g_str_equal (path, bearer_get[i]))
        return WYL_REMOTE_ROUTE_BEARER;
  }
  if (g_strcmp0 (method, "POST") != 0)
    return WYL_REMOTE_ROUTE_DENIED;
  for (gsize i = 0; i < G_N_ELEMENTS (public_post); i++)
    if (g_str_equal (path, public_post[i]))
      return WYL_REMOTE_ROUTE_PUBLIC;
  for (gsize i = 0; i < G_N_ELEMENTS (bearer_post); i++)
    if (g_str_equal (path, bearer_post[i]))
      return WYL_REMOTE_ROUTE_BEARER;

  if (g_str_has_prefix (path, "/users/")) {
    const gchar *subject = path + strlen ("/users/");
    const gchar *action = strchr (subject, '/');
    if (action != NULL && action != subject
        && (g_str_equal (action, "/delete-preview") || g_str_equal (action, "/delete")))
      return WYL_REMOTE_ROUTE_BEARER;
  }
#ifdef WYL_HAS_FACT_STORE
  if (remote_datalog_query_path (path) || remote_fact_write_path (path, FALSE))
    return WYL_REMOTE_ROUTE_BEARER;
#endif
  return WYL_REMOTE_ROUTE_DENIED;
}

static void
remote_human_headers (SoupServerMessage *msg, SoupServer *server)
{
  if (soup_server_message_get_status (msg) != 0
      || wyl_daemon_http_message_has_actual_loopback_transport (msg))
    return;
  WylRemoteIngress ingress = wyl_daemon_http_remote_transport (server, msg);
  if (ingress == WYL_REMOTE_INGRESS_NONE) {
    set_json_error (msg, 403, "remote_transport_denied");
    return;
  }

  GUri *uri = soup_server_message_get_uri (msg);
  const gchar *encoded_query = g_uri_get_query (uri);
  g_autoptr (GHashTable) query = encoded_query != NULL
      ? soup_form_decode (encoded_query) : NULL;
  if (query != NULL && (g_hash_table_contains (query, "session_token")
      || g_hash_table_contains (query, "refresh_token")
      || g_hash_table_contains (query, "skip_mfa"))) {
    set_json_error (msg, 403, "remote_auth_parameters_denied");
    return;
  }

  const gchar *method = soup_server_message_get_method (msg);
  const gchar *path = g_uri_get_path (uri);
#if defined(WYL_HAS_AUDIT) && defined(WYL_HAS_FACT_STORE)
  if (ingress == WYL_REMOTE_INGRESS_DATA) {
    WylDaemonHttpContext *ctx = wyl_daemon_http_get_context (server);
    soup_message_headers_replace (soup_server_message_get_response_headers (msg),
        "Cache-Control", "no-store");
    if (g_strcmp0 (method, "POST") != 0 || path == NULL
        || (!g_str_equal (path, "/auth/service-token") && !remote_datalog_query_path (path)
        && (!ctx->remote_data_writes || !remote_fact_write_path (path, TRUE)))) {
      set_json_error (msg, 404, "not_found");
      return;
    }
    wyl_daemon_http_capture_remote_data_source (server, msg);
    const gchar *source = g_object_get_data (G_OBJECT (msg), "wyl-remote-data-source");
    gboolean exchange = g_str_equal (path, "/auth/service-token");
    remote_data_limit_allows (msg, exchange ? ctx->remote_data_exchange_source_limiter :
        ctx->remote_data_operation_source_limiter, source,
        exchange ? WYL_DAEMON_ERR_SERVICE_TOKEN_RATE_LIMITED : "remote_data_rate_limited");

    return;
  }
#endif

  WylRemoteRoute route = remote_human_route (method, path);
  if (route == WYL_REMOTE_ROUTE_DENIED) {
    set_json_error (msg, 404, "not_found");
  } else if (route == WYL_REMOTE_ROUTE_BEARER) {
    g_auto (WylDaemonAuthContext) auth = { 0 };
    const gchar *tenant_error = NULL;
    const gchar *token = lookup_bearer_token (msg);
    if (resolve_bearer_session (server, wyl_daemon_http_get_context (server),
        token, &auth, &tenant_error, WYL_DAEMON_BEARER_ADMIT_REMOTE_HUMAN,
        FALSE) != WYRELOG_E_OK) {
      set_auth_failure_error (msg, tenant_error, "remote_human_auth_required");
      attach_bearer_challenge (msg, token != NULL ? "invalid_token" : NULL);
    }
  }
}

static void
remote_human_request_started (SoupServer *server, SoupServerMessage *msg,
    gpointer unused)
{
  (void) unused;
  wyl_daemon_http_prepare_remote_human_handshake (server, msg);
  g_signal_connect_object (msg, "got-headers", G_CALLBACK (remote_human_headers),
      server, 0);
}

SoupServer *
wyl_daemon_start_http_server_with_runtime (const WylDaemonOptions *opts,
    WylHandle *handle, WylDaemonRuntime *runtime, GError **error)
{
  g_return_val_if_fail (opts != NULL, NULL);
  g_return_val_if_fail (WYL_IS_HANDLE (handle), NULL);

  if (opts->listen_port < 0 || opts->listen_port > 65535) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "listen port must be between 0 and 65535");
    return NULL;
  }

  SoupServer *server = soup_server_new (NULL, NULL);
  wyl_daemon_http_install_body_limit (server);
  WylDaemonHttpContext *ctx =
      wyl_daemon_http_context_new (opts, handle, runtime, error);
  if (ctx == NULL) {
    g_object_unref (server);
    return NULL;
  }
  g_object_set_data_full (G_OBJECT (server), "wyl-daemon-http-context", ctx,
      wyl_daemon_http_context_shutdown);
#ifdef WYL_HAS_AUDIT
  g_signal_connect (server, "request-finished",
      G_CALLBACK (service_response_finished), NULL);
  g_signal_connect (server, "request-aborted",
      G_CALLBACK (service_response_aborted), NULL);
#endif
  wyl_daemon_http_add_exact_handler (server, "/healthz", healthz_handler,
      NULL, NULL);
  wyl_daemon_http_add_exact_handler (server, "/readyz", readyz_handler, ctx,
      NULL);
  wyl_daemon_http_add_exact_handler (server, "/facts/status",
      facts_status_handler, ctx, NULL);
#ifdef WYL_HAS_FACT_STORE
  wyl_daemon_http_add_exact_handler (server, "/facts/verify",
      facts_verify_handler, ctx, NULL);
#endif
  wyl_daemon_http_add_exact_handler (server, "/facts/quota/physical/recompute",
      facts_physical_quota_recompute_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/facts/quota",
      facts_quota_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/facts/quota/operation-status",
      facts_quota_operation_status_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/facts/schema/register",
      schema_register_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/facts/schema/status",
      schema_status_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/facts/schema/list",
      schema_list_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/facts/rule-pack/register",
      rule_pack_register_handler, ctx, NULL);
  wyl_daemon_http_add_prefix_handler (server, "/facts", facts_route_handler,
      ctx, NULL);
  wyl_daemon_http_add_prefix_handler (server, "/datalog",
      datalog_query_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/profile/status",
      profile_status_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/profile/events",
      profile_events_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/auth/login", login_handler, ctx,
      NULL);
  wyl_daemon_http_add_exact_handler (server, "/auth/mfa/verify",
      mfa_verify_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/auth/mfa/enroll/start",
      mfa_enroll_start_handler, ctx, NULL);
  wyl_daemon_http_add_prefix_handler (server, "/users", users_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/auth/mfa/enroll/confirm",
      mfa_enroll_confirm_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/auth/refresh", refresh_handler,
      ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/auth/logout", logout_handler,
      ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/tenants",
      tenant_list_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/tenants/show",
      tenant_show_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/tenants/transfer-owner",
      tenant_transfer_owner_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/tenants/create",
      tenant_create_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/tenants/seal",
      tenant_seal_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/tenants/unseal",
      tenant_unseal_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/tenants/delete",
      tenant_delete_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/tenants/data-credentials",
      tenant_data_credential_list_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server,
      "/tenants/data-credentials/issue", tenant_data_credential_issue_handler,
      ctx, NULL);
  wyl_daemon_http_add_exact_handler (server,
      "/tenants/data-credentials/rotate",
      tenant_data_credential_rotate_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server,
      "/tenants/data-credentials/revoke",
      tenant_data_credential_revoke_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/graphs/create",
      graph_create_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/graphs/seal",
      graph_seal_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/graphs/reconcile",
      graph_reconcile_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/graphs",
      graphs_list_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/decide", decide_handler,
      ctx, NULL);
  wyl_daemon_http_add_exact_handler (server,
      "/policy/permissions/grant", policy_permission_grant_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server,
      "/policy/permissions/revoke",
      policy_permission_revoke_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server,
      "/policy/permissions/transition",
      policy_permission_transition_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/policy/roles/grant",
      policy_role_grant_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/policy/roles/revoke",
      policy_role_revoke_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server, "/audit/events",
      audit_events_handler, ctx, NULL);
  wyl_daemon_http_add_prefix_handler (server, "/service-principals",
      service_principal_management_handler, ctx, NULL);
  wyl_daemon_http_add_prefix_handler (server, "/service-credentials",
      service_credential_management_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server,
      "/service-management-authority/arm",
      service_management_authority_arm_handler, ctx, NULL);
#ifdef WYL_HAS_FACT_STORE
  wyl_daemon_http_add_exact_handler (server,
      "/service-credential-operations",
      service_credential_operation_status_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server,
      "/service-credential-operations/reconcile",
      service_credential_operation_reconcile_handler, ctx, NULL);
  wyl_daemon_http_add_exact_handler (server,
      "/service-credential-operations/recover",
      service_credential_operation_recover_handler, ctx, NULL);
#endif
#ifdef WYL_HAS_AUDIT
  wyl_daemon_http_add_exact_handler (server, "/auth/service-token",
      service_token_exchange_http_handler, ctx, NULL);
#endif
  if (!soup_server_listen_local (server, (guint) opts->listen_port, 0, error)
      || !wyl_daemon_http_listen_remote (server, opts, error)) {
    soup_server_disconnect (server);
    g_object_unref (server);
    return NULL;
  }

  if (opts->remote_human_mode_resolved != WYL_REMOTE_HUMAN_DISABLED
      || opts->remote_data_plaintext)
    g_signal_connect (server, "request-started",
        G_CALLBACK (remote_human_request_started), NULL);
  return server;
}

SoupServer *
wyl_daemon_start_http_server (const WylDaemonOptions *opts, WylHandle *handle,
    GError **error)
{
  return wyl_daemon_start_http_server_with_runtime (opts, handle, NULL, error);
}
#endif
