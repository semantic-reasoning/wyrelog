/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "wyrelog/wyrelog.h"

#include <string.h>

#include "access/break-glass-private.h"
#include "access/decision-private.h"
#include "wyrelog/engine.h"
#include "wyl-engine-private.h"
#include "wyl-fsm-permission-scope-private.h"
#include "wyl-fsm-principal-private.h"
#include "wyl-fsm-session-private.h"
#include "wyl-handle-compound-private.h"
#include "fact/publication-lock-event-private.h"
#include "wyl-handle-private.h"
#include "wyl-session-private.h"
#include "wyl-id-private.h"
#include "wyl-log-private.h"
#include "wyl-keyprovider-file-private.h"
#include "wyl-permission-scope-private.h"
#include "wyl-common-private.h"
#include "policy/store-private.h"
#include "audit/event-private.h"

#ifdef WYL_HAS_FACT_STORE
#include "fact/replay-private.h"
#include "fact/root-writer-lease-private.h"
#include "fact/runtime-private.h"
#include "fact/tenant-admission-private.h"
#endif

#define WYL_LOGIN_SKIP_MFA_PERMISSION "wr.login.skip_mfa"
#define WYL_LOGIN_SKIP_MFA_SCOPE "login"

#ifdef WYL_HAS_AUDIT
#include "audit/conn-private.h"
#endif

static wyrelog_error_t wyl_handle_load_policy_store_role_inheritances
  (WylHandle *self);

typedef struct { gpointer data; void (*callback)(gpointer,const gchar *); } WylHumanRevocationObserver;

typedef struct
{
  gchar *relation;
  gint64 *row;
  guint ncols;
  WylDeltaKind kind;
} WylPendingDelta;

/*
 * Per-sid registry entry. A live entry holds a strong reference to
 * the session through |session|; once the session reaches the closed
 * terminal state the strong reference is dropped and |session| is
 * NULL. The entry survives in the table so that wyl_session_logout
 * can distinguish a sid that was never registered (table miss) from
 * a sid whose session has already been torn down (entry present
 * with session == NULL), which keeps repeated logout idempotent.
 */
typedef struct
{
  WylSession *session;
} WylSessionRegistryEntry;

static void
wyl_session_registry_entry_free (gpointer data)
{
  WylSessionRegistryEntry *entry = data;

  if (entry == NULL)
    return;
  g_clear_object (&entry->session);
  g_free (entry);
}

static wyrelog_error_t handle_tenant_delete_resume_startup (WylHandle *self);

struct _WylHandle
{
  GObject parent_instance;
  wyl_id_t id;
  gint64 created_at_us;
  WylEngine *read_engine;
  WylEngine *delta_engine;
  GRecMutex engine_session_mutex;
#ifdef WYL_TEST_HANDLE_SEAMS
  WylCommittedPublicationFault committed_publication_fault_once;
  void (*engine_session_checkpoint) (WylEngineSessionCheckpoint phase,
      gpointer data);
  gpointer engine_session_checkpoint_data;
  void (*engine_replacement_checkpoint) (WylEngineReplacementCheckpoint phase,
      gpointer data);
  gpointer engine_replacement_checkpoint_data;
  gchar *engine_operation_checkpoint_relation;
  void (*engine_operation_checkpoint) (gpointer data);
  gpointer engine_operation_checkpoint_data;
  void (*engine_snapshot_checkpoint) (gpointer data);
  gpointer engine_snapshot_checkpoint_data;
  void (*audit_replay_checkpoint) (gpointer data);
  gpointer audit_replay_checkpoint_data;
  void (*audit_replay_transaction_checkpoint) (gpointer data);
  gpointer audit_replay_transaction_checkpoint_data;
  void (*committed_publication_checkpoint) (gpointer data);
  gpointer committed_publication_checkpoint_data;
  WylEnginePartialFault engine_partial_fault_once;
  WylEngineReplacementFault engine_replacement_fault_once;
#endif
  gboolean engine_pair_replacement_building;
  GHashTable *engine_symbols_by_id;
  gchar *template_dir;
  WylDeltaCallback delta_callback;
  gpointer delta_callback_user_data;
  GPtrArray *pending_deltas;
  guint engine_delta_callback_depth;
  guint engine_session_depth;
  wyl_policy_store_t *policy_store;
  GMutex policy_store_lifecycle_mutex;
  GCond policy_store_lifecycle_changed;
  GHashTable *policy_store_pin_owners;
  guint64 policy_store_generation;
  gboolean policy_store_generation_exhausted;
  guint policy_store_active_operations;
  gboolean policy_store_shutdown_pending;
  gboolean policy_store_shutdown_completing;
  gboolean policy_store_shutdown_completed;
  void (*policy_store_pin_checkpoint) (gpointer data);
  gpointer policy_store_pin_checkpoint_data;
  void (*policy_store_shutdown_wait_checkpoint) (gpointer data);
  gpointer policy_store_shutdown_wait_checkpoint_data;
  WylServiceAuthAuthority *service_auth_authority;
  WylServiceAuthUnavailableReason service_auth_unavailable_reason;
#ifdef WYL_HAS_FACT_STORE
  gchar *fact_root;
  WylFactRootWriterLease *fact_root_writer_lease;
  WylFactGraphRuntimeManager *fact_graph_runtime;
  WylFactTenantAdmissionManager *fact_tenant_admission;
  WylFactReplaySchedulerConfig fact_replay_scheduler_config;
  WylFactResourceRecorder *fact_resource_recorder;
  WylFactReplayScheduler *fact_replay_scheduler;
  GMutex fact_replay_coordinator_lock;
#endif
  gboolean login_skip_mfa_allowed;
  gboolean engine_pair_poisoned;
  gboolean require_template_manifest;
  /*
   * Default WylMfaValidator installed by the daemon init path so the
   * commit-4 HTTP /auth/mfa/verify route can resolve a validator
   * without an out-of-band table.  The library boot path does not
   * touch these fields; they remain NULL unless wyl_handle_set_mfa_validator
   * is called explicitly.
   */
  WylMfaValidator mfa_validator;
  gpointer mfa_validator_user_data;
  /*
   * Per-handle registry mapping wyl_session_id_t to live WylSession*.
   * Strong references; sessions stay alive at least until handle
   * finalize. The registry exists so wyl_session_logout (which only
   * receives the integer id) can resolve back to the session that
   * owns the durable state about to be torn down.
   */
  GRecMutex human_lifecycle_mutex;
  GPtrArray *human_revocation_observers;
  GMutex sessions_lock;
  GHashTable *sessions_by_id;
  /* Digest-only audit classification, retained until handle destruction. */
  GHashTable *audit_session_handles;
  guint64 next_session_id;
#ifdef WYL_HAS_BREAK_GLASS
  /*
   * Handle-scoped break-glass override state. The override path is
   * gated on the build option to keep the bypass surface absent
   * from default builds; off-builds expose the public API as
   * stubs returning WYRELOG_E_BREAK_GLASS_DISABLED. Activation is
   * single-shot per handle: a second arm before disarm fails so
   * an operator cannot extend the wall-clock window by re-arming.
   * Live fields are read under break_glass_lock so a concurrent
   * decide cannot observe a torn state.
   */
  GMutex break_glass_lock;
  gboolean break_glass_active;
  wyl_break_glass_reason_code_t break_glass_reason;
  gint64 break_glass_activated_at_us;
  gint64 break_glass_ttl_seconds;
  gboolean break_glass_used;
#endif
#ifdef WYL_HAS_AUDIT
  wyl_audit_conn_t *audit_conn;
#endif
};

G_DEFINE_FINAL_TYPE (WylHandle, wyl_handle, G_TYPE_OBJECT);

struct _WylEngineSession
{
  WylHandle *handle;
  GThread *owner;
  WylEngineSessionStateCapability session_state_capability;
  gboolean active;
  gboolean rank_active;
  guint acquisition_depth;
  GRecMutexLocker *locker;
};

struct _WylEngineVerification
{
  WylEngineSession *session;
  WylEngine *read_engine;
  WylEngine *delta_engine;
  GHashTable *symbols;
  gboolean active;
  gboolean producing_deltas;
};

typedef wyrelog_error_t (*WylEngineSessionVerifier)
  (WylEngineSession * session, gpointer data);

static GRecMutexLocker *engine_session_lock_owner (WylHandle * self);

static wyrelog_error_t wyl_handle_intern_engine_symbol_locked
  (WylHandle * self, const gchar * symbol, gint64 * out_id);
static gchar *wyl_handle_dup_engine_symbol_locked (WylHandle * self, gint64 id);
static wyrelog_error_t wyl_handle_engine_insert_locked (WylHandle * self,
    const gchar * relation, const gint64 * row, gsize ncols);
static wyrelog_error_t wyl_handle_engine_remove_locked (WylHandle * self,
    const gchar * relation, const gint64 * row, gsize ncols);
static wyrelog_error_t wyl_handle_engine_contains_locked (WylHandle * self,
    const gchar * relation, const gint64 * row, gsize ncols,
    gboolean * out_contains);
static wyrelog_error_t wyl_handle_engine_decide_locked (WylHandle * self,
    const gint64 row[3], gboolean * out_allowed);
static wyrelog_error_t wyl_handle_engine_step_delta_locked (WylHandle * self);
static wyrelog_error_t wyl_handle_engine_set_delta_callback_locked
  (WylHandle * self, WylDeltaCallback cb, gpointer user_data);
static wyrelog_error_t wyl_handle_replay_delta_insert_locked
  (WylHandle * self, const gchar * relation, const gint64 * row, gsize ncols);
static wyrelog_error_t wyl_handle_make_engine_compound_locked
  (WylHandle * self, const gchar * functor,
    const wirelog_compound_arg_t * args, gsize nargs, gint64 * out_id);
static wyrelog_error_t wyl_handle_make_read_engine_compound_locked
  (WylHandle * self, const gchar * functor,
    const wirelog_compound_arg_t * args, gsize nargs, gint64 * out_id);
static wyrelog_error_t wyl_handle_make_guard_context_compound_locked
  (WylHandle * self, gint64 timestamp, gint64 loc_class_id, gint64 risk,
    gint64 scope_id, gint64 * out_id);
static void poison_engine_pair_locked (WylHandle * self);
static wyrelog_error_t fail_partial_engine_pair_mutation_locked
  (WylHandle * self, wyrelog_error_t failure);
static gboolean engine_pair_unavailable (WylHandle * self);
static void wyl_handle_buffer_delta_cb (const gchar * relation,
    const gint64 * row, guint ncols, WylDeltaKind kind, gpointer user_data);
static wyrelog_error_t flush_pending_deltas (WylHandle * self);
static wyrelog_error_t reconcile_committed_engine_pair_in_session
  (WylEngineSession * session, WylEngineSessionVerifier verify,
    gpointer data);
static wyrelog_error_t reconcile_guarded_engine_pair_in_session
  (WylEngineSession * session, WylEnginePublicationVerifier verify,
    gpointer verify_data, WylEnginePublicationDeltaProducer produce_deltas,
    gpointer delta_data, const WylEngineSourceProbeSpec *probes,
    gsize nprobes);
static wyrelog_error_t wyl_handle_insert_audit_fact_locked (WylHandle * self,
    const gchar * id, gint64 created_at_us, const gchar * subject_id,
    const gchar * action, const gchar * resource_id,
    const gchar * deny_reason, const gchar * deny_origin,
    const gchar * request_id, wyl_decision_t decision);
#ifdef WYL_HAS_AUDIT
typedef enum
{
  WYL_AUDIT_PROJECTION_ABSENT,
  WYL_AUDIT_PROJECTION_EXACT,
  WYL_AUDIT_PROJECTION_INCONSISTENT,
} WylAuditProjectionState;
static wyrelog_error_t classify_audit_projection (WylHandle * self,
    const gchar * id, gint64 created_at_us, const gchar * subject_id,
    const gchar * action, const gchar * resource_id,
    const gchar * deny_reason, const gchar * deny_origin,
    const gchar * request_id, wyl_decision_t decision,
    WylAuditProjectionState * out_state);
#endif

typedef struct
{
  WylEnginePairVerifier verify;
  gpointer data;
} WylPublicEnginePairVerify;

static wyrelog_error_t
verify_public_engine_pair (WylEngineSession *session, gpointer data)
{
  WylPublicEnginePairVerify *ctx = data;
  return ctx->verify (session->handle, ctx->data);
}

static gboolean
engine_session_is_valid (WylEngineSession *session)
{
  return session != NULL && session->active && session->locker != NULL
         && WYL_IS_HANDLE (session->handle)
         && session->owner == g_thread_self ();
}

WylServiceAuthAuthority *
wyl_handle_get_service_auth_authority (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), NULL);
  return self->service_auth_authority;
}

static GRecMutexLocker *
engine_session_lock_owner (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), NULL);
#ifdef WYL_TEST_HANDLE_SEAMS
  void (*checkpoint) (WylEngineSessionCheckpoint phase,
      gpointer data) = self->engine_session_checkpoint;
  gpointer checkpoint_data = self->engine_session_checkpoint_data;
  if (checkpoint != NULL)
    checkpoint (WYL_ENGINE_SESSION_WAITING, checkpoint_data);
#endif
  GRecMutexLocker *locker =
      g_rec_mutex_locker_new (&self->engine_session_mutex);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (locker != NULL && checkpoint != NULL)
    checkpoint (WYL_ENGINE_SESSION_ACQUIRED, checkpoint_data);
#endif
  return locker;
}

WylEngineSession *
wyl_engine_session_acquire (WylHandle *self)
{
  if (!WYL_IS_HANDLE (self))
    return NULL;
  if (wyl_service_auth_rank_enter (self, WYL_SERVICE_AUTH_RANK_ENGINE)
      != WYRELOG_E_OK)
    return NULL;
  WylEngineSession *session = g_new0 (WylEngineSession, 1);
  session->rank_active = TRUE;
  session->locker = engine_session_lock_owner (self);
  if (session->locker == NULL) {
    (void) wyl_service_auth_rank_leave (self, WYL_SERVICE_AUTH_RANK_ENGINE);
    g_free (session);
    return NULL;
  }
  session->handle = g_object_ref (self);
  session->owner = g_thread_self ();
  session->session_state_capability =
      wyl_engine_session_state_capability (self->read_engine);
  session->acquisition_depth = ++self->engine_session_depth;
  session->active = TRUE;
  return session;
}

void
wyl_engine_session_release (WylEngineSession *session)
{
  if (session == NULL)
    return;
  if (!engine_session_is_valid (session)) {
    g_critical ("engine session released by a non-owner or after release");
    return;
  }
  if (session->handle->engine_session_depth != session->acquisition_depth) {
    g_critical
      ("engine sessions must be released in reverse acquisition order");
    return;
  }
  session->handle->engine_session_depth--;
  session->active = FALSE;
  g_clear_pointer (&session->locker, g_rec_mutex_locker_free);
  if (session->rank_active) {
    wyrelog_error_t rank_rc = wyl_service_auth_rank_leave (session->handle,
            WYL_SERVICE_AUTH_RANK_ENGINE);
    if (rank_rc != WYRELOG_E_OK)
      g_critical ("engine session rank release invariant failed");
    session->rank_active = FALSE;
  }
  g_clear_object (&session->handle);
  g_free (session);
}

wyrelog_error_t
wyl_engine_session_begin_external_service_authority_transaction
  (WylEngineSession * session, wyl_policy_store_t * expected_store,
    guint64 expected_generation, WylServiceAuthWriteLease * write_lease,
    WylServiceAuthorityTransaction ** out_transaction) {
  if (out_transaction != NULL)
    *out_transaction = NULL;
  if (!engine_session_is_valid (session) || expected_store == NULL
      || expected_generation == 0 || write_lease == NULL
      || out_transaction == NULL)
    return WYRELOG_E_INVALID;

  WylHandle *self = session->handle;
  if (session->acquisition_depth != 1 || self->engine_session_depth != 1
      || self->engine_delta_callback_depth > 0)
    return WYRELOG_E_BUSY;
  if (!wyl_service_auth_rank_has_external_publication_prefix (self))
    return WYRELOG_E_BUSY;
  wyrelog_error_t rc = wyl_handle_policy_store_validate_generation (self,
          expected_store, expected_generation);
  if (rc != WYRELOG_E_OK)
    return rc;
  return
    wyl_policy_store_service_authority_transaction_begin_retained_engine_parent
      (expected_store, self, write_lease, out_transaction);
}

wyrelog_error_t
wyl_engine_session_intern_symbol (WylEngineSession *session,
    const gchar *symbol, gint64 *out_id)
{
  return engine_session_is_valid (session) ?
         wyl_handle_intern_engine_symbol_locked (session->handle, symbol,
             out_id) :
         WYRELOG_E_INVALID;
}

/* WYL_ENGINE_SESSION_REQUIRES: read-only symbol-map lookup. */
static wyrelog_error_t
wyl_handle_lookup_engine_symbol_locked (WylHandle *self, const gchar *symbol,
    gint64 *out_id)
{
  if (out_id != NULL)
    *out_id = 0;
  if (!WYL_IS_HANDLE (self) || symbol == NULL || out_id == NULL
      || engine_pair_unavailable (self) || self->engine_symbols_by_id == NULL)
    return WYRELOG_E_INVALID;
  /* Template literals need not appear in the host reverse map. Consult the
   * authoritative intern table without adding symbols or evaluating. */
  return wyl_engine_owned_lookup_symbol (self->read_engine, symbol, out_id);
}

wyrelog_error_t
wyl_engine_session_lookup_symbol (WylEngineSession *session,
    const gchar *symbol, gint64 *out_id)
{
  return engine_session_is_valid (session) ?
         wyl_handle_lookup_engine_symbol_locked (session->handle, symbol,
             out_id) : WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_engine_verification_lookup_symbol (WylEngineVerification *verification,
    const gchar *symbol, gint64 *out_id)
{
  if (verification == NULL || !verification->active)
    return WYRELOG_E_INVALID;
  return wyl_engine_session_lookup_symbol (verification->session, symbol,
             out_id);
}

wyrelog_error_t
wyl_engine_verification_contains (WylEngineVerification *verification,
    const gchar *relation, const gint64 *row, gsize ncols,
    gboolean *out_contains)
{
  if (verification == NULL || !verification->active)
    return WYRELOG_E_INVALID;
  return wyl_engine_session_contains (verification->session, relation, row,
             ncols, out_contains);
}

typedef struct
{
  const gchar *relation;
  gint64 key;
  const gint64 *expected;
  guint expected_ncols;
  guint count;
  guint exact_count;
} WylExactKeyedRowProbe;

static void
exact_keyed_row_probe_cb (const gchar *relation, const gint64 *row,
    guint ncols, gpointer user_data)
{
  WylExactKeyedRowProbe *probe = user_data;
  if (g_strcmp0 (relation, probe->relation) != 0 || ncols == 0
      || row[0] != probe->key)
    return;

  probe->count++;
  if (ncols != probe->expected_ncols)
    return;
  for (guint i = 0; i < ncols; i++) {
    if (row[i] != probe->expected[i])
      return;
  }
  probe->exact_count++;
}

wyrelog_error_t
wyl_engine_verification_has_exact_keyed_row
  (WylEngineVerification * verification, const gchar * relation,
    gint64 key, const gint64 * expected, gsize ncols, gboolean * out_exact)
{
  if (out_exact != NULL)
    *out_exact = FALSE;
  if (verification == NULL || !verification->active || relation == NULL
      || expected == NULL || ncols == 0 || ncols > G_MAXUINT
      || expected[0] != key || out_exact == NULL)
    return WYRELOG_E_INVALID;
  WylEngineSession *session = verification->session;
  if (!engine_session_is_valid (session) || session->acquisition_depth != 1
      || session->handle->engine_session_depth != 1
      || session->handle->engine_pair_poisoned
      || session->handle->read_engine != verification->read_engine
      || session->handle->delta_engine != verification->delta_engine
      || session->handle->engine_symbols_by_id != verification->symbols)
    return WYRELOG_E_INVALID;

  WylExactKeyedRowProbe probe = {
    .relation = relation,
    .key = key,
    .expected = expected,
    .expected_ncols = (guint) ncols,
  };
  wyrelog_error_t rc = wyl_engine_snapshot (verification->read_engine,
          relation, exact_keyed_row_probe_cb, &probe);
  if (rc == WYRELOG_E_OK)
    *out_exact = probe.count == 1 && probe.exact_count == 1;
  return rc;
}

wyrelog_error_t
wyl_engine_verification_has_no_keyed_row
  (WylEngineVerification * verification, const gchar * relation,
    gint64 key, gboolean * out_absent)
{
  if (out_absent != NULL)
    *out_absent = FALSE;
  if (verification == NULL || !verification->active || relation == NULL
      || out_absent == NULL)
    return WYRELOG_E_INVALID;
  WylEngineSession *session = verification->session;
  if (!engine_session_is_valid (session) || session->acquisition_depth != 1
      || session->handle->engine_session_depth != 1
      || session->handle->engine_pair_poisoned
      || session->handle->read_engine != verification->read_engine
      || session->handle->delta_engine != verification->delta_engine
      || session->handle->engine_symbols_by_id != verification->symbols)
    return WYRELOG_E_INVALID;

  WylExactKeyedRowProbe probe = {
    .relation = relation,
    .key = key,
  };
  wyrelog_error_t rc = wyl_engine_snapshot (verification->read_engine,
          relation, exact_keyed_row_probe_cb, &probe);
  if (rc == WYRELOG_E_OK)
    *out_absent = probe.count == 0;
  return rc;
}

wyrelog_error_t
wyl_engine_verification_has_exact_input_row
  (WylEngineVerification * verification, const gchar * relation,
    const gint64 * row, gsize ncols, gboolean expected_present,
    gboolean * out_exact)
{
  if (out_exact != NULL)
    *out_exact = FALSE;
  if (verification == NULL || !verification->active || relation == NULL
      || row == NULL || ncols == 0 || out_exact == NULL)
    return WYRELOG_E_INVALID;
  WylEngineSession *session = verification->session;
  if (!engine_session_is_valid (session) || session->acquisition_depth != 1
      || session->handle->engine_session_depth != 1
      || session->handle->engine_pair_poisoned
      || session->handle->read_engine != verification->read_engine
      || session->handle->delta_engine != verification->delta_engine
      || session->handle->engine_symbols_by_id != verification->symbols)
    return WYRELOG_E_INVALID;
  return wyl_engine_owned_has_exact_accepted_input_row
           (verification->read_engine, relation, row, ncols, expected_present,
             out_exact);
}

wyrelog_error_t
wyl_engine_verification_has_no_input_key
  (WylEngineVerification * verification, const gchar * relation,
    gint64 key, gboolean * out_absent)
{
  if (out_absent != NULL)
    *out_absent = FALSE;
  if (verification == NULL || !verification->active || relation == NULL
      || out_absent == NULL)
    return WYRELOG_E_INVALID;
  WylEngineSession *session = verification->session;
  if (!engine_session_is_valid (session) || session->acquisition_depth != 1
      || session->handle->engine_session_depth != 1
      || session->handle->engine_pair_poisoned
      || session->handle->read_engine != verification->read_engine
      || session->handle->delta_engine != verification->delta_engine
      || session->handle->engine_symbols_by_id != verification->symbols)
    return WYRELOG_E_INVALID;
  return wyl_engine_owned_has_no_accepted_input_key
           (verification->read_engine, relation, key, out_absent);
}

wyrelog_error_t
wyl_engine_verification_verify_audit_event
  (WylEngineVerification * verification, const gchar * id,
    gint64 created_at_us, gboolean allowed, const gchar * subject,
    const gchar * action, const gchar * resource, const gchar * deny_reason,
    const gchar * origin, const gchar * request_id)
{
  if (id == NULL || id[0] == '\0' || created_at_us <= 0)
    return WYRELOG_E_INVALID;
  gint64 event_row[] = { 0, created_at_us, 0 };
  wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification,
          id, &event_row[0]);
  if (rc == WYRELOG_E_OK)
    rc = wyl_engine_verification_lookup_symbol (verification,
            allowed ? "allow" : "deny", &event_row[2]);
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean exact = FALSE;
  rc = wyl_engine_verification_has_exact_keyed_row (verification,
          "audit_event", event_row[0], event_row, G_N_ELEMENTS (event_row),
          &exact);
  if (rc != WYRELOG_E_OK || !exact)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;
  rc = wyl_engine_verification_has_exact_input_row (verification,
          "audit_event_input", event_row, G_N_ELEMENTS (event_row), TRUE,
          &exact);
  if (rc != WYRELOG_E_OK || !exact)
    return rc == WYRELOG_E_OK ? WYRELOG_E_POLICY : rc;

  const gchar *output_relations[] = {
    "audit_event_subject", "audit_event_action", "audit_event_resource",
    "audit_event_deny_reason", "audit_event_deny_origin",
    "audit_event_request_id",
  };
  const gchar *values[] = { subject, action, resource, deny_reason, origin,
                            request_id };
  for (guint i = 0; i < G_N_ELEMENTS (output_relations); i++) {
    g_autofree gchar *input_relation = g_strconcat (output_relations[i],
            "_input", NULL);
    if (values[i] == NULL) {
      gboolean absent = FALSE;
      rc = wyl_engine_verification_has_no_keyed_row (verification,
              output_relations[i], event_row[0], &absent);
      if (rc == WYRELOG_E_OK && !absent)
        rc = WYRELOG_E_POLICY;
      if (rc == WYRELOG_E_OK)
        rc = wyl_engine_verification_has_no_input_key (verification,
                input_relation, event_row[0], &absent);
      if (rc == WYRELOG_E_OK && !absent)
        rc = WYRELOG_E_POLICY;
    } else {
      gint64 output_row[] = { event_row[0], 0 };
      rc = wyl_engine_verification_lookup_symbol (verification, values[i],
              &output_row[1]);
      if (rc == WYRELOG_E_OK)
        rc = wyl_engine_verification_has_exact_keyed_row (verification,
                output_relations[i], event_row[0], output_row,
                G_N_ELEMENTS (output_row), &exact);
      if (rc == WYRELOG_E_OK && !exact)
        rc = WYRELOG_E_POLICY;
      if (rc == WYRELOG_E_OK)
        rc = wyl_engine_verification_has_exact_input_row (verification,
                input_relation, output_row, G_N_ELEMENTS (output_row), TRUE,
                &exact);
      if (rc == WYRELOG_E_OK && !exact)
        rc = WYRELOG_E_POLICY;
    }
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

#ifdef WYL_TEST_HANDLE_SEAMS
wyrelog_error_t
wyl_engine_verification_mutate_keyed_row_for_test
  (WylEngineVerification * verification, const gchar * relation,
    const gint64 * expected, const gint64 * mutant, gsize ncols,
    WylEngineVerificationCandidateMutation mutation)
{
  if (verification == NULL || !verification->active || relation == NULL
      || expected == NULL || mutant == NULL || ncols < 2 || ncols > G_MAXUINT
      || expected[0] != mutant[0]
      || memcmp (expected, mutant, ncols * sizeof (*expected)) == 0
      || (mutation != WYL_ENGINE_VERIFICATION_CANDIDATE_EXTRA
      && mutation != WYL_ENGINE_VERIFICATION_CANDIDATE_WRONG))
    return WYRELOG_E_INVALID;
  WylEngineSession *session = verification->session;
  if (!engine_session_is_valid (session) || session->acquisition_depth != 1
      || session->handle->engine_session_depth != 1
      || session->handle->engine_pair_poisoned
      || session->handle->read_engine != verification->read_engine
      || session->handle->delta_engine != verification->delta_engine
      || session->handle->engine_symbols_by_id != verification->symbols)
    return WYRELOG_E_INVALID;

  if (mutation == WYL_ENGINE_VERIFICATION_CANDIDATE_WRONG) {
    wyrelog_error_t rc = wyl_engine_owned_remove (verification->read_engine,
            relation, expected, ncols);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return wyl_engine_owned_insert (verification->read_engine, relation, mutant,
             ncols);
}
#endif

wyrelog_error_t
wyl_engine_verification_get_accepted_session_state
  (WylEngineVerification * verification, gint64 scope, gint64 * out_state) {
  if (out_state != NULL)
    *out_state = 0;
  if (verification == NULL || !verification->active || out_state == NULL)
    return WYRELOG_E_INVALID;
  WylEngineSession *session = verification->session;
  if (!engine_session_is_valid (session) || session->acquisition_depth != 1
      || session->handle->engine_session_depth != 1
      || session->handle->engine_pair_poisoned
      || session->handle->read_engine != verification->read_engine
      || session->handle->delta_engine != verification->delta_engine
      || session->handle->engine_symbols_by_id != verification->symbols)
    return WYRELOG_E_INVALID;
  return wyl_engine_owned_get_accepted_session_state
           (verification->read_engine, "session_state", scope, out_state);
}

wyrelog_error_t
wyl_engine_verification_has_exact_accepted_member_of
  (WylEngineVerification * verification, const gint64 row[3],
    gboolean * out_exact)
{
  if (out_exact != NULL)
    *out_exact = FALSE;
  if (verification == NULL || !verification->active || row == NULL
      || out_exact == NULL)
    return WYRELOG_E_INVALID;
  WylEngineSession *session = verification->session;
  if (!engine_session_is_valid (session) || session->acquisition_depth != 1
      || session->handle->engine_session_depth != 1
      || session->handle->engine_pair_poisoned
      || session->handle->read_engine != verification->read_engine
      || session->handle->delta_engine != verification->delta_engine
      || session->handle->engine_symbols_by_id != verification->symbols)
    return WYRELOG_E_INVALID;
  return wyl_engine_owned_has_exact_accepted_member_of
           (verification->read_engine, "member_of", row, out_exact);
}

wyrelog_error_t
wyl_engine_verification_enqueue_delta (WylEngineVerification *verification,
    const gchar *relation, const gint64 *row, gsize ncols, WylDeltaKind kind)
{
  if (verification == NULL || !verification->active
      || !verification->producing_deltas || relation == NULL || row == NULL
      || ncols == 0 || ncols > G_MAXUINT
      || (kind != WYL_DELTA_INSERT && kind != WYL_DELTA_REMOVE))
    return WYRELOG_E_INVALID;
  WylHandle *self = verification->session->handle;
  if (self->engine_pair_poisoned
      || self->read_engine != verification->read_engine
      || self->delta_engine != verification->delta_engine
      || self->engine_symbols_by_id != verification->symbols)
    return WYRELOG_E_INVALID;
  wyl_handle_buffer_delta_cb (relation, row, (guint) ncols, kind, self);
  return WYRELOG_E_OK;
}

gchar *
wyl_engine_session_dup_symbol (WylEngineSession *session, gint64 id)
{
  return engine_session_is_valid (session) ?
         wyl_handle_dup_engine_symbol_locked (session->handle, id) : NULL;
}

wyrelog_error_t
wyl_engine_session_insert (WylEngineSession *session, const gchar *relation,
    const gint64 *row, gsize ncols)
{
  return engine_session_is_valid (session) ?
         wyl_handle_engine_insert_locked (session->handle, relation, row,
             ncols) :
         WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_engine_session_remove (WylEngineSession *session, const gchar *relation,
    const gint64 *row, gsize ncols)
{
  return engine_session_is_valid (session) ?
         wyl_handle_engine_remove_locked (session->handle, relation, row,
             ncols) :
         WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_engine_session_contains (WylEngineSession *session, const gchar *relation,
    const gint64 *row, gsize ncols, gboolean *out_contains)
{
  return engine_session_is_valid (session) ?
         wyl_handle_engine_contains_locked (session->handle, relation, row,
             ncols,
             out_contains) : WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_engine_session_decide (WylEngineSession *session, const gint64 row[3],
    gboolean *out_allowed)
{
  return engine_session_is_valid (session) ?
         wyl_handle_engine_decide_locked (session->handle, row, out_allowed) :
         WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_engine_session_make_guard_context_compound (WylEngineSession *session,
    gint64 timestamp, gint64 loc_class_id, gint64 risk, gint64 scope_id,
    gint64 *out_id)
{
  return engine_session_is_valid (session) ?
         wyl_handle_make_guard_context_compound_locked (session->handle,
             timestamp, loc_class_id, risk, scope_id,
             out_id) : WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_engine_session_step_delta (WylEngineSession *session)
{
  return engine_session_is_valid (session) ?
         wyl_handle_engine_step_delta_locked (session->handle) :
         WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_engine_session_set_delta_callback (WylEngineSession *session,
    WylDeltaCallback cb, gpointer user_data)
{
  return engine_session_is_valid (session) ?
         wyl_handle_engine_set_delta_callback_locked (session->handle, cb,
             user_data) : WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_engine_session_replay_delta_insert (WylEngineSession *session,
    const gchar *relation, const gint64 *row, gsize ncols)
{
  return engine_session_is_valid (session) ?
         wyl_handle_replay_delta_insert_locked (session->handle, relation, row,
             ncols) : WYRELOG_E_INVALID;
}

#ifdef WYL_TEST_HANDLE_SEAMS
wyrelog_error_t
wyl_handle_make_engine_compound (WylHandle *self, const gchar *functor,
    const wirelog_compound_arg_t *args, gsize nargs, gint64 *out_id)
{
  if (out_id != NULL)
    *out_id = 0;
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return engine_session_is_valid (session) ?
         wyl_handle_make_engine_compound_locked (self, functor, args, nargs,
             out_id) : WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_handle_make_read_engine_compound (WylHandle *self, const gchar *functor,
    const wirelog_compound_arg_t *args, gsize nargs, gint64 *out_id)
{
  if (out_id != NULL)
    *out_id = 0;
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return engine_session_is_valid (session) ?
         wyl_handle_make_read_engine_compound_locked (self, functor, args,
             nargs,
             out_id) : WYRELOG_E_INVALID;
}

wyrelog_error_t
wyl_handle_make_guard_context_compound (WylHandle *self, gint64 timestamp,
    gint64 loc_class_id, gint64 risk, gint64 scope_id, gint64 *out_id)
{
  if (out_id != NULL)
    *out_id = 0;
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_make_guard_context_compound (session, timestamp,
             loc_class_id, risk, scope_id, out_id);
}

wyrelog_error_t
wyl_handle_intern_engine_symbol (WylHandle *self, const gchar *symbol,
    gint64 *out_id)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_intern_symbol (session, symbol, out_id);
}

gchar *
wyl_handle_dup_engine_symbol (WylHandle *self, gint64 id)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_dup_symbol (session, id);
}

wyrelog_error_t
wyl_handle_engine_insert (WylHandle *self, const gchar *relation,
    const gint64 *row, gsize ncols)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_insert (session, relation, row, ncols);
}

wyrelog_error_t
wyl_handle_engine_remove (WylHandle *self, const gchar *relation,
    const gint64 *row, gsize ncols)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_remove (session, relation, row, ncols);
}

wyrelog_error_t
wyl_handle_engine_contains (WylHandle *self, const gchar *relation,
    const gint64 *row, gsize ncols, gboolean *out_contains)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_contains (session, relation, row, ncols,
             out_contains);
}

wyrelog_error_t
wyl_handle_engine_decide (WylHandle *self, const gint64 row[3],
    gboolean *out_allowed)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_decide (session, row, out_allowed);
}

wyrelog_error_t
wyl_handle_engine_step_delta (WylHandle *self)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_step_delta (session);
}

wyrelog_error_t
wyl_handle_engine_set_delta_callback (WylHandle *self, WylDeltaCallback cb,
    gpointer user_data)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_set_delta_callback (session, cb, user_data);
}

wyrelog_error_t
wyl_handle_replay_delta_insert (WylHandle *self, const gchar *relation,
    const gint64 *row, gsize ncols)
{
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  return wyl_engine_session_replay_delta_insert (session, relation, row, ncols);
}
#endif

#ifdef WYL_TEST_HANDLE_SEAMS
void
wyl_handle_set_engine_session_checkpoint_for_test (WylHandle *self,
    void (*checkpoint) (WylEngineSessionCheckpoint phase, gpointer data),
    gpointer data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  self->engine_session_checkpoint = checkpoint;
  self->engine_session_checkpoint_data = data;
}

void
wyl_handle_set_engine_partial_fault_once_for_test (WylHandle *self,
    WylEnginePartialFault fault)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_return_if_fail (fault > WYL_ENGINE_PARTIAL_FAULT_NONE);
  g_return_if_fail (fault <= WYL_ENGINE_PARTIAL_FAULT_COMPOUND_ID_MISMATCH);
  self->engine_partial_fault_once = fault;
}

void
wyl_handle_set_engine_replacement_fault_once_for_test (WylHandle *self,
    WylEngineReplacementFault fault)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_return_if_fail (fault > WYL_ENGINE_REPLACEMENT_FAULT_NONE);
  g_return_if_fail (fault <= WYL_ENGINE_REPLACEMENT_FAULT_SWAP);
  self->engine_replacement_fault_once = fault;
}

void
wyl_handle_set_engine_replacement_checkpoint_for_test (WylHandle *self,
    void (*checkpoint) (WylEngineReplacementCheckpoint phase, gpointer data),
    gpointer data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  self->engine_replacement_checkpoint = checkpoint;
  self->engine_replacement_checkpoint_data = data;
}

void
wyl_handle_set_reload_decision_checkpoint_for_test (WylHandle *self,
    void (*checkpoint) (WylEngineReplacementCheckpoint phase, gpointer data),
    gpointer data)
{
  wyl_handle_set_engine_replacement_checkpoint_for_test (self, checkpoint,
      data);
}

void
wyl_handle_set_engine_operation_checkpoint_for_test (WylHandle *self,
    const gchar *relation, void (*checkpoint) (gpointer data), gpointer data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  g_free (self->engine_operation_checkpoint_relation);
  self->engine_operation_checkpoint_relation = g_strdup (relation);
  self->engine_operation_checkpoint = checkpoint;
  self->engine_operation_checkpoint_data = data;
}

static void
run_engine_operation_checkpoint_for_test (WylHandle *self,
    const gchar *operation)
{
  if (self->engine_operation_checkpoint == NULL
      || g_strcmp0 (self->engine_operation_checkpoint_relation, operation) != 0)
    return;
  void (*checkpoint) (gpointer data) = self->engine_operation_checkpoint;
  gpointer checkpoint_data = self->engine_operation_checkpoint_data;
  self->engine_operation_checkpoint = NULL;
  checkpoint (checkpoint_data);
}

void
wyl_handle_set_engine_snapshot_checkpoint_for_test (WylHandle *self,
    void (*checkpoint) (gpointer data), gpointer data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  self->engine_snapshot_checkpoint = checkpoint;
  self->engine_snapshot_checkpoint_data = data;
}

void
wyl_handle_set_audit_replay_checkpoint_for_test (WylHandle *self,
    void (*checkpoint) (gpointer data), gpointer data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  self->audit_replay_checkpoint = checkpoint;
  self->audit_replay_checkpoint_data = data;
}

void
wyl_handle_set_audit_replay_transaction_checkpoint_for_test (WylHandle *self,
    void (*checkpoint) (gpointer data), gpointer data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  self->audit_replay_transaction_checkpoint = checkpoint;
  self->audit_replay_transaction_checkpoint_data = data;
}

void
wyl_handle_set_committed_publication_checkpoint_for_test (WylHandle *self,
    void (*checkpoint) (gpointer data), gpointer data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  self->committed_publication_checkpoint = checkpoint;
  self->committed_publication_checkpoint_data = data;
}

gboolean
wyl_handle_engine_session_locked_for_test (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), FALSE);
  if (!g_rec_mutex_trylock (&self->engine_session_mutex))
    return TRUE;
  g_rec_mutex_unlock (&self->engine_session_mutex);
  return FALSE;
}

guint
wyl_handle_engine_session_depth_for_test (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), G_MAXUINT);
  g_rec_mutex_lock (&self->engine_session_mutex);
  guint depth = self->engine_session_depth;
  g_rec_mutex_unlock (&self->engine_session_mutex);
  return depth;
}

guint
wyl_handle_pending_delta_count_for_test (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), 0);
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  return self->pending_deltas != NULL ? self->pending_deltas->len : 0;
}

wyrelog_error_t
wyl_handle_buffer_delta_for_test (WylHandle *self, const gchar *relation,
    const gint64 *row, guint ncols, WylDeltaKind kind)
{
  if (!WYL_IS_HANDLE (self) || relation == NULL || row == NULL || ncols == 0)
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  if (session == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;
  wyl_handle_buffer_delta_cb (relation, row, ncols, kind, self);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_handle_flush_pending_deltas_for_test (WylHandle *self)
{
  if (!WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  if (session == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;
  return flush_pending_deltas (self);
}
#endif

#ifdef WYL_TEST_HANDLE_SEAMS
void
wyl_handle_set_committed_publication_fault_once_for_test (WylHandle *self,
    WylCommittedPublicationFault fault)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_return_if_fail (fault > WYL_COMMITTED_PUBLICATION_FAULT_NONE
      && fault <= WYL_COMMITTED_PUBLICATION_FAULT_COMMIT_APPLIED_ERROR);
  g_rec_mutex_lock (&self->engine_session_mutex);
  self->committed_publication_fault_once = fault;
  g_rec_mutex_unlock (&self->engine_session_mutex);
}
#endif

WylServiceAuthUnavailableReason
wyl_handle_service_auth_unavailable_reason_locked (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self),
      WYL_SERVICE_AUTH_UNAVAILABLE_NONE);
  return self->service_auth_unavailable_reason;
}

void
wyl_handle_service_auth_set_unavailable_reason_locked (WylHandle *self,
    WylServiceAuthUnavailableReason reason)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_return_if_fail (reason > WYL_SERVICE_AUTH_UNAVAILABLE_NONE);
  if (self->service_auth_unavailable_reason ==
      WYL_SERVICE_AUTH_UNAVAILABLE_NONE)
    self->service_auth_unavailable_reason = reason;
}

static void
wyl_pending_delta_free (gpointer data)
{
  WylPendingDelta *delta = data;

  if (delta == NULL)
    return;
  g_free (delta->relation);
  g_free (delta->row);
  g_free (delta);
}

/* WYL_ENGINE_SESSION_REQUIRES: engine callback/session owns the lock. */
static void
clear_pending_deltas (WylHandle *self)
{
  if (self->pending_deltas != NULL)
    g_ptr_array_set_size (self->pending_deltas, 0);
}

static GPtrArray *
new_pending_delta_queue (void)
{
  return g_ptr_array_new_with_free_func (wyl_pending_delta_free);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronously called by the delta engine. */
static void
wyl_handle_buffer_delta_cb (const gchar *relation, const gint64 *row,
    guint ncols, WylDeltaKind kind, gpointer user_data)
{
  WylHandle *self = WYL_HANDLE (user_data);
  WylPendingDelta *delta = g_new0 (WylPendingDelta, 1);

  delta->relation = g_strdup (relation);
  delta->row = g_memdup2 (row, sizeof (gint64) * ncols);
  delta->ncols = ncols;
  delta->kind = kind;
  g_ptr_array_add (self->pending_deltas, delta);
}

/* WYL_ENGINE_SESSION_REQUIRES: engine callback/session owns the lock. */
static wyrelog_error_t
flush_pending_deltas (WylHandle *self)
{
  WylDeltaCallback cb = self->delta_callback;
  gpointer user_data = self->delta_callback_user_data;
  GPtrArray *batch = self->pending_deltas;
  self->pending_deltas = new_pending_delta_queue ();

  if (cb == NULL) {
    g_ptr_array_unref (batch);
    return WYRELOG_E_OK;
  }

  wyrelog_error_t rc = WYRELOG_E_OK;
  self->engine_delta_callback_depth++;
  for (guint i = 0; i < batch->len; i++) {
    /* Poisoning linearizes fail-closed publication. A detached callback may
     * poison reentrantly; rows after that point belong to an invalidated
     * projection and must never be observed. */
    if (self->engine_pair_poisoned) {
      rc = WYRELOG_E_INVALID;
      break;
    }
    WylPendingDelta *delta = g_ptr_array_index (batch, i);
    cb (delta->relation, delta->row, delta->ncols, delta->kind, user_data);
    /* Check after every callback, including the last row: callback-driven
     * poisoning is a failed publication, never a successful short flush. */
    if (self->engine_pair_poisoned) {
      rc = WYRELOG_E_INVALID;
      break;
    }
  }
  self->engine_delta_callback_depth--;
  g_ptr_array_unref (batch);
  return rc;
}

static void wyl_handle_complete_shutdown (WylHandle * self,
    wyl_policy_store_t * detached_store);

static void
wyl_handle_finalize (GObject *object)
{
  WylHandle *self = WYL_HANDLE (object);

  g_assert_cmpint (wyl_handle_shutdown_ordered (self), ==, WYRELOG_E_OK);
  g_assert_null (self->policy_store);
  g_assert_true (self->policy_store_shutdown_completed);
  g_clear_object (&self->read_engine);
  g_clear_object (&self->delta_engine);
  g_rec_mutex_clear (&self->engine_session_mutex);
#ifdef WYL_TEST_HANDLE_SEAMS
  g_clear_pointer (&self->engine_operation_checkpoint_relation, g_free);
#endif
  g_clear_pointer (&self->engine_symbols_by_id, g_hash_table_unref);
#ifdef WYL_HAS_FACT_STORE
  g_clear_pointer (&self->fact_root, g_free);
  g_assert_null (self->fact_root_writer_lease);
  if (self->fact_replay_scheduler != NULL)
    (void) wyl_fact_replay_scheduler_shutdown (self->fact_replay_scheduler);
  g_clear_pointer (&self->fact_replay_scheduler,
      wyl_fact_replay_scheduler_unref);
  g_clear_pointer (&self->fact_resource_recorder,
      wyl_fact_resource_recorder_unref);
  g_clear_pointer (&self->fact_graph_runtime,
      wyl_fact_graph_runtime_manager_unref);
  g_clear_pointer (&self->fact_tenant_admission,
      wyl_fact_tenant_admission_manager_unref);
  g_mutex_clear (&self->fact_replay_coordinator_lock);
#endif
  g_clear_pointer (&self->template_dir, g_free);
  g_clear_pointer (&self->pending_deltas, g_ptr_array_unref);
  g_clear_pointer (&self->policy_store_pin_owners, g_hash_table_unref);
  g_cond_clear (&self->policy_store_lifecycle_changed);
  g_mutex_clear (&self->policy_store_lifecycle_mutex);
  g_clear_pointer (&self->service_auth_authority,
      wyl_service_auth_authority_unref);
  g_clear_pointer (&self->sessions_by_id, g_hash_table_unref);
  g_clear_pointer (&self->audit_session_handles, g_hash_table_unref);
  g_clear_pointer (&self->human_revocation_observers, g_ptr_array_unref);
  g_rec_mutex_clear (&self->human_lifecycle_mutex);
  g_mutex_clear (&self->sessions_lock);
#ifdef WYL_HAS_BREAK_GLASS
  g_mutex_clear (&self->break_glass_lock);
#endif
#ifdef WYL_HAS_AUDIT
  /* NULL-safe: if wyl_shutdown already closed the conn the pointer
   * was reset to NULL there; otherwise this is the only close site
   * and the audit log file (if any) is released here. */
  g_clear_pointer (&self->audit_conn, wyl_audit_conn_close);
#endif

  G_OBJECT_CLASS (wyl_handle_parent_class)->finalize (object);
}

static void
wyl_handle_class_init (WylHandleClass *klass)
{
  GObjectClass *object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = wyl_handle_finalize;
}

static void
wyl_handle_init (WylHandle *self)
{
  /* Stamp the handle with a fresh id and timestamp at construct time
   * so log lines, audit events, and metrics emitted by the daemon can
   * be correlated back to a specific embedding instance even when a
   * process holds multiple handles. Failure to mint an id is fatal:
   * a zero-id handle would collapse correlation, so abort rather than
   * ship a partially-initialised object. */
  if (wyl_id_new (&self->id) != WYRELOG_E_OK)
    g_error ("wyl_handle_init: failed to mint identifier");
  self->created_at_us = g_get_real_time ();
  g_rec_mutex_init (&self->engine_session_mutex);
  self->service_auth_authority = wyl_service_auth_authority_new (self);
  g_mutex_init (&self->policy_store_lifecycle_mutex);
  g_cond_init (&self->policy_store_lifecycle_changed);
  self->policy_store_pin_owners = g_hash_table_new (g_direct_hash,
          g_direct_equal);
  self->engine_symbols_by_id =
      g_hash_table_new_full (g_int64_hash, g_int64_equal, g_free, g_free);
#ifdef WYL_HAS_FACT_STORE
  wyl_fact_replay_scheduler_config_defaults
    (&self->fact_replay_scheduler_config);
  if (wyl_fact_graph_runtime_manager_new (&self->fact_graph_runtime)
      != WYRELOG_E_OK)
    g_error ("wyl_handle_init: failed to create fact graph runtime");
  if (wyl_fact_tenant_admission_manager_new (&self->fact_tenant_admission)
      != WYRELOG_E_OK)
    g_error ("wyl_handle_init: failed to create tenant admission manager");
  g_mutex_init (&self->fact_replay_coordinator_lock);
#endif
  self->pending_deltas = new_pending_delta_queue ();
  /*
   * Sessions registered through wyl_handle_register_session hold a
   * strong reference; releasing on hash-table free drops the ref.
   * Sid 0 is reserved for "uninitialised", so the counter starts at
   * 1 and is incremented on every successful registration.
   */
  g_rec_mutex_init (&self->human_lifecycle_mutex);
  self->human_revocation_observers = g_ptr_array_new_with_free_func (g_free);
  g_mutex_init (&self->sessions_lock);
  self->sessions_by_id = g_hash_table_new_full (g_int64_hash, g_int64_equal,
          g_free, wyl_session_registry_entry_free);
  self->audit_session_handles = g_hash_table_new_full (g_str_hash,
          g_str_equal, g_free, NULL);
  self->next_session_id = 1;
#ifdef WYL_HAS_BREAK_GLASS
  g_mutex_init (&self->break_glass_lock);
  self->break_glass_active = FALSE;
  self->break_glass_used = FALSE;
#endif
}

void
wyl_handle_set_human_revocation_callback (WylHandle *handle, gpointer data,
    void (*callback)(gpointer,const gchar *))
{
  if (handle == NULL) return;
  g_auto (WylHumanLifecycleLease) lifecycle = wyl_handle_human_lifecycle_acquire (handle);
  for (gsize i=0; i<handle->human_revocation_observers->len; i++) {
    WylHumanRevocationObserver *observer = g_ptr_array_index (handle->human_revocation_observers,i);
    if (observer->data == data) {
      g_ptr_array_remove_index (handle->human_revocation_observers,i); break;
    }
  }
  if (callback != NULL) {
    WylHumanRevocationObserver *observer = g_new0 (WylHumanRevocationObserver,1);
    observer->data = data; observer->callback = callback;
    g_ptr_array_add (handle->human_revocation_observers,observer);
  }
}

WylHumanLifecycleLease
wyl_handle_human_lifecycle_acquire (WylHandle *handle)
{
  WylHumanLifecycleLease lease = {handle};
  if (handle != NULL) g_rec_mutex_lock (&handle->human_lifecycle_mutex);
  return lease;
}

void
wyl_handle_human_lifecycle_clear (WylHumanLifecycleLease *lease)
{
  if (lease->handle != NULL) g_rec_mutex_unlock (&lease->handle->human_lifecycle_mutex);
  lease->handle = NULL;
}

wyrelog_error_t
wyl_handle_register_session (WylHandle *self, WylSession *session,
    wyl_session_id_t *out_sid)
{
  if (self == NULL || session == NULL || out_sid == NULL
      || !WYL_IS_HANDLE (self) || !WYL_IS_SESSION (session))
    return WYRELOG_E_INVALID;

  WylSessionRegistryEntry *entry = g_new0 (WylSessionRegistryEntry, 1);
  entry->session = g_object_ref (session);

  g_mutex_lock (&self->sessions_lock);
  guint64 sid = self->next_session_id++;
  guint64 *key = g_new (guint64, 1);
  *key = sid;
  g_hash_table_replace (self->sessions_by_id, key, entry);
  g_mutex_unlock (&self->sessions_lock);

  *out_sid = sid;
  return WYRELOG_E_OK;
}

void
wyl_handle_note_audit_session (WylHandle *self, const gchar *session_id)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  if (session_id == NULL || session_id[0] == '\0')
    return;
  gchar *key = wyl_audit_session_handle (session_id);
  g_mutex_lock (&self->sessions_lock);
  g_hash_table_add (self->audit_session_handles, key);
  g_mutex_unlock (&self->sessions_lock);
}

gboolean
wyl_handle_is_audit_session (WylHandle *self, const gchar *value)
{
  if (!WYL_IS_HANDLE (self) || value == NULL)
    return FALSE;
  g_autofree gchar *key = wyl_audit_session_handle (value);
  g_mutex_lock (&self->sessions_lock);
  gboolean known = g_hash_table_contains (self->audit_session_handles, key);
  g_mutex_unlock (&self->sessions_lock);
  return known;
}

WylSession *
wyl_handle_lookup_session_by_id (WylHandle *self, wyl_session_id_t sid)
{
  /*
   * Borrowed-pointer convenience: the returned pointer is valid only
   * until the next mutation of |self->sessions_by_id| (which today
   * means the next wyl_handle_tombstone_session call or handle
   * finalize). Internal call sites that need to outlive the lookup
   * must use wyl_handle_lookup_session_by_id_ref instead.
   */
  if (self == NULL || !WYL_IS_HANDLE (self))
    return NULL;

  g_mutex_lock (&self->sessions_lock);
  guint64 key = sid;
  WylSessionRegistryEntry *entry =
      g_hash_table_lookup (self->sessions_by_id, &key);
  WylSession *session = (entry != NULL) ? entry->session : NULL;
  g_mutex_unlock (&self->sessions_lock);
  return session;
}

wyrelog_error_t
wyl_handle_lookup_session_by_id_ref (WylHandle *self, wyl_session_id_t sid,
    wyl_session_lookup_state_t *out_state, WylSession **out_session)
{
  if (self == NULL || out_state == NULL || out_session == NULL
      || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;

  *out_state = WYL_SESSION_LOOKUP_UNKNOWN;
  *out_session = NULL;

  g_mutex_lock (&self->sessions_lock);
  guint64 key = sid;
  WylSessionRegistryEntry *entry =
      g_hash_table_lookup (self->sessions_by_id, &key);
  if (entry == NULL) {
    g_mutex_unlock (&self->sessions_lock);
    return WYRELOG_E_OK;
  }
  if (entry->session == NULL) {
    *out_state = WYL_SESSION_LOOKUP_TOMBSTONED;
    g_mutex_unlock (&self->sessions_lock);
    return WYRELOG_E_OK;
  }
  *out_state = WYL_SESSION_LOOKUP_LIVE;
  *out_session = g_object_ref (entry->session);
  g_mutex_unlock (&self->sessions_lock);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_handle_tombstone_session (WylHandle *self, wyl_session_id_t sid)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;

  g_mutex_lock (&self->sessions_lock);
  guint64 key = sid;
  WylSessionRegistryEntry *entry =
      g_hash_table_lookup (self->sessions_by_id, &key);
  if (entry == NULL) {
    g_mutex_unlock (&self->sessions_lock);
    return WYRELOG_E_NOT_FOUND;
  }
  g_clear_object (&entry->session);
  g_mutex_unlock (&self->sessions_lock);
  return WYRELOG_E_OK;
}

static wyrelog_error_t wyl_handle_make_guard_expr_node_compound (WylHandle *
    self, WylEngine * engine, const wyl_guard_expr_t * expr, gint64 * out_id);

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked compound builders. */
static wyrelog_error_t
wyl_handle_intern_symbol_on_engine (WylHandle *self, WylEngine *engine,
    const gchar *symbol, gboolean cache_symbol, gint64 *out_id)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (engine == NULL || symbol == NULL || out_id == NULL)
    return WYRELOG_E_INVALID;

  wyrelog_error_t rc = wyl_engine_owned_intern_symbol (engine, symbol, out_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  if (cache_symbol) {
    gint64 *key = g_new (gint64, 1);
    *key = *out_id;
    g_hash_table_replace (self->engine_symbols_by_id, key, g_strdup (symbol));
  }
  return WYRELOG_E_OK;
}

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked compound builders. */
static wyrelog_error_t
wyl_handle_intern_guard_symbol (WylHandle *self, const gchar *symbol,
    WylEngine *engine, gint64 *out_id)
{
  if (symbol == NULL)
    return WYRELOG_E_INVALID;
  return wyl_handle_intern_symbol_on_engine (self, engine, symbol,
             engine == self->read_engine, out_id);
}

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked compound builders. */
static wyrelog_error_t
wyl_handle_make_guard_cmp_compound (WylHandle *self,
    WylEngine *engine, const wyl_guard_expr_t *expr, gint64 *out_id)
{
  gint64 field_id = 0;
  wyrelog_error_t rc = wyl_handle_intern_guard_symbol (self,
          wyl_guard_field_name (expr->u.cmp.field), engine, &field_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  gint64 op_id = 0;
  rc = wyl_handle_intern_guard_symbol (self,
          wyl_guard_op_name (expr->u.cmp.op), engine, &op_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  gint64 value_id = 0;
  rc = wyl_handle_intern_guard_symbol (self, expr->u.cmp.value, engine,
          &value_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  wirelog_compound_arg_t args[3] = {
    {WIRELOG_TYPE_STRING, field_id},
    {WIRELOG_TYPE_STRING, op_id},
    {WIRELOG_TYPE_STRING, value_id},
  };
  return wyl_engine_owned_make_compound (engine, "guard_cmp", args,
             G_N_ELEMENTS (args), out_id);
}

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked compound builders. */
static wyrelog_error_t
wyl_handle_make_guard_tag_compound (WylHandle *self,
    WylEngine *engine, const wyl_guard_expr_t *expr, gint64 *out_id)
{
  gint64 atom_id = 0;
  wyrelog_error_t rc = wyl_handle_intern_guard_symbol (self,
          expr->u.tag.atom, engine, &atom_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  wirelog_compound_arg_t args[1] = {
    {WIRELOG_TYPE_STRING, atom_id},
  };
  return wyl_engine_owned_make_compound (engine, "guard_tag", args,
             G_N_ELEMENTS (args), out_id);
}

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked compound builders. */
static wyrelog_error_t
wyl_handle_make_guard_unary_compound (WylHandle *self, WylEngine *engine,
    const gchar *functor, const wyl_guard_expr_t *child, gint64 *out_id)
{
  gint64 child_id = 0;
  wyrelog_error_t rc =
      wyl_handle_make_guard_expr_node_compound (self, engine, child,
          &child_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  wirelog_compound_arg_t args[1] = {
    {WIRELOG_TYPE_INT64, child_id},
  };
  return wyl_engine_owned_make_compound (engine, functor, args,
             G_N_ELEMENTS (args), out_id);
}

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked compound builders. */
static wyrelog_error_t
wyl_handle_make_guard_binary_compound (WylHandle *self, WylEngine *engine,
    const gchar *functor, const wyl_guard_expr_t *left,
    const wyl_guard_expr_t *right, gint64 *out_id)
{
  gint64 left_id = 0;
  wyrelog_error_t rc =
      wyl_handle_make_guard_expr_node_compound (self, engine, left, &left_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  gint64 right_id = 0;
  rc = wyl_handle_make_guard_expr_node_compound (self, engine, right,
          &right_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  wirelog_compound_arg_t args[2] = {
    {WIRELOG_TYPE_INT64, left_id},
    {WIRELOG_TYPE_INT64, right_id},
  };
  return wyl_engine_owned_make_compound (engine, functor, args,
             G_N_ELEMENTS (args), out_id);
}

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked compound builders. */
static wyrelog_error_t
wyl_handle_make_guard_expr_node_compound (WylHandle *self, WylEngine *engine,
    const wyl_guard_expr_t *expr, gint64 *out_id)
{
  if (out_id != NULL)
    *out_id = (gint64) WIRELOG_COMPOUND_HANDLE_NULL;
  if (expr == NULL || out_id == NULL)
    return WYRELOG_E_INVALID;

  switch (expr->kind) {
    case WYL_GUARD_KIND_CMP:
      return wyl_handle_make_guard_cmp_compound (self, engine, expr, out_id);
    case WYL_GUARD_KIND_TAG:
      return wyl_handle_make_guard_tag_compound (self, engine, expr, out_id);
    case WYL_GUARD_KIND_NOT:
      return wyl_handle_make_guard_unary_compound (self, engine, "guard_not",
                 expr->u.unary.child, out_id);
    case WYL_GUARD_KIND_AND:
      return wyl_handle_make_guard_binary_compound (self, engine, "guard_and",
                 expr->u.binop.left, expr->u.binop.right, out_id);
    case WYL_GUARD_KIND_OR:
      return wyl_handle_make_guard_binary_compound (self, engine, "guard_or",
                 expr->u.binop.left, expr->u.binop.right, out_id);
    case WYL_GUARD_KIND_LAST_:
    default:
      return WYRELOG_E_INVALID;
  }
}

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked compound builders. */
static wyrelog_error_t
wyl_handle_make_guard_expr_compound (WylHandle *self, WylEngine *engine,
    const wyl_guard_expr_t *expr, gint64 *out_id)
{
  gint64 root_id = 0;
  wyrelog_error_t rc =
      wyl_handle_make_guard_expr_node_compound (self, engine, expr, &root_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  wirelog_compound_arg_t args[1] = {
    {WIRELOG_TYPE_INT64, root_id},
  };
  return wyl_engine_owned_make_compound (engine, "guard", args,
             G_N_ELEMENTS (args), out_id);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate seeding callback. */
static wyrelog_error_t
wyl_handle_seed_perm_arm_rule_on_engine (WylHandle *self, WylEngine *engine,
    const gchar *perm_id, const wyl_guard_expr_t *guard)
{
  gint64 row[2];
  wyrelog_error_t rc = wyl_handle_intern_symbol_on_engine (self, engine,
          perm_id, engine == self->read_engine, &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;

  rc = wyl_handle_make_guard_expr_compound (self, engine, guard, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;

  rc = wyl_engine_owned_insert (engine, "perm_arm_rule", row, 2);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (engine == self->delta_engine)
    return wyl_engine_owned_step (engine);
  return WYRELOG_E_OK;
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate seeding chain. */
static wyrelog_error_t
wyl_handle_seed_perm_arm_rules (WylHandle *self)
{
  for (gsize i = 0; i < wyl_perm_arm_rule_count (); i++) {
    const wyl_guard_expr_t *guard = wyl_perm_arm_rule_expr (i);
    const gchar *perm_id = wyl_perm_arm_rule_perm_id (i);
    wyrelog_error_t rc = wyl_handle_seed_perm_arm_rule_on_engine (self,
            self->read_engine, perm_id, guard);
    if (rc != WYRELOG_E_OK)
      return rc;
    rc = wyl_handle_seed_perm_arm_rule_on_engine (self, self->delta_engine,
            perm_id, guard);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate seeding chain. */
static wyrelog_error_t
wyl_handle_seed_session_active_states (WylHandle *self)
{
  static const gchar *states[] = {
    "active",
    "elevated",
  };

  for (gsize i = 0; i < G_N_ELEMENTS (states); i++) {
    gint64 row[1];
    wyrelog_error_t rc =
        wyl_handle_intern_engine_symbol_locked (self, states[i], &row[0]);
    if (rc != WYRELOG_E_OK)
      return rc;
    rc = wyl_handle_engine_insert_locked (self, "session_active", row, 1);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_init (const gchar *config_path, WylHandle **out_handle)
{
  WylHandleOpenOptions opts = {
    .template_dir = config_path,
  };

  return wyl_handle_open_with_options (&opts, out_handle);
}

/* Name the open step that failed (#1360): every caller reports only the
 * error code, which does not say which step returned it.  The step text
 * is a constant and never carries a path. */
static wyrelog_error_t
handle_open_fail (WylHandle *self, const gchar *step, wyrelog_error_t rc)
{
  WYL_LOG_ERROR (WYL_LOG_SECTION_BOOT, "handle open failed at %s: %s", step,
      wyrelog_error_string (rc));
  g_object_unref (self);
  return rc;
}

wyrelog_error_t
wyl_handle_open_with_options (const WylHandleOpenOptions *opts,
    WylHandle **out_handle)
{
  /* Eagerly initialise the log subsystem before any other library code
   * runs so that log sites in boot phases see the correct thresholds
   * and file sink from the very first message. */
  wyl_log_internal_reconfigure ();

  if (out_handle == NULL)
    return WYRELOG_E_INVALID;
  *out_handle = NULL;

  if (opts == NULL)
    return WYRELOG_E_INVALID;

  if (!wyl_fact_replay_scheduler_config_is_zero
        (&opts->fact_replay_scheduler)
      && wyl_fact_replay_scheduler_config_validate
        (&opts->fact_replay_scheduler) != WYRELOG_E_OK)
    return WYRELOG_E_INVALID;

  WylHandle *self = g_object_new (WYL_TYPE_HANDLE, NULL);
#ifdef WYL_HAS_FACT_STORE
  if (!wyl_fact_replay_scheduler_config_is_zero
        (&opts->fact_replay_scheduler))
    self->fact_replay_scheduler_config = opts->fact_replay_scheduler;
  self->fact_resource_recorder = wyl_fact_resource_recorder_new ();
  wyrelog_error_t scheduler_rc = wyl_fact_replay_scheduler_new
        (&self->fact_replay_scheduler_config, self->fact_resource_recorder,
          &self->fact_replay_scheduler);
  if (scheduler_rc != WYRELOG_E_OK)
    return handle_open_fail (self, "replay scheduler", scheduler_rc);
  self->fact_root = g_strdup (opts->fact_root);
  if (self->fact_root != NULL && self->fact_root[0] != '\0') {
    wyrelog_error_t lease_rc = wyl_fact_root_writer_lease_acquire
          (self->fact_root, &self->fact_root_writer_lease);
    if (lease_rc != WYRELOG_E_OK)
      return handle_open_fail (self, "fact-root lease", lease_rc);
    if (opts->fact_root_lease_acquired_checkpoint != NULL)
      opts->fact_root_lease_acquired_checkpoint
        (opts->fact_root_lease_acquired_checkpoint_data);
  }
#endif
  self->require_template_manifest = opts->require_template_manifest
      || opts->production_mode;
  wyl_policy_store_open_options_t store_open_opts = {
    .path = opts->policy_store_path,
    .require_encrypted = opts->production_mode,
  };
  g_autoptr (wyl_keyprovider_file_t) keyprovider_state = NULL;

  if (opts->production_mode) {
    if (opts->policy_keyprovider_path == NULL
        || opts->policy_keyprovider_path[0] == '\0') {
      WYL_LOG_ERROR (WYL_LOG_SECTION_BOOT,
          "production mode requires a policy keyprovider path");
      g_object_unref (self);
      return WYRELOG_E_POLICY;
    }
    keyprovider_state =
        wyl_keyprovider_file_new_from_spec (opts->policy_keyprovider_path);
    if (keyprovider_state == NULL) {
      WYL_LOG_ERROR (WYL_LOG_SECTION_BOOT,
          "production mode keyprovider initialization failed");
      g_object_unref (self);
      return WYRELOG_E_CRYPTO;
    }
    store_open_opts.keyprovider_vtable = wyl_keyprovider_file_get_vtable ();
    store_open_opts.keyprovider_state = g_steal_pointer (&keyprovider_state);
    store_open_opts.keyprovider_state_free =
        (void (*)(gpointer)) wyl_keyprovider_file_free;
  }

  wyrelog_error_t rc = wyl_policy_store_open_with_options (&store_open_opts,
          &self->policy_store);
  if (rc != WYRELOG_E_OK)
    return handle_open_fail (self, "policy store", rc);
#ifdef WYL_HAS_FACT_STORE
  if (self->fact_root != NULL && self->fact_root[0] != '\0') {
    rc = wyl_policy_store_bind_fact_root_authorized (self->policy_store,
            self->fact_root, self->fact_root_writer_lease);
    if (rc != WYRELOG_E_OK)
      return handle_open_fail (self, "fact-root bind", rc);
  }
#endif
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  if (self->policy_store_generation_exhausted
      || self->policy_store_generation == G_MAXUINT64) {
    self->policy_store_generation_exhausted = TRUE;
    g_mutex_unlock (&self->policy_store_lifecycle_mutex);
    return handle_open_fail (self, "policy generation", WYRELOG_E_INTERNAL);
  }
  self->policy_store_generation++;
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
  rc = wyl_policy_store_create_schema (self->policy_store);
  if (rc != WYRELOG_E_OK)
    return handle_open_fail (self, "policy schema", rc);
  rc = handle_tenant_delete_resume_startup (self);
  if (rc != WYRELOG_E_OK)
    return handle_open_fail (self, "tenant delete recovery", rc);
  if (opts->template_dir != NULL) {
    rc = wyl_handle_open_engine_pair (self, opts->template_dir);
    if (rc != WYRELOG_E_OK)
      return handle_open_fail (self, "engine pair", rc);
  }
#ifdef WYL_HAS_FACT_STORE
  rc = wyl_handle_replay_fact_graphs (self, NULL);
  if (rc != WYRELOG_E_OK)
    return handle_open_fail (self, "fact replay", rc);
#endif
#ifdef WYL_HAS_AUDIT
  /* Open the runtime audit sink and replay durable Policy DB audit rows into
   * it. Public wyl_init() passes NULL and therefore keeps the sink in-memory;
   * private daemon/test callers may pass a file path through opts. */
  rc = wyl_audit_conn_open (opts->audit_store_path, &self->audit_conn);
  if (rc != WYRELOG_E_OK)
    return handle_open_fail (self, "audit open", rc);
  rc = wyl_audit_conn_create_schema (self->audit_conn);
  if (rc != WYRELOG_E_OK)
    return handle_open_fail (self, "audit schema", rc);
  rc = wyl_handle_load_policy_store_audit_events (self);
  if (rc != WYRELOG_E_OK)
    return handle_open_fail (self, "audit replay", rc);
#endif

  if (opts->production_mode) {
#if defined(WYL_HAS_BREAK_GLASS) && !defined(WYL_HAS_AUDIT)
    WYL_LOG_ERROR (WYL_LOG_SECTION_BOOT,
        "production mode requires audit when break-glass is compiled in");
    g_object_unref (self);
    return WYRELOG_E_POLICY;
#endif
#if defined(WYL_HAS_BREAK_GLASS) && defined(WYL_HAS_AUDIT)
    if (opts->audit_store_path == NULL || opts->audit_store_path[0] == '\0') {
      WYL_LOG_ERROR (WYL_LOG_SECTION_BOOT,
          "production mode requires a durable audit store for break-glass");
      g_object_unref (self);
      return WYRELOG_E_POLICY;
    }
#endif
  }

  *out_handle = self;
  return WYRELOG_E_OK;
}

void
wyl_shutdown (WylHandle *handle)
{
  if (handle == NULL)
    return;

  (void) wyl_handle_shutdown_ordered (handle);
}

wyrelog_error_t
wyl_handle_shutdown_ordered (WylHandle *handle)
{
  if (!WYL_IS_HANDLE (handle))
    return WYRELOG_E_INVALID;

  wyl_policy_store_t *detached_store = NULL;
  g_mutex_lock (&handle->policy_store_lifecycle_mutex);
  if (handle->policy_store_shutdown_completed) {
    g_mutex_unlock (&handle->policy_store_lifecycle_mutex);
    return WYRELOG_E_OK;
  }
  if (GPOINTER_TO_UINT (g_hash_table_lookup
        (handle->policy_store_pin_owners, g_thread_self ())) > 0) {
    g_mutex_unlock (&handle->policy_store_lifecycle_mutex);
    return WYRELOG_E_BUSY;
  }
  if (handle->policy_store_shutdown_pending
      || handle->policy_store_shutdown_completing) {
    /* Never wait behind a shutdown that may itself be waiting for an engine
     * session recursively owned by this thread. A retry observes completion. */
    if (g_rec_mutex_trylock (&handle->engine_session_mutex)) {
      g_rec_mutex_unlock (&handle->engine_session_mutex);
      g_mutex_unlock (&handle->policy_store_lifecycle_mutex);
      return WYRELOG_E_BUSY;
    }
    while (!handle->policy_store_shutdown_completed
        && (handle->policy_store_shutdown_pending
        || handle->policy_store_shutdown_completing))
      g_cond_wait (&handle->policy_store_lifecycle_changed,
          &handle->policy_store_lifecycle_mutex);
    wyrelog_error_t rc = handle->policy_store_shutdown_completed
        ? WYRELOG_E_OK : WYRELOG_E_BUSY;
    g_mutex_unlock (&handle->policy_store_lifecycle_mutex);
    return rc;
  }
  handle->policy_store_shutdown_pending = TRUE;
  g_mutex_unlock (&handle->policy_store_lifecycle_mutex);

#ifdef WYL_HAS_FACT_STORE
  /* Close replay admission first. Lifecycle callers may own a service write
   * lease while waiting for a fair scheduler slot; cancelling that wait is
   * what lets them release the lease consumed by authority_close below. */
  wyrelog_error_t rc = handle->fact_replay_scheduler == NULL
      ? WYRELOG_E_OK
      : wyl_fact_replay_scheduler_shutdown (handle->fact_replay_scheduler);
  if (rc != WYRELOG_E_OK) {
    g_mutex_lock (&handle->policy_store_lifecycle_mutex);
    handle->policy_store_shutdown_pending = FALSE;
    g_cond_broadcast (&handle->policy_store_lifecycle_changed);
    g_mutex_unlock (&handle->policy_store_lifecycle_mutex);
    return rc;
  }
#else
  wyrelog_error_t rc = WYRELOG_E_OK;
#endif

  rc = wyl_service_auth_authority_close (handle->service_auth_authority);
  if (rc != WYRELOG_E_OK) {
    g_mutex_lock (&handle->policy_store_lifecycle_mutex);
    handle->policy_store_shutdown_pending = FALSE;
    g_cond_broadcast (&handle->policy_store_lifecycle_changed);
    g_mutex_unlock (&handle->policy_store_lifecycle_mutex);
    return rc;
  }

  /* Finalization cannot take a strong self-reference, so this lifecycle-only
   * entry mirrors a typed session's ENGINE rank and raw mutex ownership. */
  rc = wyl_service_auth_rank_enter (handle, WYL_SERVICE_AUTH_RANK_ENGINE);
  g_autoptr (GRecMutexLocker) engine_locker = rc == WYRELOG_E_OK ?
      engine_session_lock_owner (handle) : NULL;
  if (engine_locker == NULL) {
    if (rc == WYRELOG_E_OK)
      (void) wyl_service_auth_rank_leave (handle, WYL_SERVICE_AUTH_RANK_ENGINE);
    g_mutex_lock (&handle->policy_store_lifecycle_mutex);
    handle->policy_store_shutdown_pending = FALSE;
    g_cond_broadcast (&handle->policy_store_lifecycle_changed);
    g_mutex_unlock (&handle->policy_store_lifecycle_mutex);
    return WYRELOG_E_INVALID;
  }

  g_mutex_lock (&handle->policy_store_lifecycle_mutex);
  if (handle->policy_store_active_operations > 0
      && handle->policy_store_shutdown_wait_checkpoint != NULL) {
    void (*checkpoint) (gpointer data) =
        handle->policy_store_shutdown_wait_checkpoint;
    gpointer data = handle->policy_store_shutdown_wait_checkpoint_data;
    handle->policy_store_shutdown_wait_checkpoint = NULL;
    handle->policy_store_shutdown_wait_checkpoint_data = NULL;
    checkpoint (data);
  }
  while (handle->policy_store_active_operations > 0)
    g_cond_wait (&handle->policy_store_lifecycle_changed,
        &handle->policy_store_lifecycle_mutex);
#ifdef WYL_HAS_FACT_STORE
  rc = wyl_fact_tenant_admission_manager_shutdown
        (handle->fact_tenant_admission);
  if (rc != WYRELOG_E_OK) {
    handle->policy_store_shutdown_pending = FALSE;
    g_cond_broadcast (&handle->policy_store_lifecycle_changed);
    g_mutex_unlock (&handle->policy_store_lifecycle_mutex);
    g_clear_pointer (&engine_locker, g_rec_mutex_locker_free);
    (void) wyl_service_auth_rank_leave (handle,
        WYL_SERVICE_AUTH_RANK_ENGINE);
    return rc;
  }
#endif
  detached_store = handle->policy_store;
  handle->policy_store = NULL;
  if (handle->policy_store_generation == G_MAXUINT64)
    handle->policy_store_generation_exhausted = TRUE;
  else if (!handle->policy_store_generation_exhausted)
    handle->policy_store_generation++;
  handle->policy_store_shutdown_completing = TRUE;
  g_mutex_unlock (&handle->policy_store_lifecycle_mutex);

  wyl_handle_complete_shutdown (handle, detached_store);
  g_clear_pointer (&engine_locker, g_rec_mutex_locker_free);
  return wyl_service_auth_rank_leave (handle, WYL_SERVICE_AUTH_RANK_ENGINE);
}

/* WYL_ENGINE_SESSION_REQUIRES: ordered shutdown owns the engine session. */
static void
wyl_handle_complete_shutdown (WylHandle *handle,
    wyl_policy_store_t *detached_store)
{

#ifdef WYL_HAS_AUDIT
  /* Close the audit log before tearing down so any pending writers
   * see the close in deterministic order. finalize is NULL-safe and
   * will not double-close. */
  g_clear_pointer (&handle->audit_conn, wyl_audit_conn_close);
#endif
  g_clear_object (&handle->read_engine);
  g_clear_object (&handle->delta_engine);
#ifdef WYL_HAS_FACT_STORE
  wyl_fact_tenant_admission_manager_shutdown
    (handle->fact_tenant_admission);
  wyl_fact_graph_runtime_manager_shutdown (handle->fact_graph_runtime);
#endif
  handle->engine_pair_poisoned = FALSE;
  clear_pending_deltas (handle);
  g_clear_pointer (&handle->template_dir, g_free);
  g_object_set_qdata (G_OBJECT (handle),
      wyl_handle_engine_remove_fault_once_quark (), NULL);
  g_object_set_qdata (G_OBJECT (handle),
      wyl_handle_engine_delta_insert_fault_once_quark (), NULL);
  g_object_set_qdata (G_OBJECT (handle),
      wyl_handle_engine_delta_remove_fault_once_quark (), NULL);
  g_object_set_qdata (G_OBJECT (handle),
      wyl_handle_engine_delta_step_fault_once_quark (), NULL);
  g_hash_table_remove_all (handle->engine_symbols_by_id);
  wyl_policy_store_close (detached_store);
#ifdef WYL_HAS_FACT_STORE
  g_clear_pointer (&handle->fact_root_writer_lease,
      wyl_fact_root_writer_lease_release);
#endif

  g_mutex_lock (&handle->policy_store_lifecycle_mutex);
  g_assert_true (handle->policy_store_shutdown_completing);
  handle->policy_store_shutdown_completing = FALSE;
  handle->policy_store_shutdown_pending = FALSE;
  handle->policy_store_shutdown_completed = TRUE;
  g_cond_broadcast (&handle->policy_store_lifecycle_changed);
  g_mutex_unlock (&handle->policy_store_lifecycle_mutex);
}

gchar *
wyl_handle_dup_id_string (const WylHandle *self)
{
  gchar buf[WYL_ID_STRING_BUF];

  g_return_val_if_fail (WYL_IS_HANDLE (self), NULL);

  if (wyl_id_format (&self->id, buf, sizeof buf) != WYRELOG_E_OK)
    return NULL;
  return g_strdup (buf);
}

gint64
wyl_handle_get_created_at_us (const WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), -1);
  return self->created_at_us;
}

#ifdef WYL_HAS_AUDIT
wyl_audit_conn_t *
wyl_handle_get_audit_conn (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), NULL);
  return self->audit_conn;
}

static wyrelog_error_t
insert_policy_store_audit_event (const gchar *id, gint64 created_at_us,
    const gchar *subject_id, const gchar *action, const gchar *resource_id,
    const gchar *deny_reason, const gchar *deny_origin, const gchar *request_id,
    wyl_decision_t decision, gpointer user_data)
{
  WylHandle *self = user_data;
  gboolean inserted = FALSE;

  return wyl_audit_conn_insert_event_full (self->audit_conn, id, created_at_us,
             subject_id, action, resource_id, deny_reason, deny_origin,
             request_id,
             decision, &inserted);
}

typedef struct
{
  WylHandle *self;
  GPtrArray *committed_ids;
} WylAuditReconcileCtx;

static const gchar *decision_symbol (wyl_decision_t decision);
static gboolean engine_pair_unavailable (WylHandle * self);

typedef struct
{
  const gchar *relation;
  gint64 audit_id;
  const gint64 *expected;
  guint expected_ncols;
  guint count;
  guint exact_count;
} WylAuditProjectionProbe;

static void
audit_projection_probe_cb (const gchar *relation, const gint64 *row,
    guint ncols, gpointer user_data)
{
  WylAuditProjectionProbe *probe = user_data;
  if (g_strcmp0 (relation, probe->relation) != 0 || ncols == 0
      || row[0] != probe->audit_id)
    return;

  probe->count++;
  if (ncols != probe->expected_ncols)
    return;
  for (guint i = 0; i < ncols; i++) {
    if (row[i] != probe->expected[i])
      return;
  }
  probe->exact_count++;
}

/* WYL_ENGINE_SESSION_REQUIRES: locked audit replay callback chain. */
static wyrelog_error_t
probe_audit_projection_relation (WylHandle *self, const gchar *relation,
    gint64 audit_id, const gint64 *expected, guint expected_ncols,
    guint *out_count, guint *out_exact_count)
{
  WylAuditProjectionProbe probe = {
    .relation = relation,
    .audit_id = audit_id,
    .expected = expected,
    .expected_ncols = expected_ncols,
  };
  wyrelog_error_t rc = wyl_engine_snapshot (self->read_engine, relation,
          audit_projection_probe_cb, &probe);
  if (rc != WYRELOG_E_OK)
    return rc;
  *out_count = probe.count;
  *out_exact_count = probe.exact_count;
  return WYRELOG_E_OK;
}

/* WYL_ENGINE_SESSION_REQUIRES: locked audit replay callback chain. */
static wyrelog_error_t
classify_audit_projection (WylHandle *self, const gchar *id,
    gint64 created_at_us, const gchar *subject_id, const gchar *action,
    const gchar *resource_id, const gchar *deny_reason,
    const gchar *deny_origin, const gchar *request_id, wyl_decision_t decision,
    WylAuditProjectionState *out_state)
{
  *out_state = WYL_AUDIT_PROJECTION_ABSENT;
  /* A committed reconciliation builds an unpublished candidate while the
   * published pair remains poisoned. Candidate loaders may inspect that pair;
   * every operation outside that capability must continue to fail closed. */
  if (self->engine_pair_poisoned && !self->engine_pair_replacement_building)
    return WYRELOG_E_INVALID;
  if (engine_pair_unavailable (self)) {
    *out_state = WYL_AUDIT_PROJECTION_EXACT;
    return WYRELOG_E_OK;
  }

  /* Validate origin/schema before any symbol-not-found absence shortcut.
   * An inline template input is not a host-accepted audit receipt. */
  static const gchar *const input_relations[] = {
    "audit_event_input", "audit_event_subject_input",
    "audit_event_action_input", "audit_event_resource_input",
    "audit_event_deny_reason_input", "audit_event_deny_origin_input",
    "audit_event_request_id_input",
  };
  for (guint i = 0; i < G_N_ELEMENTS (input_relations); i++) {
    wyrelog_error_t validate_rc = wyl_engine_owned_validate_source (
      self->read_engine, input_relations[i], i == 0 ? 3 : 2);
    if (validate_rc != WYRELOG_E_OK)
      return validate_rc;
  }

  const gchar *decision_name = decision_symbol (decision);
  if (decision_name == NULL)
    return WYRELOG_E_POLICY;
  gint64 event[3] = { 0 };
  wyrelog_error_t rc = wyl_handle_lookup_engine_symbol_locked (self, id,
          &event[0]);
  if (rc == WYRELOG_E_NOT_FOUND)
    return WYRELOG_E_OK;
  if (rc != WYRELOG_E_OK)
    return rc;
  event[1] = created_at_us;
  rc = wyl_handle_lookup_engine_symbol_locked (self, decision_name, &event[2]);
  gboolean decision_found = rc == WYRELOG_E_OK;
  if (rc != WYRELOG_E_OK && rc != WYRELOG_E_NOT_FOUND)
    return rc;
  guint base_count = 0, base_exact_count = 0;
  /* Engine snapshots expose the derived audit relations that mirror the
   * corresponding *_input relations. Filter the callback by relation and
   * audit ID so unrelated derived rows cannot affect cardinality. */
  rc = probe_audit_projection_relation (self, "audit_event", event[0], event,
          G_N_ELEMENTS (event), &base_count, &base_exact_count);
  if (rc != WYRELOG_E_OK)
    return rc;

  static const gchar *relations[] = {
    "audit_event_subject",
    "audit_event_action",
    "audit_event_resource",
    "audit_event_deny_reason",
    "audit_event_deny_origin",
    "audit_event_request_id",
  };
  const gchar *values[] = {
    subject_id,
    action,
    resource_id,
    deny_reason,
    deny_origin,
    request_id,
  };
  guint total_count = base_count;
  gboolean exact = decision_found && base_count == 1 && base_exact_count == 1;
  for (guint i = 0; i < G_N_ELEMENTS (relations); i++) {
    gint64 attr[2] = { event[0], 0 };
    gboolean value_found = values[i] == NULL;
    if (values[i] != NULL) {
      rc = wyl_handle_lookup_engine_symbol_locked (self, values[i], &attr[1]);
      value_found = rc == WYRELOG_E_OK;
      if (rc != WYRELOG_E_OK && rc != WYRELOG_E_NOT_FOUND)
        return rc;
    }
    guint count = 0, exact_count = 0;
    rc = probe_audit_projection_relation (self, relations[i], event[0], attr,
            G_N_ELEMENTS (attr), &count, &exact_count);
    if (rc != WYRELOG_E_OK)
      return rc;
    total_count += count;
    if (values[i] == NULL)
      exact = exact && count == 0;
    else
      exact = exact && value_found && count == 1 && exact_count == 1;
  }

  gboolean input_exact = FALSE;
  if (total_count == 0) {
    rc = wyl_engine_owned_has_exact_accepted_input_row (self->read_engine,
            "audit_event_input", event, G_N_ELEMENTS (event), FALSE,
            &input_exact);
    if (rc != WYRELOG_E_OK)
      return rc;
    gboolean inputs_absent = input_exact;
    for (guint i = 0; i < G_N_ELEMENTS (relations); i++) {
      g_autofree gchar *input_relation = g_strconcat (relations[i], "_input",
              NULL);
      gboolean attr_absent = FALSE;
      rc = wyl_engine_owned_has_no_accepted_input_key (self->read_engine,
              input_relation, event[0], &attr_absent);
      if (rc != WYRELOG_E_OK)
        return rc;
      inputs_absent = inputs_absent && attr_absent;
    }
    *out_state = inputs_absent ? WYL_AUDIT_PROJECTION_ABSENT :
        WYL_AUDIT_PROJECTION_INCONSISTENT;
    return WYRELOG_E_OK;
  }

  if (exact) {
    rc = wyl_engine_owned_has_exact_accepted_input_row (self->read_engine,
            "audit_event_input", event, G_N_ELEMENTS (event), TRUE,
            &input_exact);
    if (rc != WYRELOG_E_OK)
      return rc;
    exact = exact && input_exact;
    for (guint i = 0; i < G_N_ELEMENTS (relations); i++) {
      g_autofree gchar *input_relation = g_strconcat (relations[i], "_input",
              NULL);
      gboolean attr_exact = FALSE;
      if (values[i] == NULL) {
        rc = wyl_engine_owned_has_no_accepted_input_key (self->read_engine,
                input_relation, event[0], &attr_exact);
      } else {
        gint64 attr[2] = { event[0], 0 };
        rc = wyl_handle_lookup_engine_symbol_locked (self, values[i],
                &attr[1]);
        if (rc == WYRELOG_E_OK)
          rc = wyl_engine_owned_has_exact_accepted_input_row (self->read_engine,
                  input_relation, attr, G_N_ELEMENTS (attr), TRUE, &attr_exact);
      }
      if (rc != WYRELOG_E_OK)
        return rc;
      exact = exact && attr_exact;
    }
  }

  *out_state = exact ? WYL_AUDIT_PROJECTION_EXACT :
      WYL_AUDIT_PROJECTION_INCONSISTENT;
  return WYRELOG_E_OK;
}

#ifdef WYL_TEST_HANDLE_SEAMS
wyrelog_error_t
wyl_handle_classify_audit_projection_for_test (WylHandle *self,
    const WylCommittedAuditProjection *projection, gboolean *out_absent)
{
  if (!WYL_IS_HANDLE (self) || projection == NULL || out_absent == NULL)
    return WYRELOG_E_INVALID;
  *out_absent = FALSE;
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  if (session == NULL)
    return WYRELOG_E_BUSY;
  WylAuditProjectionState state = WYL_AUDIT_PROJECTION_INCONSISTENT;
  wyrelog_error_t rc = classify_audit_projection (self, projection->id,
          projection->created_at_us, projection->subject_id, projection->action,
          projection->resource_id, projection->deny_reason,
          projection->deny_origin, projection->request_id, projection->decision,
          &state);
  if (rc == WYRELOG_E_OK)
    *out_absent = state == WYL_AUDIT_PROJECTION_ABSENT;
  return rc;
}
#endif

/* WYL_ENGINE_SESSION_REQUIRES: locked audit replay callback chain. */
static wyrelog_error_t
reconcile_policy_store_audit_intention (const gchar *id, gint64 created_at_us,
    const gchar *subject_id, const gchar *action, const gchar *resource_id,
    const gchar *deny_reason, const gchar *deny_origin, const gchar *request_id,
    wyl_decision_t decision, const gchar *state, gint64 attempt_count,
    const gchar *last_error, gpointer user_data)
{
  WylAuditReconcileCtx *ctx = user_data;
  WylHandle *self = ctx->self;
  gboolean inserted = FALSE;

  (void) state;
  (void) attempt_count;
  (void) last_error;

  wyrelog_error_t rc =
      wyl_policy_store_append_audit_event_full (self->policy_store, id,
          created_at_us, subject_id, action, resource_id, deny_reason,
          deny_origin,
          request_id, decision, &inserted);
  if (rc != WYRELOG_E_OK) {
    (void) wyl_policy_store_mark_audit_intention_failed (self->policy_store,
        id, "sqlite audit append failed");
    return rc;
  }

  WylAuditProjectionState projection = WYL_AUDIT_PROJECTION_ABSENT;
  /* wyl_handle_insert_audit_fact() rolls back every input it inserted when
   * any later input fails. A non-empty partial or contradictory projection
   * therefore represents corruption, not a normal retry checkpoint. */
  rc = classify_audit_projection (self, id, created_at_us, subject_id,
          action, resource_id, deny_reason, deny_origin, request_id, decision,
          &projection);
  if (rc == WYRELOG_E_OK && projection == WYL_AUDIT_PROJECTION_INCONSISTENT)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && projection == WYL_AUDIT_PROJECTION_ABSENT)
    rc = wyl_handle_insert_audit_fact (self, id, created_at_us, subject_id,
            action, resource_id, deny_reason, deny_origin, request_id,
            decision);
  if (rc != WYRELOG_E_OK) {
    if (inserted) {
      wyrelog_error_t cleanup_rc =
          wyl_policy_store_delete_audit_event (self->policy_store, id);
      if (cleanup_rc != WYRELOG_E_OK)
        return fail_partial_engine_pair_mutation_locked (self, cleanup_rc);
    }
    (void) wyl_policy_store_mark_audit_intention_failed (self->policy_store,
        id, "wirelog fact projection failed");
    return fail_partial_engine_pair_mutation_locked (self, rc);
  }

  rc = insert_policy_store_audit_event (id, created_at_us, subject_id, action,
          resource_id, deny_reason, deny_origin, request_id, decision, self);
  if (rc != WYRELOG_E_OK) {
    (void) wyl_policy_store_mark_audit_intention_failed (self->policy_store,
        id, "duckdb append failed");
    return rc;
  }

  g_ptr_array_add (ctx->committed_ids, g_strdup (id));
  return WYRELOG_E_OK;
}

/* WYL_ENGINE_SESSION_REQUIRES: locked audit replay callback owner. */
static wyrelog_error_t
reconcile_policy_store_audit_intentions (WylHandle *self,
    GPtrArray *committed_ids)
{
  WylAuditReconcileCtx ctx = {
    .self = self,
    .committed_ids = committed_ids,
  };
  wyrelog_error_t rc =
      wyl_policy_store_foreach_audit_intention (self->policy_store, "pending",
          reconcile_policy_store_audit_intention, &ctx);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_policy_store_foreach_audit_intention (self->policy_store,
             "failed", reconcile_policy_store_audit_intention, &ctx);
}

wyrelog_error_t
wyl_handle_load_policy_store_audit_events (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->engine_pair_poisoned)
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (self->audit_replay_checkpoint != NULL) {
    void (*checkpoint) (gpointer data) = self->audit_replay_checkpoint;
    gpointer data = self->audit_replay_checkpoint_data;
    self->audit_replay_checkpoint = NULL;
    self->audit_replay_checkpoint_data = NULL;
    checkpoint (data);
  }
#endif
  if (self->policy_store == NULL || self->audit_conn == NULL)
    return WYRELOG_E_INVALID;

  wyrelog_error_t rc = wyl_audit_conn_create_schema (self->audit_conn);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autoptr (GPtrArray) committed_ids = g_ptr_array_new_with_free_func (g_free);

  /* The replay holds the audit connection for its whole transaction
   * (#1453): another thread's statement run inside it would be committed
   * or rolled back with it, and one that failed would abort it unseen, so
   * that the COMMIT reported success and kept nothing. */
  rc = wyl_audit_conn_transaction_begin (self->audit_conn);
  if (rc != WYRELOG_E_OK)
    return rc;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (self->audit_replay_transaction_checkpoint != NULL) {
    void (*checkpoint) (gpointer data) =
        self->audit_replay_transaction_checkpoint;
    gpointer data = self->audit_replay_transaction_checkpoint_data;
    self->audit_replay_transaction_checkpoint = NULL;
    self->audit_replay_transaction_checkpoint_data = NULL;
    checkpoint (data);
  }
#endif

  rc = reconcile_policy_store_audit_intentions (self, committed_ids);
  if (rc != WYRELOG_E_OK) {
    wyl_audit_conn_transaction_rollback (self->audit_conn);
    return rc;
  }

  rc = wyl_policy_store_foreach_audit_event (self->policy_store,
          insert_policy_store_audit_event, self);
  if (rc != WYRELOG_E_OK) {
    wyl_audit_conn_transaction_rollback (self->audit_conn);
    return rc;
  }

  rc = wyl_audit_conn_transaction_commit (self->audit_conn);
  if (rc != WYRELOG_E_OK)
    return rc;
  for (guint i = 0; i < committed_ids->len; i++) {
    const gchar *id = g_ptr_array_index (committed_ids, i);
    rc = wyl_policy_store_mark_audit_intention_committed (self->policy_store,
            id);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}
#endif

wyl_policy_store_t *
wyl_handle_get_policy_store (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), NULL);
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  wyl_policy_store_t *store = self->policy_store;
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
  return store;
}

wyrelog_error_t
wyl_handle_adopt_offline_maintenance_store (wyl_policy_store_t *store,
    WylHandle **out_handle)
{
  if (out_handle != NULL)
    *out_handle = NULL;
  if (store == NULL || out_handle == NULL) {
    /* Own the store on every outcome: a rejected adoption still closes it. */
    wyl_policy_store_close (store);
    return WYRELOG_E_INVALID;
  }
  /* The GObject constructor already builds the service-auth authority. We
   * install the store and a fixed non-zero generation, and deliberately open
   * no engine pair, audit connection, resolver, exchange, or publication
   * subsystem: an offline maintenance handle only drives store-owned authority
   * transactions. Because no engine pair is reloaded, the #614 unsafe-closure
   * latch never fires, so a plain acquire_write over this handle succeeds. */
  WylHandle *self = g_object_new (WYL_TYPE_HANDLE, NULL);
  self->policy_store = store;
  self->policy_store_generation = 1;
  *out_handle = self;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_handle_policy_store_pin_current (WylHandle *self,
    wyl_policy_store_t **out_store)
{
  if (out_store != NULL)
    *out_store = NULL;
  if (!WYL_IS_HANDLE (self) || out_store == NULL)
    return WYRELOG_E_INVALID;
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  void (*checkpoint) (gpointer data) = self->policy_store_pin_checkpoint;
  gpointer checkpoint_data = self->policy_store_pin_checkpoint_data;
  self->policy_store_pin_checkpoint = NULL;
  self->policy_store_pin_checkpoint_data = NULL;
  if (checkpoint != NULL)
    checkpoint (checkpoint_data);
  wyrelog_error_t rc = !self->policy_store_shutdown_pending
      && !self->policy_store_shutdown_completing
      && !self->policy_store_shutdown_completed ? WYRELOG_E_OK : WYRELOG_E_BUSY;
  if (rc == WYRELOG_E_OK) {
    if (self->policy_store_active_operations == G_MAXUINT) {
      rc = WYRELOG_E_INTERNAL;
    } else {
      GThread *owner = g_thread_self ();
      guint owner_pins = GPOINTER_TO_UINT (g_hash_table_lookup
                (self->policy_store_pin_owners, owner));
      if (owner_pins == G_MAXUINT) {
        rc = WYRELOG_E_INTERNAL;
      } else {
        self->policy_store_active_operations++;
        g_hash_table_insert (self->policy_store_pin_owners, owner,
            GUINT_TO_POINTER (owner_pins + 1));
        *out_store = self->policy_store;
      }
    }
  }
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
  return rc;
}

void
wyl_handle_policy_store_unpin (WylHandle *self,
    wyl_policy_store_t *expected_store)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  g_assert_true (self->policy_store == expected_store);
  g_assert_cmpuint (self->policy_store_active_operations, >, 0);
  GThread *owner = g_thread_self ();
  guint owner_pins = GPOINTER_TO_UINT (g_hash_table_lookup
            (self->policy_store_pin_owners, owner));
  g_assert_cmpuint (owner_pins, >, 0);
  if (owner_pins == 1)
    g_hash_table_remove (self->policy_store_pin_owners, owner);
  else
    g_hash_table_insert (self->policy_store_pin_owners, owner,
        GUINT_TO_POINTER (owner_pins - 1));
  self->policy_store_active_operations--;
  g_cond_broadcast (&self->policy_store_lifecycle_changed);
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
}

wyrelog_error_t
wyl_handle_policy_store_unpin_terminal (WylHandle *self,
    wyl_policy_store_t *expected_store)
{
  if (!WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;

  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  GThread *owner = g_thread_self ();
  guint owner_pins = GPOINTER_TO_UINT (g_hash_table_lookup
            (self->policy_store_pin_owners, owner));
  if (self->policy_store_active_operations == 0 || owner_pins == 0) {
    g_mutex_unlock (&self->policy_store_lifecycle_mutex);
    return WYRELOG_E_INVALID;
  }

  wyrelog_error_t rc = self->policy_store == expected_store
      ? WYRELOG_E_OK : WYRELOG_E_INVALID;
  if (owner_pins == 1)
    g_hash_table_remove (self->policy_store_pin_owners, owner);
  else
    g_hash_table_insert (self->policy_store_pin_owners, owner,
        GUINT_TO_POINTER (owner_pins - 1));
  self->policy_store_active_operations--;
  g_cond_broadcast (&self->policy_store_lifecycle_changed);
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
  return rc;
}

wyrelog_error_t
wyl_handle_policy_store_capture_generation (WylHandle *self,
    wyl_policy_store_t *expected_store, guint64 *out_generation)
{
  if (out_generation != NULL)
    *out_generation = 0;
  if (!WYL_IS_HANDLE (self) || expected_store == NULL || out_generation == NULL)
    return WYRELOG_E_INVALID;
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  wyrelog_error_t rc = self->policy_store_generation_exhausted
      || self->policy_store != expected_store
      || self->policy_store_generation == 0 ? WYRELOG_E_INVALID
      : self->policy_store_shutdown_pending
      || self->policy_store_shutdown_completing
      || self->policy_store_shutdown_completed ? WYRELOG_E_BUSY : WYRELOG_E_OK;
  if (rc == WYRELOG_E_OK)
    *out_generation = self->policy_store_generation;
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
  return rc;
}

wyrelog_error_t
wyl_handle_policy_store_validate_generation (WylHandle *self,
    wyl_policy_store_t *expected_store, guint64 generation)
{
  if (!WYL_IS_HANDLE (self) || expected_store == NULL || generation == 0)
    return WYRELOG_E_INVALID;
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  wyrelog_error_t rc = self->policy_store_generation_exhausted
      || self->policy_store != expected_store
      || self->policy_store_generation != generation ? WYRELOG_E_INVALID
      : self->policy_store_shutdown_pending
      || self->policy_store_shutdown_completing
      || self->policy_store_shutdown_completed ? WYRELOG_E_BUSY : WYRELOG_E_OK;
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
  return rc;
}

void
wyl_handle_policy_store_test_advance_generation (WylHandle *self)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  if (self->policy_store_generation == G_MAXUINT64)
    self->policy_store_generation_exhausted = TRUE;
  else if (!self->policy_store_generation_exhausted)
    self->policy_store_generation++;
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
}

void
wyl_handle_policy_store_test_set_generation_max (WylHandle *self)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  if (!self->policy_store_generation_exhausted)
    self->policy_store_generation = G_MAXUINT64;
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
}

void
wyl_handle_policy_store_set_pin_checkpoint (WylHandle *self,
    void (*checkpoint) (gpointer data), gpointer data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  self->policy_store_pin_checkpoint = checkpoint;
  self->policy_store_pin_checkpoint_data = data;
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
}

void
wyl_handle_policy_store_set_shutdown_wait_checkpoint_for_test (WylHandle *self,
    void (*checkpoint) (gpointer data), gpointer data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  self->policy_store_shutdown_wait_checkpoint = checkpoint;
  self->policy_store_shutdown_wait_checkpoint_data = data;
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
}

void
wyl_handle_policy_store_pin_snapshot_for_test (WylHandle *self,
    guint *out_total_pins, guint *out_current_thread_pins)
{
  if (out_total_pins != NULL)
    *out_total_pins = 0;
  if (out_current_thread_pins != NULL)
    *out_current_thread_pins = 0;
  if (!WYL_IS_HANDLE (self))
    return;
  g_mutex_lock (&self->policy_store_lifecycle_mutex);
  if (out_total_pins != NULL)
    *out_total_pins = self->policy_store_active_operations;
  if (out_current_thread_pins != NULL)
    *out_current_thread_pins = GPOINTER_TO_UINT (g_hash_table_lookup
              (self->policy_store_pin_owners, g_thread_self ()));
  g_mutex_unlock (&self->policy_store_lifecycle_mutex);
}

#ifdef WYL_HAS_FACT_STORE
typedef struct
{
  WylHandle *handle;
  wyl_policy_store_t *snapshot_policy;
} HandleReplayPolicyProvider;

static wyrelog_error_t
handle_replay_policy_pin (gpointer user_data,
    wyl_policy_store_t **out_policy)
{
  HandleReplayPolicyProvider *provider = user_data;
  return wyl_handle_policy_store_pin_current (provider->handle, out_policy);
}

static void
handle_replay_policy_unpin (gpointer user_data, wyl_policy_store_t *policy)
{
  HandleReplayPolicyProvider *provider = user_data;
  wyl_handle_policy_store_unpin (provider->handle, policy);
}

static void
handle_replay_policy_snapshot_complete (gpointer user_data)
{
  HandleReplayPolicyProvider *provider = user_data;
  if (provider->snapshot_policy != NULL) {
    wyl_handle_policy_store_unpin (provider->handle,
        provider->snapshot_policy);
    provider->snapshot_policy = NULL;
  }
}

wyrelog_error_t
wyl_handle_replay_fact_graphs (WylHandle *self,
    wyl_fact_replay_summary_t *out_summary)
{
  if (out_summary != NULL)
    memset (out_summary, 0, sizeof (*out_summary));

  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (self->fact_graph_runtime == NULL)
    return WYRELOG_E_INVALID;

  /*
   * Generic fact graphs live in separate graph-local read engines rather than
   * the policy read/delta pair.  Replay therefore happens before graph query
   * snapshots, and repeated replay replaces the graph engine, making the load
   * lifecycle idempotent without appending duplicate EDB rows.
   */
  wyl_policy_store_t *policy = NULL;
  wyrelog_error_t rc = wyl_handle_policy_store_pin_current (self, &policy);
  if (rc != WYRELOG_E_OK)
    return rc;
  HandleReplayPolicyProvider provider_context = { self, policy };
  const WylFactReplayPolicyProvider provider = {
    .pin = handle_replay_policy_pin,
    .unpin = handle_replay_policy_unpin,
    .snapshot_complete = handle_replay_policy_snapshot_complete,
    .user_data = &provider_context,
  };
  rc = wyl_fact_replay_policy_graphs_scheduled_with_provider (policy,
          self->fact_root, self->fact_graph_runtime,
          self->fact_replay_scheduler, &self->fact_replay_scheduler_config,
          &provider, out_summary);
  if (provider_context.snapshot_policy != NULL)
    wyl_handle_policy_store_unpin (self, provider_context.snapshot_policy);
  return rc;
}

typedef struct
{
  WylHandle *handle;
  const wyl_policy_fact_graph_info_t *graph_info;
  WylFactGraphRuntimeStatus *out_status;
} HandleReplayRefreshJob;

static wyrelog_error_t
handle_replay_refresh_job (WylFactReplayJobContext *job_context,
    gpointer user_data)
{
  HandleReplayRefreshJob *job = user_data;
  WylHandle *self = job->handle;
  wyl_policy_store_t *policy = NULL;

  /* Scheduler admission is intentionally before the lifecycle pin. A queued
   * job owns no policy resource and cannot obstruct unrelated policy work. */
  wyrelog_error_t rc = wyl_handle_policy_store_pin_current (self, &policy);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_replay_refresh_graph_bounded (policy, self->fact_root,
            job->graph_info, self->fact_graph_runtime, job_context,
            job->out_status);
  if (policy != NULL)
    wyl_handle_policy_store_unpin (self, policy);
  return rc;
}

wyrelog_error_t
wyl_handle_refresh_fact_graph (WylHandle *self,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeStatus *out_status)
{
  if (out_status != NULL)
    memset (out_status, 0, sizeof (*out_status));

  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (self->fact_graph_runtime == NULL || graph_info == NULL)
    return WYRELOG_E_INVALID;

  HandleReplayRefreshJob job = {
    .handle = self,
    .graph_info = graph_info,
    .out_status = out_status,
  };
  g_autoptr (WylFactReplayFuture) future = NULL;
  wyrelog_error_t rc = wyl_fact_replay_scheduler_submit
        (self->fact_replay_scheduler, graph_info->tenant_id,
          graph_info->graph_id, NULL, handle_replay_refresh_job, &job, NULL,
          &future);
  return rc == WYRELOG_E_OK ? wyl_fact_replay_future_wait (future) : rc;
}

void
wyl_handle_fact_replay_resource_snapshot (WylHandle *self,
    WylFactReplayResourceSnapshot *out_snapshot)
{
  if (out_snapshot == NULL)
    return;
  memset (out_snapshot, 0, sizeof *out_snapshot);
  if (self == NULL || !WYL_IS_HANDLE (self)
      || self->fact_resource_recorder == NULL)
    return;
  wyl_fact_resource_recorder_snapshot (self->fact_resource_recorder,
      out_snapshot);
}

WylFactResourceRecorder *
wyl_handle_fact_resource_recorder (WylHandle *self)
{
  return self != NULL && WYL_IS_HANDLE (self)
      ? self->fact_resource_recorder : NULL;
}

WylFactGraphRuntimeManager *
wyl_handle_fact_graph_runtime_ref (WylHandle *self)
{
  return self != NULL && WYL_IS_HANDLE (self)
         && self->fact_graph_runtime != NULL
      ? wyl_fact_graph_runtime_manager_ref (self->fact_graph_runtime) : NULL;
}

WylFactReplayScheduler *
wyl_handle_fact_replay_scheduler_ref (WylHandle *self)
{
  return self != NULL && WYL_IS_HANDLE (self)
         && self->fact_replay_scheduler != NULL
      ? wyl_fact_replay_scheduler_ref (self->fact_replay_scheduler) : NULL;
}

wyrelog_error_t
wyl_handle_fact_root_writer_lease_borrow_scope_begin
  (WylHandle *self, gpointer scope_data)
{
  WylFactRootWriterLeaseBorrowScope *scope = scope_data;
  if (self == NULL || !WYL_IS_HANDLE (self) || scope == NULL)
    return WYRELOG_E_INVALID;
  return wyl_fact_root_writer_lease_borrow_scope_begin
           (self->fact_root_writer_lease, scope);
}

wyrelog_error_t
wyl_handle_fact_root_writer_lease_borrow_scope_end
  (gpointer scope_data)
{
  WylFactRootWriterLeaseBorrowScope *scope = scope_data;
  return wyl_fact_root_writer_lease_borrow_scope_end (scope);
}

typedef struct
{
  GMutex mutex;
  GCond changed;
  WylFactReplayJobContext *context;
  wyrelog_error_t result;
  gboolean admitted;
  gboolean finished;
  gboolean abandoned;
} HandleReplayCallerGate;

static void
handle_replay_caller_gate_init (HandleReplayCallerGate *gate)
{
  g_mutex_init (&gate->mutex);
  g_cond_init (&gate->changed);
}

static void
handle_replay_caller_gate_clear (HandleReplayCallerGate *gate)
{
  g_cond_clear (&gate->changed);
  g_mutex_clear (&gate->mutex);
}

static void
handle_replay_caller_gate_abandon (gpointer user_data)
{
  HandleReplayCallerGate *gate = user_data;
  g_mutex_lock (&gate->mutex);
  if (!gate->admitted) {
    gate->abandoned = TRUE;
    g_cond_broadcast (&gate->changed);
  }
  g_mutex_unlock (&gate->mutex);
}

static wyrelog_error_t
handle_replay_caller_gate_job (WylFactReplayJobContext *context,
    gpointer user_data)
{
  HandleReplayCallerGate *gate = user_data;
  g_mutex_lock (&gate->mutex);
  gate->context = context;
  gate->admitted = TRUE;
  g_cond_broadcast (&gate->changed);
  while (!gate->finished)
    g_cond_wait (&gate->changed, &gate->mutex);
  wyrelog_error_t result = gate->result;
  gate->context = NULL;
  g_mutex_unlock (&gate->mutex);
  return result;
}

static wyrelog_error_t
handle_replay_caller_gate_enter (WylHandle *self, const gchar *tenant_id,
    const gchar *graph_id, GCancellable *cancellable,
    HandleReplayCallerGate *gate,
    WylFactReplayFuture **out_future, WylFactReplayJobContext **out_context)
{
  *out_future = NULL;
  *out_context = NULL;
  wyrelog_error_t rc = wyl_fact_replay_scheduler_submit
        (self->fact_replay_scheduler, tenant_id, graph_id, cancellable,
          handle_replay_caller_gate_job, gate,
          handle_replay_caller_gate_abandon, out_future);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_mutex_lock (&gate->mutex);
  while (!gate->admitted && !gate->abandoned)
    g_cond_wait (&gate->changed, &gate->mutex);
  if (gate->admitted)
    *out_context = gate->context;
  g_mutex_unlock (&gate->mutex);
  return gate->admitted ? WYRELOG_E_OK
      : wyl_fact_replay_future_wait (*out_future);
}

static wyrelog_error_t handle_replay_caller_gate_leave
  (HandleReplayCallerGate *gate, WylFactReplayFuture *future,
    wyrelog_error_t result);

struct _WylFactReplayAdmission
{
  WylHandle *handle;
  gchar *tenant_id;
  gchar *graph_id;
  HandleReplayCallerGate gate;
  WylFactReplayFuture *future;
  WylFactReplayJobContext *context;
  gboolean completed;
};

wyrelog_error_t
wyl_handle_fact_replay_admission_acquire (WylHandle *self,
    const gchar *tenant_id, const gchar *graph_id, GCancellable *cancellable,
    WylFactReplayAdmission **out_admission)
{
  if (out_admission != NULL)
    *out_admission = NULL;
  if (self == NULL || !WYL_IS_HANDLE (self) || tenant_id == NULL
      || graph_id == NULL || out_admission == NULL)
    return WYRELOG_E_INVALID;
  WylFactReplayAdmission *admission = g_new0 (WylFactReplayAdmission, 1);
  admission->handle = g_object_ref (self);
  admission->tenant_id = g_strdup (tenant_id);
  admission->graph_id = g_strdup (graph_id);
  handle_replay_caller_gate_init (&admission->gate);
  wyrelog_error_t rc = handle_replay_caller_gate_enter (self, tenant_id,
          graph_id, cancellable, &admission->gate, &admission->future,
          &admission->context);
  if (rc != WYRELOG_E_OK) {
    handle_replay_caller_gate_clear (&admission->gate);
    g_clear_object (&admission->handle);
    g_free (admission->tenant_id);
    g_free (admission->graph_id);
    g_free (admission);
    return rc;
  }
  *out_admission = admission;
  return WYRELOG_E_OK;
}

static wyrelog_error_t handle_fact_replay_admission_complete
  (WylFactReplayAdmission *admission, wyrelog_error_t result);

wyrelog_error_t
wyl_handle_fact_replay_admission_acquire_service_write
  (WylFactReplayAdmission *admission,
    WylServiceAuthWriteLease **out_write_lease)
{
  if (out_write_lease != NULL)
    *out_write_lease = NULL;
  if (admission == NULL || admission->completed || admission->handle == NULL
      || admission->context == NULL || out_write_lease == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (admission->handle),
          admission->handle,
          wyl_fact_replay_job_context_get_cancellable (admission->context),
          out_write_lease);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_replay_job_context_suppress_work_totals (admission->context);
    wyrelog_error_t budget_rc =
        wyl_fact_replay_job_context_checkpoint (admission->context);
    if (budget_rc != WYRELOG_E_OK)
      rc = budget_rc;
    return handle_fact_replay_admission_complete (admission, rc);
  }
  return rc;
}

GCancellable *
wyl_handle_fact_replay_admission_get_cancellable
  (WylFactReplayAdmission *admission)
{
  return admission != NULL && !admission->completed
         && admission->context != NULL
      ? wyl_fact_replay_job_context_get_cancellable (admission->context)
      : NULL;
}

static wyrelog_error_t
handle_fact_replay_admission_complete (WylFactReplayAdmission *admission,
    wyrelog_error_t result)
{
  if (admission == NULL || admission->completed)
    return WYRELOG_E_INVALID;
  admission->completed = TRUE;
  return handle_replay_caller_gate_leave (&admission->gate,
             admission->future, result);
}

wyrelog_error_t
wyl_handle_refresh_fact_graph_admitted (WylHandle *self,
    WylFactReplayAdmission *admission,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactGraphRuntimeStatus *out_status)
{
  if (out_status != NULL)
    memset (out_status, 0, sizeof *out_status);
  if (self == NULL || !WYL_IS_HANDLE (self) || admission == NULL
      || admission->completed || admission->handle != self
      || graph_info == NULL
      || g_strcmp0 (admission->tenant_id, graph_info->tenant_id) != 0
      || g_strcmp0 (admission->graph_id, graph_info->graph_id) != 0
      || self->fact_graph_runtime == NULL)
    return WYRELOG_E_INVALID;
  HandleReplayRefreshJob job = {
    .handle = self,
    .graph_info = graph_info,
    .out_status = out_status,
  };
  wyrelog_error_t rc = handle_replay_refresh_job (admission->context, &job);
  return handle_fact_replay_admission_complete (admission, rc);
}

void
wyl_handle_fact_replay_admission_free (WylFactReplayAdmission *admission)
{
  if (admission == NULL)
    return;
  if (!admission->completed) {
    wyl_fact_replay_job_context_suppress_work_totals (admission->context);
    wyrelog_error_t rc =
        wyl_fact_replay_job_context_checkpoint (admission->context);
    if (rc == WYRELOG_E_OK)
      rc = WYRELOG_E_POLICY;
    (void) handle_fact_replay_admission_complete (admission, rc);
  }
  g_clear_pointer (&admission->future, wyl_fact_replay_future_unref);
  handle_replay_caller_gate_clear (&admission->gate);
  g_clear_object (&admission->handle);
  g_free (admission->tenant_id);
  g_free (admission->graph_id);
  g_free (admission);
}

static wyrelog_error_t
handle_replay_caller_gate_leave (HandleReplayCallerGate *gate,
    WylFactReplayFuture *future, wyrelog_error_t result)
{
  g_mutex_lock (&gate->mutex);
  gate->result = result;
  gate->finished = TRUE;
  g_cond_broadcast (&gate->changed);
  g_mutex_unlock (&gate->mutex);
  return wyl_fact_replay_future_wait (future);
}

typedef struct
{
  WylHandle *handle;
  WylServiceAuthWriteLease *write_lease;
  const wyl_policy_fact_graph_info_t *graph_info;
  gint64 drain_timeout_us;
  WylFactGraphReconcileOutcome *out_outcome;
} HandleReplayReconcileJob;

static wyrelog_error_t
handle_replay_reconcile_execute (WylFactReplayJobContext *job_context,
    HandleReplayReconcileJob *job)
{
  WylHandle *self = job->handle;
  g_autoptr (WylFactTenantAdmissionLease) tenant_lease = NULL;
  wyrelog_error_t rc = wyl_fact_tenant_admission_acquire_write
        (self->fact_tenant_admission, job->graph_info->tenant_id,
          wyl_fact_replay_job_context_get_cancellable (job_context),
          &tenant_lease);
  if (rc != WYRELOG_E_OK)
    return rc;

  wyl_policy_store_t *policy = NULL;
  wyl_policy_store_t *lease_policy = NULL;
  g_mutex_lock (&self->fact_replay_coordinator_lock);
  rc = wyl_service_auth_write_lease_get_policy_store (job->write_lease, self,
          &lease_policy);
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_policy_store_pin_current (self, &policy);
  if (rc == WYRELOG_E_OK && policy != lease_policy)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_reconcile_degraded_bounded (policy, self->fact_root,
            self->fact_root_writer_lease, job->graph_info,
            self->fact_graph_runtime, job->drain_timeout_us, job_context,
            job->out_outcome);
  if (policy != NULL)
    wyl_handle_policy_store_unpin (self, policy);
  g_mutex_unlock (&self->fact_replay_coordinator_lock);
  return rc;
}

wyrelog_error_t
wyl_handle_reconcile_fact_graph (WylHandle *self,
    WylFactReplayAdmission *admission,
    WylServiceAuthWriteLease *write_lease,
    const wyl_policy_fact_graph_info_t *graph_info, gint64 drain_timeout_us,
    WylFactGraphReconcileOutcome *out_outcome)
{
  if (out_outcome != NULL)
    memset (out_outcome, 0, sizeof *out_outcome);
  if (self == NULL || !WYL_IS_HANDLE (self) || admission == NULL
      || admission->completed || admission->handle != self
      || graph_info == NULL
      || g_strcmp0 (admission->tenant_id, graph_info->tenant_id) != 0
      || g_strcmp0 (admission->graph_id, graph_info->graph_id) != 0
      || self->fact_graph_runtime == NULL
      || self->fact_tenant_admission == NULL)
    return WYRELOG_E_INVALID;

  HandleReplayReconcileJob job = {
    .handle = self,
    .write_lease = write_lease,
    .graph_info = graph_info,
    .drain_timeout_us = drain_timeout_us,
    .out_outcome = out_outcome,
  };
  wyrelog_error_t rc = handle_replay_reconcile_execute (admission->context,
          &job);
  return handle_fact_replay_admission_complete (admission, rc);
}

typedef struct
{
  WylHandle *handle;
  WylServiceAuthWriteLease *write_lease;
  const wyl_policy_fact_graph_info_t *graph_info;
  gint64 drain_timeout_us;
  WylFactGraphUnsealOutcome *out_outcome;
} HandleReplayUnsealJob;

static wyrelog_error_t
handle_replay_unseal_execute (WylFactReplayJobContext *context,
    HandleReplayUnsealJob *job)
{
  WylHandle *self = job->handle;
  if (self->fact_root_writer_lease == NULL)
    return WYRELOG_E_POLICY;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_verify
        (self->fact_root_writer_lease);
  if (rc != WYRELOG_E_OK)
    return rc;

  wyl_policy_store_t *policy = NULL;
  wyl_policy_store_t *lease_policy = NULL;
  g_mutex_lock (&self->fact_replay_coordinator_lock);
  wyl_fact_publication_lock_event_emit
    (WYL_FACT_PUBLICATION_LOCK_HANDLE_COORDINATOR,
      WYL_FACT_PUBLICATION_LOCK_ACQUIRED, self);
  rc = wyl_service_auth_write_lease_get_policy_store (job->write_lease, self,
          &lease_policy);
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_policy_store_pin_current (self, &policy);
  if (rc == WYRELOG_E_OK && policy != lease_policy)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_unseal_with_root_lease_bounded (policy,
            self->fact_root, self->fact_root_writer_lease, job->graph_info,
            self->fact_graph_runtime, job->drain_timeout_us, context,
            job->out_outcome);
  if (policy != NULL)
    wyl_handle_policy_store_unpin (self, policy);
  wyl_fact_publication_lock_event_emit
    (WYL_FACT_PUBLICATION_LOCK_HANDLE_COORDINATOR,
      WYL_FACT_PUBLICATION_LOCK_RELEASE_BEGIN, self);
  g_mutex_unlock (&self->fact_replay_coordinator_lock);
  wyl_fact_publication_lock_event_emit
    (WYL_FACT_PUBLICATION_LOCK_HANDLE_COORDINATOR,
      WYL_FACT_PUBLICATION_LOCK_RELEASED, self);
  return rc;
}

wyrelog_error_t
wyl_handle_unseal_fact_graph (WylHandle *self,
    WylFactReplayAdmission *admission,
    WylServiceAuthWriteLease *write_lease,
    const wyl_policy_fact_graph_info_t *graph_info, gint64 drain_timeout_us,
    WylFactGraphUnsealOutcome *out_outcome)
{
  if (out_outcome != NULL)
    memset (out_outcome, 0, sizeof *out_outcome);
  if (self == NULL || !WYL_IS_HANDLE (self) || admission == NULL
      || admission->completed || admission->handle != self
      || graph_info == NULL
      || g_strcmp0 (admission->tenant_id, graph_info->tenant_id) != 0
      || g_strcmp0 (admission->graph_id, graph_info->graph_id) != 0
      || self->fact_graph_runtime == NULL)
    return WYRELOG_E_INVALID;
  HandleReplayUnsealJob job = {
    .handle = self,
    .write_lease = write_lease,
    .graph_info = graph_info,
    .drain_timeout_us = drain_timeout_us,
    .out_outcome = out_outcome,
  };
  wyrelog_error_t rc = handle_replay_unseal_execute (admission->context,
          &job);
  return handle_fact_replay_admission_complete (admission, rc);
}

static void
fact_graph_materialization_pending_best_effort (WylHandle *self,
    const wyl_policy_fact_graph_info_t *graph_info)
{
  wyl_policy_store_t *policy = NULL;
  if (wyl_handle_policy_store_pin_current (self, &policy) != WYRELOG_E_OK)
    return;

  WylPolicyGraphMaterializationState current;
  if (wyl_policy_store_read_fact_graph_materialization (policy,
      graph_info->tenant_id, graph_info->graph_id, &current) != WYRELOG_E_OK
      || (current != WYL_POLICY_GRAPH_MATERIALIZATION_NEVER
      && current != WYL_POLICY_GRAPH_MATERIALIZATION_UNKNOWN)) {
    wyl_handle_policy_store_unpin (self, policy);
    return;
  }
  WylPolicyAuthorityMutationResult result;
  (void) wyl_policy_store_transition_fact_graph_materialization (policy,
      graph_info->tenant_id, graph_info->graph_id,
      current,
      WYL_POLICY_GRAPH_MATERIALIZATION_PENDING, &result);
  wyl_handle_policy_store_unpin (self, policy);
}

static void
fact_graph_materialization_materialized_best_effort (WylHandle *self,
    const wyl_policy_fact_graph_info_t *graph_info)
{
  wyl_policy_store_t *policy = NULL;
  if (wyl_handle_policy_store_pin_current (self, &policy) != WYRELOG_E_OK)
    return;

  const WylPolicyGraphMaterializationState expected_states[] = {
    WYL_POLICY_GRAPH_MATERIALIZATION_PENDING,
    WYL_POLICY_GRAPH_MATERIALIZATION_UNKNOWN,
    WYL_POLICY_GRAPH_MATERIALIZATION_NEVER,
  };
  WylPolicyAuthorityMutationResult result;
  for (gsize i = 0; i < G_N_ELEMENTS (expected_states); i++) {
    if (wyl_policy_store_transition_fact_graph_materialization (policy,
        graph_info->tenant_id, graph_info->graph_id, expected_states[i],
        WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED, &result)
        == WYRELOG_E_OK
        && (result == WYL_POLICY_AUTHORITY_MUTATION_APPLIED
        || result == WYL_POLICY_AUTHORITY_MUTATION_UNCHANGED_REPLAY))
      break;
  }
  wyl_handle_policy_store_unpin (self, policy);
}

/* The commit-then-refresh sequence shared by every fact mutation entry
 * point.  |rc| and |delta| are what the store commit returned; the store
 * handle has been consumed by the caller already. */
static wyrelog_error_t
finish_fact_mutation (WylHandle *self,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactReplayAdmission *admission, wyrelog_error_t rc,
    const wyl_fact_commit_delta_t *delta,
    wyl_fact_mutation_outcome_t *out_outcome)
{
  if (rc != WYRELOG_E_OK) {
    if (delta->quota_exceeded)
      wyl_fact_resource_recorder_record_quota_rejection
        (self->fact_resource_recorder);
    out_outcome->delta = *delta;
    if (delta->error_evidence == WYL_FACT_COMMIT_MAY_HAVE_APPLIED)
      out_outcome->mutation_class = WYL_FACT_MUTATION_COMMIT_UNCONFIRMED;
    return rc;
  }

  /* The fact commit is durable now.  Marker persistence is deliberately
   * decoupled from the mutation result; a failure leaves the fact committed
   * and can be repaired by later observation/reconciliation. */
  fact_graph_materialization_materialized_best_effort (self, graph_info);

  /* Step 3: post-commit targeted refresh of this graph only.  A failure here
   * is committed-but-degraded, never a commit failure. */
  WylFactGraphRuntimeStatus status = { 0 };
  wyrelog_error_t refresh_rc = admission == NULL
      ? wyl_handle_refresh_fact_graph (self, graph_info, &status)
      : wyl_handle_refresh_fact_graph_admitted (self, admission, graph_info,
          &status);
  out_outcome->delta = *delta;
  out_outcome->engine_queryable = status.queryable;
  out_outcome->engine_generation = status.engine_generation;
  if (refresh_rc == WYRELOG_E_OK) {
    out_outcome->mutation_class = WYL_FACT_MUTATION_COMMITTED_READY;
  } else if (status.admission == WYL_FACT_GRAPH_ADMISSION_CLOSED) {
    /* Refused by the barrier, not failed.  The runtime fills the status on an
     * admission refusal and clears it on a shutdown or abandoned one, so a
     * closed admission here is a positive signal rather than a leftover.
     * Nothing durable needs repair, and naming a degradation class would
     * invent a replay failure that did not happen. */
    out_outcome->mutation_class = WYL_FACT_MUTATION_COMMITTED_BARRIER;
    out_outcome->needs_runtime_reconcile = TRUE;
  } else {
    out_outcome->mutation_class = WYL_FACT_MUTATION_COMMITTED_DEGRADED;
    out_outcome->degraded_class = status.last_replay_class;
    out_outcome->needs_runtime_reconcile = TRUE;
    out_outcome->needs_durable_reconcile = TRUE;
  }
  wyl_fact_graph_runtime_status_clear (&status);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_handle_commit_fact_mutation (WylHandle *self, wyl_fact_store_t **store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch,
    const wyl_policy_fact_graph_info_t *graph_info,
    WylFactReplayAdmission *admission, gboolean *out_inserted,
    wyl_fact_mutation_outcome_t *out_outcome)
{
  if (out_inserted != NULL)
    *out_inserted = FALSE;
  if (out_outcome != NULL)
    wyl_fact_mutation_outcome_init (out_outcome);

  if (self == NULL || !WYL_IS_HANDLE (self) || store == NULL || *store == NULL
      || schema == NULL || batch == NULL || graph_info == NULL
      || out_inserted == NULL || out_outcome == NULL)
    return WYRELOG_E_INVALID;

  /* Materialization evidence is deliberately best-effort.  PENDING is
   * written before the first durable mutation, but marker failures must never
   * turn a valid fact mutation into a precommit failure. */
  fact_graph_materialization_pending_best_effort (self, graph_info);

  /* Step 1: the store commit is the linearization point. */
  wyl_fact_commit_delta_t delta;
  wyl_fact_commit_delta_init (&delta);
  wyrelog_error_t rc = batch->op == WYL_FACT_STORE_OP_RETRACT
      ? wyl_fact_store_retract_batch_delta (*store, schema, batch,
          out_inserted, &delta)
      : wyl_fact_store_append_batch_delta (*store, schema, batch, out_inserted,
          &delta);

  /* Step 2: the mutation's store handle is consumed here.  Building the
   * replacement engine reopens the same graph's store, so it must be closed
   * before the refresh rather than at the caller's scope exit. */
  g_clear_pointer (store, wyl_fact_store_close);
  return finish_fact_mutation (self, graph_info, admission, rc, &delta,
             out_outcome);
}

wyrelog_error_t
wyl_handle_commit_fact_graph_update (WylHandle *self,
    wyl_fact_store_t **store, const wyl_fact_store_update_part_t *parts,
    gsize n_parts, const wyl_policy_fact_graph_info_t *graph_info,
    WylFactReplayAdmission *admission, gboolean *out_inserted,
    wyl_fact_mutation_outcome_t *out_outcome)
{
  if (out_inserted != NULL)
    *out_inserted = FALSE;
  if (out_outcome != NULL)
    wyl_fact_mutation_outcome_init (out_outcome);

  if (self == NULL || !WYL_IS_HANDLE (self) || store == NULL || *store == NULL
      || parts == NULL || n_parts == 0 || graph_info == NULL
      || out_inserted == NULL || out_outcome == NULL)
    return WYRELOG_E_INVALID;

  fact_graph_materialization_pending_best_effort (self, graph_info);

  /* One store commit for every part, then one refresh: the refresh is what
   * publishes the parts to readers, so they move together or not at all. */
  wyl_fact_commit_delta_t delta;
  wyl_fact_commit_delta_init (&delta);
  wyrelog_error_t rc = wyl_fact_store_update_graph_batches_delta (*store,
          parts, n_parts, out_inserted, &delta);
  g_clear_pointer (store, wyl_fact_store_close);
  return finish_fact_mutation (self, graph_info, admission, rc, &delta,
             out_outcome);
}

wyrelog_error_t
wyl_handle_get_fact_graph_runtime_status (WylHandle *self,
    const gchar *tenant_id, const gchar *graph_id,
    WylFactGraphRuntimeStatus *out_status)
{
  if (out_status != NULL)
    memset (out_status, 0, sizeof (*out_status));

  if (self == NULL || !WYL_IS_HANDLE (self) || tenant_id == NULL
      || graph_id == NULL || out_status == NULL
      || self->fact_graph_runtime == NULL)
    return WYRELOG_E_INVALID;

  WylFactGraphKey key = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_key_init (&key, tenant_id, graph_id);
  if (rc == WYRELOG_E_OK) {
    rc = wyl_fact_graph_runtime_manager_get_status (self->fact_graph_runtime,
            &key, out_status);
  }
  wyl_fact_graph_key_clear (&key);
  return rc;
}

#ifdef WYL_TEST_HANDLE_SEAMS
wyrelog_error_t
wyl_handle_set_fact_graph_admission_for_test (WylHandle *self,
    const gchar *tenant_id, const gchar *graph_id, gboolean open)
{
  if (self == NULL || !WYL_IS_HANDLE (self) || tenant_id == NULL
      || graph_id == NULL || self->fact_graph_runtime == NULL)
    return WYRELOG_E_INVALID;

  WylFactGraphKey key = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_key_init (&key, tenant_id, graph_id);
  if (rc == WYRELOG_E_OK) {
    g_mutex_lock (&self->fact_replay_coordinator_lock);
    rc = open
        ? wyl_fact_graph_runtime_manager_open_admission
          (self->fact_graph_runtime, &key)
        : wyl_fact_graph_runtime_manager_close_admission
          (self->fact_graph_runtime, &key);
    g_mutex_unlock (&self->fact_replay_coordinator_lock);
  }
  wyl_fact_graph_key_clear (&key);
  return rc;
}

wyrelog_error_t
wyl_handle_close_fact_tenant_admission_for_test (WylHandle *self,
    const gchar *tenant_id)
{
  if (self == NULL || !WYL_IS_HANDLE (self) || tenant_id == NULL
      || self->fact_tenant_admission == NULL)
    return WYRELOG_E_INVALID;

  g_autoptr (WylFactTenantAdmissionLease) lease = NULL;
  wyrelog_error_t rc = wyl_fact_tenant_admission_acquire_write
        (self->fact_tenant_admission, tenant_id, NULL, &lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_tenant_admission_close (self->fact_tenant_admission,
            tenant_id);
  return rc;
}

wyrelog_error_t
wyl_handle_get_fact_tenant_admission_for_test (WylHandle *self,
    const gchar *tenant_id, WylFactTenantAdmissionState *out_state,
    guint *out_readers, guint *out_waiters)
{
  if (self == NULL || !WYL_IS_HANDLE (self) || tenant_id == NULL
      || self->fact_tenant_admission == NULL)
    return WYRELOG_E_INVALID;
  return wyl_fact_tenant_admission_get_state (self->fact_tenant_admission,
             tenant_id, out_state, out_readers, out_waiters);
}
#endif

typedef struct
{
  WylEngine *engine;
  const gchar *const *relations;
  gsize n_relations;
  wyl_fact_graph_tuple_cb cb;
  gpointer user_data;
  gboolean allow_inference;
  gboolean *out_inference_required;
  GBytes *schema_identity;
  gboolean stored_only;
  const gboolean *stop;
} FactGraphSnapshotCtx;

static void
fact_graph_snapshot_tuple_trampoline (const gchar *relation,
    const gint64 *row, guint ncols, gpointer user_data)
{
  FactGraphSnapshotCtx *ctx = user_data;
  ctx->cb (ctx->engine, relation, row, ncols, ctx->user_data);
}

/* Every relation is read from the one engine the snapshot pinned, so the
 * rows the callback sees across relations are one state of the graph. */
static wyrelog_error_t
fact_graph_snapshot_use (WylEngine *engine, gpointer user_data)
{
  FactGraphSnapshotCtx *ctx = user_data;
  ctx->engine = engine;
  if (ctx->schema_identity != NULL
      && !wyl_engine_fact_relation_schema_matches (engine, ctx->relations[0],
      ctx->schema_identity))
    return WYRELOG_E_POLICY;
  if (ctx->stored_only)
    return wyl_engine_visit_fact_relation_rows (engine, ctx->relations[0],
               fact_graph_snapshot_tuple_trampoline, ctx, ctx->stop);
  if (!ctx->allow_inference && wyl_engine_has_fact_rule_pack (engine)) {
    if (ctx->out_inference_required != NULL)
      *ctx->out_inference_required = TRUE;
    return WYRELOG_E_POLICY;
  }
  for (gsize i = 0; i < ctx->n_relations; i++) {
    wyrelog_error_t rc = wyl_engine_snapshot (engine, ctx->relations[i],
            fact_graph_snapshot_tuple_trampoline, ctx);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_handle_snapshot_fact_graph_relation (WylHandle *self,
    const gchar *tenant_id, const gchar *graph_id, const gchar *relation,
    wyl_fact_graph_tuple_cb cb, gpointer user_data)
{
  const gchar *const relations[1] = { relation };
  return wyl_handle_snapshot_fact_graph_relations (self, tenant_id, graph_id,
             relations, relation != NULL ? 1 : 0, cb, user_data);
}

static wyrelog_error_t
snapshot_fact_graph_relations_checked (WylHandle *self,
    const gchar *tenant_id, const gchar *graph_id,
    const gchar *const *relations, gsize n_relations,
    wyl_fact_graph_tuple_cb cb, gpointer user_data,
    gboolean allow_inference, gboolean *out_inference_required,
    GBytes *schema_identity, gboolean stored_only, const gboolean *stop)
{
  if (out_inference_required != NULL)
    *out_inference_required = FALSE;
  if (self == NULL || !WYL_IS_HANDLE (self) || tenant_id == NULL
      || graph_id == NULL || relations == NULL || n_relations == 0
      || cb == NULL || self->fact_graph_runtime == NULL
      || self->fact_tenant_admission == NULL)
    return WYRELOG_E_INVALID;
  for (gsize i = 0; i < n_relations; i++) {
    if (relations[i] == NULL)
      return WYRELOG_E_INVALID;
  }

  /* Tenant admission spans the complete observable query, not just engine
   * lookup: a seal writer must wait until the caller's callback has finished
   * using the pinned snapshot.  Acquire before reading runtime status so a
   * close cannot make the status decision stale between that check and the
   * snapshot call. */
  g_autoptr (WylFactTenantAdmissionLease) tenant_lease = NULL;
  wyrelog_error_t rc = wyl_fact_tenant_admission_acquire_read
        (self->fact_tenant_admission, tenant_id, NULL, &tenant_lease);
  if (rc != WYRELOG_E_OK)
    return rc;

  WylFactGraphRuntimeStatus status = { 0 };
  rc = wyl_handle_get_fact_graph_runtime_status (self, tenant_id, graph_id,
          &status);
  if (rc == WYRELOG_E_OK && !status.queryable) {
    rc = status.state == WYL_FACT_GRAPH_RUNTIME_DEGRADED
        ? WYRELOG_E_POLICY : WYRELOG_E_NOT_FOUND;
  }
  wyl_fact_graph_runtime_status_clear (&status);
  WylFactGraphKey key = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_key_init (&key, tenant_id, graph_id);
  g_autoptr (WylFactGraphSnapshot) snapshot = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_acquire_snapshot
          (self->fact_graph_runtime, &key, &snapshot);
  wyl_fact_graph_key_clear (&key);
  if (rc != WYRELOG_E_OK)
    return rc;
  FactGraphSnapshotCtx ctx = {
    .engine = NULL,
    .relations = relations,
    .n_relations = n_relations,
    .allow_inference = allow_inference,
    .out_inference_required = out_inference_required,
    .schema_identity = schema_identity,
    .stored_only = stored_only,
    .stop = stop,
    .cb = cb,
    .user_data = user_data,
  };
  return wyl_fact_graph_snapshot_use (snapshot, fact_graph_snapshot_use, &ctx);
}

wyrelog_error_t
wyl_handle_snapshot_fact_graph_relations_guarded (WylHandle *self,
    const gchar *tenant_id, const gchar *graph_id,
    const gchar *const *relations, gsize n_relations,
    wyl_fact_graph_tuple_cb cb, gpointer user_data,
    gboolean allow_inference, gboolean *out_inference_required)
{
  return snapshot_fact_graph_relations_checked (self, tenant_id, graph_id,
             relations, n_relations, cb, user_data, allow_inference,
             out_inference_required, NULL, FALSE, NULL);
}

wyrelog_error_t
wyl_handle_snapshot_fact_graph_relation_checked (WylHandle *self,
    const gchar *tenant_id, const gchar *graph_id, const gchar *relation,
    GBytes *schema_identity, wyl_fact_graph_tuple_cb cb, gpointer user_data,
    gboolean allow_inference, gboolean *out_inference_required,
    gboolean stored_only, const gboolean *stop)
{
  if (out_inference_required != NULL)
    *out_inference_required = FALSE;
  if (schema_identity == NULL)
    return WYRELOG_E_INVALID;
  return snapshot_fact_graph_relations_checked (self, tenant_id, graph_id,
             &relation, 1, cb, user_data, allow_inference, out_inference_required,
             schema_identity, stored_only, stop);
}

/* Private trusted callers explicitly opt into evaluation. */
wyrelog_error_t
wyl_handle_snapshot_fact_graph_relations (WylHandle *self,
    const gchar *tenant_id, const gchar *graph_id,
    const gchar *const *relations, gsize n_relations,
    wyl_fact_graph_tuple_cb cb, gpointer user_data)
{
  return wyl_handle_snapshot_fact_graph_relations_guarded (self, tenant_id,
             graph_id, relations, n_relations, cb, user_data, TRUE, NULL);
}

typedef struct
{
  wyl_fact_graph_status_cb callback;
  gpointer user_data;
} FactGraphStatusCtx;

static wyl_fact_graph_state_t
legacy_fact_graph_state (const WylFactGraphRuntimeStatus *status)
{
  /* Non-open admission outranks replay health, because it is the stronger
   * statement about now: acquire_snapshot refuses on admission before it
   * looks at the published engine, so the query fails whatever
   * last_replay_class says.  Nothing is lost -- the seal never writes the
   * replay fields, so an unseal restores the health verdict from them.
   *
   * This sits downstream of the EVICTED/ABANDONED early return in the caller,
   * which keeps ABANDONED outranking non-open admission.  Do not move it ahead
   * of that. */
  /* OPEN is the only serving admission.  Treat a future non-open phase as
   * unavailable here rather than falling through to replay health and
   * reporting the impossible-looking ready/queryable:false pair. */
  if (status->admission != WYL_FACT_GRAPH_ADMISSION_OPEN)
    return WYL_FACT_GRAPH_STATE_SEALED;
  if (status->state == WYL_FACT_GRAPH_RUNTIME_EMPTY)
    return WYL_FACT_GRAPH_STATE_EMPTY;
  if (status->state == WYL_FACT_GRAPH_RUNTIME_READY
      || (status->state == WYL_FACT_GRAPH_RUNTIME_BUILDING
      && status->queryable
      && status->last_replay_class == WYL_FACT_GRAPH_REPLAY_NONE))
    /* The forget axis is consulted only where replay health would report
     * ready, so a graph degraded for a replay reason keeps that reason.  That
     * masks a real claim rather than declining to invent one: a graph can be
     * both unreplayable and owed an erasure, and
     * /fact-replay/replay-failure-outranks-erasure builds exactly that.  The
     * replay reason wins because it is the more actionable of the two -- an
     * operator cannot act on the erasure until the graph replays at all -- and
     * the aggregate is degraded either way.  The rule also keeps a graph that
     * was never the subject of any claim from raising a compliance state,
     * which is the false alarm #547 removed from the boot log.
     *
     * This sits downstream of the EVICTED/ABANDONED early return in the
     * caller, which is what keeps tombstones off the surface -- do not move it
     * ahead of that. */
    return status->forget_state == WYL_FACT_GRAPH_FORGET_INCOMPLETE
           ? WYL_FACT_GRAPH_STATE_FORGET_INCOMPLETE
           : WYL_FACT_GRAPH_STATE_READY;
  switch (status->last_replay_class) {
    case WYL_FACT_GRAPH_REPLAY_STORE_UNAVAILABLE:
      return WYL_FACT_GRAPH_STATE_STORE_UNAVAILABLE;
    case WYL_FACT_GRAPH_REPLAY_SCHEMA_MISMATCH:
      return WYL_FACT_GRAPH_STATE_SCHEMA_MISMATCH;
    case WYL_FACT_GRAPH_REPLAY_FAILED:
    case WYL_FACT_GRAPH_REPLAY_INTERNAL:
    case WYL_FACT_GRAPH_REPLAY_CANCELLED:
    case WYL_FACT_GRAPH_REPLAY_TIMED_OUT:
    case WYL_FACT_GRAPH_REPLAY_RESOURCE_LIMIT:
      return WYL_FACT_GRAPH_STATE_REPLAY_FAILED;
    case WYL_FACT_GRAPH_REPLAY_NONE:
    default:
      return WYL_FACT_GRAPH_STATE_DEGRADED;
  }
}

static wyrelog_error_t
fact_graph_runtime_status_cb (const WylFactGraphRuntimeStatus *runtime_status,
    gpointer user_data)
{
  FactGraphStatusCtx *ctx = user_data;
  if (runtime_status->state == WYL_FACT_GRAPH_RUNTIME_EVICTED
      || runtime_status->state == WYL_FACT_GRAPH_RUNTIME_ABANDONED)
    return WYRELOG_E_OK;
  wyl_fact_graph_state_t state = legacy_fact_graph_state (runtime_status);
  wyl_fact_graph_status_t status = {
    .tenant_id = runtime_status->key.tenant_id,
    .graph_id = runtime_status->key.graph_id,
    .state = state,
    /* Sealed is a lifecycle state, not a failure, so it does not name an
     * error class any more than ready does. */
    .last_error_class = (state == WYL_FACT_GRAPH_STATE_READY
        || state == WYL_FACT_GRAPH_STATE_EMPTY
        || state == WYL_FACT_GRAPH_STATE_SEALED) ? NULL
        : (gchar *) wyl_fact_graph_state_name (state),
    /* Narrowed here rather than in the runtime status, which deliberately
     * keeps queryable describing the published engine so a close stays
     * reversible.  The operator-facing field has to mean what the runbook
     * promises it means -- that the graph is serving queries -- and a closed
     * graph is not.  Only the open case is queryable; every other state
     * reports exactly what the runtime said. */
    .queryable = runtime_status->queryable
        && runtime_status->admission == WYL_FACT_GRAPH_ADMISSION_OPEN,
    .operation_generation = runtime_status->operation_generation,
    .engine_generation = runtime_status->engine_generation,
    .last_replay_at_us = runtime_status->last_replay_at_us,
  };
  return ctx->callback (&status, ctx->user_data);
}

wyrelog_error_t
wyl_handle_foreach_fact_graph_status (WylHandle *self,
    wyl_fact_graph_status_cb cb, gpointer user_data)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), WYRELOG_E_INVALID);
  if (cb == NULL || self->fact_graph_runtime == NULL)
    return WYRELOG_E_INVALID;
  FactGraphStatusCtx ctx = { cb, user_data };
  return wyl_fact_graph_runtime_manager_foreach_status
           (self->fact_graph_runtime, fact_graph_runtime_status_cb, &ctx);
}

wyrelog_error_t
wyl_handle_seal_fact_graph (WylHandle *self,
    WylServiceAuthWriteLease *write_lease,
    const wyl_policy_fact_graph_info_t *graph_info, gint64 drain_timeout_us,
    WylFactGraphSealOutcome *out_outcome)
{
  if (out_outcome != NULL)
    memset (out_outcome, 0, sizeof (*out_outcome));
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (self->fact_graph_runtime == NULL || graph_info == NULL)
    return WYRELOG_E_INVALID;

  /* The pin-and-lock preamble is duplicated from wyl_handle_refresh_fact_graph
   * rather than factored out.  That function sits inside an open pull
   * request's hunk, and a refactor there would collide; dedupe once it
   * lands. */
  wyl_policy_store_t *policy = NULL;
  wyl_policy_store_t *lease_policy = NULL;
  g_mutex_lock (&self->fact_replay_coordinator_lock);
  wyrelog_error_t rc = wyl_service_auth_write_lease_get_policy_store
        (write_lease, self, &lease_policy);
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_policy_store_pin_current (self, &policy);
  if (rc == WYRELOG_E_OK && policy != lease_policy)
    rc = WYRELOG_E_POLICY;
  if (rc != WYRELOG_E_OK) {
    if (policy != NULL)
      wyl_handle_policy_store_unpin (self, policy);
    g_mutex_unlock (&self->fact_replay_coordinator_lock);
    return rc;
  }
  rc = wyl_fact_graph_seal (policy, graph_info, self->fact_graph_runtime,
          drain_timeout_us, out_outcome);
  wyl_handle_policy_store_unpin (self, policy);
  g_mutex_unlock (&self->fact_replay_coordinator_lock);
  return rc;
}

wyrelog_error_t
wyl_handle_reconcile_fact_graph_for_restore (WylHandle *self,
    WylServiceAuthWriteLease *write_lease,
    const wyl_policy_fact_graph_info_t *graph_info, gint64 drain_timeout_us,
    WylFactGraphReconcileForRestoreOutcome *out_outcome)
{
  /* As the fact function: a refusal here means the store never ran. */
  if (out_outcome != NULL) {
    memset (out_outcome, 0, sizeof (*out_outcome));
    out_outcome->store_result =
        WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  }
  if (self == NULL || !WYL_IS_HANDLE (self) || graph_info == NULL
      || self->fact_graph_runtime == NULL)
    return WYRELOG_E_INVALID;
  /* The unseal's order (handle_replay_unseal_execute, ADR 0007): the root
   * writer lease is verified before the coordinator, and the policy store
   * is pinned under it. */
  if (self->fact_root_writer_lease == NULL)
    return WYRELOG_E_POLICY;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_verify
        (self->fact_root_writer_lease);
  if (rc != WYRELOG_E_OK)
    return rc;

  wyl_policy_store_t *policy = NULL;
  wyl_policy_store_t *lease_policy = NULL;
  g_mutex_lock (&self->fact_replay_coordinator_lock);
  wyl_fact_publication_lock_event_emit
    (WYL_FACT_PUBLICATION_LOCK_HANDLE_COORDINATOR,
      WYL_FACT_PUBLICATION_LOCK_ACQUIRED, self);
  rc = wyl_service_auth_write_lease_get_policy_store (write_lease, self,
          &lease_policy);
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_policy_store_pin_current (self, &policy);
  if (rc == WYRELOG_E_OK && policy != lease_policy)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_reconcile_for_restore (policy, self->fact_root,
            self->fact_root_writer_lease, graph_info, self->fact_graph_runtime,
            drain_timeout_us, out_outcome);
  if (policy != NULL)
    wyl_handle_policy_store_unpin (self, policy);
  wyl_fact_publication_lock_event_emit
    (WYL_FACT_PUBLICATION_LOCK_HANDLE_COORDINATOR,
      WYL_FACT_PUBLICATION_LOCK_RELEASE_BEGIN, self);
  g_mutex_unlock (&self->fact_replay_coordinator_lock);
  wyl_fact_publication_lock_event_emit
    (WYL_FACT_PUBLICATION_LOCK_HANDLE_COORDINATOR,
      WYL_FACT_PUBLICATION_LOCK_RELEASED, self);
  return rc;
}
#endif

void
wyl_handle_set_login_skip_mfa_allowed (WylHandle *self, gboolean allowed)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  self->login_skip_mfa_allowed = allowed;
}

gboolean
wyl_handle_get_login_skip_mfa_override_allowed (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), FALSE);
  return self->login_skip_mfa_allowed;
}

gboolean
wyl_handle_get_login_skip_mfa_allowed (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), FALSE);
  if (self->login_skip_mfa_allowed)
    return TRUE;

  g_autofree gchar *deployment_mode = NULL;
  if (wyl_policy_store_get_deployment_mode (self->policy_store,
      &deployment_mode) != WYRELOG_E_OK)
    return FALSE;
  return g_strcmp0 (deployment_mode, "production") != 0;
}

void
wyl_handle_set_mfa_validator (WylHandle *self, WylMfaValidator validator,
    gpointer user_data)
{
  g_return_if_fail (WYL_IS_HANDLE (self));
  self->mfa_validator = validator;
  self->mfa_validator_user_data = (validator != NULL) ? user_data : NULL;
}

WylMfaValidator
wyl_handle_get_mfa_validator (WylHandle *self, gpointer *out_user_data)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), NULL);
  if (out_user_data != NULL)
    *out_user_data = self->mfa_validator_user_data;
  return self->mfa_validator;
}

wyrelog_error_t
wyl_handle_break_glass_arm (WylHandle *handle,
    wyl_break_glass_reason_code_t reason, gint64 ttl_seconds)
{
#ifdef WYL_HAS_BREAK_GLASS
  if (handle == NULL || !WYL_IS_HANDLE (handle))
    return WYRELOG_E_INVALID;
  if ((guint) reason >= WYL_BREAK_GLASS_REASON_LAST_)
    return WYRELOG_E_INVALID;
  if (ttl_seconds <= 0 || ttl_seconds > WYL_BREAK_GLASS_DEFAULT_TTL_SECONDS)
    return WYRELOG_E_INVALID;

  g_mutex_lock (&handle->break_glass_lock);
  if (handle->break_glass_active) {
    g_mutex_unlock (&handle->break_glass_lock);
    /*
     * Single-shot per handle: a second arm before disarm is a
     * misuse, not a TTL extension. Returning E_INVALID forces
     * the caller through the explicit disarm path so the
     * activation event log records both the prior teardown and
     * the fresh activation rather than a silent overwrite.
     */
    return WYRELOG_E_INVALID;
  }
  handle->break_glass_active = TRUE;
  handle->break_glass_reason = reason;
  handle->break_glass_activated_at_us = g_get_real_time ();
  handle->break_glass_ttl_seconds = ttl_seconds;
  handle->break_glass_used = FALSE;
  g_mutex_unlock (&handle->break_glass_lock);

#ifdef WYL_HAS_AUDIT
  /*
   * Emit the arm event outside the lock: the audit conn has its
   * own write serialisation, and a failure to land the row must
   * not be allowed to roll back the in-memory activation. The
   * activation has already happened from the operator's point of
   * view; an audit-write failure is a fail-closed signal for the
   * operator's external incident docket, not a reason to silently
   * disarm and pretend the arming never occurred.
   */
  g_autoptr (WylAuditEvent) ev = wyl_audit_event_new ();
  wyl_audit_event_set_action (ev, "break_glass_arm");
  wyl_audit_event_set_resource_id (ev, "wr.break_glass");
  wyl_audit_event_set_deny_reason (ev, wyl_break_glass_reason_name (reason));
  wyl_audit_event_set_deny_origin (ev, "break_glass");
  wyl_audit_event_set_decision (ev, WYL_DECISION_ALLOW);
  (void) wyl_audit_emit (handle, ev);
#endif

  return WYRELOG_E_OK;
#else
  (void) handle;
  (void) reason;
  (void) ttl_seconds;
  return WYRELOG_E_BREAK_GLASS_DISABLED;
#endif
}

wyrelog_error_t
wyl_handle_break_glass_disarm (WylHandle *handle)
{
#ifdef WYL_HAS_BREAK_GLASS
  if (handle == NULL || !WYL_IS_HANDLE (handle))
    return WYRELOG_E_INVALID;

  g_mutex_lock (&handle->break_glass_lock);
  handle->break_glass_active = FALSE;
  handle->break_glass_used = FALSE;
  g_mutex_unlock (&handle->break_glass_lock);

#ifdef WYL_HAS_AUDIT
  /*
   * Disarm is idempotent and always emits a row; a disarm against
   * an already-inactive handle still records the operator's
   * intent so the audit log captures the teardown signal even
   * when no activation was outstanding.
   */
  g_autoptr (WylAuditEvent) ev = wyl_audit_event_new ();
  wyl_audit_event_set_action (ev, "break_glass_disarm");
  wyl_audit_event_set_resource_id (ev, "wr.break_glass");
  wyl_audit_event_set_deny_origin (ev, "break_glass");
  wyl_audit_event_set_decision (ev, WYL_DECISION_ALLOW);
  (void) wyl_audit_emit (handle, ev);
#endif

  return WYRELOG_E_OK;
#else
  (void) handle;
  return WYRELOG_E_BREAK_GLASS_DISABLED;
#endif
}

gboolean
wyl_handle_break_glass_is_active (WylHandle *handle)
{
#ifdef WYL_HAS_BREAK_GLASS
  if (handle == NULL || !WYL_IS_HANDLE (handle))
    return FALSE;

  gboolean active;
  g_mutex_lock (&handle->break_glass_lock);
  if (!handle->break_glass_active) {
    active = FALSE;
  } else {
    gint64 now_us = g_get_real_time ();
    gint64 expiry_us = handle->break_glass_activated_at_us
        + handle->break_glass_ttl_seconds * G_USEC_PER_SEC;
    active = (now_us < expiry_us);
  }
  g_mutex_unlock (&handle->break_glass_lock);
  return active;
#else
  (void) handle;
  return FALSE;
#endif
}

#ifdef WYL_HAS_BREAK_GLASS
wyrelog_error_t
wyl_handle_break_glass_get_reason (WylHandle *handle,
    wyl_break_glass_reason_code_t *out_reason)
{
  if (handle == NULL || out_reason == NULL || !WYL_IS_HANDLE (handle))
    return WYRELOG_E_INVALID;

  wyrelog_error_t rc = WYRELOG_E_INVALID;
  g_mutex_lock (&handle->break_glass_lock);
  if (handle->break_glass_active) {
    *out_reason = handle->break_glass_reason;
    rc = WYRELOG_E_OK;
  }
  g_mutex_unlock (&handle->break_glass_lock);
  return rc;
}

wyrelog_error_t
wyl_handle_break_glass_get_activated_at_us (WylHandle *handle,
    gint64 *out_activated_at_us)
{
  if (handle == NULL || out_activated_at_us == NULL || !WYL_IS_HANDLE (handle))
    return WYRELOG_E_INVALID;

  wyrelog_error_t rc = WYRELOG_E_INVALID;
  g_mutex_lock (&handle->break_glass_lock);
  if (handle->break_glass_active) {
    *out_activated_at_us = handle->break_glass_activated_at_us;
    rc = WYRELOG_E_OK;
  }
  g_mutex_unlock (&handle->break_glass_lock);
  return rc;
}

void
wyl_handle_break_glass_mark_used (WylHandle *handle)
{
  if (handle == NULL || !WYL_IS_HANDLE (handle))
    return;

  g_mutex_lock (&handle->break_glass_lock);
  if (handle->break_glass_active)
    handle->break_glass_used = TRUE;
  g_mutex_unlock (&handle->break_glass_lock);
}

gboolean
wyl_handle_break_glass_has_been_used (WylHandle *handle)
{
  if (handle == NULL || !WYL_IS_HANDLE (handle))
    return FALSE;

  gboolean used;
  g_mutex_lock (&handle->break_glass_lock);
  used = handle->break_glass_active && handle->break_glass_used;
  g_mutex_unlock (&handle->break_glass_lock);
  return used;
}
#endif

static GHashTable *
new_engine_symbol_map (void)
{
  return g_hash_table_new_full (g_int64_hash, g_int64_equal, g_free, g_free);
}

static wyrelog_error_t
preintern_policy_store_symbol (WylHandle *self, const gchar *symbol)
{
  gint64 ignored = 0;
  return wyl_handle_intern_engine_symbol_locked (self, symbol, &ignored);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_role_permission_symbols (const gchar *role_id,
    const gchar *perm_id, gpointer user_data)
{
  WylHandle *self = user_data;

  wyrelog_error_t rc = preintern_policy_store_symbol (self, role_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, perm_id);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_role_membership_symbols (const gchar *subject_id,
    const gchar *role_id, const gchar *scope, gpointer user_data)
{
  WylHandle *self = user_data;

  wyrelog_error_t rc = preintern_policy_store_symbol (self, subject_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = preintern_policy_store_symbol (self, role_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, scope);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_direct_permission_symbols (const gchar *subject_id,
    const gchar *perm_id, const gchar *scope, gpointer user_data)
{
  WylHandle *self = user_data;

  wyrelog_error_t rc = preintern_policy_store_symbol (self, subject_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = preintern_policy_store_symbol (self, perm_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, scope);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_permission_state_symbols (const gchar *subject_id,
    const gchar *perm_id, const gchar *scope, const gchar *state,
    gpointer user_data)
{
  WylHandle *self = user_data;

  wyrelog_error_t rc = preintern_policy_store_direct_permission_symbols
        (subject_id, perm_id, scope, user_data);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, state);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_permission_event_symbols (gint64 event_id,
    const gchar *subject_id, const gchar *perm_id, const gchar *scope,
    const gchar *event, const gchar *from_state, const gchar *to_state,
    gpointer user_data)
{
  WylHandle *self = user_data;
  (void) event_id;

  wyrelog_error_t rc = preintern_policy_store_direct_permission_symbols
        (subject_id, perm_id, scope, user_data);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = preintern_policy_store_symbol (self, event);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = preintern_policy_store_symbol (self, from_state);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, to_state);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_principal_state_symbols (const gchar *subject_id,
    const gchar *state, gpointer user_data)
{
  WylHandle *self = user_data;

  wyrelog_error_t rc = preintern_policy_store_symbol (self, subject_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, state);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_service_principal_symbols (const
    wyl_policy_service_principal_info_t *info, gpointer user_data)
{
  WylHandle *self = user_data;

  if (info == NULL || info->subject_id == NULL || info->state == NULL)
    return WYRELOG_E_POLICY;
  wyrelog_error_t rc = preintern_policy_store_symbol (self, info->subject_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, info->state);
}

static wyrelog_error_t
preintern_policy_store_principal_event_symbols (gint64 event_id,
    const gchar *subject_id, const gchar *event, const gchar *from_state,
    const gchar *to_state, gpointer user_data)
{
  WylHandle *self = user_data;
  (void) event_id;

  wyrelog_error_t rc = preintern_policy_store_symbol (self, subject_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = preintern_policy_store_symbol (self, event);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = preintern_policy_store_symbol (self, from_state);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, to_state);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_session_state_symbols (const gchar *session_id,
    const gchar *state, gpointer user_data)
{
  WylHandle *self = user_data;

  wyrelog_error_t rc = preintern_policy_store_symbol (self, session_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, state);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_session_event_symbols (gint64 event_id,
    const gchar *session_id, const gchar *event, const gchar *from_state,
    const gchar *to_state, gpointer user_data)
{
  WylHandle *self = user_data;
  (void) event_id;
  /* Legacy state/event rows also contain named tenant scopes. Actual session
   * identities are UUIDs with lifecycle history, not every effective scope.
   * This pass finishes before any membership/permission delta loads. */
  wyl_id_t identity;
  if (wyl_id_parse (session_id, &identity) == WYRELOG_E_OK)
    wyl_handle_note_audit_session (self, session_id);

  wyrelog_error_t rc = preintern_policy_store_symbol (self, session_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = preintern_policy_store_symbol (self, event);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = preintern_policy_store_symbol (self, from_state);
  if (rc != WYRELOG_E_OK)
    return rc;
  return preintern_policy_store_symbol (self, to_state);
}

static wyrelog_error_t
validate_implicit_default_tenant (const gchar *tenant_id, gboolean sealed,
    gpointer user_data)
{
  (void) user_data;
  return !sealed && g_strcmp0 (tenant_id, WYL_TENANT_DEFAULT) == 0 ?
         WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t
reject_projectionless_session_state (const gchar *session_id,
    const gchar *state, gpointer user_data)
{
  (void) session_id;
  (void) state;
  (void) user_data;
  return WYRELOG_E_POLICY;
}

static wyrelog_error_t
validate_projectionless_store (WylHandle *self)
{
  wyrelog_error_t rc = wyl_policy_store_foreach_tenant (self->policy_store,
          validate_implicit_default_tenant, self);
  return rc == WYRELOG_E_OK ?
         wyl_policy_store_foreach_session_state (self->policy_store,
             reject_projectionless_session_state, self) : rc;
}

static wyrelog_error_t
preintern_effective_scope_symbols (WylHandle *self,
    WylEngineSessionStateCapability capability)
{
  if (capability == WYL_ENGINE_SESSION_STATE_INCOMPATIBLE)
    return WYRELOG_E_POLICY;
  return capability == WYL_ENGINE_SESSION_STATE_ABSENT ?
         validate_projectionless_store (self) :
         wyl_policy_store_foreach_effective_scope_state (self->policy_store,
             preintern_policy_store_session_state_symbols, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_deny_reason_catalog_symbols (WylHandle *self)
{
  for (guint i = 0; i < wyl_deny_reason_count (); i++) {
    const gchar *name = wyl_deny_reason_name ((wyl_deny_reason_code_t) i);
    const gchar *origin = wyl_deny_reason_origin ((wyl_deny_reason_code_t) i);
    if (name == NULL || origin == NULL)
      return WYRELOG_E_INTERNAL;

    wyrelog_error_t rc = preintern_policy_store_symbol (self, name);
    if (rc != WYRELOG_E_OK)
      return rc;
    rc = preintern_policy_store_symbol (self, origin);
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  return WYRELOG_E_OK;
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_role_inheritance_symbols (const gchar *child_role_id,
    const gchar *parent_role_id, gpointer user_data)
{
  WylHandle *self = user_data;
  wyrelog_error_t rc = preintern_policy_store_symbol (self, child_role_id);
  if (rc == WYRELOG_E_OK)
    rc = preintern_policy_store_symbol (self, parent_role_id);
  return rc;
}

/* WYL_ENGINE_SESSION_REQUIRES: locked candidate-build callback chain. */
static wyrelog_error_t
preintern_policy_store_symbols (WylHandle *self,
    WylEngineSessionStateCapability session_state_capability)
{
  wyrelog_error_t rc = preintern_deny_reason_catalog_symbols (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_foreach_role_permission
        (self->policy_store, preintern_policy_store_role_permission_symbols,
          self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_foreach_role_inheritance (self->policy_store,
          preintern_policy_store_role_inheritance_symbols, self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_foreach_role_membership (self->policy_store,
          preintern_policy_store_role_membership_symbols, self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_foreach_direct_permission (self->policy_store,
          preintern_policy_store_direct_permission_symbols, self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_foreach_permission_state (self->policy_store,
          preintern_policy_store_permission_state_symbols, self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_foreach_permission_state_event (self->policy_store,
          preintern_policy_store_permission_event_symbols, self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_foreach_principal_state (self->policy_store,
          preintern_policy_store_principal_state_symbols, self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_foreach_service_principal (self->policy_store,
          preintern_policy_store_service_principal_symbols, self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_foreach_principal_event (self->policy_store,
          preintern_policy_store_principal_event_symbols, self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = preintern_effective_scope_symbols (self, session_state_capability);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_policy_store_foreach_session_event (self->policy_store,
             preintern_policy_store_session_event_symbols, self);
}

#ifdef WYL_TEST_HANDLE_SEAMS
static gboolean
take_engine_replacement_fault (WylHandle *self, WylEngineReplacementFault fault)
{
  if (self->engine_replacement_fault_once != fault)
    return FALSE;
  self->engine_replacement_fault_once = WYL_ENGINE_REPLACEMENT_FAULT_NONE;
  return TRUE;
}

#define RETURN_REPLACEMENT_FAULT(stage) G_STMT_START { \
    if (take_engine_replacement_fault (self, (stage))) \
    return WYRELOG_E_IO; \
} G_STMT_END
#else
#define RETURN_REPLACEMENT_FAULT(stage) G_STMT_START { } G_STMT_END
#endif

/* WYL_ENGINE_SESSION_REQUIRES: caller owns the replacement session. */
static wyrelog_error_t wyl_handle_load_policy_store_service_principal_states
  (WylHandle *self);

static wyrelog_error_t
load_current_engine_pair (WylHandle *self,
    WylEngineSessionStateCapability session_state_capability)
{
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_INTERN);
  wyrelog_error_t rc =
      preintern_policy_store_symbols (self, session_state_capability);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_AUDIT_FACTS);
  rc = wyl_handle_load_policy_store_audit_facts (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_ARM_RULES);
  rc = wyl_handle_seed_perm_arm_rules (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_SESSION_ACTIVE);
  rc = wyl_handle_seed_session_active_states (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_ROLE_PERMISSIONS);
  rc = wyl_handle_load_policy_store_role_permissions (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_load_policy_store_role_inheritances (self);
  if (rc != WYRELOG_E_OK)
    return rc;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (self->engine_snapshot_checkpoint != NULL) {
    void (*checkpoint) (gpointer data) = self->engine_snapshot_checkpoint;
    gpointer checkpoint_data = self->engine_snapshot_checkpoint_data;
    self->engine_snapshot_checkpoint = NULL;
    checkpoint (checkpoint_data);
  }
#endif
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_ROLE_MEMBERSHIPS);
  rc = wyl_handle_load_policy_store_role_memberships (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_DIRECT_PERMISSIONS);
  rc = wyl_handle_load_policy_store_direct_permissions (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_PERMISSION_STATES);
  rc = wyl_handle_load_policy_store_permission_states (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_PERMISSION_EVENTS);
  rc = wyl_handle_load_policy_store_permission_state_events (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_PRINCIPAL_STATES);
  rc = wyl_handle_load_policy_store_principal_states (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_PRINCIPAL_EVENTS);
  rc = wyl_handle_load_policy_store_principal_events (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_SESSION_STATES);
  rc = wyl_handle_load_policy_store_session_states (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  RETURN_REPLACEMENT_FAULT (WYL_ENGINE_REPLACEMENT_FAULT_SESSION_EVENTS);
  rc = wyl_handle_load_policy_store_session_events (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_load_policy_store_service_principal_states (self);
  if (rc != WYRELOG_E_OK)
    return rc;
  return WYRELOG_E_OK;
}

static gint
compare_engine_symbol_ids (gconstpointer a, gconstpointer b)
{
  const gint64 lhs = *(const gint64 *) a;
  const gint64 rhs = *(const gint64 *) b;
  return lhs < rhs ? -1 : lhs > rhs ? 1 : 0;
}

/* Preserve every previously published symbol id before newly committed
 * symbols are interned. Delta callback rows and caller-held ids therefore
 * remain meaningful across an atomic candidate replacement. */
static wyrelog_error_t
preintern_published_engine_symbols (WylHandle *self,
    GHashTable *published_symbols)
{
  if (published_symbols == NULL)
    return WYRELOG_E_OK;
  GList *ids = g_hash_table_get_keys (published_symbols);
  ids = g_list_sort (ids, compare_engine_symbol_ids);
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (GList * item = ids; item != NULL && rc == WYRELOG_E_OK;
      item = item->next) {
    const gint64 expected_id = *(const gint64 *) item->data;
    const gchar *symbol = g_hash_table_lookup (published_symbols, item->data);
    gint64 actual_id = -1;
    rc = wyl_handle_intern_engine_symbol_locked (self, symbol, &actual_id);
    if (rc == WYRELOG_E_OK && actual_id != expected_id)
      rc = WYRELOG_E_INTERNAL;
  }
  g_list_free (ids);
  return rc;
}

/* WYL_ENGINE_SESSION_REQUIRES: caller owns the replacement session. */
static wyrelog_error_t
replace_engine_pair (WylHandle *self, const gchar *template_dir,
    const WylEngineSourceProbeSpec *probes, gsize nprobes)
{
  WylPolicyStoreReadSnapshot snapshot = { 0 };
  WylEngine *new_read_engine = NULL;
  WylEngine *new_delta_engine = NULL;
  gboolean snapshot_finish_failed = FALSE;
  wyrelog_error_t rc = wyl_policy_store_read_snapshot_begin
        (self->policy_store, &snapshot);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_policy_store_validate_snapshot (self->policy_store);
  if (rc != WYRELOG_E_OK)
    goto fail_before_install;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (take_engine_replacement_fault (self,
      WYL_ENGINE_REPLACEMENT_FAULT_VALIDATE)) {
    rc = WYRELOG_E_IO;
    goto fail_before_install;
  }
#endif

  WylEngine *old_read_engine = self->read_engine;
  WylEngine *old_delta_engine = self->delta_engine;
  GHashTable *old_symbols = self->engine_symbols_by_id;
  gchar *old_template_dir = self->template_dir;
  GPtrArray *old_pending_deltas = self->pending_deltas;

#ifdef WYL_TEST_HANDLE_SEAMS
  if (take_engine_replacement_fault (self,
      WYL_ENGINE_REPLACEMENT_FAULT_OPEN_READ)) {
    rc = WYRELOG_E_IO;
    goto fail_before_install;
  }
#endif
  rc = wyl_engine_open_with_options (template_dir, 1,
          self->require_template_manifest, &new_read_engine);
  if (rc != WYRELOG_E_OK)
    goto fail_before_install;

#ifdef WYL_TEST_HANDLE_SEAMS
  if (take_engine_replacement_fault (self,
      WYL_ENGINE_REPLACEMENT_FAULT_OPEN_DELTA)) {
    rc = WYRELOG_E_IO;
    goto fail_before_install;
  }
#endif
  rc = wyl_engine_open_with_options (template_dir, 1,
          self->require_template_manifest, &new_delta_engine);
  if (rc != WYRELOG_E_OK)
    goto fail_before_install;
  if (wyl_engine_session_state_capability (new_read_engine)
      != wyl_engine_session_state_capability (new_delta_engine)) {
    rc = WYRELOG_E_POLICY;
    goto fail_before_install;
  }
  wyl_engine_set_owner (new_read_engine, WYL_ENGINE_OWNER_READ);
  wyl_engine_set_owner (new_delta_engine, WYL_ENGINE_OWNER_DELTA);

  self->read_engine = new_read_engine;
  self->delta_engine = new_delta_engine;
  self->engine_symbols_by_id = new_engine_symbol_map ();
  self->template_dir = g_strdup (template_dir);
  self->pending_deltas = new_pending_delta_queue ();

  g_assert_false (self->engine_pair_replacement_building);
  self->engine_pair_replacement_building = TRUE;
  rc = preintern_published_engine_symbols (self, old_symbols);
  for (gsize i = 0; rc == WYRELOG_E_OK && i < nprobes; i++) {
    g_autofree gint64 *row = g_new (gint64, probes[i].ncols);
    for (gsize column = 0; rc == WYRELOG_E_OK
        && column < probes[i].ncols; column++)
      rc = wyl_handle_intern_engine_symbol_locked (self,
              probes[i].symbols[column], &row[column]);
    if (rc == WYRELOG_E_OK)
      rc = wyl_engine_owned_register_source_probe (new_read_engine,
              probes[i].relation, row, probes[i].ncols);
  }
  if (rc == WYRELOG_E_OK)
    rc = load_current_engine_pair (self,
            wyl_engine_session_state_capability (new_read_engine));
  self->engine_pair_replacement_building = FALSE;
  if (rc != WYRELOG_E_OK)
    goto fail_after_install;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (take_engine_replacement_fault (self,
      WYL_ENGINE_REPLACEMENT_FAULT_CALLBACK)) {
    rc = WYRELOG_E_IO;
    goto fail_after_install;
  }
#endif
  if (self->delta_callback != NULL) {
    rc = wyl_engine_owned_set_delta_callback (self->delta_engine,
            wyl_handle_buffer_delta_cb, self);
    if (rc != WYRELOG_E_OK)
      goto fail_after_install;
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (take_engine_replacement_fault (self,
      WYL_ENGINE_REPLACEMENT_FAULT_READBACK)) {
    rc = WYRELOG_E_IO;
    goto fail_after_install;
  }
#endif

  rc = wyl_policy_store_read_snapshot_finish (&snapshot);
  if (rc != WYRELOG_E_OK) {
    snapshot_finish_failed = TRUE;
    goto fail_after_install;
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (take_engine_replacement_fault (self, WYL_ENGINE_REPLACEMENT_FAULT_SWAP)) {
    rc = WYRELOG_E_IO;
    goto fail_after_install;
  }
#endif

  g_clear_object (&old_read_engine);
  g_clear_object (&old_delta_engine);
  if (old_symbols != NULL)
    g_hash_table_unref (old_symbols);
  g_free (old_template_dir);
  g_ptr_array_unref (old_pending_deltas);
  return WYRELOG_E_OK;

fail_after_install:
  if (snapshot.active) {
    wyrelog_error_t finish_rc =
        wyl_policy_store_read_snapshot_finish (&snapshot);
    if (finish_rc != WYRELOG_E_OK) {
      rc = finish_rc;
      snapshot_finish_failed = TRUE;
    }
  }
  wyl_engine_owned_clear_source_probes (self->read_engine);
  g_clear_object (&self->read_engine);
  g_clear_object (&self->delta_engine);
  g_clear_pointer (&self->engine_symbols_by_id, g_hash_table_unref);
  g_clear_pointer (&self->template_dir, g_free);
  g_clear_pointer (&self->pending_deltas, g_ptr_array_unref);
  self->read_engine = old_read_engine;
  self->delta_engine = old_delta_engine;
  self->engine_symbols_by_id = old_symbols;
  self->template_dir = old_template_dir;
  self->pending_deltas = old_pending_deltas;
  if (snapshot_finish_failed)
    poison_engine_pair_locked (self);
  return rc;

fail_before_install:
  g_clear_object (&new_read_engine);
  g_clear_object (&new_delta_engine);
  {
    wyrelog_error_t finish_rc =
        wyl_policy_store_read_snapshot_finish (&snapshot);
    if (finish_rc != WYRELOG_E_OK) {
      poison_engine_pair_locked (self);
      return finish_rc;
    }
    return rc;
  }
}

/* WYL_ENGINE_SESSION_REQUIRES: caller owns the replacement session. */
static void
poison_engine_pair_locked (WylHandle *self)
{
  clear_pending_deltas (self);
  g_clear_object (&self->read_engine);
  g_clear_object (&self->delta_engine);
  if (self->engine_symbols_by_id != NULL)
    g_hash_table_remove_all (self->engine_symbols_by_id);
  self->engine_pair_poisoned = TRUE;
}

/* Candidate construction is unpublished and can be discarded by its caller.
 * A partial mutation of the published pair has no trustworthy rollback. */
static wyrelog_error_t
fail_partial_engine_pair_mutation_locked (WylHandle *self,
    wyrelog_error_t failure)
{
  if (!self->engine_pair_replacement_building)
    poison_engine_pair_locked (self);
  return failure;
}

/* WYL_ENGINE_SESSION_REQUIRES: caller owns an engine session. */
static gboolean
engine_pair_unavailable (WylHandle *self)
{
  return (self->engine_pair_poisoned
         && !self->engine_pair_replacement_building) ||
         self->read_engine == NULL
         || self->delta_engine == NULL;
}

gboolean
wyl_handle_engine_pair_is_ready (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), FALSE);
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return FALSE;
  return !engine_pair_unavailable (self);
}

gboolean
wyl_handle_engine_pair_is_poisoned (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), TRUE);
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return TRUE;
  return self->engine_pair_poisoned;
}

wyrelog_error_t
wyl_handle_poison_engine_pair (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), WYRELOG_E_INVALID);
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_BUSY;
  poison_engine_pair_locked (self);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_handle_fail_committed_engine_projection (WylEngineSession *session,
    wyrelog_error_t failure)
{
  if (!engine_session_is_valid (session))
    return WYRELOG_E_INVALID;
  g_return_val_if_fail (failure != WYRELOG_E_OK, WYRELOG_E_INVALID);
  poison_engine_pair_locked (session->handle);
  return failure;
}

static wyrelog_error_t
reconcile_committed_engine_pair_in_session (WylEngineSession *session,
    WylEngineSessionVerifier verify, gpointer data)
{
  if (!engine_session_is_valid (session) || verify == NULL)
    return WYRELOG_E_INVALID;

  WylHandle *self = session->handle;
  if (self->template_dir == NULL) {
    /* Handles opened without a policy template have no live projection. */
    if (self->read_engine == NULL && self->delta_engine == NULL
        && !self->engine_pair_poisoned)
      return WYRELOG_E_OK;
    poison_engine_pair_locked (self);
    return WYRELOG_E_INVALID;
  }

  g_autofree gchar *template_dir = g_strdup (self->template_dir);
  wyrelog_error_t rc = replace_engine_pair (self, template_dir, NULL, 0);
  if (rc != WYRELOG_E_OK) {
    poison_engine_pair_locked (self);
    return rc;
  }

  /* The recursive session is still exclusive: the candidate is not visible
   * to another evaluator while the exact verifier runs. */
  self->engine_pair_poisoned = FALSE;
  rc = verify (session, data);
  if (rc != WYRELOG_E_OK)
    poison_engine_pair_locked (self);
  return rc;
}

static wyrelog_error_t
reconcile_guarded_engine_pair_in_session (WylEngineSession *session,
    WylEnginePublicationVerifier verify, gpointer verify_data,
    WylEnginePublicationDeltaProducer produce_deltas, gpointer delta_data,
    const WylEngineSourceProbeSpec *probes, gsize nprobes)
{
  if (!engine_session_is_valid (session) || verify == NULL)
    return WYRELOG_E_INVALID;
  WylHandle *self = session->handle;
  if (self->template_dir == NULL) {
    if (self->read_engine == NULL && self->delta_engine == NULL
        && !self->engine_pair_poisoned)
      return WYRELOG_E_OK;
    poison_engine_pair_locked (self);
    return WYRELOG_E_INVALID;
  }
  g_autofree gchar *template_dir = g_strdup (self->template_dir);
  wyrelog_error_t rc = replace_engine_pair (self, template_dir, probes, nprobes);
  if (rc != WYRELOG_E_OK) {
    poison_engine_pair_locked (self);
    return rc;
  }
  g_autoptr (WylEngine) probe_engine = g_object_ref (self->read_engine);
  self->engine_pair_poisoned = FALSE;
  WylEngineVerification verification = {
    .session = session,
    .read_engine = self->read_engine,
    .delta_engine = self->delta_engine,
    .symbols = self->engine_symbols_by_id,
    .active = TRUE,
  };
  rc = verify (&verification, verify_data);
  if (rc == WYRELOG_E_OK && (self->engine_pair_poisoned
      || self->read_engine == NULL || self->delta_engine == NULL
      || self->read_engine != verification.read_engine
      || self->delta_engine != verification.delta_engine
      || self->engine_symbols_by_id != verification.symbols))
    rc = WYRELOG_E_INTERNAL;
  if (rc == WYRELOG_E_OK && produce_deltas != NULL) {
    verification.producing_deltas = TRUE;
    rc = produce_deltas (&verification, delta_data);
    verification.producing_deltas = FALSE;
  }
  verification.active = FALSE;
  wyl_engine_owned_clear_source_probes (probe_engine);
  if (rc != WYRELOG_E_OK)
    poison_engine_pair_locked (self);
  return rc;
}

wyrelog_error_t
wyl_engine_session_run_committed_publication (WylEngineSession *session,
    WylCommittedEngineMutationBody mutate, gpointer mutate_data,
    WylEnginePublicationVerifier verify, gpointer verify_data,
    WylEnginePublicationDeltaProducer produce_deltas, gpointer delta_data,
    WylCommittedPublicationStage *out_stage)
{
  return wyl_engine_session_run_probed_publication (session, mutate,
             mutate_data, verify, verify_data, produce_deltas, delta_data,
             out_stage, NULL, 0);
}

wyrelog_error_t
wyl_engine_session_run_probed_publication (WylEngineSession *session,
    WylCommittedEngineMutationBody mutate, gpointer mutate_data,
    WylEnginePublicationVerifier verify, gpointer verify_data,
    WylEnginePublicationDeltaProducer produce_deltas, gpointer delta_data,
    WylCommittedPublicationStage *out_stage,
    const WylEngineSourceProbeSpec *probes, gsize nprobes)
{
  if (out_stage != NULL)
    *out_stage = WYL_COMMITTED_PUBLICATION_PRECOMMIT_REJECTED;
  if (!engine_session_is_valid (session) || mutate == NULL || verify == NULL)
    return WYRELOG_E_INVALID;
  if (nprobes != 0 && probes == NULL)
    return WYRELOG_E_INVALID;
  for (gsize i = 0; i < nprobes; i++) {
    if (probes[i].relation == NULL || probes[i].relation[0] == '\0'
        || probes[i].symbols == NULL || probes[i].ncols == 0
        || probes[i].ncols > G_MAXUINT32
        || probes[i].ncols > G_MAXSIZE / sizeof (gint64))
      return WYRELOG_E_INVALID;
    for (gsize column = 0; column < probes[i].ncols; column++)
      if (probes[i].symbols[column] == NULL)
        return WYRELOG_E_INVALID;
    for (gsize j = 0; j < i; j++) {
      if (probes[j].ncols != probes[i].ncols
          || !g_str_equal (probes[j].relation, probes[i].relation))
        continue;
      gboolean same = TRUE;
      for (gsize column = 0; column < probes[i].ncols; column++)
        same &= g_str_equal (probes[j].symbols[column], probes[i].symbols[column]);
      if (same)
        return WYRELOG_E_INVALID;
    }
  }
  if (session->acquisition_depth != 1
      || session->handle->engine_session_depth != 1
      || session->handle->engine_delta_callback_depth > 0)
    return WYRELOG_E_BUSY;
  if (session->handle->engine_pair_poisoned)
    return WYRELOG_E_INVALID;

  typedef enum
  {
    PUBLICATION_PRECOMMIT,
    PUBLICATION_COMMITTED_UNPUBLISHED,
    PUBLICATION_PUBLISHED,
  } PublicationState;
  PublicationState state = PUBLICATION_PRECOMMIT;
  gboolean begun = FALSE;
#ifdef WYL_TEST_HANDLE_SEAMS
  gboolean commit_rejected_cleanly = FALSE;
#endif
  WylHandle *self = session->handle;
  wyl_policy_store_t *store = NULL;
  guint64 generation = 0;
  wyrelog_error_t rc = wyl_service_auth_rank_enter (self,
          WYL_SERVICE_AUTH_RANK_STORE);
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean store_rank_active = TRUE;
  rc = wyl_handle_policy_store_pin_current (self, &store);
  if (rc != WYRELOG_E_OK)
    goto out;
  rc = wyl_handle_policy_store_capture_generation (self, store, &generation);
  if (rc != WYRELOG_E_OK)
    goto out;
  /* Another thread's transaction is waited out inside the store; only this
   * thread's own open transaction is a reason to refuse. */
  if (wyl_policy_store_transaction_owned_by_caller (store)) {
    rc = WYRELOG_E_BUSY;
    goto out;
  }
  rc = wyl_policy_store_publication_transaction_begin (store);
  if (rc == WYRELOG_E_OK) {
    begun = TRUE;
    rc = mutate (store, mutate_data);
  } else if (wyl_policy_store_transaction_owned_by_caller (store)) {
    poison_engine_pair_locked (self);
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK
      && self->committed_publication_fault_once ==
      WYL_COMMITTED_PUBLICATION_FAULT_VALIDATE) {
    self->committed_publication_fault_once =
        WYL_COMMITTED_PUBLICATION_FAULT_NONE;
    rc = WYRELOG_E_IO;
  }
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_validate_snapshot (store);
  if (rc != WYRELOG_E_OK) {
    wyrelog_error_t rollback_rc = begun ?
        wyl_policy_store_publication_transaction_rollback_checked (store) :
        wyl_policy_store_transaction_owned_by_caller (store) ?
        WYRELOG_E_INTERNAL : WYRELOG_E_OK;
    if (rollback_rc != WYRELOG_E_OK) {
      poison_engine_pair_locked (self);
      rc = rollback_rc;
    }
    if (store_rank_active) {
      (void) wyl_service_auth_rank_leave (self, WYL_SERVICE_AUTH_RANK_STORE);
      store_rank_active = FALSE;
    }
    goto out;
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (self->committed_publication_fault_once ==
      WYL_COMMITTED_PUBLICATION_FAULT_COMMIT) {
    self->committed_publication_fault_once =
        WYL_COMMITTED_PUBLICATION_FAULT_NONE;
    rc = wyl_policy_store_publication_transaction_rollback_checked (store);
    begun = FALSE;
    if (rc == WYRELOG_E_OK) {
      commit_rejected_cleanly = TRUE;
      rc = WYRELOG_E_IO;
    }
  } else if (self->committed_publication_fault_once ==
      WYL_COMMITTED_PUBLICATION_FAULT_COMMIT_APPLIED_ERROR) {
    self->committed_publication_fault_once =
        WYL_COMMITTED_PUBLICATION_FAULT_NONE;
    rc = wyl_policy_store_publication_transaction_commit (store);
    if (rc == WYRELOG_E_OK)
      rc = WYRELOG_E_IO;
  } else
#endif
  rc = wyl_policy_store_publication_transaction_commit (store);
  /* Judged on this thread's own transaction: once the store has released it
   * another thread's transaction may already be open on the connection, and
   * that is not this publication's ambiguity. */
  if (rc != WYRELOG_E_OK
      || wyl_policy_store_transaction_owned_by_caller (store)) {
    /* RELEASE ambiguity is committed-state uncertainty even if a recovery
     * rollback succeeds. */
    if (wyl_policy_store_transaction_owned_by_caller (store))
      (void) wyl_policy_store_publication_transaction_rollback_checked (store);
#ifdef WYL_TEST_HANDLE_SEAMS
    if (!commit_rejected_cleanly)
#endif
    poison_engine_pair_locked (self);
#ifdef WYL_TEST_HANDLE_SEAMS
    if (!commit_rejected_cleanly && out_stage != NULL)
#else
    if (out_stage != NULL)
#endif
      *out_stage = WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS;
    if (store_rank_active) {
      (void) wyl_service_auth_rank_leave (self, WYL_SERVICE_AUTH_RANK_STORE);
      store_rank_active = FALSE;
    }
    if (rc == WYRELOG_E_OK)
      rc = WYRELOG_E_INTERNAL;
    goto out;
  }
  state = PUBLICATION_COMMITTED_UNPUBLISHED;
  if (out_stage != NULL)
    *out_stage = WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED;
  rc = wyl_service_auth_rank_leave (self, WYL_SERVICE_AUTH_RANK_STORE);
  store_rank_active = FALSE;
  if (rc != WYRELOG_E_OK) {
    poison_engine_pair_locked (self);
    goto out;
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (self->committed_publication_checkpoint != NULL) {
    void (*checkpoint) (gpointer data) = self->committed_publication_checkpoint;
    gpointer checkpoint_data = self->committed_publication_checkpoint_data;
    self->committed_publication_checkpoint = NULL;
    checkpoint (checkpoint_data);
  }
#endif
  rc = wyl_handle_policy_store_validate_generation (self, store, generation);
  if (rc != WYRELOG_E_OK) {
    poison_engine_pair_locked (self);
    goto out;
  }
  rc = reconcile_guarded_engine_pair_in_session (session, verify,
          verify_data, produce_deltas, delta_data, probes, nprobes);
  if (rc == WYRELOG_E_OK)
    rc = flush_pending_deltas (self);
  if (rc == WYRELOG_E_OK)
    state = PUBLICATION_PUBLISHED;

out:
  if (state == PUBLICATION_COMMITTED_UNPUBLISHED) {
    if (rc == WYRELOG_E_NOT_FOUND || rc == WYRELOG_E_POLICY)
      rc = WYRELOG_E_INTERNAL;
    poison_engine_pair_locked (self);
  }
  if (store != NULL)
    wyl_handle_policy_store_unpin (self, store);
  if (store_rank_active)
    (void) wyl_service_auth_rank_leave (self, WYL_SERVICE_AUTH_RANK_STORE);
  return rc;
}

wyrelog_error_t
wyl_engine_session_repair_committed_publication (WylEngineSession *session,
    WylServiceAuthWriteLease *write_lease,
    wyl_policy_store_t *expected_store, guint64 expected_generation,
    WylEnginePublicationVerifier verify, gpointer verify_data)
{
  if (!engine_session_is_valid (session) || write_lease == NULL
      || expected_store == NULL || verify == NULL)
    return WYRELOG_E_INVALID;
  WylHandle *self = session->handle;
  if (session->acquisition_depth != 1 || self->engine_session_depth != 1
      || self->engine_delta_callback_depth > 0
      || !self->engine_pair_poisoned || self->template_dir == NULL)
    return WYRELOG_E_INVALID;

  wyrelog_error_t rc =
      wyl_service_auth_write_lease_validate_retained_engine_repair
        (write_lease, self, expected_store);
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_policy_store_validate_generation (self, expected_store,
            expected_generation);
  if (rc == WYRELOG_E_OK
      && wyl_policy_store_transaction_owned_by_caller (expected_store))
    rc = WYRELOG_E_BUSY;
  if (rc != WYRELOG_E_OK)
    return rc;

  /* The durable mutation precedes this repair call. From here on, a POLICY
   * result describes failure to republish committed state, not a refusal. */
  g_autofree gchar *template_dir = g_strdup (self->template_dir);
  rc = replace_engine_pair (self, template_dir, NULL, 0);
  if (rc != WYRELOG_E_OK)
    goto fail;
  self->engine_pair_poisoned = FALSE;
  rc = wyl_handle_policy_store_validate_generation (self, expected_store,
          expected_generation);

  WylEngineVerification verification = {
    .session = session,
    .read_engine = self->read_engine,
    .delta_engine = self->delta_engine,
    .symbols = self->engine_symbols_by_id,
    .active = TRUE,
  };
  if (rc == WYRELOG_E_OK)
    rc = verify (&verification, verify_data);
  if (rc == WYRELOG_E_OK && (self->engine_pair_poisoned
      || self->read_engine == NULL || self->delta_engine == NULL
      || self->read_engine != verification.read_engine
      || self->delta_engine != verification.delta_engine
      || self->engine_symbols_by_id != verification.symbols))
    rc = WYRELOG_E_INTERNAL;
  verification.active = FALSE;
  if (rc == WYRELOG_E_OK)
    return WYRELOG_E_OK;

fail:
  if (rc == WYRELOG_E_POLICY)
    rc = WYRELOG_E_INTERNAL;
  poison_engine_pair_locked (self);
  return rc;
}

wyrelog_error_t
wyl_engine_session_finish_external_publication (WylEngineSession *session,
    wyl_policy_store_t *expected_store, guint64 expected_generation,
    WylDurableCommitState commit_state, WylEnginePublicationVerifier verify,
    gpointer verify_data)
{
  if (!engine_session_is_valid (session)
      || commit_state < WYL_DURABLE_COMMIT_NOT_COMMITTED
      || commit_state > WYL_DURABLE_COMMIT_UNCERTAIN)
    return WYRELOG_E_INVALID;
  if (session->acquisition_depth != 1
      || session->handle->engine_session_depth != 1
      || session->handle->engine_delta_callback_depth > 0)
    return WYRELOG_E_BUSY;

  WylHandle *self = session->handle;
  if (commit_state == WYL_DURABLE_COMMIT_NOT_COMMITTED)
    return WYRELOG_E_OK;
  if (commit_state == WYL_DURABLE_COMMIT_UNCERTAIN) {
    poison_engine_pair_locked (self);
    return WYRELOG_E_INTERNAL;
  }
  if (expected_store == NULL || expected_generation == 0 || verify == NULL) {
    poison_engine_pair_locked (self);
    return WYRELOG_E_INVALID;
  }
  if (self->engine_pair_poisoned)
    return WYRELOG_E_INVALID;

  wyrelog_error_t rc = wyl_handle_policy_store_validate_generation (self,
          expected_store, expected_generation);
  if (rc == WYRELOG_E_OK)
    rc = reconcile_guarded_engine_pair_in_session (session, verify,
            verify_data, NULL, NULL, NULL, 0);
  if (rc == WYRELOG_E_OK)
    rc = flush_pending_deltas (self);
  if (rc != WYRELOG_E_OK) {
    if (rc == WYRELOG_E_NOT_FOUND || rc == WYRELOG_E_POLICY)
      rc = WYRELOG_E_INTERNAL;
    poison_engine_pair_locked (self);
  }
  return rc;
}

#ifdef WYL_HAS_AUDIT
wyrelog_error_t
wyl_engine_session_run_committed_audit_publication (WylEngineSession *session,
    WylCommittedEngineMutationBody mutate, gpointer mutate_data,
    const WylCommittedAuditProjection *projection)
{
  if (!engine_session_is_valid (session) || mutate == NULL
      || projection == NULL || projection->id == NULL
      || projection->created_at_us < 0)
    return WYRELOG_E_INVALID;
  WylHandle *self = session->handle;
  if (self->engine_pair_poisoned)
    return WYRELOG_E_INVALID;

  typedef enum
  {
    AUDIT_PUBLICATION_PRECOMMIT,
    AUDIT_PUBLICATION_COMMITTED_UNPUBLISHED,
    AUDIT_PUBLICATION_PUBLISHED,
  } AuditPublicationState;
  AuditPublicationState state = AUDIT_PUBLICATION_PRECOMMIT;
  gboolean begun = FALSE;
  wyl_policy_store_t *store = NULL;
  guint64 generation = 0;
  WylEngine *read_engine = self->read_engine;
  WylEngine *delta_engine = self->delta_engine;
  GHashTable *symbols = self->engine_symbols_by_id;
  wyrelog_error_t rc = wyl_service_auth_rank_enter (self,
          WYL_SERVICE_AUTH_RANK_STORE);
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean store_rank_active = TRUE;
  rc = wyl_handle_policy_store_pin_current (self, &store);
  if (rc != WYRELOG_E_OK)
    goto out;
  rc = wyl_handle_policy_store_capture_generation (self, store, &generation);
  if (rc != WYRELOG_E_OK)
    goto out;
  /* Another thread's transaction is waited out inside the store; only this
   * thread's own open transaction is a reason to refuse. */
  if (wyl_policy_store_transaction_owned_by_caller (store)) {
    rc = WYRELOG_E_BUSY;
    goto out;
  }
  rc = wyl_policy_store_publication_transaction_begin (store);
  if (rc == WYRELOG_E_OK) {
    begun = TRUE;
    rc = mutate (store, mutate_data);
  } else if (wyl_policy_store_transaction_owned_by_caller (store)) {
    poison_engine_pair_locked (self);
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_validate_audit_publication (store, projection->id,
            projection->created_at_us, projection->subject_id,
            projection->action, projection->resource_id,
            projection->deny_reason,
            projection->deny_origin, projection->request_id,
            projection->decision);
  if (rc != WYRELOG_E_OK) {
    wyrelog_error_t rollback_rc = begun ?
        wyl_policy_store_publication_transaction_rollback_checked (store) :
        wyl_policy_store_transaction_owned_by_caller (store) ?
        WYRELOG_E_INTERNAL : WYRELOG_E_OK;
    if (rollback_rc != WYRELOG_E_OK) {
      poison_engine_pair_locked (self);
      rc = rollback_rc;
    }
    if (store_rank_active) {
      (void) wyl_service_auth_rank_leave (self, WYL_SERVICE_AUTH_RANK_STORE);
      store_rank_active = FALSE;
    }
    goto out;
  }

  rc = wyl_policy_store_publication_transaction_commit (store);
  if (rc != WYRELOG_E_OK
      || wyl_policy_store_transaction_owned_by_caller (store)) {
    if (wyl_policy_store_transaction_owned_by_caller (store))
      (void) wyl_policy_store_publication_transaction_rollback_checked (store);
    poison_engine_pair_locked (self);
    if (store_rank_active) {
      (void) wyl_service_auth_rank_leave (self, WYL_SERVICE_AUTH_RANK_STORE);
      store_rank_active = FALSE;
    }
    if (rc == WYRELOG_E_OK)
      rc = WYRELOG_E_INTERNAL;
    goto out;
  }
  state = AUDIT_PUBLICATION_COMMITTED_UNPUBLISHED;
  rc = wyl_service_auth_rank_leave (self, WYL_SERVICE_AUTH_RANK_STORE);
  store_rank_active = FALSE;
  if (rc != WYRELOG_E_OK) {
    poison_engine_pair_locked (self);
    goto out;
  }
  rc = wyl_handle_policy_store_validate_generation (self, store, generation);
  if (rc != WYRELOG_E_OK || self->read_engine != read_engine
      || self->delta_engine != delta_engine
      || self->engine_symbols_by_id != symbols) {
    if (rc == WYRELOG_E_OK)
      rc = WYRELOG_E_INTERNAL;
    poison_engine_pair_locked (self);
    goto out;
  }

  WylAuditProjectionState projection_state = WYL_AUDIT_PROJECTION_ABSENT;
  rc = classify_audit_projection (self, projection->id,
          projection->created_at_us, projection->subject_id, projection->action,
          projection->resource_id, projection->deny_reason,
          projection->deny_origin, projection->request_id, projection->decision,
          &projection_state);
  if (rc == WYRELOG_E_OK
      && projection_state == WYL_AUDIT_PROJECTION_INCONSISTENT)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && projection_state == WYL_AUDIT_PROJECTION_ABSENT)
    rc = wyl_handle_insert_audit_fact_locked (self, projection->id,
            projection->created_at_us, projection->subject_id,
            projection->action,
            projection->resource_id, projection->deny_reason,
            projection->deny_origin, projection->request_id,
            projection->decision);
  if (rc == WYRELOG_E_OK)
    rc = classify_audit_projection (self, projection->id,
            projection->created_at_us, projection->subject_id,
            projection->action, projection->resource_id,
            projection->deny_reason,
            projection->deny_origin, projection->request_id,
            projection->decision, &projection_state);
  if (rc == WYRELOG_E_OK && projection_state != WYL_AUDIT_PROJECTION_EXACT)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    state = AUDIT_PUBLICATION_PUBLISHED;

out:
  if (state == AUDIT_PUBLICATION_COMMITTED_UNPUBLISHED)
    poison_engine_pair_locked (self);
  if (store != NULL)
    wyl_handle_policy_store_unpin (self, store);
  if (store_rank_active)
    (void) wyl_service_auth_rank_leave (self, WYL_SERVICE_AUTH_RANK_STORE);
  return rc;
}
#endif

wyrelog_error_t
wyl_handle_open_engine_pair (WylHandle *self, const gchar *template_dir)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (template_dir == NULL)
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->engine_pair_poisoned)
    return WYRELOG_E_INVALID;
  if (self->read_engine != NULL || self->delta_engine != NULL)
    return WYRELOG_E_INVALID;

  wyrelog_error_t rc = replace_engine_pair (self, template_dir, NULL, 0);
  if (rc == WYRELOG_E_OK)
    self->engine_pair_poisoned = FALSE;
  return rc;
}

/*
 * Validates the persisted service-permission closure held by |write_lease|.
 * An unsafe closure (a service subject already holding an effective
 * non-allowlisted/control-plane permission) is NOT a reload failure: it
 * latches service auth unavailable through the write lease and returns
 * WYRELOG_E_OK so human auth and the daemon stay up.  Only an infrastructure
 * failure (store IO, lease loss) propagates a non-OK code.
 */
static wyrelog_error_t
wyl_handle_validate_service_permission_closure (WylHandle *self,
    WylServiceAuthWriteLease *write_lease)
{
  if (!WYL_IS_HANDLE (self) || write_lease == NULL)
    return WYRELOG_E_INVALID;

  wyl_policy_store_t *store = NULL;
  wyrelog_error_t rc = wyl_service_auth_write_lease_get_policy_store
        (write_lease, self, &store);
  if (rc != WYRELOG_E_OK)
    return rc;

  rc = wyl_policy_store_validate_service_permission_closure (store);
  if (rc != WYRELOG_E_POLICY)
    return rc;
  return wyl_service_auth_write_lease_mark_unavailable (write_lease, self,
             WYL_SERVICE_AUTH_UNAVAILABLE_UNSAFE_PERMISSION_CLOSURE);
}

/* The caller owns any required service-auth lease before entering here. */
static wyrelog_error_t
replace_live_engine_pair_serialized (WylHandle *self,
    gboolean repair_projection)
{
  if (!WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (self->engine_replacement_checkpoint != NULL)
    self->engine_replacement_checkpoint (WYL_ENGINE_REPLACEMENT_WAITING,
        self->engine_replacement_checkpoint_data);
#endif
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->template_dir == NULL)
    return WYRELOG_E_INVALID;
  if (!repair_projection && self->engine_pair_poisoned)
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (self->engine_replacement_checkpoint != NULL)
    self->engine_replacement_checkpoint (WYL_ENGINE_REPLACEMENT_ACQUIRED,
        self->engine_replacement_checkpoint_data);
#endif
  if (repair_projection)
    clear_pending_deltas (self);
  gboolean was_poisoned = self->engine_pair_poisoned;
  g_autofree gchar *template_dir = g_strdup (self->template_dir);
  wyrelog_error_t rc = replace_engine_pair (self, template_dir, NULL, 0);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK && self->engine_replacement_checkpoint != NULL)
    self->engine_replacement_checkpoint (WYL_ENGINE_REPLACEMENT_CANDIDATE_READY,
        self->engine_replacement_checkpoint_data);
#endif
  if (rc == WYRELOG_E_OK)
    self->engine_pair_poisoned = was_poisoned;
  else if (repair_projection)
    poison_engine_pair_locked (self);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK && self->engine_replacement_checkpoint != NULL)
    self->engine_replacement_checkpoint (WYL_ENGINE_REPLACEMENT_PUBLISHED,
        self->engine_replacement_checkpoint_data);
#endif
  return rc;
}

wyrelog_error_t
wyl_handle_reconcile_committed_engine_pair (WylHandle *self,
    WylEnginePairVerifier verify, gpointer data)
{
  if (!WYL_IS_HANDLE (self) || verify == NULL)
    return WYRELOG_E_INVALID;
  if (wyl_service_auth_rank_is_held (self, WYL_SERVICE_AUTH_RANK_ENGINE))
    return WYRELOG_E_BUSY;
  g_autoptr (WylEngineSession) session = wyl_engine_session_acquire (self);
  if (session == NULL || self->template_dir == NULL)
    return WYRELOG_E_INVALID;

  WylPublicEnginePairVerify public_verify = { verify, data };
  return reconcile_committed_engine_pair_in_session (session,
             verify_public_engine_pair, &public_verify);
}

/*
 * Reloads the engine pair and re-validates the persisted service closure
 * under a caller-supplied write lease.  A snapshot/engine failure propagates;
 * an unsafe closure only latches service auth (see the validator above) and
 * still returns WYRELOG_E_OK.
 */
wyrelog_error_t
wyl_handle_reload_engine_pair_with_service_auth_write (WylHandle *self,
    WylServiceAuthWriteLease *write_lease)
{
  wyrelog_error_t rc = replace_live_engine_pair_serialized (self, FALSE);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_validate_service_permission_closure (self, write_lease);
}

wyrelog_error_t
wyl_handle_reload_engine_pair (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (wyl_service_auth_rank_is_held (self, WYL_SERVICE_AUTH_RANK_ENGINE))
    return WYRELOG_E_BUSY;

  /*
   * The engine pair backs both human and service auth.  A standalone reload
   * (daemon boot readiness checks, HTTP reload) takes a fresh service-auth
   * WRITE lease so it can re-validate the persisted service closure and latch
   * service auth on an unsafe result -- without failing the reload.  A reload
   * nested under a lease the current thread already owns (or issued while the
   * authority is closing/latched) cannot take a second lease; there the
   * closure is the lease owner's or the mutation guard's responsibility, so we
   * fall back to a plain engine reload.  Both cases return WYRELOG_E_OK on a
   * safe or already-latched closure, keeping the daemon and human auth up.
   */
  WylServiceAuthWriteLease *lease = NULL;
  wyrelog_error_t acquire_rc = wyl_service_auth_authority_acquire_write
        (self->service_auth_authority, self, NULL, &lease);
  if (acquire_rc == WYRELOG_E_BUSY)
    return replace_live_engine_pair_serialized (self, FALSE);
  if (acquire_rc != WYRELOG_E_OK)
    return acquire_rc;

  wyrelog_error_t rc =
      wyl_handle_reload_engine_pair_with_service_auth_write (self, lease);
  wyrelog_error_t release_rc =
      wyl_service_auth_write_lease_release_terminal (&lease);
  if (rc == WYRELOG_E_OK)
    rc = release_rc;
  return rc;
}

static wyrelog_error_t
wyl_handle_intern_engine_symbol_locked (WylHandle *self, const gchar *symbol,
    gint64 *out_id)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (symbol == NULL || out_id == NULL)
    return WYRELOG_E_INVALID;
  if (engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  gint64 read_id = -1;
  wyrelog_error_t rc =
      wyl_engine_owned_intern_symbol (self->read_engine, symbol, &read_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  gint64 delta_id = -1;
#ifdef WYL_TEST_HANDLE_SEAMS
  WylEnginePartialFault partial_fault = self->engine_partial_fault_once;
  if (partial_fault == WYL_ENGINE_PARTIAL_FAULT_DELTA_INTERN) {
    self->engine_partial_fault_once = WYL_ENGINE_PARTIAL_FAULT_NONE;
    return fail_partial_engine_pair_mutation_locked (self, WYRELOG_E_IO);
  }
#endif
  rc = wyl_engine_owned_intern_symbol (self->delta_engine, symbol, &delta_id);
  if (rc != WYRELOG_E_OK)
    return fail_partial_engine_pair_mutation_locked (self, rc);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (partial_fault == WYL_ENGINE_PARTIAL_FAULT_INTERN_ID_MISMATCH) {
    self->engine_partial_fault_once = WYL_ENGINE_PARTIAL_FAULT_NONE;
    delta_id = read_id == G_MAXINT64 ? read_id - 1 : read_id + 1;
  }
#endif

  if (read_id != delta_id)
    return fail_partial_engine_pair_mutation_locked (self, WYRELOG_E_INTERNAL);

  gint64 *key = g_new (gint64, 1);
  *key = read_id;
  g_hash_table_replace (self->engine_symbols_by_id, key, g_strdup (symbol));

  *out_id = read_id;
  return WYRELOG_E_OK;
}

static gchar *
wyl_handle_dup_engine_symbol_locked (WylHandle *self, gint64 id)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return NULL;
  if (engine_pair_unavailable (self) || self->engine_symbols_by_id == NULL)
    return NULL;

  const gchar *symbol = g_hash_table_lookup (self->engine_symbols_by_id, &id);
  if (symbol == NULL)
    return NULL;
  return g_strdup (symbol);
}

static wyrelog_error_t
wyl_handle_make_engine_compound_locked (WylHandle *self, const gchar *functor,
    const wirelog_compound_arg_t *args, gsize nargs, gint64 *out_id)
{
  if (out_id != NULL)
    *out_id = (gint64) WIRELOG_COMPOUND_HANDLE_NULL;

  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (functor == NULL || functor[0] == '\0' || args == NULL || out_id == NULL)
    return WYRELOG_E_INVALID;
  if (nargs == 0 || nargs > G_MAXUINT32)
    return WYRELOG_E_INVALID;
  if (engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  gint64 read_id = 0;
  wyrelog_error_t rc = wyl_engine_owned_make_compound (self->read_engine,
          functor, args, nargs, &read_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  gint64 delta_id = 0;
#ifdef WYL_TEST_HANDLE_SEAMS
  WylEnginePartialFault partial_fault = self->engine_partial_fault_once;
  if (partial_fault == WYL_ENGINE_PARTIAL_FAULT_DELTA_COMPOUND) {
    self->engine_partial_fault_once = WYL_ENGINE_PARTIAL_FAULT_NONE;
    return fail_partial_engine_pair_mutation_locked (self, WYRELOG_E_IO);
  }
#endif
  rc = wyl_engine_owned_make_compound (self->delta_engine, functor, args, nargs,
          &delta_id);
  if (rc != WYRELOG_E_OK)
    return fail_partial_engine_pair_mutation_locked (self, rc);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (partial_fault == WYL_ENGINE_PARTIAL_FAULT_COMPOUND_ID_MISMATCH) {
    self->engine_partial_fault_once = WYL_ENGINE_PARTIAL_FAULT_NONE;
    delta_id = read_id == G_MAXINT64 ? read_id - 1 : read_id + 1;
  }
#endif
  if (read_id != delta_id)
    return fail_partial_engine_pair_mutation_locked (self, WYRELOG_E_INTERNAL);

  *out_id = read_id;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
wyl_handle_make_read_engine_compound_locked (WylHandle *self,
    const gchar *functor, const wirelog_compound_arg_t *args, gsize nargs,
    gint64 *out_id)
{
  if (out_id != NULL)
    *out_id = (gint64) WIRELOG_COMPOUND_HANDLE_NULL;

  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (functor == NULL || functor[0] == '\0' || args == NULL || out_id == NULL)
    return WYRELOG_E_INVALID;
  if (nargs == 0 || nargs > G_MAXUINT32)
    return WYRELOG_E_INVALID;
  if (engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  gint64 functor_id = 0;
  wyrelog_error_t rc = wyl_handle_intern_engine_symbol_locked (self, functor,
          &functor_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  rc = wyl_engine_owned_make_compound (self->read_engine, functor, args, nargs,
          out_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  /* Keep the handle-owned engines' intern and side-arena streams aligned.
   * The returned handle remains read-engine-local and request-scoped. */
  gint64 delta_id = 0;
  rc = wyl_engine_owned_make_compound (self->delta_engine, functor, args,
          nargs, &delta_id);
  if (rc != WYRELOG_E_OK)
    return fail_partial_engine_pair_mutation_locked (self, rc);
  if (*out_id != delta_id)
    return fail_partial_engine_pair_mutation_locked (self, WYRELOG_E_INTERNAL);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
wyl_handle_make_guard_context_compound_locked (WylHandle *self,
    gint64 timestamp, gint64 loc_class_id, gint64 risk, gint64 scope_id,
    gint64 *out_id)
{
  if (out_id != NULL)
    *out_id = (gint64) WIRELOG_COMPOUND_HANDLE_NULL;

  if (self == NULL || !WYL_IS_HANDLE (self) || out_id == NULL)
    return WYRELOG_E_INVALID;
  if (engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  wirelog_compound_arg_t metadata_args[3] = {
    {WIRELOG_TYPE_INT64, timestamp},
    {WIRELOG_TYPE_STRING, loc_class_id},
    {WIRELOG_TYPE_INT64, risk},
  };
  gint64 ignored = 0;
  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, "metadata", &ignored);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, "scope", &ignored);
  if (rc != WYRELOG_E_OK)
    return rc;

  gint64 read_metadata_id = 0;
  rc = wyl_engine_owned_make_compound (self->read_engine, "metadata",
          metadata_args, G_N_ELEMENTS (metadata_args), &read_metadata_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  gint64 delta_metadata_id = 0;
  rc = wyl_engine_owned_make_compound (self->delta_engine, "metadata",
          metadata_args, G_N_ELEMENTS (metadata_args), &delta_metadata_id);
  if (rc != WYRELOG_E_OK)
    return fail_partial_engine_pair_mutation_locked (self, rc);
  if (read_metadata_id != delta_metadata_id)
    return fail_partial_engine_pair_mutation_locked (self, WYRELOG_E_INTERNAL);

  wirelog_compound_arg_t read_scope_args[2] = {
    {WIRELOG_TYPE_INT64, read_metadata_id},
    {WIRELOG_TYPE_STRING, scope_id},
  };
  rc = wyl_engine_owned_make_compound (self->read_engine, "scope",
          read_scope_args, G_N_ELEMENTS (read_scope_args), out_id);
  if (rc != WYRELOG_E_OK)
    return rc;

  wirelog_compound_arg_t delta_scope_args[2] = {
    {WIRELOG_TYPE_INT64, delta_metadata_id},
    {WIRELOG_TYPE_STRING, scope_id},
  };
  gint64 delta_scope_id = 0;
  rc = wyl_engine_owned_make_compound (self->delta_engine, "scope",
          delta_scope_args, G_N_ELEMENTS (delta_scope_args), &delta_scope_id);
  if (rc != WYRELOG_E_OK)
    return fail_partial_engine_pair_mutation_locked (self, rc);
  if (*out_id != delta_scope_id)
    return fail_partial_engine_pair_mutation_locked (self, WYRELOG_E_INTERNAL);
  return WYRELOG_E_OK;
}

static gboolean
relation_fans_out_to_delta (const gchar *relation)
{
  return g_strcmp0 (relation, "member_of") == 0
         || g_strcmp0 (relation, "principal_transition") == 0
         || g_strcmp0 (relation, "session_transition") == 0
         || g_strcmp0 (relation, "perm_state_transition") == 0
         || g_strcmp0 (relation, "perm_state_event") == 0
         || g_strcmp0 (relation, "principal_event") == 0
         || g_strcmp0 (relation, "session_event") == 0;
}

static gboolean
take_engine_fault_once (WylHandle *self, GQuark quark, const gchar *relation,
    wyrelog_error_t *out_rc)
{
  WylHandleEngineFaultOnce *fault = g_object_get_qdata (G_OBJECT (self), quark);
  if (fault == NULL || g_strcmp0 (fault->relation, relation) != 0)
    return FALSE;

  if (out_rc != NULL)
    *out_rc = fault->rc;
  g_object_steal_qdata (G_OBJECT (self), quark);
  wyl_handle_engine_fault_once_free (fault);
  return TRUE;
}

/* WYL_ENGINE_SESSION_REQUIRES: fanout operation owns the engine session. */
static wyrelog_error_t
repair_engine_pair_after_projection_failure (WylHandle *self)
{
  if (self->engine_pair_replacement_building) {
    clear_pending_deltas (self);
    return WYRELOG_E_OK;
  }
  return replace_live_engine_pair_serialized (self, TRUE);
}

/* WYL_ENGINE_SESSION_REQUIRES: fanout operation owns the engine session. */
static wyrelog_error_t
step_delta_engine_and_flush (WylHandle *self)
{
  clear_pending_deltas (self);
  wyrelog_error_t rc = wyl_engine_owned_step (self->delta_engine);
  if (rc != WYRELOG_E_OK) {
    clear_pending_deltas (self);
    return rc;
  }

  return flush_pending_deltas (self);
}

static wyrelog_error_t
wyl_handle_engine_insert_locked (WylHandle *self, const gchar *relation,
    const gint64 *row, gsize ncols)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_HANDLE_SEAMS
  run_engine_operation_checkpoint_for_test (self, relation);
#endif
  if (engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  WylHandleEngineInsertFaultOnce *fault = g_object_get_qdata (G_OBJECT (self),
          wyl_handle_engine_insert_fault_once_quark ());
  if (fault != NULL && g_strcmp0 (fault->relation, relation) == 0) {
    wyrelog_error_t fault_rc = fault->rc;
    g_object_steal_qdata (G_OBJECT (self),
        wyl_handle_engine_insert_fault_once_quark ());
    wyl_handle_engine_fault_once_free (fault);
    return fault_rc;
  }

  wyrelog_error_t rc =
      wyl_engine_owned_insert (self->read_engine, relation, row, ncols);
  if (rc != WYRELOG_E_OK)
    return rc;

  if (!relation_fans_out_to_delta (relation))
    return WYRELOG_E_OK;
  wyrelog_error_t fault_rc = WYRELOG_E_OK;
  if (take_engine_fault_once (self,
      wyl_handle_engine_delta_insert_fault_once_quark (), relation,
      &fault_rc)) {
    wyrelog_error_t repair_rc =
        repair_engine_pair_after_projection_failure (self);
    return repair_rc == WYRELOG_E_OK ? fault_rc : repair_rc;
  }
  rc = wyl_engine_owned_insert (self->delta_engine, relation, row, ncols);
  if (rc != WYRELOG_E_OK) {
    wyrelog_error_t repair_rc =
        repair_engine_pair_after_projection_failure (self);
    return repair_rc == WYRELOG_E_OK ? rc : repair_rc;
  }
  if (take_engine_fault_once (self,
      wyl_handle_engine_delta_step_fault_once_quark (), relation,
      &fault_rc)) {
    wyl_handle_buffer_delta_cb (relation, row, (guint) ncols,
        WYL_DELTA_INSERT, self);
    wyrelog_error_t repair_rc =
        repair_engine_pair_after_projection_failure (self);
    return repair_rc == WYRELOG_E_OK ? fault_rc : repair_rc;
  }
  rc = step_delta_engine_and_flush (self);
  if (rc != WYRELOG_E_OK) {
    wyrelog_error_t repair_rc =
        repair_engine_pair_after_projection_failure (self);
    return repair_rc == WYRELOG_E_OK ? rc : repair_rc;
  }
  return WYRELOG_E_OK;
}

static wyrelog_error_t
wyl_handle_engine_remove_locked (WylHandle *self, const gchar *relation,
    const gint64 *row, gsize ncols)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_HANDLE_SEAMS
  run_engine_operation_checkpoint_for_test (self, relation);
#endif
  if (engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  WylHandleEngineRemoveFaultOnce *fault = g_object_get_qdata (G_OBJECT (self),
          wyl_handle_engine_remove_fault_once_quark ());
  gboolean fault_matches =
      fault != NULL && g_strcmp0 (fault->relation, relation) == 0;
  wyrelog_error_t fault_rc = fault != NULL ? fault->rc : WYRELOG_E_OK;
  if (fault_matches) {
    g_object_steal_qdata (G_OBJECT (self),
        wyl_handle_engine_remove_fault_once_quark ());
    wyl_handle_engine_remove_fault_once_free (fault);
  }

  wyrelog_error_t rc =
      wyl_engine_owned_remove (self->read_engine, relation, row, ncols);
  if (rc != WYRELOG_E_OK)
    return rc;

  if (!relation_fans_out_to_delta (relation))
    return fault_matches ? fault_rc : WYRELOG_E_OK;
  wyrelog_error_t delta_fault_rc = WYRELOG_E_OK;
  if (take_engine_fault_once (self,
      wyl_handle_engine_delta_remove_fault_once_quark (), relation,
      &delta_fault_rc)) {
    wyrelog_error_t repair_rc =
        repair_engine_pair_after_projection_failure (self);
    return repair_rc == WYRELOG_E_OK ? delta_fault_rc : repair_rc;
  }
  rc = wyl_engine_owned_remove (self->delta_engine, relation, row, ncols);
  if (rc != WYRELOG_E_OK) {
    wyrelog_error_t repair_rc =
        repair_engine_pair_after_projection_failure (self);
    return repair_rc == WYRELOG_E_OK ? rc : repair_rc;
  }
  if (take_engine_fault_once (self,
      wyl_handle_engine_delta_step_fault_once_quark (), relation,
      &delta_fault_rc)) {
    wyl_handle_buffer_delta_cb (relation, row, (guint) ncols,
        WYL_DELTA_REMOVE, self);
    wyrelog_error_t repair_rc =
        repair_engine_pair_after_projection_failure (self);
    return repair_rc == WYRELOG_E_OK ? delta_fault_rc : repair_rc;
  }
  rc = step_delta_engine_and_flush (self);
  if (rc != WYRELOG_E_OK) {
    wyrelog_error_t repair_rc =
        repair_engine_pair_after_projection_failure (self);
    return repair_rc == WYRELOG_E_OK ? rc : repair_rc;
  }
  return fault_matches ? fault_rc : WYRELOG_E_OK;
}

static wyrelog_error_t
wyl_handle_engine_step_delta_locked (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_HANDLE_SEAMS
  run_engine_operation_checkpoint_for_test (self, "@step");
#endif
  if (self->engine_pair_poisoned || self->delta_engine == NULL)
    return WYRELOG_E_INVALID;

  wyrelog_error_t rc = step_delta_engine_and_flush (self);
  return rc == WYRELOG_E_OK ? rc :
         fail_partial_engine_pair_mutation_locked (self, rc);
}

static wyrelog_error_t
wyl_handle_engine_set_delta_callback_locked (WylHandle *self,
    WylDeltaCallback cb, gpointer user_data)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_HANDLE_SEAMS
  run_engine_operation_checkpoint_for_test (self, "@callback");
#endif
  if (self->engine_pair_poisoned || self->delta_engine == NULL)
    return WYRELOG_E_INVALID;

  WylDeltaCallback engine_cb = cb == NULL ? NULL : wyl_handle_buffer_delta_cb;
  gpointer engine_user_data = cb == NULL ? NULL : self;
  wyrelog_error_t rc = wyl_engine_owned_set_delta_callback (self->delta_engine,
          engine_cb, engine_user_data);
  if (rc != WYRELOG_E_OK)
    return rc;

  if (cb == NULL)
    clear_pending_deltas (self);
  self->delta_callback = cb;
  self->delta_callback_user_data = user_data;
  return WYRELOG_E_OK;
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_login_skip_mfa_authz_if_allowed (WylHandle *self,
    const gchar *subject_id, const gchar *scope)
{
  if (g_strcmp0 (scope, WYL_LOGIN_SKIP_MFA_SCOPE) != 0)
    return WYRELOG_E_OK;

  gboolean allowed = FALSE;
  wyrelog_error_t rc = wyl_policy_store_subject_has_permission
        (self->policy_store, subject_id, WYL_LOGIN_SKIP_MFA_PERMISSION,
          WYL_LOGIN_SKIP_MFA_SCOPE, &allowed);
  if (rc != WYRELOG_E_OK || !allowed)
    return rc;

  rc = wyl_policy_store_permission_state_is (self->policy_store, subject_id,
          WYL_LOGIN_SKIP_MFA_PERMISSION, WYL_LOGIN_SKIP_MFA_SCOPE, "armed",
          &allowed);
  if (rc != WYRELOG_E_OK || !allowed)
    return rc;

  gint64 row[1];
  rc = wyl_handle_intern_engine_symbol_locked (self, subject_id, &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_engine_insert_locked (self, "login_skip_mfa_authz", row, 1);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_role_permission (const gchar *role_id,
    const gchar *perm_id, gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[2];

  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, role_id, &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, perm_id, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_engine_insert_locked (self, "role_permission", row, 2);
}

wyrelog_error_t
wyl_handle_load_policy_store_role_permissions (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_role_permission (self->policy_store,
             insert_policy_store_role_permission, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_role_inheritance (const gchar *child_role_id,
    const gchar *parent_role_id, gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[2];
  wyrelog_error_t rc = wyl_handle_intern_engine_symbol_locked (self,
          child_role_id, &row[0]);
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_intern_engine_symbol_locked (self, parent_role_id,
            &row[1]);
  if (rc == WYRELOG_E_OK)
    rc = wyl_handle_engine_insert_locked (self, "inherits", row,
            G_N_ELEMENTS (row));
  return rc;
}

static wyrelog_error_t
wyl_handle_load_policy_store_role_inheritances (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;
  return wyl_policy_store_foreach_role_inheritance (self->policy_store,
             insert_policy_store_role_inheritance, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_role_membership (const gchar *subject_id,
    const gchar *role_id, const gchar *scope, gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[3];

  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, subject_id, &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, role_id, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, scope, &row[2]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_engine_insert_locked (self, "member_of", row, 3);
  if (rc != WYRELOG_E_OK)
    return rc;
  return insert_login_skip_mfa_authz_if_allowed (self, subject_id, scope);
}

wyrelog_error_t
wyl_handle_load_policy_store_role_memberships (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_role_membership (self->policy_store,
             insert_policy_store_role_membership, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_direct_permission (const gchar *subject_id,
    const gchar *perm_id, const gchar *scope, gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[3];

  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, subject_id, &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, perm_id, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, scope, &row[2]);
  if (rc != WYRELOG_E_OK)
    return rc;

  rc = wyl_handle_engine_insert_locked (self, "direct_permission", row, 3);
  if (rc != WYRELOG_E_OK)
    return rc;

  rc = insert_login_skip_mfa_authz_if_allowed (self, subject_id, scope);
  if (rc != WYRELOG_E_OK)
    return rc;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_handle_load_policy_store_direct_permissions (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_direct_permission (self->policy_store,
             insert_policy_store_direct_permission, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_permission_state (const gchar *subject_id,
    const gchar *perm_id, const gchar *scope, const gchar *state,
    gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[4];

  if (wyl_perm_state_from_name (state) == WYL_PERM_STATE_LAST_)
    return WYRELOG_E_POLICY;

  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, subject_id, &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, perm_id, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, scope, &row[2]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, state, &row[3]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_engine_insert_locked (self, "perm_state", row, 4);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_engine_insert_locked (self, "perm_state_replayed", row, 4);
}

wyrelog_error_t
wyl_handle_load_policy_store_permission_states (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_permission_state (self->policy_store,
             insert_policy_store_permission_state, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_permission_state_event (gint64 event_id,
    const gchar *subject_id, const gchar *perm_id, const gchar *scope,
    const gchar *event, const gchar *from_state, const gchar *to_state,
    gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[7];
  wyl_perm_state_t from = wyl_perm_state_from_name (from_state);
  wyl_perm_event_t ev = wyl_perm_event_from_name (event);
  wyl_perm_state_t to = wyl_perm_state_from_name (to_state);

  if (event_id <= 0)
    return WYRELOG_E_POLICY;
  if (from == WYL_PERM_STATE_LAST_ || ev == WYL_PERM_EVENT_LAST_
      || to == WYL_PERM_STATE_LAST_)
    return WYRELOG_E_POLICY;
  wyl_perm_state_t validated = WYL_PERM_STATE_LAST_;
  wyrelog_error_t rc = wyl_fsm_permission_scope_step (from, ev, &validated);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (validated != to)
    return WYRELOG_E_POLICY;

  row[0] = event_id;
  rc = wyl_handle_intern_engine_symbol_locked (self, subject_id, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, perm_id, &row[2]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, scope, &row[3]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, event, &row[4]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, from_state, &row[5]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, to_state, &row[6]);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_engine_insert_locked (self, "perm_state_event", row, 7);
}

wyrelog_error_t
wyl_handle_load_policy_store_permission_state_events (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_permission_state_event (self->policy_store,
             insert_policy_store_permission_state_event, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_principal_state (const gchar *subject_id,
    const gchar *state, gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[2];

  /* Defense-in-depth literal gate (validate_snapshot already rejects an
   * unknown state pre-load; this mirrors the event projection's guard so
   * a malformed literal can never reach the engine even off that path). */
  if (wyl_principal_state_from_name (state) == WYL_PRINCIPAL_STATE_LAST_)
    return WYRELOG_E_POLICY;

  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, subject_id, &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, state, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_engine_insert_locked (self, "principal_state", row, 2);
}

wyrelog_error_t
wyl_handle_load_policy_store_principal_states (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_principal_state (self->policy_store,
             insert_policy_store_principal_state, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_service_principal_state (const
    wyl_policy_service_principal_info_t *info, gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[2];

  if (info == NULL || info->subject_id == NULL || info->state == NULL)
    return WYRELOG_E_POLICY;
  if (!g_str_equal (info->state, "active")
      && !g_str_equal (info->state, "disabled"))
    return WYRELOG_E_POLICY;
  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, info->subject_id, &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, info->state, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  /* The sanctioned funnel, exactly as the human sibling above uses it.  What
   * the hand-rolled copy lost at this call site is the operation checkpoint
   * seam and the poisoned-pair gate.  The funnel also repairs a failed delta
   * projection and steps the delta engine, but both live past the fan-out
   * early return, so this relation never reaches them -- they are why the
   * funnel is right in general, not what it fixes here.
   *
   * service_principal_state is deliberately absent from
   * relation_fans_out_to_delta: the service decision path resolves
   * service_allow_bool through a read_engine snapshot, like principal_state
   * and service_request_auth beside it, and this suite asserts the relation
   * produces no deltas. */
  return wyl_handle_engine_insert_locked (self, "service_principal_state",
             row, 2);
}

static wyrelog_error_t
wyl_handle_load_policy_store_service_principal_states (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  /* engine_pair_unavailable rather than a pair of NULL tests: it also
   * refuses a poisoned pair that is not mid-replacement. */
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_service_principal (self->policy_store,
             insert_policy_store_service_principal_state, self);
}

static wyrelog_error_t
insert_policy_store_principal_event (gint64 event_id, const gchar *subject_id,
    const gchar *event, const gchar *from_state, const gchar *to_state,
    gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[5];
  wyl_principal_state_t from = wyl_principal_state_from_name (from_state);
  wyl_principal_event_t ev = wyl_principal_event_from_name (event);
  wyl_principal_state_t to = wyl_principal_state_from_name (to_state);

  if (from == WYL_PRINCIPAL_STATE_LAST_ || ev == WYL_PRINCIPAL_EVENT_LAST_
      || to == WYL_PRINCIPAL_STATE_LAST_)
    return WYRELOG_E_POLICY;
  wyl_principal_state_t validated = WYL_PRINCIPAL_STATE_LAST_;
  wyrelog_error_t rc = wyl_fsm_principal_step (from, ev, &validated);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (validated != to)
    return WYRELOG_E_POLICY;

  row[0] = event_id;
  rc = wyl_handle_intern_engine_symbol_locked (self, subject_id, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, event, &row[2]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, from_state, &row[3]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, to_state, &row[4]);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_engine_insert_locked (self, "principal_event", row, 5);
}

wyrelog_error_t
wyl_handle_load_policy_store_principal_events (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_principal_event (self->policy_store,
             insert_policy_store_principal_event, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_session_state (const gchar *session_id,
    const gchar *state, gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[2];

  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, session_id, &row[0]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, state, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_engine_insert_locked (self, "session_state", row, 2);
}

wyrelog_error_t
wyl_handle_load_policy_store_session_states (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  WylEngineSessionStateCapability capability =
      engine_session->session_state_capability;
  if (capability == WYL_ENGINE_SESSION_STATE_INCOMPATIBLE)
    return WYRELOG_E_POLICY;
  return capability == WYL_ENGINE_SESSION_STATE_ABSENT ?
         validate_projectionless_store (self) :
         wyl_policy_store_foreach_effective_scope_state (self->policy_store,
             insert_policy_store_session_state, self);
}

/* WYL_ENGINE_SESSION_REQUIRES: synchronous locked loader callback. */
static wyrelog_error_t
insert_policy_store_session_event (gint64 event_id, const gchar *session_id,
    const gchar *event, const gchar *from_state, const gchar *to_state,
    gpointer user_data)
{
  WylHandle *self = user_data;
  gint64 row[5];
  wyl_session_state_t from = wyl_session_state_from_name (from_state);
  wyl_session_event_t ev = wyl_session_event_from_name (event);
  wyl_session_state_t to = wyl_session_state_from_name (to_state);

  if (from == WYL_SESSION_STATE_LAST_ || ev == WYL_SESSION_EVENT_LAST_
      || to == WYL_SESSION_STATE_LAST_)
    return WYRELOG_E_POLICY;
  wyl_session_state_t validated = WYL_SESSION_STATE_LAST_;
  wyrelog_error_t rc = wyl_fsm_session_step (from, ev, &validated);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (validated != to)
    return WYRELOG_E_POLICY;

  row[0] = event_id;
  rc = wyl_handle_intern_engine_symbol_locked (self, session_id, &row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, event, &row[2]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, from_state, &row[3]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_intern_engine_symbol_locked (self, to_state, &row[4]);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_engine_insert_locked (self, "session_event", row, 5);
}

wyrelog_error_t
wyl_handle_load_policy_store_session_events (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_session_event (self->policy_store,
             insert_policy_store_session_event, self);
}

static const gchar *
decision_symbol (wyl_decision_t decision)
{
  switch (decision) {
    case WYL_DECISION_DENY:
      return "deny";
    case WYL_DECISION_ALLOW:
      return "allow";
    default:
      return NULL;
  }
}

typedef struct
{
  const gchar *relation;
  gint64 row[2];
  gboolean inserted;
} WylAuditAttrFact;

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked audit insertion. */
static wyrelog_error_t
rollback_audit_fact_inputs (WylHandle *self, const gint64 audit_event[3],
    gboolean audit_event_inserted, WylAuditAttrFact *attrs, gsize n_attrs)
{
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (gsize i = n_attrs; i > 0; i--) {
    WylAuditAttrFact *attr = &attrs[i - 1];
    if (attr->inserted) {
      rc = wyl_handle_engine_remove_locked (self, attr->relation, attr->row, 2);
      if (rc != WYRELOG_E_OK)
        break;
    }
  }
  if (rc == WYRELOG_E_OK && audit_event_inserted)
    rc = wyl_handle_engine_remove_locked (self, "audit_event_input",
            audit_event, 3);
  if (rc != WYRELOG_E_OK)
    return fail_partial_engine_pair_mutation_locked (self, rc);
  return WYRELOG_E_OK;
}

/* WYL_ENGINE_SESSION_REQUIRES: called only by locked audit insertion. */
static wyrelog_error_t
insert_audit_attr_fact (WylHandle *self, WylAuditAttrFact *attr,
    gint64 audit_id, const gchar *value)
{
  if (value == NULL)
    return WYRELOG_E_OK;

  attr->row[0] = audit_id;
  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, value, &attr->row[1]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_engine_insert_locked (self, attr->relation, attr->row, 2);
  if (rc == WYRELOG_E_OK)
    attr->inserted = TRUE;
  return rc;
}

static wyrelog_error_t
insert_policy_store_audit_fact (const gchar *id, gint64 created_at_us,
    const gchar *subject_id, const gchar *action, const gchar *resource_id,
    const gchar *deny_reason, const gchar *deny_origin, const gchar *request_id,
    wyl_decision_t decision, gpointer user_data)
{
  WylHandle *self = user_data;
  return wyl_handle_insert_audit_fact (self, id, created_at_us, subject_id,
             action, resource_id, deny_reason, deny_origin, request_id,
             decision);
}

wyrelog_error_t
wyl_handle_insert_audit_fact (WylHandle *self, const gchar *id,
    gint64 created_at_us, const gchar *subject_id, const gchar *action,
    const gchar *resource_id, const gchar *deny_reason,
    const gchar *deny_origin, const gchar *request_id, wyl_decision_t decision)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (id == NULL || created_at_us < 0)
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  return wyl_handle_insert_audit_fact_locked (self, id, created_at_us,
             subject_id, action, resource_id, deny_reason, deny_origin,
             request_id,
             decision);
}

/* WYL_ENGINE_SESSION_REQUIRES: same-session incremental audit publication. */
static wyrelog_error_t
wyl_handle_insert_audit_fact_locked (WylHandle *self, const gchar *id,
    gint64 created_at_us, const gchar *subject_id, const gchar *action,
    const gchar *resource_id, const gchar *deny_reason,
    const gchar *deny_origin, const gchar *request_id, wyl_decision_t decision)
{
  if (self == NULL || !WYL_IS_HANDLE (self) || id == NULL || created_at_us < 0)
    return WYRELOG_E_INVALID;
  if (self->engine_pair_poisoned && !self->engine_pair_replacement_building)
    return WYRELOG_E_INVALID;
  if (engine_pair_unavailable (self))
    return WYRELOG_E_OK;

  const gchar *decision_name = decision_symbol (decision);
  if (decision_name == NULL)
    return WYRELOG_E_POLICY;

  gint64 audit_event[3];
  gboolean audit_event_inserted = FALSE;
  WylAuditAttrFact attrs[] = {
    {.relation = "audit_event_subject_input"},
    {.relation = "audit_event_action_input"},
    {.relation = "audit_event_resource_input"},
    {.relation = "audit_event_deny_reason_input"},
    {.relation = "audit_event_deny_origin_input"},
    {.relation = "audit_event_request_id_input"},
  };

  wyrelog_error_t rc =
      wyl_handle_intern_engine_symbol_locked (self, id, &audit_event[0]);
  if (rc != WYRELOG_E_OK)
    return rc;
  audit_event[1] = created_at_us;
  rc = wyl_handle_intern_engine_symbol_locked (self, decision_name,
          &audit_event[2]);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = wyl_handle_engine_insert_locked (self, "audit_event_input", audit_event,
          3);
  if (rc != WYRELOG_E_OK)
    return rc;
  audit_event_inserted = TRUE;

  const gchar *values[] = {
    subject_id,
    action,
    resource_id,
    deny_reason,
    deny_origin,
    request_id,
  };
  for (gsize i = 0; i < G_N_ELEMENTS (attrs); i++) {
    rc = insert_audit_attr_fact (self, &attrs[i], audit_event[0], values[i]);
    if (rc != WYRELOG_E_OK) {
      wyrelog_error_t rollback_rc = rollback_audit_fact_inputs (self,
              audit_event, audit_event_inserted, attrs, G_N_ELEMENTS (attrs));
      return rollback_rc == WYRELOG_E_OK ? rc : rollback_rc;
    }
  }

  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_handle_load_policy_store_audit_facts (WylHandle *self)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (engine_session == NULL)
    return WYRELOG_E_INVALID;
  if (self->policy_store == NULL || engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_policy_store_foreach_audit_event (self->policy_store,
             insert_policy_store_audit_fact, self);
}

typedef struct
{
  const gchar *relation;
  const gchar *snapshot_relation;
  const gint64 *row;
  gsize ncols;
  gboolean matched;
} WylRowProbe;

static void
wyl_handle_row_snapshot_cb (const gchar *relation, const gint64 *row,
    guint ncols, gpointer user_data)
{
  WylRowProbe *probe = user_data;

  if (g_strcmp0 (relation, probe->snapshot_relation) != 0)
    return;
  if (ncols != probe->ncols)
    return;
  for (gsize i = 0; i < probe->ncols; i++) {
    if (row[i] != probe->row[i])
      return;
  }
  probe->matched = TRUE;
}

static wyrelog_error_t
wyl_handle_engine_contains_locked (WylHandle *self, const gchar *relation,
    const gint64 *row, gsize ncols, gboolean *out_contains)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (relation == NULL || row == NULL || ncols == 0 || out_contains == NULL)
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_HANDLE_SEAMS
  run_engine_operation_checkpoint_for_test (self, relation);
#endif
  if (engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  wyrelog_error_t fault_rc = WYRELOG_E_OK;
  if (take_engine_fault_once (self,
      wyl_handle_engine_contains_fault_once_quark (), relation, &fault_rc))
    return fault_rc;

  const gchar *snapshot_relation = relation;
  /* The engine snapshots derived outputs, so principal_state probes use
   * the template mirror while preserving the handle-level relation name. */
  if (g_strcmp0 (relation, "principal_state") == 0)
    snapshot_relation = "principal_state_observed";
  else if (g_strcmp0 (relation, "service_principal_state") == 0)
    snapshot_relation = "service_principal_state_observed";
  /* perm_state probes are the public durable replay-observation path. */
  else if (g_strcmp0 (relation, "perm_state") == 0)
    snapshot_relation = "perm_state_observed";
  else if (g_strcmp0 (relation, "login_skip_mfa_authz") == 0)
    snapshot_relation = "login_skip_mfa_authz_observed";

  WylRowProbe probe = { relation, snapshot_relation, row, ncols, FALSE };
  wyrelog_error_t rc = wyl_engine_snapshot (self->read_engine,
          snapshot_relation, wyl_handle_row_snapshot_cb, &probe);
  if (rc != WYRELOG_E_OK)
    return rc;

  *out_contains = probe.matched;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
wyl_handle_engine_decide_locked (WylHandle *self, const gint64 row[3],
    gboolean *out_allowed)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (row == NULL || out_allowed == NULL)
    return WYRELOG_E_INVALID;
  if (engine_pair_unavailable (self))
    return WYRELOG_E_INVALID;

  return wyl_handle_engine_contains_locked (self, "allow_bool", row, 3,
             out_allowed);
}

#ifdef WYL_TEST_HANDLE_SEAMS
WylEngine *
wyl_handle_get_read_engine (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), NULL);
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (self->engine_pair_poisoned)
    return NULL;
  return self->read_engine;
}

WylEngine *
wyl_handle_get_delta_engine (WylHandle *self)
{
  g_return_val_if_fail (WYL_IS_HANDLE (self), NULL);
  g_autoptr (WylEngineSession) engine_session =
      wyl_engine_session_acquire (self);
  if (self->engine_pair_poisoned)
    return NULL;
  return self->delta_engine;
}
#endif

static wyrelog_error_t
wyl_handle_replay_delta_insert_locked (WylHandle *self, const gchar *relation,
    const gint64 *row, gsize ncols)
{
  if (self == NULL || !WYL_IS_HANDLE (self))
    return WYRELOG_E_INVALID;
  if (relation == NULL || row == NULL || ncols == 0)
    return WYRELOG_E_INVALID;
#ifdef WYL_TEST_HANDLE_SEAMS
  run_engine_operation_checkpoint_for_test (self, relation);
#endif
  if (self->engine_pair_poisoned || self->delta_engine == NULL)
    return WYRELOG_E_INVALID;

  if (self->delta_callback == NULL)
    return WYRELOG_E_OK;

  self->delta_callback (relation, row, (guint) ncols, WYL_DELTA_INSERT,
      self->delta_callback_user_data);
  return WYRELOG_E_OK;
}

typedef struct
{
  WylHandle *handle;
  const gchar *tenant;
  const gchar *actor;
  const gchar *request_id;
  const gchar *manifest;
  const WylTenantDeleteRuntime *runtime;
  WylTenantDeleteRecord *record;
  gboolean system_admin;
  GPtrArray *revocations;
  /* Set for a user delete's children: the user event reads and verifies
   * every child's revocations with its own. */
  gboolean revocations_verified_by_parent;
} HandleTenantDelete;

/* The lifecycle revocations (#1476) an event wrote, read back by its
 * request id: verified with the event, then completed like its audit. */
static wyrelog_error_t
handle_verify_lifecycle_audits (WylEngineVerification *verification,
    const GPtrArray *audits)
{
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (guint i = 0; rc == WYRELOG_E_OK && i < audits->len; i++) {
    const WylAuditEvent *event = g_ptr_array_index (audits, i);
    g_autofree gchar *id = wyl_audit_event_dup_id_string (event);
    rc = wyl_engine_verification_verify_audit_event (verification, id,
            wyl_audit_event_get_created_at_us (event),
            wyl_audit_event_get_decision (event) == WYL_DECISION_ALLOW,
            wyl_audit_event_get_subject_id (event),
            wyl_audit_event_get_action (event),
            wyl_audit_event_get_resource_id (event),
            wyl_audit_event_get_deny_reason (event),
            wyl_audit_event_get_deny_origin (event),
            wyl_audit_event_get_request_id (event));
  }
  return rc;
}

static void
handle_complete_lifecycle_audits (WylHandle *self, const gchar *request_id)
{
  g_autoptr (GPtrArray) audits = NULL;
  if (wyl_policy_store_data_credential_lifecycle_audits (self->policy_store,
      request_id, &audits) != WYRELOG_E_OK)
    return;
  for (guint i = 0; i < audits->len; i++)
    wyl_audit_complete_authoritative_event (self,
        g_ptr_array_index (audits, i));
}

static wyrelog_error_t
handle_tenant_delete_checkpoint (HandleTenantDelete *d, const gchar *point)
{
  return d->runtime != NULL && d->runtime->checkpoint != NULL
         ? d->runtime->checkpoint (point, d->runtime->data) : WYRELOG_E_OK;
}

static wyrelog_error_t
handle_tenant_delete_mutate (wyl_policy_store_t *store, gpointer data)
{
  HandleTenantDelete *d = data;
  wyrelog_error_t rc = d->runtime->validate (d->runtime->data);
  if (rc == WYRELOG_E_OK) rc = wyl_policy_store_tenant_delete_commit (store,
            d->tenant, d->actor, d->request_id, d->system_admin, d->manifest, d->record);
  g_clear_pointer (&d->revocations, g_ptr_array_unref);
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_data_credential_lifecycle_audits (store,
            d->request_id, &d->revocations);
  if (rc == WYRELOG_E_OK) rc = handle_tenant_delete_checkpoint (d, "before_policy_commit");
  return rc;
}

static wyrelog_error_t
handle_tenant_delete_verify (WylEngineVerification *verification, gpointer data)
{
  HandleTenantDelete *d = data;
  WylTenantDeleteRecord *r = d->record;
  gint64 tenant = 0;
  gboolean absent = FALSE;
  wyrelog_error_t rc = wyl_engine_verification_lookup_symbol (verification, d->tenant, &tenant);
  if (rc == WYRELOG_E_OK) rc = wyl_engine_verification_has_no_input_key (verification, "session_state", tenant, &absent);
  if (rc == WYRELOG_E_OK && !absent) rc = WYRELOG_E_POLICY;
  g_autofree gchar *summary = g_strdup_printf ("owner=%s;capacity=%s;removed=tenant,policy,graphs,schemas,quota,restore,credentials;rows=%" G_GUINT64_FORMAT,
          r->owner, r->capacity, r->removed_rows);
  if (rc == WYRELOG_E_OK) rc = wyl_engine_verification_verify_audit_event (verification,
            r->audit_id, r->created_at_us, TRUE, r->actor, "tenant_delete", r->tenant,
            summary, r->manifest, r->request_id);
  if (rc == WYRELOG_E_OK && d->revocations == NULL
      && !d->revocations_verified_by_parent)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && d->revocations != NULL)
    rc = handle_verify_lifecycle_audits (verification, d->revocations);
  return rc;
}

#ifdef WYL_HAS_FACT_STORE
static wyrelog_error_t
handle_tenant_delete_evict (const wyl_policy_fact_graph_info_t *info, gpointer data)
{
  WylHandle *self = data;
  if (self->fact_root == NULL) return WYRELOG_E_POLICY;
  WylFactGraphKey key = {0};
  wyrelog_error_t rc = wyl_fact_graph_key_init (&key, info->tenant_id, info->graph_id);
  if (rc == WYRELOG_E_OK) rc = wyl_fact_graph_runtime_manager_close_admission (self->fact_graph_runtime, &key);
  WylFactGraphRuntimeStatus status = {0};
  if (rc == WYRELOG_E_OK) rc = wyl_fact_graph_runtime_manager_drain (self->fact_graph_runtime, &key, 30 * G_USEC_PER_SEC, &status);
  wyl_fact_graph_runtime_status_clear (&status);
  gboolean evicted = FALSE;
  if (rc == WYRELOG_E_OK) rc = wyl_fact_graph_runtime_manager_evict_closed (self->fact_graph_runtime, &key, &evicted);
  wyl_fact_graph_key_clear (&key);
  return rc == WYRELOG_E_NOT_FOUND ? WYRELOG_E_OK : rc;
}
#else
static wyrelog_error_t
handle_tenant_delete_evict (const wyl_policy_fact_graph_info_t *info, gpointer data)
{
  (void) info; (void) data;
  return WYRELOG_E_POLICY;
}
#endif

static wyrelog_error_t
handle_tenant_delete_cleanup (WylHandle *self, WylTenantDeleteRecord *record,
    const WylTenantDeleteRuntime *runtime)
{
  if (record->complete) return WYRELOG_E_OK;
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (g_strcmp0 (record->manifest, "none") != 0) {
#ifdef WYL_HAS_FACT_STORE
    WylFactGraphResolver resolver = {0};
    rc = wyl_fact_graph_resolver_open (self->fact_root, &resolver);
    if (rc == WYRELOG_E_OK) {
      rc = wyl_fact_tenant_delete_manifest_resume (&resolver, self->fact_root_writer_lease,
              record->manifest, runtime != NULL ? runtime->checkpoint : NULL,
              runtime != NULL ? runtime->data : NULL);
      wyl_fact_graph_resolver_clear (&resolver);
    }
#else
    rc = WYRELOG_E_POLICY;
#endif
  }
  if (rc == WYRELOG_E_OK && runtime != NULL && runtime->checkpoint != NULL)
    rc = runtime->checkpoint ("before_journal_complete", runtime->data);
  if (rc == WYRELOG_E_OK) rc = wyl_policy_store_begin_mutation (self->policy_store);
  if (rc == WYRELOG_E_OK) {
    rc = wyl_policy_store_tenant_delete_complete (self->policy_store, record->tenant, record->request_id);
    if (rc == WYRELOG_E_OK) rc = wyl_policy_store_commit_mutation (self->policy_store);
    if (rc != WYRELOG_E_OK) wyl_policy_store_rollback_mutation (self->policy_store);
  }
  if (rc == WYRELOG_E_OK) record->complete = TRUE;
  return rc;
}

/* Called before engine creation/fact replay, while the unopened handle owns
 * the root writer lease and no runtime request can enter. */
static wyrelog_error_t
handle_tenant_delete_resume_startup (WylHandle *self)
{
  g_autoptr (GPtrArray) tenants = NULL;
  wyrelog_error_t rc = wyl_policy_store_tenant_delete_pending (self->policy_store, &tenants);
  for (gsize i = 0; rc == WYRELOG_E_OK && i < tenants->len; i++) {
    g_auto (WylTenantDeleteRecord) record = {0};
    rc = wyl_policy_store_tenant_delete_read (self->policy_store, g_ptr_array_index (tenants, i), &record);
    if (rc == WYRELOG_E_OK) rc = handle_tenant_delete_cleanup (self, &record, NULL);
  }
  if (rc == WYRELOG_E_OK) rc = wyl_policy_store_user_recover (self->policy_store);
  return rc;
}

/* A seal excludes cooperating tenant users only for this scope. Durable policy
 * is the lasting fence; no permanent tenant gate is introduced. */
struct _WylTenantSealCoordination
{
  WylHandle *handle;
#ifdef WYL_HAS_FACT_STORE
  WylFactTenantAdmissionLease *admission;
  gboolean replay_locked;
  GPtrArray *reopen_graphs;
#endif
};

#ifdef WYL_HAS_FACT_STORE
static wyrelog_error_t
handle_seal_drain_graph (const wyl_policy_fact_graph_info_t *info, gpointer data)
{
  WylTenantSealCoordination *scope = data;
  if (scope->handle->fact_root == NULL) return WYRELOG_E_POLICY;
  WylFactGraphKey key = {0};
  wyrelog_error_t rc = wyl_fact_graph_key_init (&key, info->tenant_id, info->graph_id);
  WylFactGraphAdmission previous = WYL_FACT_GRAPH_ADMISSION_CLOSED;
  guint64 generation = 0;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_runtime_manager_close_admission_with_previous
          (scope->handle->fact_graph_runtime, &key, &previous, &generation);
  if (rc == WYRELOG_E_OK && previous == WYL_FACT_GRAPH_ADMISSION_OPEN) {
    WylFactGraphKey *saved = g_new0 (WylFactGraphKey, 1);
    *saved = key;
    memset (&key, 0, sizeof key);
    g_ptr_array_add (scope->reopen_graphs, saved);
    key = *saved;
    WylFactGraphRuntimeStatus status = {0};
    rc = wyl_fact_graph_runtime_manager_drain (scope->handle->fact_graph_runtime,
            &key, 30 * G_USEC_PER_SEC, &status);
    wyl_fact_graph_runtime_status_clear (&status);
    memset (&key, 0, sizeof key);
  } else if (rc == WYRELOG_E_OK) {
    WylFactGraphRuntimeStatus status = {0};
    rc = wyl_fact_graph_runtime_manager_drain (scope->handle->fact_graph_runtime,
            &key, 30 * G_USEC_PER_SEC, &status);
    wyl_fact_graph_runtime_status_clear (&status);
  }
  wyl_fact_graph_key_clear (&key);
  return rc == WYRELOG_E_NOT_FOUND ? WYRELOG_E_OK : rc;
}
#endif

wyrelog_error_t
wyl_handle_tenant_seal_prepare (WylHandle *self, WylServiceAuthWriteLease *write,
    const gchar *tenant, WylTenantSealCoordination **out)
{
  if (self == NULL || out == NULL || !wyl_policy_store_tenant_id_is_valid (tenant))
    return WYRELOG_E_INVALID;
  *out = NULL;
  wyl_policy_store_t *store = NULL;
  wyrelog_error_t rc = wyl_service_auth_write_lease_get_policy_store (write, self, &store);
  if (rc != WYRELOG_E_OK) return rc;
  WylTenantSealCoordination *scope = g_new0 (WylTenantSealCoordination, 1);
  scope->handle = self;
  *out = scope; /* Caller owns partial preparation cleanup too. */
#ifdef WYL_HAS_FACT_STORE
  scope->reopen_graphs = g_ptr_array_new ();
  rc = wyl_fact_tenant_admission_acquire_write (self->fact_tenant_admission,
          tenant, NULL, &scope->admission);
  if (rc == WYRELOG_E_OK) {
    g_mutex_lock (&self->fact_replay_coordinator_lock);
    scope->replay_locked = TRUE;
    rc = wyl_policy_store_foreach_fact_graph (store, tenant, handle_seal_drain_graph, scope);
  }
#else
  rc = wyl_policy_store_foreach_fact_graph (store, tenant, handle_tenant_delete_evict, self);
#endif
  return rc;
}

wyrelog_error_t
wyl_handle_tenant_seal_finish (WylTenantSealCoordination *scope,
    WylDurableCommitState outcome)
{
  if (scope == NULL) return WYRELOG_E_OK;
  wyrelog_error_t rc = WYRELOG_E_OK;
#ifdef WYL_HAS_FACT_STORE
  for (guint i = scope->reopen_graphs->len; i > 0; i--) {
    WylFactGraphKey *key = g_ptr_array_index (scope->reopen_graphs, i - 1);
    if (outcome != WYL_DURABLE_COMMIT_UNCERTAIN) {
      wyrelog_error_t restored = wyl_fact_graph_runtime_manager_open_admission
            (scope->handle->fact_graph_runtime, key);
      if (restored != WYRELOG_E_OK) rc = restored;
    }
    wyl_fact_graph_key_clear (key);
    g_free (key);
  }
  g_ptr_array_unref (scope->reopen_graphs);
  if (scope->replay_locked) g_mutex_unlock (&scope->handle->fact_replay_coordinator_lock);
  if (scope->admission != NULL) {
    wyrelog_error_t released = wyl_fact_tenant_admission_lease_release (scope->admission);
    if (released != WYRELOG_E_OK) rc = released;
  }
#else
  (void) outcome;
#endif
  g_free (scope);
  return rc;
}

wyrelog_error_t
wyl_handle_delete_tenant (WylHandle *self, const gchar *tenant,
    const gchar *actor, const gchar *request_id,
    const WylTenantDeleteRuntime *runtime, WylTenantDeleteRecord *out)
{
  if (self == NULL || runtime == NULL || runtime->authorize == NULL || runtime->validate == NULL
      || out == NULL || !wyl_policy_store_tenant_id_is_valid (tenant)) return WYRELOG_E_INVALID;
  /* ADR 0002: authority WRITE precedes tenant admission and replay. */
  WylServiceAuthWriteLease *write = NULL;
  wyrelog_error_t rc = wyl_service_auth_authority_acquire_write (self->service_auth_authority, self, NULL, &write);
  if (rc != WYRELOG_E_OK) return rc;
#ifdef WYL_HAS_FACT_STORE
  g_autoptr (WylFactTenantAdmissionLease) admission = NULL;
  rc = wyl_fact_tenant_admission_acquire_write (self->fact_tenant_admission, tenant, NULL, &admission);
  if (rc != WYRELOG_E_OK) {
    (void) wyl_service_auth_write_lease_release_terminal (&write);
    return rc;
  }
  g_mutex_lock (&self->fact_replay_coordinator_lock);
#endif
  HandleTenantDelete d = {.handle=self,.tenant=tenant,.actor=actor,.request_id=request_id,.runtime=runtime,.record=out};
  if (rc == WYRELOG_E_OK) rc = runtime->authorize (runtime->data, actor, &d.system_admin);
  g_autofree gchar *manifest = NULL;
  g_auto (WylTenantDeleteRecord) existing = {0};
  if (rc == WYRELOG_E_OK) {
    wyrelog_error_t lookup = wyl_policy_store_tenant_delete_read (self->policy_store, tenant, &existing);
    if (lookup == WYRELOG_E_OK) {
      if (g_strcmp0 (actor, existing.actor) != 0 || g_strcmp0 (request_id, existing.request_id) != 0) rc = WYRELOG_E_CONFLICT;
      else manifest = g_strdup (existing.manifest);
    } else if (lookup != WYRELOG_E_NOT_FOUND) rc = lookup;
  }
  if (rc == WYRELOG_E_OK && manifest == NULL) {
    rc = wyl_policy_store_tenant_delete_precheck (self->policy_store, tenant, actor, d.system_admin, out);
    g_clear_pointer (&out->owner, g_free);
  }
  if (rc == WYRELOG_E_OK && manifest == NULL)
    rc = wyl_policy_store_foreach_fact_graph (self->policy_store, tenant, handle_tenant_delete_evict, self);
#ifdef WYL_HAS_FACT_STORE
  if (rc == WYRELOG_E_OK && manifest == NULL) {
    if (self->fact_root != NULL) {
      WylFactGraphResolver resolver = {0};
      rc = wyl_fact_graph_resolver_open (self->fact_root, &resolver);
      if (rc == WYRELOG_E_OK) {
        rc = wyl_fact_tenant_delete_manifest_prepare (&resolver, self->fact_root_writer_lease, tenant, &manifest);
        wyl_fact_graph_resolver_clear (&resolver);
      }
    }
  }
#endif
  d.manifest = manifest != NULL ? manifest : "none";
  gboolean committed = FALSE;
  if (rc == WYRELOG_E_OK) {
    g_autoptr (WylEngineSession) engine = wyl_engine_session_acquire (self);
    if (engine == NULL) rc = WYRELOG_E_BUSY;
    else {
      WylCommittedPublicationStage stage = WYL_COMMITTED_PUBLICATION_PRECOMMIT_REJECTED;
      rc = wyl_engine_session_run_committed_publication (engine, handle_tenant_delete_mutate, &d,
              handle_tenant_delete_verify, &d, NULL, NULL, &stage);
      committed = stage == WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED;
      if (rc != WYRELOG_E_OK && stage == WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS) {
        g_auto (WylTenantDeleteRecord) durable = {0};
        if (wyl_policy_store_tenant_delete_read (self->policy_store, tenant, &durable) == WYRELOG_E_OK)
          committed = g_strcmp0 (durable.audit_id, out->audit_id) == 0
              && g_strcmp0 (durable.request_id, request_id) == 0;
      }
      if (rc != WYRELOG_E_OK && committed) {
        guint64 generation = 0;
        wyrelog_error_t repair = wyl_handle_policy_store_capture_generation (self, self->policy_store, &generation);
        if (repair == WYRELOG_E_OK) repair = wyl_engine_session_repair_committed_publication (engine,
                  write, self->policy_store, generation, handle_tenant_delete_verify, &d);
        if (repair == WYRELOG_E_OK) rc = WYRELOG_E_OK;
      }
    }
  }
/* The permanent SQL tombstone fences new work. Keep the admission gate
   * available to serialize exact cleanup retries after a postcommit fault. */
  if (rc == WYRELOG_E_OK && committed) {
    g_autoptr (WylAuditEvent) event = NULL;
    g_autofree gchar *summary = g_strdup_printf ("owner=%s;capacity=%s;removed=tenant,policy,graphs,schemas,quota,restore,credentials;rows=%" G_GUINT64_FORMAT,
            out->owner, out->capacity, out->removed_rows);
    if (wyl_audit_event_new_from_fields (out->audit_id, out->created_at_us, out->actor,
        "tenant_delete", out->tenant, summary, out->manifest, out->request_id,
        WYL_DECISION_ALLOW, &event) == WYRELOG_E_OK)
      wyl_audit_complete_authoritative_event (self, event);
    handle_complete_lifecycle_audits (self, request_id);
  }
  g_clear_pointer (&d.revocations, g_ptr_array_unref);
  if (rc == WYRELOG_E_OK) rc = handle_tenant_delete_checkpoint (&d, "after_policy_commit");
  if (rc == WYRELOG_E_OK) rc = handle_tenant_delete_cleanup (self, out, runtime);
#ifdef WYL_HAS_FACT_STORE
  g_mutex_unlock (&self->fact_replay_coordinator_lock);
  g_clear_pointer (&admission, wyl_fact_tenant_admission_lease_cleanup);
#endif
  if (write != NULL) {
    wyrelog_error_t release = wyl_service_auth_write_lease_release_terminal (&write);
    if (rc == WYRELOG_E_OK) rc = release;
  }
  return rc;
}

typedef struct
{
  WylHandle *handle;
  const gchar *subject;
  const gchar *actor;
  const gchar *action;
  const gchar *request_id;
  const gchar *fingerprint;
  const WylTenantDeleteRuntime *runtime;
  GPtrArray *children;
  WylUserOperation *out;
  GPtrArray *published_children;
  GPtrArray *revocations;
} HandleUserMutation;

/* The user event's revocations and then each child's, read back by their
 * request ids. */
static wyrelog_error_t
handle_user_mutation_revocations (wyl_policy_store_t *store,
    HandleUserMutation *d)
{
  g_clear_pointer (&d->revocations, g_ptr_array_unref);
  wyrelog_error_t rc = wyl_policy_store_data_credential_lifecycle_audits
        (store, d->request_id, &d->revocations);
  for (guint i = 0; rc == WYRELOG_E_OK && i < d->published_children->len;
      i++) {
    const WylTenantDeleteRecord *child =
        g_ptr_array_index (d->published_children, i);
    g_autoptr (GPtrArray) audits = NULL;
    rc = wyl_policy_store_data_credential_lifecycle_audits (store,
            child->request_id, &audits);
    for (guint j = 0; rc == WYRELOG_E_OK && j < audits->len; j++)
      g_ptr_array_add (d->revocations,
          g_object_ref (g_ptr_array_index (audits, j)));
  }
  return rc;
}

static wyrelog_error_t
handle_user_mutation_body (wyl_policy_store_t *store, gpointer data)
{
  HandleUserMutation *d = data;
  wyrelog_error_t rc = d->runtime->validate (d->runtime->data);
  if (rc == WYRELOG_E_OK) rc = wyl_policy_store_user_operation_commit (store, d->subject,
            d->actor, d->action, d->request_id, d->fingerprint, d->children, d->out);
  if (rc == WYRELOG_E_OK) {
    g_clear_pointer (&d->published_children, g_ptr_array_unref);
    rc = wyl_policy_store_user_children (store, d->request_id, &d->published_children);
  }
  if (rc == WYRELOG_E_OK) rc = handle_user_mutation_revocations (store, d);
  if (rc == WYRELOG_E_OK && d->runtime->checkpoint != NULL)
    rc = d->runtime->checkpoint ("before_user_commit", d->runtime->data);
  return rc;
}

static wyrelog_error_t
handle_user_mutation_verify (WylEngineVerification *verification, gpointer data)
{
  HandleUserMutation *d = data;
  WylUserOperation *o = d->out;
  g_autofree gchar *action = g_strdup_printf ("user_%s", o->action);
  wyrelog_error_t rc = wyl_engine_verification_verify_audit_event (verification, o->audit_id,
          o->created_at_us, TRUE, o->actor, action, o->subject, o->summary, o->fingerprint, o->request_id);
  if (rc == WYRELOG_E_OK && g_str_equal (o->action, "delete")) {
    gint64 subject = 0;
    rc = wyl_engine_verification_lookup_symbol (verification, o->subject, &subject);
    const gchar *relations[] = {"principal_state", "member_of", "direct_permission", "perm_state"};
    for (gsize i = 0; rc == WYRELOG_E_OK && i < G_N_ELEMENTS (relations); i++) {
      gboolean absent = FALSE;
      rc = wyl_engine_verification_has_no_input_key (verification, relations[i], subject, &absent);
      if (rc == WYRELOG_E_OK && !absent) rc = WYRELOG_E_POLICY;
    }
  }
  for (gsize i = 0; rc == WYRELOG_E_OK && d->published_children != NULL
      && i < d->published_children->len; i++) {
    WylTenantDeleteRecord *child = g_ptr_array_index (d->published_children, i);
    HandleTenantDelete verify_child = {.tenant = child->tenant,
                                       .record = child,
                                       .revocations_verified_by_parent = TRUE};
    rc = handle_tenant_delete_verify (verification, &verify_child);
  }
  if (rc == WYRELOG_E_OK && d->revocations == NULL) rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = handle_verify_lifecycle_audits (verification, d->revocations);
  return rc;
}

static void
handle_user_revoke_sessions (WylHandle *self, const gchar *subject)
{
  g_mutex_lock (&self->sessions_lock);
  GHashTableIter iter;
  gpointer value;
  g_hash_table_iter_init (&iter, self->sessions_by_id);
  while (g_hash_table_iter_next (&iter, NULL, &value)) {
    WylSessionRegistryEntry *entry = value;
    if (entry->session == NULL) continue;
    g_autofree gchar *username = wyl_session_dup_username (entry->session);
    if (g_strcmp0 (username, subject) == 0) {
      wyl_session_revoke_human_private (entry->session);
      g_clear_object (&entry->session);
    }
  }
  g_mutex_unlock (&self->sessions_lock);
}

wyrelog_error_t
wyl_handle_user_preview (WylHandle *self, const gchar *subject, const gchar *actor,
    const WylTenantDeleteRuntime *runtime, WylUserDeletePreview *out)
{
  if (self == NULL || out == NULL) return WYRELOG_E_INVALID;
  g_auto (WylHumanLifecycleLease) lifecycle = wyl_handle_human_lifecycle_acquire (self);
  WylServiceAuthWriteLease *write = NULL;
  wyrelog_error_t rc = wyl_service_auth_authority_acquire_write (self->service_auth_authority, self, NULL, &write);
  gboolean admin = FALSE;
  if (rc == WYRELOG_E_OK) rc = runtime != NULL && runtime->authorize != NULL
      ? runtime->authorize (runtime->data,actor,&admin) : WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK && !admin) rc = WYRELOG_E_AUTH;
  if (rc == WYRELOG_E_OK) rc = wyl_policy_store_user_preview (self->policy_store, subject, out);
#ifdef WYL_HAS_FACT_STORE
  for (gsize i = 0; rc == WYRELOG_E_OK && self->fact_root != NULL && i < out->tenants->len; i++) {
    const gchar *tenant = g_ptr_array_index (out->tenants, i);
    g_autoptr (WylFactTenantAdmissionLease) admission = NULL;
    rc = wyl_fact_tenant_admission_acquire_write (self->fact_tenant_admission, tenant, NULL, &admission);
    WylFactGraphResolver resolver = {0};
    g_autofree gchar *manifest = NULL;
    if (rc == WYRELOG_E_OK) rc = wyl_fact_graph_resolver_open (self->fact_root, &resolver);
    if (rc == WYRELOG_E_OK) rc = wyl_fact_tenant_delete_manifest_prepare (&resolver, self->fact_root_writer_lease, tenant, &manifest);
    wyl_fact_graph_resolver_clear (&resolver);
    if (rc == WYRELOG_E_OK) {
      g_autoptr (GKeyFile) key = g_key_file_new ();
      if (!g_key_file_load_from_data (key,manifest,-1,G_KEY_FILE_NONE,NULL)) rc = WYRELOG_E_IO;
      gint count = g_key_file_get_integer (key,"root","count",NULL);
      for (gint j = 0; rc == WYRELOG_E_OK && j < count; j++) {
        g_autofree gchar *group = g_strdup_printf ("entry%d",j);
        g_autoptr (GError) error = NULL;
        guint64 bytes = g_key_file_get_uint64 (key,group,"size_bytes",&error);
        if (error != NULL || bytes > G_MAXUINT64-out->data_bytes) rc = WYRELOG_E_IO;
        else out->data_bytes += bytes;
      }
    }
  }
#endif
  if (write != NULL) {
    wyrelog_error_t release = wyl_service_auth_write_lease_release_terminal (&write);
    if (rc == WYRELOG_E_OK) rc = release;
  }
  return rc;
}

wyrelog_error_t
wyl_handle_user_mutate (WylHandle *self, const gchar *subject, const gchar *actor,
    const gchar *action, const gchar *request_id, const gchar *fingerprint,
    const WylTenantDeleteRuntime *runtime, WylUserOperation *out)
{
  if (self == NULL || runtime == NULL || runtime->authorize == NULL || runtime->validate == NULL
      || out == NULL || !wyl_policy_human_subject_is_valid (subject) || action == NULL) return WYRELOG_E_INVALID;
  wyl_user_operation_clear (out);
  g_auto (WylHumanLifecycleLease) lifecycle = wyl_handle_human_lifecycle_acquire (self);
  WylServiceAuthWriteLease *write = NULL;
  wyrelog_error_t rc = wyl_service_auth_authority_acquire_write (self->service_auth_authority, self, NULL, &write);
  if (rc != WYRELOG_E_OK) return rc;
  gboolean admin = FALSE;
  rc = runtime->authorize (runtime->data, actor, &admin);
  if (rc == WYRELOG_E_OK && !admin) rc = WYRELOG_E_AUTH;
  g_auto (WylUserOperation) prior = {0};
  gboolean retry = FALSE;
  if (rc == WYRELOG_E_OK) {
    rc = wyl_policy_store_user_operation_read (self->policy_store, request_id, &prior);
    if (rc == WYRELOG_E_OK) {
      if (g_strcmp0 (subject, prior.subject) || g_strcmp0 (actor, prior.actor)
          || g_strcmp0 (action, prior.action) || g_strcmp0 (fingerprint == NULL ? "" : fingerprint, prior.fingerprint))
        rc = WYRELOG_E_CONFLICT;
      else retry = TRUE;
    } else if (rc == WYRELOG_E_NOT_FOUND) rc = WYRELOG_E_OK;
  }
  g_auto (WylUserDeletePreview) preview = {0};
  g_autoptr (GPtrArray) children = g_ptr_array_new_with_free_func (wyl_user_child_free);
  if (rc == WYRELOG_E_OK && retry) {
    g_clear_pointer (&children, g_ptr_array_unref);
    rc = wyl_policy_store_user_children (self->policy_store, request_id, &children);
  } else if (rc == WYRELOG_E_OK && g_str_equal (action, "delete")) {
    rc = wyl_policy_store_user_preview (self->policy_store, subject, &preview);
    if (rc == WYRELOG_E_OK && (preview.unsealed[0] || preview.blockers[0])) {
      out->error_code = g_strdup (preview.unsealed[0] ? "user_delete_tenant_not_sealed" : "user_delete_tenant_in_use");
      out->summary = g_strdup (preview.unsealed[0] ? preview.unsealed : preview.blockers);
      rc = WYRELOG_E_POLICY;
    }
    if (rc == WYRELOG_E_OK && g_strcmp0 (preview.fingerprint, fingerprint)) {
      out->error_code = g_strdup ("user_delete_preview_stale"); rc = WYRELOG_E_CONFLICT;
    }
    for (gsize i = 0; rc == WYRELOG_E_OK && i < preview.tenants->len; i++) {
      WylTenantDeleteRecord *child = g_new0 (WylTenantDeleteRecord, 1);
      child->tenant = g_strdup (g_ptr_array_index (preview.tenants, i));
      gchar id[WYL_REQUEST_ID_STRING_BUF];
      rc = wyl_request_id_new (id, sizeof id);
      if (rc == WYRELOG_E_OK) child->request_id = g_strdup (id);
      g_ptr_array_add (children, child);
    }
  }
#ifdef WYL_HAS_FACT_STORE
  g_autoptr (GPtrArray) admissions = g_ptr_array_new_with_free_func ((GDestroyNotify) wyl_fact_tenant_admission_lease_cleanup);
  for (gsize i = 0; rc == WYRELOG_E_OK && i < children->len; i++) {
    WylTenantDeleteRecord *child = g_ptr_array_index (children, i);
    WylFactTenantAdmissionLease *admission = NULL;
    rc = wyl_fact_tenant_admission_acquire_write (self->fact_tenant_admission, child->tenant, NULL, &admission);
    if (rc == WYRELOG_E_OK) g_ptr_array_add (admissions, admission);
  }
  g_mutex_lock (&self->fact_replay_coordinator_lock);
#endif
  for (gsize i = 0; rc == WYRELOG_E_OK && !retry && i < children->len; i++) {
    WylTenantDeleteRecord *child = g_ptr_array_index (children, i);
    rc = wyl_policy_store_foreach_fact_graph (self->policy_store, child->tenant, handle_tenant_delete_evict, self);
#ifdef WYL_HAS_FACT_STORE
    if (rc == WYRELOG_E_OK && self->fact_root != NULL) {
      WylFactGraphResolver resolver = {0};
      rc = wyl_fact_graph_resolver_open (self->fact_root, &resolver);
      if (rc == WYRELOG_E_OK) rc = wyl_fact_tenant_delete_manifest_prepare (&resolver,
                self->fact_root_writer_lease, child->tenant, &child->manifest);
      wyl_fact_graph_resolver_clear (&resolver);
    }
#endif
    if (rc == WYRELOG_E_OK && child->manifest == NULL) child->manifest = g_strdup ("none");
    if (rc == WYRELOG_E_OK && runtime->checkpoint != NULL) rc = runtime->checkpoint ("user_child_prepared", runtime->data);
  }
  HandleUserMutation d = {self,subject,actor,action,request_id,fingerprint,runtime,children,out,NULL,NULL};
  gboolean committed = FALSE;
  if (rc == WYRELOG_E_OK && retry && !wyl_handle_engine_pair_is_poisoned (self)) {
    rc = runtime->validate (runtime->data);
    if (rc == WYRELOG_E_OK) {
      *out = prior;
      memset (&prior, 0, sizeof (prior));
      committed = TRUE;
    }
  } else if (rc == WYRELOG_E_OK) {
    g_autoptr (WylEngineSession) engine = wyl_engine_session_acquire (self);
    if (engine == NULL) rc = WYRELOG_E_BUSY;
    else {
      WylCommittedPublicationStage stage = WYL_COMMITTED_PUBLICATION_PRECOMMIT_REJECTED;
      rc = wyl_engine_session_run_committed_publication (engine, handle_user_mutation_body, &d,
              handle_user_mutation_verify, &d, NULL, NULL, &stage);
      committed = stage == WYL_COMMITTED_PUBLICATION_COMMIT_CONFIRMED;
      if (rc != WYRELOG_E_OK && stage == WYL_COMMITTED_PUBLICATION_COMMIT_AMBIGUOUS) {
        g_auto (WylUserOperation) durable = {0};
        if (wyl_policy_store_user_operation_read (self->policy_store, request_id, &durable) == WYRELOG_E_OK)
          committed = g_strcmp0 (durable.audit_id, out->audit_id) == 0;
      }
      if (rc != WYRELOG_E_OK && committed) {
        guint64 generation = 0;
        wyrelog_error_t repair = wyl_handle_policy_store_capture_generation (self, self->policy_store, &generation);
        if (repair == WYRELOG_E_OK) repair = wyl_engine_session_repair_committed_publication (engine,
                  write, self->policy_store, generation, handle_user_mutation_verify, &d);
        if (repair == WYRELOG_E_OK) rc = WYRELOG_E_OK;
      }
    }
  }
  g_clear_pointer (&d.published_children, g_ptr_array_unref);
  g_clear_pointer (&d.revocations, g_ptr_array_unref);
  out->committed = committed;
  /* Each child's revocations complete with that child's audit, below. */
  if (rc == WYRELOG_E_OK && committed)
    handle_complete_lifecycle_audits (self, request_id);
  if (committed && !g_str_equal (action, "create")) {
    handle_user_revoke_sessions (self, subject);
    for (gsize i=0; i<self->human_revocation_observers->len; i++) {
      WylHumanRevocationObserver *observer = g_ptr_array_index (self->human_revocation_observers,i);
      observer->callback (observer->data,subject);
    }
  }
  if (rc == WYRELOG_E_OK && runtime->checkpoint != NULL) rc = runtime->checkpoint ("after_user_commit", runtime->data);
  if (rc == WYRELOG_E_OK) {
    g_clear_pointer (&children, g_ptr_array_unref);
    rc = wyl_policy_store_user_children (self->policy_store, request_id, &children);
  }
  for (gsize i = 0; rc == WYRELOG_E_OK && i < children->len; i++) {
    WylTenantDeleteRecord *child = g_ptr_array_index (children, i);
    g_autoptr (WylAuditEvent) child_event = NULL;
    g_autofree gchar *child_summary = g_strdup_printf ("owner=%s;capacity=%s;removed=tenant,policy,graphs,schemas,quota,restore,credentials;rows=%" G_GUINT64_FORMAT,
            child->owner, child->capacity, child->removed_rows);
    if (wyl_audit_event_new_from_fields (child->audit_id, child->created_at_us,
        child->actor, "tenant_delete", child->tenant, child_summary, child->manifest,
        child->request_id, WYL_DECISION_ALLOW, &child_event) == WYRELOG_E_OK)
      wyl_audit_complete_authoritative_event (self, child_event);
    handle_complete_lifecycle_audits (self, child->request_id);
    rc = handle_tenant_delete_cleanup (self, child, runtime);
    if (rc == WYRELOG_E_OK && runtime->checkpoint != NULL) rc = runtime->checkpoint ("user_child_cleaned", runtime->data);
  }
  if (rc == WYRELOG_E_OK) {
    rc = wyl_policy_store_begin_mutation (self->policy_store);
    if (rc == WYRELOG_E_OK) {
      rc = wyl_policy_store_user_operation_complete (self->policy_store, request_id);
      if (rc == WYRELOG_E_OK) rc = wyl_policy_store_commit_mutation (self->policy_store);
      else wyl_policy_store_rollback_mutation (self->policy_store);
    }
  }
  if (rc == WYRELOG_E_OK) {
    g_autoptr (WylAuditEvent) event = NULL;
    g_autofree gchar *audit_action = g_strdup_printf ("user_%s", action);
    if (wyl_audit_event_new_from_fields (out->audit_id, out->created_at_us, actor, audit_action,
        subject, out->summary, out->fingerprint, request_id, WYL_DECISION_ALLOW, &event) == WYRELOG_E_OK)
      wyl_audit_complete_authoritative_event (self, event);
    out->complete = TRUE;
  }
#ifdef WYL_HAS_FACT_STORE
  g_mutex_unlock (&self->fact_replay_coordinator_lock);
  g_clear_pointer (&admissions, g_ptr_array_unref);
#endif
  wyrelog_error_t release = wyl_service_auth_write_lease_release_terminal (&write);
  return rc == WYRELOG_E_OK ? release : rc;
}
