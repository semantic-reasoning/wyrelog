/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "store-private.h"

#include <string.h>

#include "compound-private.h"
#include "legacy-store-identity-private.h"
#include "open-reservation-private.h"
#include "replay-scheduler-private.h"
#include "store-duckdb-config-test-seams-private.h"
#include "store-identity-private.h"
#include "wyrelog/wyl-log-private.h"

#define WYL_FACT_STORE_CONNECTION_ROLE 1
#include "store-connection-private.h"
#undef WYL_FACT_STORE_CONNECTION_ROLE

#if defined(WYL_TEST_HANDLE_SEAMS)
#include "store-test-seams-private.h"
#endif

/* Opaque even in non-secure builds so the store handle can carry the live
 * provisioned-pair bridge as a plain pointer (NULL everywhere but the secure
 * provisioned open). */
typedef struct WylSecureDuckdbBridge WylSecureDuckdbBridge;

#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
#include "fact/graph-locator-private.h"
#include "fact/secure-duckdb-bridge-private.h"

/* Bind the retained provisioning pair to a bounded namespace.  Defined in the
 * artifact namespace unit; declared here for the live provisioned open. */
extern wyrelog_error_t
wyl_fact_artifact_namespace_open_provisioned_pair_internal
  (WylFactGraphProvisionedPair * pair, WylFactArtifactNamespace ** out);
#endif

struct FactOpenReservationAdapter
{
  wyl_policy_store_t *policy_store;
  wyl_fact_store_t *store;
  gchar *owner_incarnation;
#if defined(WYL_TEST_HANDLE_SEAMS)
  guint refuse_skip;
  guint refuse_count;
#endif
};

struct wyl_fact_store_t
{
  duckdb_database db;
  duckdb_connection conn;
  GMutex lock;
  GThread *session_owner;
#ifdef WYL_TEST_HANDLE_SEAMS
  WylFactStoreBatchFault batch_fault;
#endif
  gchar *identity_tenant_id;
  gchar *identity_graph_id;
  gchar *identity_store_uuid;
  guint64 identity_format_version;
  guint64 identity_path_encoding_version;
  WylSecureDuckdbBridge *provisioned_bridge;
  WylFactOpenReservation *open_reservation;
  FactOpenReservationAdapter *open_reservation_adapter;
  WylFactResourceRecorder *resource_recorder;
  gboolean resource_open_recorded;
#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
  wyl_policy_store_t *physical_quota_policy;
  WylFactArtifactNamespace *physical_quota_namespace;
  WylFactArtifactMutationLease *physical_quota_lease;
  gboolean physical_quota_namespace_owned;
#endif
  enum
  {
    WYL_FACT_STORE_HEALTHY = 0,
    WYL_FACT_STORE_POISONED,
  } health;
#if defined(WYL_TEST_HANDLE_SEAMS)
  WylFactStoreForgetTransactionTestHook forget_transaction_test_hook;
  gpointer forget_transaction_test_hook_data;
  guint duckdb_configured_settings;
  gboolean duckdb_read_only;
  WylFactStorePhysicalQuotaFinishTestHook physical_quota_finish_test_hook;
  gpointer physical_quota_finish_test_hook_data;
  WylFactStoreTransactionTestHook transaction_test_hook;
  gpointer transaction_test_hook_data;
  WylFactStoreSessionAdmissionTestHook session_admission_test_hook;
  gpointer session_admission_test_hook_data;
  gboolean rename_metadata_value_column_once;
  guint test_session_admission_count;
  guint test_duckdb_call_count;
#endif
};

static WylFactStoreIdentityValidationTestHook identity_validation_test_hook;
static gpointer identity_validation_test_hook_data;
G_LOCK_DEFINE_STATIC (identity_validation_test_hook);
static GPrivate active_connection_session = G_PRIVATE_INIT (NULL);

static WylPolicyFactOpenReservationState
fact_open_policy_state (WylFactOpenReservationState state)
{
  switch (state) {
    case WYL_FACT_OPEN_RESERVATION_PENDING:
      return WYL_POLICY_FACT_OPEN_PENDING;
    case WYL_FACT_OPEN_RESERVATION_ACQUIRING:
      return WYL_POLICY_FACT_OPEN_ACQUIRING;
    case WYL_FACT_OPEN_RESERVATION_ACTIVE:
      return WYL_POLICY_FACT_OPEN_ACTIVE;
    case WYL_FACT_OPEN_RESERVATION_CLEANUP_PENDING:
      return WYL_POLICY_FACT_OPEN_CLEANUP_PENDING;
    case WYL_FACT_OPEN_RESERVATION_SETTLED:
      break;
  }
  return WYL_POLICY_FACT_OPEN_CLEANUP_PENDING;
}

#if defined(WYL_TEST_HANDLE_SEAMS)
static guint fact_open_reservation_refuse_skip;
static guint fact_open_reservation_refuse_count;
G_LOCK_DEFINE_STATIC (fact_open_reservation_refusal);

static gboolean
fact_open_reservation_refuse_for_test (FactOpenReservationAdapter *adapter)
{
  if (adapter->refuse_skip > 0) {
    adapter->refuse_skip--;
    return FALSE;
  }
  if (adapter->refuse_count == 0)
    return FALSE;
  if (adapter->refuse_count != G_MAXUINT)
    adapter->refuse_count--;
  return TRUE;
}
#endif

static wyrelog_error_t
fact_store_open_reservation_transition (gpointer user_data,
    const gchar *reservation_id, const gchar *owner,
    WylFactOpenReservationState expected, WylFactOpenReservationState target)
{
  FactOpenReservationAdapter *adapter = user_data;
  if (adapter == NULL || adapter->policy_store == NULL
      || adapter->owner_incarnation == NULL
      || g_strcmp0 (owner, adapter->owner_incarnation) != 0)
    return WYRELOG_E_INVALID;
#if defined(WYL_TEST_HANDLE_SEAMS)
  if (fact_open_reservation_refuse_for_test (adapter))
    return WYRELOG_E_BUSY;
#endif
  return wyl_policy_store_transition_fact_open (adapter->policy_store,
             reservation_id, owner, NULL, fact_open_policy_state (expected),
             fact_open_policy_state (target));
}

static wyrelog_error_t
fact_store_open_reservation_settle (gpointer user_data,
    const gchar *reservation_id, const gchar *owner)
{
  FactOpenReservationAdapter *adapter = user_data;
  if (adapter == NULL || adapter->policy_store == NULL)
    return WYRELOG_E_INVALID;
#if defined(WYL_TEST_HANDLE_SEAMS)
  if (fact_open_reservation_refuse_for_test (adapter))
    return WYRELOG_E_BUSY;
#endif
  return wyl_policy_store_settle_fact_open (adapter->policy_store,
             reservation_id, owner, NULL, TRUE);
}

static wyrelog_error_t
fact_store_release_native (wyl_fact_store_t *store, gboolean *out_released)
{
  if (store == NULL || out_released == NULL)
    return WYRELOG_E_INVALID;
  *out_released = FALSE;
  duckdb_disconnect (&store->conn);
  duckdb_close (&store->db);
  wyrelog_error_t rc = WYRELOG_E_OK;
#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
  if (store->provisioned_bridge != NULL) {
    rc = wyl_secure_duckdb_bridge_release_live (store->provisioned_bridge);
    store->provisioned_bridge = NULL;
  }
#endif
  *out_released = TRUE;
  return rc;
}

/* Keep the exclusive bridge lease alive after all shutdown checkpoint I/O. */
wyrelog_error_t
wyl_fact_store_recompute_physical_quota (wyl_fact_store_t *store,
    wyl_policy_store_t *policy, const WylPolicyGraphAuthorityRecord *expected,
    const gchar *actor, const gchar *request_id,
    WylPolicyFactPhysicalQuotaRecomputeResult *out_result)
{
  if (out_result != NULL)
    *out_result = (WylPolicyFactPhysicalQuotaRecomputeResult) { 0 };
  if (store == NULL || policy == NULL || expected == NULL || out_result == NULL)
    return WYRELOG_E_INVALID;
#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
  (void) actor; (void) request_id;
  return WYRELOG_E_POLICY;
#else
  g_mutex_lock (&store->lock);
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (store->health != WYL_FACT_STORE_HEALTHY || store->provisioned_bridge == NULL
      || store->physical_quota_namespace == NULL || store->physical_quota_lease == NULL
      || g_strcmp0 (store->identity_store_uuid, expected->store_uuid) != 0)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    duckdb_disconnect (&store->conn);
    duckdb_close (&store->db);
    rc = wyl_secure_duckdb_bridge_health (store->provisioned_bridge);
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_recompute_fact_physical_quota (policy, expected,
            store->physical_quota_namespace, store->physical_quota_lease,
            actor, request_id, out_result);
  g_mutex_unlock (&store->lock);
  return rc;
#endif
}

static wyrelog_error_t
fact_store_open_reservation_release (gpointer user_data,
    gboolean *out_released)
{
  FactOpenReservationAdapter *adapter = user_data;
  if (adapter == NULL)
    return WYRELOG_E_INVALID;
  return fact_store_release_native (adapter->store, out_released);
}

static void
fact_store_open_reservation_adapter_free (FactOpenReservationAdapter *adapter)
{
  if (adapter == NULL)
    return;
  g_free (adapter->owner_incarnation);
  g_free (adapter);
}

static void
fact_store_open_reservation_discard (WylFactOpenReservation *reservation)
{
  if (reservation == NULL)
    return;
  if (wyl_fact_open_reservation_get_state (reservation)
      == WYL_FACT_OPEN_RESERVATION_SETTLED)
    wyl_fact_open_reservation_free (reservation);
  else
    wyl_fact_open_reservation_abandon (reservation);
}

/* Retry an unwind step while it is refused with WYRELOG_E_BUSY, within the
 * budget the acquisition already waits out.  A BUSY refusal is another
 * thread's short policy transaction and ends on its own, so a retry normally
 * settles the row and releases the tenant's charge that abandoning would
 * leave behind.  Anything else is returned as it came: an E_IO from the same
 * race means the row's durable state is unknown, and one attempt is the
 * contract there.  |rc| is the result of the attempt already made, so a step
 * that succeeded first time costs nothing here.
 *
 * The sleep runs under whatever the caller holds -- the replay coordinator
 * lock when reached from a refresh -- as the acquisition's own retries
 * already do.  Inside the legacy open loop every attempt can spend this
 * budget on its unwind, so that loop's bound is about 1.9 s while the
 * connection stays busy, not 191 ms. */
static wyrelog_error_t
fact_store_open_reservation_retry_refused (WylFactOpenReservation *reservation,
    wyrelog_error_t (*step) (WylFactOpenReservation *), wyrelog_error_t rc)
{
  for (guint attempt = 0; rc == WYRELOG_E_BUSY
      && attempt < WYL_FACT_OPEN_RESERVATION_BUSY_RETRIES; attempt++) {
    g_usleep (WYL_FACT_OPEN_RESERVATION_BUSY_DELAY_US << MIN (attempt, 6u));
    rc = step (reservation);
  }
  return rc;
}

FactOpenReservationAdapter *
wyl_fact_store_open_reservation_begin (wyl_policy_store_t *policy_store,
    const gchar *tenant_id, const gchar *graph_id, const gchar *root_identity,
    const gchar *token_identity, WylFactOpenReservation **out_reservation,
    wyrelog_error_t *out_error)
{
  return wyl_fact_store_open_reservation_begin_observed (policy_store,
             tenant_id, graph_id, root_identity, token_identity, NULL,
             NULL, out_reservation, out_error);
}

FactOpenReservationAdapter *
wyl_fact_store_open_reservation_begin_observed
  (wyl_policy_store_t *policy_store,
    const gchar *tenant_id, const gchar *graph_id, const gchar *root_identity,
    const gchar *token_identity, WylFactResourceRecorder *resource_recorder,
    gboolean *out_quota_rejected,
    WylFactOpenReservation **out_reservation, wyrelog_error_t *out_error)
{
  if (out_reservation != NULL)
    *out_reservation = NULL;
  if (out_error != NULL)
    *out_error = WYRELOG_E_OK;
  if (out_quota_rejected != NULL)
    *out_quota_rejected = FALSE;
  if (policy_store == NULL || tenant_id == NULL || graph_id == NULL
      || root_identity == NULL || token_identity == NULL
      || out_reservation == NULL){
    if (out_error != NULL)
      *out_error = WYRELOG_E_INVALID;
    return NULL;
  }
  g_autofree gchar *owner = g_uuid_string_random ();
  g_autofree gchar *reservation_id = g_uuid_string_random ();
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (owner == NULL || reservation_id == NULL)
    rc = WYRELOG_E_NOMEM;
  else
    rc = wyl_policy_store_register_fact_open_owner (policy_store, owner);
  if (rc != WYRELOG_E_OK) {
    if (out_error != NULL)
      *out_error = rc;
    return NULL;
  }
  g_autofree gchar *persisted_id = NULL;
  gboolean quota_rejected = FALSE;
  rc = wyl_policy_store_reserve_fact_open_classified (policy_store,
          reservation_id, owner, tenant_id, graph_id, root_identity,
          token_identity, &quota_rejected, &persisted_id);
  if (rc != WYRELOG_E_OK) {
    if (quota_rejected && resource_recorder != NULL)
      wyl_fact_resource_recorder_record_quota_rejection (resource_recorder);
    if (out_quota_rejected != NULL)
      *out_quota_rejected = quota_rejected;
    (void) wyl_policy_store_retire_fact_open_owner (policy_store, owner);
    if (out_error != NULL)
      *out_error = rc;
    return NULL;
  }

  FactOpenReservationAdapter *adapter = g_new0 (FactOpenReservationAdapter, 1);
  adapter->policy_store = policy_store;
  adapter->owner_incarnation = g_steal_pointer (&owner);
#if defined(WYL_TEST_HANDLE_SEAMS)
  G_LOCK (fact_open_reservation_refusal);
  adapter->refuse_skip = fact_open_reservation_refuse_skip;
  adapter->refuse_count = fact_open_reservation_refuse_count;
  fact_open_reservation_refuse_skip = 0;
  fact_open_reservation_refuse_count = 0;
  G_UNLOCK (fact_open_reservation_refusal);
#endif
  WylFactOpenReservationCallbacks callbacks = {
    fact_store_open_reservation_transition,
    fact_store_open_reservation_settle,
    fact_store_open_reservation_release,
    adapter,
  };
  WylFactOpenReservation *reservation = wyl_fact_open_reservation_new
        (reservation_id, adapter->owner_incarnation, &callbacks);
  if (reservation == NULL) {
    (void) wyl_policy_store_transition_fact_open (policy_store, reservation_id,
        adapter->owner_incarnation, NULL, WYL_POLICY_FACT_OPEN_PENDING,
        WYL_POLICY_FACT_OPEN_CLEANUP_PENDING);
    (void) wyl_policy_store_settle_fact_open (policy_store, reservation_id,
        adapter->owner_incarnation, NULL, TRUE);
    wyl_policy_store_retire_fact_open_owner (policy_store,
        adapter->owner_incarnation);
    fact_store_open_reservation_adapter_free (adapter);
    if (out_error != NULL)
      *out_error = WYRELOG_E_NOMEM;
    return NULL;
  }
  rc = wyl_fact_open_reservation_begin_acquisition (reservation);
  if (rc != WYRELOG_E_OK) {
    wyrelog_error_t fail_rc = fact_store_open_reservation_retry_refused
          (reservation, wyl_fact_open_reservation_fail,
            wyl_fact_open_reservation_fail (reservation));
    fact_store_open_reservation_discard (reservation);
    wyl_policy_store_retire_fact_open_owner (policy_store,
        adapter->owner_incarnation);
    fact_store_open_reservation_adapter_free (adapter);
    if (out_error != NULL)
      *out_error = fail_rc != WYRELOG_E_OK ? fail_rc : rc;
    return NULL;
  }
  *out_reservation = reservation;
  return adapter;
}

void
wyl_fact_store_open_reservation_attach (wyl_fact_store_t *store,
    FactOpenReservationAdapter *adapter, WylFactOpenReservation *reservation)
{
  if (store == NULL || adapter == NULL || reservation == NULL)
    return;
  adapter->store = store;
  store->open_reservation_adapter = adapter;
  store->open_reservation = reservation;
}

void
wyl_fact_store_observe_open (wyl_fact_store_t *store,
    WylFactResourceRecorder *resource_recorder)
{
  if (store == NULL || resource_recorder == NULL
      || store->resource_open_recorded)
    return;
  store->resource_recorder =
      wyl_fact_resource_recorder_ref (resource_recorder);
  store->resource_open_recorded = TRUE;
  wyl_fact_resource_recorder_open_begin (resource_recorder);
}

#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
void
wyl_fact_store_attach_physical_quota_context
  (wyl_fact_store_t *store, wyl_policy_store_t *policy_store,
    WylFactArtifactNamespace *namespace_, WylFactArtifactMutationLease *lease)
{
  if (store == NULL)
    return;
  store->physical_quota_policy = policy_store;
  store->physical_quota_namespace = namespace_;
  store->physical_quota_lease = lease;
}

wyrelog_error_t
wyl_fact_store_reconcile_physical_quota (wyl_fact_store_t *store)
{
  if (store == NULL || store->physical_quota_policy == NULL)
    return WYRELOG_E_INVALID;
  return wyl_policy_store_reconcile_fact_physical_quota
           (store->physical_quota_policy, store->identity_tenant_id,
             store->identity_graph_id, store->physical_quota_namespace,
             store->physical_quota_lease);
}

void
wyl_fact_store_attach_physical_quota_policy
  (wyl_fact_store_t *store, wyl_policy_store_t *policy_store)
{
  if (store == NULL)
    return;
  store->physical_quota_policy = policy_store;
}
#endif

void
wyl_fact_store_open_reservation_abort (FactOpenReservationAdapter *adapter,
    WylFactOpenReservation *reservation)
{
  if (adapter == NULL)
    return;
  if (reservation != NULL) {
    (void) fact_store_open_reservation_retry_refused (reservation,
        wyl_fact_open_reservation_fail,
        wyl_fact_open_reservation_fail (reservation));
    fact_store_open_reservation_discard (reservation);
  }
  if (adapter->policy_store != NULL && adapter->owner_incarnation != NULL)
    (void) wyl_policy_store_retire_fact_open_owner (adapter->policy_store,
        adapter->owner_incarnation);
  fact_store_open_reservation_adapter_free (adapter);
}

#if defined(WYL_TEST_HANDLE_SEAMS)
static WylFactStoreDuckdbConfigSetting duckdb_config_failure =
    WYL_FACT_STORE_DUCKDB_CONFIG_NONE;
G_LOCK_DEFINE_STATIC (duckdb_config_failure);
#endif

static const gchar *
fact_store_duckdb_setting_name (WylFactStoreDuckdbConfigSetting setting)
{
  switch (setting) {
    case WYL_FACT_STORE_DUCKDB_CONFIG_THREADS:
      return "threads";
    case WYL_FACT_STORE_DUCKDB_CONFIG_ENABLE_EXTERNAL_ACCESS:
      return "enable_external_access";
    case WYL_FACT_STORE_DUCKDB_CONFIG_ALLOW_COMMUNITY_EXTENSIONS:
      return "allow_community_extensions";
    case WYL_FACT_STORE_DUCKDB_CONFIG_AUTOINSTALL_KNOWN_EXTENSIONS:
      return "autoinstall_known_extensions";
    case WYL_FACT_STORE_DUCKDB_CONFIG_AUTOLOAD_KNOWN_EXTENSIONS:
      return "autoload_known_extensions";
    case WYL_FACT_STORE_DUCKDB_CONFIG_ACCESS_MODE:
      return "access_mode";
    case WYL_FACT_STORE_DUCKDB_CONFIG_NONE:
      break;
  }
  return NULL;
}

static duckdb_state
fact_store_duckdb_set_config (duckdb_config config,
    WylFactStoreDuckdbConfigSetting setting, const gchar *value)
{
#if defined(WYL_TEST_HANDLE_SEAMS)
  gboolean fail = FALSE;
  G_LOCK (duckdb_config_failure);
  if (duckdb_config_failure == setting) {
    duckdb_config_failure = WYL_FACT_STORE_DUCKDB_CONFIG_NONE;
    fail = TRUE;
  }
  G_UNLOCK (duckdb_config_failure);
  if (fail)
    return DuckDBError;
#endif
  return duckdb_set_config (config, fact_store_duckdb_setting_name (setting),
             value);
}

static duckdb_state
fact_store_duckdb_apply_config (duckdb_config config,
    WylFactStoreDuckdbConfigSetting setting, const gchar *value,
    guint *configured_settings)
{
  duckdb_state state = fact_store_duckdb_set_config (config, setting, value);
  if (state == DuckDBSuccess && configured_settings != NULL)
    *configured_settings |= 1u << setting;
  return state;
}

static wyrelog_error_t
create_hardened_duckdb_config (gboolean read_only, duckdb_config *out_config,
    guint *out_configured_settings)
{
  duckdb_config config = NULL;

  *out_config = NULL;
  if (out_configured_settings != NULL)
    *out_configured_settings = 0;
  if (duckdb_create_config (&config) != DuckDBSuccess)
    return WYRELOG_E_IO;
  if (fact_store_duckdb_apply_config (config,
      WYL_FACT_STORE_DUCKDB_CONFIG_THREADS, "1", out_configured_settings)
      != DuckDBSuccess
      || fact_store_duckdb_apply_config (config,
      WYL_FACT_STORE_DUCKDB_CONFIG_ENABLE_EXTERNAL_ACCESS, "false",
      out_configured_settings)
      != DuckDBSuccess
      || fact_store_duckdb_apply_config (config,
      WYL_FACT_STORE_DUCKDB_CONFIG_ALLOW_COMMUNITY_EXTENSIONS, "false",
      out_configured_settings)
      != DuckDBSuccess
      || fact_store_duckdb_apply_config (config,
      WYL_FACT_STORE_DUCKDB_CONFIG_AUTOINSTALL_KNOWN_EXTENSIONS, "false",
      out_configured_settings)
      != DuckDBSuccess
      || fact_store_duckdb_apply_config (config,
      WYL_FACT_STORE_DUCKDB_CONFIG_AUTOLOAD_KNOWN_EXTENSIONS, "false",
      out_configured_settings)
      != DuckDBSuccess
      || (read_only && fact_store_duckdb_apply_config (config,
      WYL_FACT_STORE_DUCKDB_CONFIG_ACCESS_MODE, "READ_ONLY",
      out_configured_settings)
      != DuckDBSuccess)) {
    duckdb_destroy_config (&config);
    return WYRELOG_E_IO;
  }
  *out_config = config;
  return WYRELOG_E_OK;
}

#if defined(WYL_TEST_HANDLE_SEAMS)
void
wyl_fact_store_open_reservation_refuse_transitions_once_for_test (guint skip,
    guint count)
{
  G_LOCK (fact_open_reservation_refusal);
  fact_open_reservation_refuse_skip = skip;
  fact_open_reservation_refuse_count = count;
  G_UNLOCK (fact_open_reservation_refusal);
}

void
wyl_fact_store_refuse_open_reservation_transitions_for_test
  (wyl_fact_store_t *store, guint skip, guint count)
{
  if (store == NULL || store->open_reservation_adapter == NULL)
    return;
  store->open_reservation_adapter->refuse_skip = skip;
  store->open_reservation_adapter->refuse_count = count;
}

void
wyl_fact_store_duckdb_config_fail_once_for_test
  (WylFactStoreDuckdbConfigSetting setting)
{
  G_LOCK (duckdb_config_failure);
  duckdb_config_failure = setting;
  G_UNLOCK (duckdb_config_failure);
}

wyrelog_error_t
wyl_fact_store_duckdb_config_get_for_test (wyl_fact_store_t *store,
    WylFactStoreDuckdbConfigSetting setting, gchar **out_value)
{
  if (out_value != NULL)
    *out_value = NULL;
  const gchar *name = fact_store_duckdb_setting_name (setting);
  if (store == NULL || name == NULL || out_value == NULL)
    return WYRELOG_E_INVALID;

  if ((store->duckdb_configured_settings & (1u << setting)) == 0)
    return WYRELOG_E_IO;
  if (setting == WYL_FACT_STORE_DUCKDB_CONFIG_THREADS)
    *out_value = g_strdup ("1");
  else if (setting == WYL_FACT_STORE_DUCKDB_CONFIG_ACCESS_MODE)
    *out_value = g_strdup (store->duckdb_read_only ? "read_only" : "read_write");
  else
    *out_value = g_strdup ("false");
  return WYRELOG_E_OK;
}
#endif

static wyrelog_error_t
open_duckdb_with_thread_budget (const gchar *path, duckdb_database *out_db,
    guint *out_configured_settings)
{
  duckdb_config config = NULL;
  char *error = NULL;
  const gchar *effective_path = path;

  if (out_db != NULL)
    *out_db = NULL;
  if (path != NULL && g_strcmp0 (path, ":memory:") == 0)
    effective_path = NULL;

  if (create_hardened_duckdb_config (FALSE, &config, out_configured_settings)
      != WYRELOG_E_OK)
    return WYRELOG_E_IO;
  if (duckdb_open_ext (effective_path, out_db, config, &error) != DuckDBSuccess) {
    if (out_db != NULL && *out_db != NULL)
      duckdb_close (out_db);
    duckdb_destroy_config (&config);
    if (error != NULL)
      duckdb_free (error);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_config (&config);
  if (error != NULL)
    duckdb_free (error);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
open_duckdb_identified (const gchar *path, gboolean read_only,
    duckdb_database *out_db, guint *out_configured_settings)
{
  duckdb_config config = NULL;
  char *error = NULL;

  *out_db = NULL;
  if (create_hardened_duckdb_config (read_only, &config,
      out_configured_settings) != WYRELOG_E_OK)
    return WYRELOG_E_IO;
  if (duckdb_open_ext (path, out_db, config, &error) != DuckDBSuccess) {
    if (*out_db != NULL)
      duckdb_close (out_db);
    duckdb_destroy_config (&config);
    if (error != NULL)
      duckdb_free (error);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_config (&config);
  if (error != NULL)
    duckdb_free (error);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
exec_sql (duckdb_connection conn, const gchar *sql)
{
  duckdb_result result = { 0 };
  if (duckdb_query (conn, sql, &result) != DuckDBSuccess) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

static void
append_duckdb_identifier (GString *out, const gchar *identifier)
{
  g_string_append_c (out, '"');
  for (const gchar * p = identifier; p != NULL && *p != '\0'; p++) {
    if (*p == '"')
      g_string_append_c (out, '"');
    g_string_append_c (out, *p);
  }
  g_string_append_c (out, '"');
}

static gchar *
hex_identifier (const gchar *prefix, const gchar *value)
{
  g_autoptr (GString) out = g_string_new (prefix);
  if (value == NULL)
    return g_string_free (g_steal_pointer (&out), FALSE);
  for (const gchar * p = value; *p != '\0'; p++)
    g_string_append_printf (out, "_%02x", (guchar) * p);
  return g_string_free (g_steal_pointer (&out), FALSE);
}

static const gchar *
duckdb_type_for_column (const gchar *column_type)
{
  if (g_strcmp0 (column_type, "symbol") == 0
      || g_strcmp0 (column_type, "string") == 0)
    return "VARCHAR";
  if (g_strcmp0 (column_type, "int64") == 0)
    return "BIGINT";
  if (g_strcmp0 (column_type, "bool") == 0)
    return "BOOLEAN";
  if (g_strcmp0 (column_type, "compound_ref") == 0)
    return "BIGINT";
  return NULL;
}

static gboolean
value_matches_column (const wyl_fact_value_t *value,
    const wyl_policy_fact_relation_schema_column_t *column)
{
  /* The logical tuple store is fixed-width and cannot encode NULLs. */
  if (value->type == WYL_FACT_VALUE_NULL)
    return FALSE;
  if (g_strcmp0 (column->column_type, "symbol") == 0)
    return value->type == WYL_FACT_VALUE_SYMBOL && value->as.text != NULL;
  if (g_strcmp0 (column->column_type, "string") == 0)
    return value->type == WYL_FACT_VALUE_STRING && value->as.text != NULL;
  if (g_strcmp0 (column->column_type, "int64") == 0)
    return value->type == WYL_FACT_VALUE_INT64;
  if (g_strcmp0 (column->column_type, "bool") == 0)
    return value->type == WYL_FACT_VALUE_BOOL;
  if (g_strcmp0 (column->column_type, "compound_ref") == 0)
    return value->type == WYL_FACT_VALUE_COMPOUND_REF;
  return FALSE;
}

static wyrelog_error_t
validate_schema_shape (const wyl_policy_fact_relation_schema_options_t *schema)
{
  if (schema == NULL || schema->tenant_id == NULL || schema->graph_id == NULL
      || schema->namespace_id == NULL || schema->relation_name == NULL
      || schema->schema_version == 0 || schema->columns == NULL
      || schema->n_columns == 0)
    return WYRELOG_E_INVALID;
  for (gsize i = 0; i < schema->n_columns; i++) {
    if (schema->columns[i].column_name == NULL
        || duckdb_type_for_column (schema->columns[i].column_type) == NULL)
      return WYRELOG_E_INVALID;
  }
  return WYRELOG_E_OK;
}

/* The op a batch records in fact_batches. */
static const gchar *
batch_op_name (const wyl_fact_store_batch_t *batch)
{
  switch (batch->op) {
    case WYL_FACT_STORE_OP_RETRACT:
      return "retract";
    case WYL_FACT_STORE_OP_UPDATE:
      return "update";
    case WYL_FACT_STORE_OP_ASSERT:
    default:
      return "assert";
  }
}

/* Does row |i| of |batch| retract?  An update retracts its first
 * n_retract_rows rows and asserts the rest. */
static gboolean
batch_row_retracts (const wyl_fact_store_batch_t *batch, gsize i)
{
  if (batch->op == WYL_FACT_STORE_OP_UPDATE)
    return i < batch->n_retract_rows;
  return batch->op == WYL_FACT_STORE_OP_RETRACT;
}

static wyrelog_error_t
validate_batch_shape (const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch)
{
  wyrelog_error_t rc = validate_schema_shape (schema);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (batch == NULL || batch->batch_id == NULL || batch->batch_id[0] == '\0'
      || batch->tenant_id == NULL || batch->graph_id == NULL
      || batch->namespace_id == NULL || batch->relation_name == NULL
      || batch->schema_version == 0 || batch->idempotency_key == NULL
      || batch->idempotency_key[0] == '\0' || batch->rows == NULL
      || batch->n_rows == 0)
    return WYRELOG_E_INVALID;
  if (batch->op != WYL_FACT_STORE_OP_ASSERT
      && batch->op != WYL_FACT_STORE_OP_RETRACT
      && batch->op != WYL_FACT_STORE_OP_UPDATE)
    return WYRELOG_E_INVALID;
  if (batch->op == WYL_FACT_STORE_OP_UPDATE
      ? batch->n_retract_rows > batch->n_rows : batch->n_retract_rows != 0)
    return WYRELOG_E_INVALID;
  if (g_strcmp0 (schema->tenant_id, batch->tenant_id) != 0
      || g_strcmp0 (schema->graph_id, batch->graph_id) != 0
      || g_strcmp0 (schema->namespace_id, batch->namespace_id) != 0
      || g_strcmp0 (schema->relation_name, batch->relation_name) != 0
      || schema->schema_version != batch->schema_version)
    return WYRELOG_E_POLICY;
  for (gsize i = 0; i < batch->n_rows; i++) {
    const wyl_fact_row_t *row = &batch->rows[i];
    if (row->values == NULL || row->n_values != schema->n_columns)
      return WYRELOG_E_POLICY;
    for (gsize j = 0; j < schema->n_columns; j++) {
      if (!value_matches_column (&row->values[j], &schema->columns[j]))
        return WYRELOG_E_POLICY;
    }
  }
  return WYRELOG_E_OK;
}

gchar *
wyl_fact_store_batch_content_hash
  (const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch)
{
  g_autoptr (GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  if (checksum == NULL)
    return NULL;
  g_checksum_update (checksum, (const guchar *) batch->tenant_id, -1);
  g_checksum_update (checksum, (const guchar *) "\0", 1);
  g_checksum_update (checksum, (const guchar *) batch->graph_id, -1);
  g_checksum_update (checksum, (const guchar *) "\0", 1);
  g_checksum_update (checksum, (const guchar *) batch->namespace_id, -1);
  g_checksum_update (checksum, (const guchar *) "\0", 1);
  g_checksum_update (checksum, (const guchar *) batch->relation_name, -1);
  g_checksum_update (checksum, (const guchar *) "\0", 1);
  g_checksum_update (checksum, (const guchar *) &batch->schema_version,
      sizeof (batch->schema_version));
  g_checksum_update (checksum, (const guchar *) &batch->op, sizeof (batch->op));
  /* Only an update carries the boundary, and only an update hashes it: the
   * hash of an assert or retract batch is the stored fingerprint of every
   * batch already committed, so it must not move.  The op bytes above
   * already keep an update's hash apart from either. */
  if (batch->op == WYL_FACT_STORE_OP_UPDATE) {
    guint64 n_retract_rows = batch->n_retract_rows;
    g_checksum_update (checksum, (const guchar *) &n_retract_rows,
        sizeof (n_retract_rows));
  }
  for (gsize i = 0; i < batch->n_rows; i++) {
    for (gsize j = 0; j < schema->n_columns; j++) {
      const wyl_fact_value_t *value = &batch->rows[i].values[j];
      g_checksum_update (checksum, (const guchar *) &value->type,
          sizeof (value->type));
      switch (value->type) {
        case WYL_FACT_VALUE_NULL:
          break;
        case WYL_FACT_VALUE_SYMBOL:
        case WYL_FACT_VALUE_STRING:
          g_checksum_update (checksum, (const guchar *) value->as.text, -1);
          break;
        case WYL_FACT_VALUE_INT64:
          g_checksum_update (checksum, (const guchar *) &value->as.int64_value,
              sizeof (value->as.int64_value));
          break;
        case WYL_FACT_VALUE_BOOL:
          g_checksum_update (checksum, (const guchar *) &value->as.bool_value,
              sizeof (value->as.bool_value));
          break;
        case WYL_FACT_VALUE_COMPOUND_REF:
          g_checksum_update (checksum, (const guchar *) &value->as.compound_ref,
              sizeof (value->as.compound_ref));
          break;
      }
      g_checksum_update (checksum, (const guchar *) "\0", 1);
    }
  }
  return g_strdup (g_checksum_get_string (checksum));
}

static wyrelog_error_t
table_exists_unlocked (wyl_fact_store_t *store, const gchar *table_name,
    gboolean *out_exists)
{
  duckdb_prepared_statement stmt = NULL;
  duckdb_result result = { 0 };

  if (store == NULL || table_name == NULL || out_exists == NULL)
    return WYRELOG_E_INVALID;
  *out_exists = FALSE;
  static const gchar *sql =
      "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = ?;";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    /* duckdb_prepare allocates the statement even when it fails: the
     * object carries the error text.  duckdb.h:1892 requires destroying
     * it anyway. */
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_bind_varchar (stmt, 1, table_name) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  *out_exists = duckdb_value_int64 (&result, 0, 0) > 0;
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
reject_audit_database_unlocked (wyl_fact_store_t *store)
{
  gboolean has_audit_events = FALSE;
  gboolean has_fact_metadata = FALSE;
  wyrelog_error_t rc = table_exists_unlocked (store, "audit_events",
          &has_audit_events);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = table_exists_unlocked (store, "fact_store_metadata", &has_fact_metadata);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (has_audit_events)
    return WYRELOG_E_POLICY;
  if (!has_fact_metadata)
    return WYRELOG_E_OK;

  duckdb_result result = { 0 };
  if (duckdb_query (store->conn,
      "SELECT value FROM fact_store_metadata WHERE key = 'store_kind';",
      &result) != DuckDBSuccess) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  if (duckdb_row_count (&result) != 1) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_POLICY;
  }
  gchar *store_kind = duckdb_value_varchar (&result, 0, 0);
  gboolean valid = g_strcmp0 (store_kind, "wyrelog.fact") == 0;
  duckdb_free (store_kind);
  duckdb_destroy_result (&result);
  return valid ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t
validate_store_scope_unlocked (wyl_fact_store_t *store, const gchar *tenant_id,
    const gchar *graph_id, gboolean bind_if_empty)
{
  if (store->identity_tenant_id != NULL)
    return g_strcmp0 (store->identity_tenant_id, tenant_id) == 0
           && g_strcmp0 (store->identity_graph_id, graph_id) == 0 ?
           WYRELOG_E_OK : WYRELOG_E_POLICY;

  gboolean has_fact_metadata = FALSE;
  wyrelog_error_t rc = table_exists_unlocked (store, "fact_store_metadata",
          &has_fact_metadata);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (!has_fact_metadata)
    return WYRELOG_E_POLICY;
  return wyl_fact_legacy_identity_validate_unlocked (store->conn, tenant_id,
             graph_id, bind_if_empty, WYL_FACT_LEGACY_IDENTITY_BIND_STORE);
}

void wyl_fact_store_identity_set_validation_test_hook
  (WylFactStoreIdentityValidationTestHook hook, gpointer user_data)
{
  G_LOCK (identity_validation_test_hook);
  identity_validation_test_hook = hook;
  identity_validation_test_hook_data = user_data;
  G_UNLOCK (identity_validation_test_hook);
}

#if defined(WYL_TEST_HANDLE_SEAMS)
void
wyl_fact_store_set_forget_transaction_test_hook (wyl_fact_store_t *store,
    WylFactStoreForgetTransactionTestHook hook, gpointer user_data)
{
  if (store == NULL)
    return;
  g_mutex_lock (&store->lock);
  store->forget_transaction_test_hook = hook;
  store->forget_transaction_test_hook_data = user_data;
  g_mutex_unlock (&store->lock);
}

static wyrelog_error_t
forget_transaction_test_hook_unlocked (wyl_fact_store_t *store,
    WylFactStoreForgetTransactionTestPhase phase)
{
  if (store->forget_transaction_test_hook == NULL)
    return WYRELOG_E_OK;
  return store->forget_transaction_test_hook (phase,
             store->forget_transaction_test_hook_data);
}
#endif

static gboolean
fact_identity_bind_param (duckdb_prepared_statement statement, idx_t index,
    const WylFactStoreIdentityCell *cell)
{
  switch (cell->type) {
    case WYL_FACT_STORE_IDENTITY_CELL_NULL:
      return duckdb_bind_null (statement, index) == DuckDBSuccess;
    case WYL_FACT_STORE_IDENTITY_CELL_INT64:
      return duckdb_bind_int64 (statement, index, cell->as.int64_value)
             == DuckDBSuccess;
    case WYL_FACT_STORE_IDENTITY_CELL_BYTES:
      return cell->as.bytes.data != NULL
             && duckdb_bind_varchar_length (statement, index,
                 (const gchar *) cell->as.bytes.data, cell->as.bytes.length)
             == DuckDBSuccess;
  }
  return FALSE;
}

static duckdb_state
bind_optional_varchar (duckdb_prepared_statement statement, idx_t index,
    const gchar *value)
{
  return value == NULL ? duckdb_bind_null (statement, index) :
         duckdb_bind_varchar (statement, index, value);
}

static wyrelog_error_t
fact_identity_execute (gpointer context, const gchar *sql,
    const WylFactStoreIdentityCell *params, gsize n_params,
    WylFactStoreIdentityRowFunc row_func, gpointer row_data, guint64 *out_rows)
{
  wyl_fact_store_t *store = context;
  duckdb_prepared_statement statement = NULL;
  duckdb_result result = { 0 };
  if (out_rows != NULL)
    *out_rows = 0;
  if (store == NULL || sql == NULL || out_rows == NULL
      || (n_params != 0 && params == NULL)
      || duckdb_prepare (store->conn, sql, &statement) != DuckDBSuccess) {
    duckdb_destroy_prepare (&statement);
    return WYRELOG_E_IO;
  }
  for (gsize i = 0; i < n_params; i++)
    if (!fact_identity_bind_param (statement, i + 1, &params[i])) {
      duckdb_destroy_prepare (&statement);
      return WYRELOG_E_IO;
    }
  if (duckdb_execute_prepared (statement, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&statement);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&statement);

  idx_t n_rows = duckdb_row_count (&result);
  idx_t n_columns = duckdb_column_count (&result);
  *out_rows = n_rows;
  idx_t chunk_count = duckdb_result_chunk_count (result);
  gboolean keep_going = TRUE;
  for (idx_t chunk_index = 0;
      chunk_index < chunk_count && row_func != NULL && keep_going;
      chunk_index++) {
    duckdb_data_chunk chunk = duckdb_result_get_chunk (result, chunk_index);
    if (chunk == NULL) {
      duckdb_destroy_result (&result);
      return WYRELOG_E_IO;
    }
    idx_t chunk_size = duckdb_data_chunk_get_size (chunk);
    for (idx_t row = 0; row < chunk_size && keep_going; row++) {
      WylFactStoreIdentityCell *cells =
          g_try_new0 (WylFactStoreIdentityCell, n_columns);
      if (n_columns != 0 && cells == NULL) {
        duckdb_destroy_data_chunk (&chunk);
        duckdb_destroy_result (&result);
        return WYRELOG_E_NOMEM;
      }
      gboolean valid = TRUE;
      for (idx_t column = 0; column < n_columns; column++) {
        duckdb_vector vector = duckdb_data_chunk_get_vector (chunk, column);
        uint64_t *validity = duckdb_vector_get_validity (vector);
        if (validity != NULL && !duckdb_validity_row_is_valid (validity, row)) {
          cells[column].type = WYL_FACT_STORE_IDENTITY_CELL_NULL;
          continue;
        }
        duckdb_type type = duckdb_column_type (&result, column);
        if (type == DUCKDB_TYPE_BIGINT) {
          const gint64 *values = duckdb_vector_get_data (vector);
          cells[column].type = WYL_FACT_STORE_IDENTITY_CELL_INT64;
          cells[column].as.int64_value = values[row];
        } else if (type == DUCKDB_TYPE_VARCHAR || type == DUCKDB_TYPE_BLOB) {
          duckdb_string_t *values = duckdb_vector_get_data (vector);
          cells[column].type = WYL_FACT_STORE_IDENTITY_CELL_BYTES;
          cells[column].as.bytes.data = (const guint8 *)
              duckdb_string_t_data (&values[row]);
          cells[column].as.bytes.length = duckdb_string_t_length (values[row]);
        } else {
          valid = FALSE;
          break;
        }
      }
      keep_going = valid && row_func (cells, n_columns, row_data);
      g_free (cells);
    }
    duckdb_destroy_data_chunk (&chunk);
  }
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

/* The column lists of fact_batches and fact_event_log, shared by the fresh
 * CREATE TABLE and by the #1103 rebuild that converges a migrated store's
 * fact_batches to the current shape.  One definition each, for the reason given above
 * FACT_FORGET_INTENT_COLUMNS below: a rebuild that restated the columns could
 * silently drop the primary key, the UNIQUE, the op CHECK -- or, for
 * fact_event_log, the foreign key that is the whole reason the rebuild exists.
 * Keeping the FOREIGN KEY inside the shared macro means the rebuild's recreate
 * and the fresh DDL are textually the same string, so it cannot drift away.
 *
 * logical_bytes carries the batch's logical fact-byte cost, so a quota settle
 * can recover what a committed batch consumed after a restart instead of only
 * from the committing call's return value (#1013).  Distinct from the physical
 * artifact inventory of #622, which measures storage rather than fact payload.
 * fact_batches.op admits 'update' for a batch that retracts and asserts rows
 * of one relation in one commit (#1344).  fact_event_log.op does not: each
 * event row records the one thing it did, so an update batch writes 'retract'
 * and 'assert' events, never an 'update' one.
 *
 * The rationale lives here rather than inside the macro so the macro body stays
 * string literals only, the shape the forget boundary test pins. */
#define FACT_BATCHES_COLUMNS \
  "  batch_id VARCHAR PRIMARY KEY," \
  "  tenant_id VARCHAR NOT NULL," \
  "  graph_id VARCHAR NOT NULL," \
  "  namespace_id VARCHAR NOT NULL," \
  "  relation_name VARCHAR NOT NULL," \
  "  schema_version BIGINT NOT NULL," \
  "  source VARCHAR," \
  "  request_id VARCHAR," \
  "  idempotency_key VARCHAR NOT NULL UNIQUE," \
  "  op VARCHAR NOT NULL CHECK (op IN ('assert', 'retract', 'update'))," \
  "  row_count BIGINT NOT NULL," \
  "  logical_bytes BIGINT NOT NULL," \
  "  content_hash VARCHAR NOT NULL," \
  "  created_at_us BIGINT NOT NULL"

/* The same fourteen names, in the same order, for the explicit
 * INSERT (...) SELECT ... of the rebuild and for its equality proof.  Never
 * SELECT *: a migrated store carries logical_bytes last (ADD COLUMN appends)
 * while this list carries it third from last, and DuckDB compares an
 * EXCEPT positionally rather than refusing the mismatch -- measured to return
 * a false empty difference on one shape and a spurious one on another.  The
 * names are what make the proof mean anything. */
#define FACT_BATCHES_COLUMN_NAMES \
  "batch_id, tenant_id, graph_id, namespace_id, relation_name, " \
  "schema_version, source, request_id, idempotency_key, op, row_count, " \
  "logical_bytes, content_hash, created_at_us"

/* How many columns the two macros above account for.  C cannot count the items
 * of a string macro, so the convergence migration compares the live table
 * against this and refuses rather than copying a subset; the macro-consistency
 * gate pins it to the macro's actual length so it cannot drift into agreeing
 * with the wrong number. */
#define FACT_BATCHES_COLUMN_COUNT 14

#define FACT_EVENT_LOG_COLUMNS \
  "  seq BIGINT PRIMARY KEY," \
  "  batch_id VARCHAR NOT NULL," \
  "  tenant_id VARCHAR NOT NULL," \
  "  graph_id VARCHAR NOT NULL," \
  "  namespace_id VARCHAR NOT NULL," \
  "  relation_name VARCHAR NOT NULL," \
  "  schema_version BIGINT NOT NULL," \
  "  op VARCHAR NOT NULL CHECK (op IN ('assert', 'retract'))," \
  "  created_at_us BIGINT NOT NULL," \
  "  valid BOOLEAN NOT NULL," \
  "  FOREIGN KEY (batch_id) REFERENCES fact_batches (batch_id)"

/* fact_event_log without the foreign key, for the staging table that carries
 * its rows across the window where the real table must not exist.  The staging
 * table is data-only ballast and never becomes a real table, so it is the one
 * place a keyless copy is correct. */
#define FACT_EVENT_LOG_STAGE_COLUMNS \
  "  seq BIGINT," \
  "  batch_id VARCHAR," \
  "  tenant_id VARCHAR," \
  "  graph_id VARCHAR," \
  "  namespace_id VARCHAR," \
  "  relation_name VARCHAR," \
  "  schema_version BIGINT," \
  "  op VARCHAR," \
  "  created_at_us BIGINT," \
  "  valid BOOLEAN"

#define FACT_EVENT_LOG_COLUMN_NAMES \
  "seq, batch_id, tenant_id, graph_id, namespace_id, relation_name, " \
  "schema_version, op, created_at_us, valid"

/* The column list of fact_forget_intent, shared by CREATE TABLE and by the
 * rebuild that widens its state CHECK.  One definition: a rebuild that
 * restated the columns could silently drop the primary key or a constraint,
 * which is exactly what CREATE TABLE AS SELECT does. */
#define FACT_FORGET_INTENT_COLUMNS \
  "  op_uuid         VARCHAR PRIMARY KEY," \
  "  batch_id        VARCHAR NOT NULL," \
  "  tenant_id       VARCHAR NOT NULL," \
  "  graph_id        VARCHAR NOT NULL," \
  "  namespace_id    VARCHAR NOT NULL," \
  "  relation_name   VARCHAR NOT NULL," \
  "  schema_version  BIGINT NOT NULL," \
  "  projection_table VARCHAR NOT NULL," \
  "  content_hash    VARCHAR NOT NULL," \
  "  idempotency_key VARCHAR NOT NULL," \
  "  operator        VARCHAR NOT NULL," \
  "  reason          VARCHAR NOT NULL," \
  "  rows_purged     BIGINT NOT NULL," \
  "  state           VARCHAR NOT NULL " \
  "    CHECK (state IN ('PENDING', 'COMPLETED', 'QUARANTINED'))," \
  "  created_at_us   BIGINT NOT NULL," \
  "  completed_at_us BIGINT," \
  "  actor_subject_id VARCHAR," \
  "  request_id      VARCHAR," \
  "  operator_annotation VARCHAR"

/* Keep macro expansion outside the migration transaction's lexical scope.
 * The boundary tests also pin FACT_FORGET_INTENT_COLUMNS to string literals,
 * so changing the shared schema cannot introduce transaction-owner code. */
static const gchar fact_forget_intent_rebuild_sql[] =
    "DROP TABLE IF EXISTS fact_forget_intent_rebuild;"
    "CREATE TABLE fact_forget_intent_rebuild ("
    FACT_FORGET_INTENT_COLUMNS ");"
    "INSERT INTO fact_forget_intent_rebuild ("
    "op_uuid, batch_id, tenant_id, graph_id, namespace_id, relation_name, "
    "schema_version, projection_table, content_hash, idempotency_key, "
    "operator, reason, rows_purged, state, created_at_us, completed_at_us, "
    "actor_subject_id, request_id, operator_annotation) "
    "SELECT op_uuid, batch_id, tenant_id, graph_id, namespace_id, "
    "relation_name, schema_version, projection_table, content_hash, "
    "idempotency_key, operator, reason, rows_purged, state, created_at_us, "
    "completed_at_us, actor_subject_id, request_id, operator_annotation "
    "FROM fact_forget_intent;";

/* Converge a migrated store's fact_batches.logical_bytes to NOT NULL (#1103).
 *
 * DuckDB closes every direct route for a table that others depend on, as
 * measured on 2.0.0: ADD COLUMN with NOT NULL and SET NOT NULL both refuse a
 * table with dependents, DROP CONSTRAINT is not implemented, and DROP TABLE
 * refuses while fact_event_log's foreign key references fact_batches.  (2.0
 * accepts ADD COLUMN ... NOT NULL on a table nothing depends on; 1.5.5
 * refused any constraint.)  What is open is rebuilding both tables, because
 * dropping fact_event_log removes the dependency that blocks the others.
 *
 * Phase A is purely additive: every destructive statement is in phase B, after
 * both equality proofs have passed against the original tables.  Neither real
 * table is ever produced by CREATE TABLE AS SELECT -- fact_batches_rebuild is
 * created from the shared FACT_BATCHES_COLUMNS and renamed into place (RENAME
 * preserves PRIMARY KEY, UNIQUE, CHECK and NOT NULL, measured on 2.0.0), and
 * fact_event_log is recreated from the shared FACT_EVENT_LOG_COLUMNS so its
 * foreign key resolves against the new table.  Only fact_event_log_stage is
 * keyless, and it never becomes a real table.
 *
 * The head drops are defensive rather than the recovery mechanism, exactly as
 * for fact_forget_intent above: DDL participates in the transaction, so a
 * rollback leaves no orphan and a crash is rolled back from the WAL on reopen.
 */
static const gchar fact_batches_logical_bytes_stage_sql[] =
    "DROP TABLE IF EXISTS fact_batches_rebuild;"
    "DROP TABLE IF EXISTS fact_event_log_stage;"
    "CREATE TABLE fact_event_log_stage (" FACT_EVENT_LOG_STAGE_COLUMNS ");"
    "INSERT INTO fact_event_log_stage (" FACT_EVENT_LOG_COLUMN_NAMES ") "
    "SELECT " FACT_EVENT_LOG_COLUMN_NAMES " FROM fact_event_log;"
    "CREATE TABLE fact_batches_rebuild (" FACT_BATCHES_COLUMNS ");"
    "INSERT INTO fact_batches_rebuild (" FACT_BATCHES_COLUMN_NAMES ") "
    "SELECT " FACT_BATCHES_COLUMN_NAMES " FROM fact_batches;";

/* EXCEPT is set-based and blind to duplicate multiplicity, so each proof also
 * compares COUNT(*).  fact_event_log_stage is deliberately keyless, so for it
 * that conjunct is what makes the proof bag-exact rather than merely
 * set-exact.
 *
 * Both halves run in phase A, while the originals still exist.  Proving the
 * stage copy only against the table recreated from it in phase B would prove
 * nothing at all: by then the original fact_event_log is gone, so a stage copy
 * that had silently taken no rows would compare equal to an empty recreated
 * table and the audit trail would be lost with the proof passing. */
static const gchar fact_batches_logical_bytes_proof_sql[] =
    "SELECT CASE WHEN ("
    "  (SELECT COUNT(*) FROM ("
    "     SELECT " FACT_BATCHES_COLUMN_NAMES " FROM fact_batches"
    "     EXCEPT SELECT " FACT_BATCHES_COLUMN_NAMES
    "     FROM fact_batches_rebuild)) = 0"
    "  AND (SELECT COUNT(*) FROM ("
    "     SELECT " FACT_BATCHES_COLUMN_NAMES " FROM fact_batches_rebuild"
    "     EXCEPT SELECT " FACT_BATCHES_COLUMN_NAMES " FROM fact_batches)) = 0"
    "  AND (SELECT COUNT(*) FROM fact_batches)"
    "      = (SELECT COUNT(*) FROM fact_batches_rebuild)"
    ") THEN 1 ELSE error('fact_batches rebuild lost rows') END;"
    "SELECT CASE WHEN ("
    "  (SELECT COUNT(*) FROM ("
    "     SELECT " FACT_EVENT_LOG_COLUMN_NAMES " FROM fact_event_log"
    "     EXCEPT SELECT " FACT_EVENT_LOG_COLUMN_NAMES
    "     FROM fact_event_log_stage)) = 0"
    "  AND (SELECT COUNT(*) FROM ("
    "     SELECT " FACT_EVENT_LOG_COLUMN_NAMES " FROM fact_event_log_stage"
    "     EXCEPT SELECT " FACT_EVENT_LOG_COLUMN_NAMES
    "     FROM fact_event_log)) = 0"
    "  AND (SELECT COUNT(*) FROM fact_event_log)"
    "      = (SELECT COUNT(*) FROM fact_event_log_stage)"
    ") THEN 1 ELSE error('fact_event_log stage copy lost rows') END;";

static const gchar fact_batches_logical_bytes_swap_sql[] =
    "DROP TABLE fact_event_log;"
    "DROP TABLE fact_batches;"
    "ALTER TABLE fact_batches_rebuild RENAME TO fact_batches;"
    "CREATE TABLE fact_event_log (" FACT_EVENT_LOG_COLUMNS ");"
    "INSERT INTO fact_event_log (" FACT_EVENT_LOG_COLUMN_NAMES ") "
    "SELECT " FACT_EVENT_LOG_COLUMN_NAMES " FROM fact_event_log_stage;";

static const gchar fact_event_log_logical_bytes_proof_sql[] =
    "SELECT CASE WHEN ("
    "  (SELECT COUNT(*) FROM ("
    "     SELECT " FACT_EVENT_LOG_COLUMN_NAMES " FROM fact_event_log"
    "     EXCEPT SELECT " FACT_EVENT_LOG_COLUMN_NAMES
    "     FROM fact_event_log_stage)) = 0"
    "  AND (SELECT COUNT(*) FROM ("
    "     SELECT " FACT_EVENT_LOG_COLUMN_NAMES " FROM fact_event_log_stage"
    "     EXCEPT SELECT " FACT_EVENT_LOG_COLUMN_NAMES
    "     FROM fact_event_log)) = 0"
    "  AND (SELECT COUNT(*) FROM fact_event_log)"
    "      = (SELECT COUNT(*) FROM fact_event_log_stage)"
    ") THEN 1 ELSE error('fact_event_log rebuild lost rows') END;";

static void
fact_identity_validation_barrier (gpointer context)
{
  wyl_fact_store_t *store = context;
  WylFactStoreIdentityValidationTestHook hook = NULL;
  gpointer hook_data = NULL;
  G_LOCK (identity_validation_test_hook);
  hook = identity_validation_test_hook;
  hook_data = identity_validation_test_hook_data;
  identity_validation_test_hook = NULL;
  identity_validation_test_hook_data = NULL;
  G_UNLOCK (identity_validation_test_hook);
  if (hook != NULL)
    hook (store->db, hook_data);
}

wyrelog_error_t
wyl_fact_store_open_identified (const gchar *path,
    const WylFactStoreIdentity *identity, WylFactStoreIdentityOpenMode mode,
    WylFactStoreIdentityResult *out_result, wyl_fact_store_t **out_store)
{
  if (out_store != NULL)
    *out_store = NULL;
  if (out_result != NULL)
    *out_result = WYL_FACT_STORE_IDENTITY_RESULT_NONE;
  if (path == NULL || path[0] == '\0' || out_store == NULL
      || out_result == NULL
      || !wyl_fact_store_identity_input_is_valid (identity)
      || !wyl_fact_store_identity_mode_is_valid (mode))
    return WYRELOG_E_INVALID;

  wyl_fact_store_identity_process_guard_lock ();
  wyl_fact_store_t *self = g_new0 (wyl_fact_store_t, 1);
  guint *configured_settings = NULL;
#if defined(WYL_TEST_HANDLE_SEAMS)
  configured_settings = &self->duckdb_configured_settings;
  self->duckdb_read_only =
      mode == WYL_FACT_STORE_IDENTITY_VALIDATE_ONLY;
#endif
  wyrelog_error_t rc = open_duckdb_identified (path,
          mode == WYL_FACT_STORE_IDENTITY_VALIDATE_ONLY, &self->db,
          configured_settings);
  if (rc != WYRELOG_E_OK) {
    *out_result = WYL_FACT_STORE_IDENTITY_RESULT_OPEN;
    g_free (self);
    wyl_fact_store_identity_process_guard_unlock ();
    return rc;
  }
  if (duckdb_connect (self->db, &self->conn) != DuckDBSuccess) {
    *out_result = WYL_FACT_STORE_IDENTITY_RESULT_OPEN;
    duckdb_close (&self->db);
    g_free (self);
    wyl_fact_store_identity_process_guard_unlock ();
    return WYRELOG_E_IO;
  }
  g_mutex_init (&self->lock);
  WylFactStoreIdentityExecutor executor = {
    self, fact_identity_execute, fact_identity_validation_barrier
  };
  rc = wyl_fact_store_identity_execute (&executor, identity, mode, out_result);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_close (self);
    wyl_fact_store_identity_process_guard_unlock ();
    return rc;
  }

  self->identity_tenant_id = g_strdup (identity->tenant_id);
  self->identity_graph_id = g_strdup (identity->graph_id);
  self->identity_store_uuid = g_strdup (identity->store_uuid);
  self->identity_format_version = identity->format_version;
  self->identity_path_encoding_version = identity->path_encoding_version;
  *out_store = self;
  wyl_fact_store_identity_process_guard_unlock ();
  return WYRELOG_E_OK;
}

#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
wyrelog_error_t
wyl_fact_store_open_provisioned_pair (WylFactGraphProvisionedPair *pair,
    const WylFactStoreIdentity *identity, gboolean writable,
    wyl_fact_store_t **out_store)
{
  if (out_store != NULL)
    *out_store = NULL;
  if (pair == NULL || out_store == NULL
      || !wyl_fact_store_identity_input_is_valid (identity))
    return WYRELOG_E_INVALID;

  wyl_fact_store_identity_process_guard_lock ();
  WylFactArtifactNamespace *namespace_ = NULL;
  wyrelog_error_t rc =
      wyl_fact_artifact_namespace_open_provisioned_pair_internal (pair,
          &namespace_);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_identity_process_guard_unlock ();
    return rc;
  }

  /* Build a live bounded instance and hand back the C-API handle.  The bridge
   * keeps only the lease + health; the store owns the instance and closes it. */
  WylSecureDuckdbBridge *bridge = NULL;
  duckdb_database db = NULL;
  duckdb_connection conn = NULL;
  rc = wyl_secure_duckdb_bridge_open_live_pair (namespace_, writable, &bridge,
          &db, &conn);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_namespace_free (namespace_);
    wyl_fact_store_identity_process_guard_unlock ();
    return rc;
  }

  wyl_fact_store_t *self = g_new0 (wyl_fact_store_t, 1);
  self->db = db;
  self->conn = conn;
  self->provisioned_bridge = bridge;
  self->physical_quota_namespace = namespace_;
  self->physical_quota_lease =
      wyl_secure_duckdb_bridge_authority_lease (bridge);
  self->physical_quota_namespace_owned = TRUE;
  g_mutex_init (&self->lock);
  rc = reject_audit_database_unlocked (self);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_close (self);
    wyl_fact_store_identity_process_guard_unlock ();
    return rc;
  }

  WylFactStoreIdentityExecutor executor = {
    self, fact_identity_execute, fact_identity_validation_barrier
  };
  WylFactStoreIdentityResult identity_result;
  rc = wyl_fact_store_identity_execute (&executor, identity,
          WYL_FACT_STORE_IDENTITY_VALIDATE_ONLY, &identity_result);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_close (self);
    wyl_fact_store_identity_process_guard_unlock ();
    return rc;
  }
  self->identity_tenant_id = g_strdup (identity->tenant_id);
  self->identity_graph_id = g_strdup (identity->graph_id);
  self->identity_store_uuid = g_strdup (identity->store_uuid);
  self->identity_format_version = identity->format_version;
  self->identity_path_encoding_version = identity->path_encoding_version;
  *out_store = self;
  wyl_fact_store_identity_process_guard_unlock ();
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_open_provisioned_namespace_with_lease
  (WylFactArtifactNamespace *namespace_, WylFactArtifactMutationLease *lease,
    const WylFactStoreIdentity *identity, gboolean writable,
    wyl_fact_store_t **out_store)
{
  if (out_store != NULL)
    *out_store = NULL;
  if (namespace_ == NULL || lease == NULL || out_store == NULL
      || !wyl_fact_store_identity_input_is_valid (identity))
    return WYRELOG_E_INVALID;

  wyl_fact_store_identity_process_guard_lock ();
  WylSecureDuckdbBridge *bridge = NULL;
  duckdb_database db = NULL;
  duckdb_connection conn = NULL;
  wyrelog_error_t rc = wyl_secure_duckdb_bridge_open_live_with_lease (
    namespace_, lease, writable, &bridge, &db, &conn);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_identity_process_guard_unlock ();
    return rc;
  }

  wyl_fact_store_t *self = g_new0 (wyl_fact_store_t, 1);
  self->db = db;
  self->conn = conn;
  self->provisioned_bridge = bridge;
  self->physical_quota_namespace = namespace_;
  self->physical_quota_lease =
      wyl_secure_duckdb_bridge_authority_lease (bridge);
  g_mutex_init (&self->lock);
  rc = reject_audit_database_unlocked (self);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_close (self);
    wyl_fact_store_identity_process_guard_unlock ();
    return rc;
  }
  WylFactStoreIdentityExecutor executor = {
    self, fact_identity_execute, fact_identity_validation_barrier
  };
  WylFactStoreIdentityResult identity_result;
  rc = wyl_fact_store_identity_execute (&executor, identity,
          WYL_FACT_STORE_IDENTITY_VALIDATE_ONLY, &identity_result);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_close (self);
    wyl_fact_store_identity_process_guard_unlock ();
    return rc;
  }
  self->identity_tenant_id = g_strdup (identity->tenant_id);
  self->identity_graph_id = g_strdup (identity->graph_id);
  self->identity_store_uuid = g_strdup (identity->store_uuid);
  self->identity_format_version = identity->format_version;
  self->identity_path_encoding_version = identity->path_encoding_version;
  *out_store = self;
  wyl_fact_store_identity_process_guard_unlock ();
  return WYRELOG_E_OK;
}
#endif

wyrelog_error_t
wyl_fact_store_open (const gchar *path, wyl_fact_store_t **out_store)
{
  if (out_store == NULL)
    return WYRELOG_E_INVALID;
  *out_store = NULL;

  wyl_fact_store_t *self = g_new0 (wyl_fact_store_t, 1);
  guint *configured_settings = NULL;
#if defined(WYL_TEST_HANDLE_SEAMS)
  configured_settings = &self->duckdb_configured_settings;
#endif
  if (open_duckdb_with_thread_budget (path, &self->db, configured_settings)
      != WYRELOG_E_OK) {
    g_free (self);
    return WYRELOG_E_IO;
  }
  if (duckdb_connect (self->db, &self->conn) != DuckDBSuccess) {
    duckdb_close (&self->db);
    g_free (self);
    return WYRELOG_E_INTERNAL;
  }
  g_mutex_init (&self->lock);
  wyrelog_error_t rc = reject_audit_database_unlocked (self);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_close (self);
    return rc;
  }
  *out_store = self;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
fact_store_close_checked (wyl_fact_store_t *store, gboolean forced)
{
  if (store == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (store->open_reservation != NULL) {
    rc = wyl_fact_open_reservation_close (store->open_reservation);
    if (wyl_fact_open_reservation_get_state (store->open_reservation)
        != WYL_FACT_OPEN_RESERVATION_SETTLED) {
      if (!forced)
        return rc;
      /* The void close is the last caller this reservation will have, so
       * it spends the unwind budget itself before giving the row up. */
      rc = fact_store_open_reservation_retry_refused
            (store->open_reservation, wyl_fact_open_reservation_close, rc);
    }
    if (wyl_fact_open_reservation_get_state (store->open_reservation)
        != WYL_FACT_OPEN_RESERVATION_SETTLED) {
      /* The void cleanup API has no caller that can retry the durable row.
       * Release native resources exactly once, then discard the local retry
       * context.  The row remains charged for recovery. */
      wyrelog_error_t release_rc =
          wyl_fact_open_reservation_release_native (store->open_reservation);
      if (rc == WYRELOG_E_OK)
        rc = release_rc;
      g_clear_pointer (&store->open_reservation,
          wyl_fact_open_reservation_abandon);
    } else {
      g_clear_pointer (&store->open_reservation,
          wyl_fact_open_reservation_free);
    }
    if (store->open_reservation_adapter != NULL) {
      wyrelog_error_t retire_rc = wyl_policy_store_retire_fact_open_owner
            (store->open_reservation_adapter->policy_store,
              store->open_reservation_adapter->owner_incarnation);
      if (rc == WYRELOG_E_OK)
        rc = retire_rc;
      fact_store_open_reservation_adapter_free
        (store->open_reservation_adapter);
      store->open_reservation_adapter = NULL;
    }
  } else {
    gboolean released = FALSE;
    rc = fact_store_release_native (store, &released);
    if (!released)
      return rc;
  }
  if (store->resource_open_recorded) {
    wyl_fact_resource_recorder_open_end (store->resource_recorder);
    store->resource_open_recorded = FALSE;
  }
  g_clear_pointer (&store->resource_recorder,
      wyl_fact_resource_recorder_unref);
  g_mutex_clear (&store->lock);
  g_free (store->identity_tenant_id);
  g_free (store->identity_graph_id);
  g_free (store->identity_store_uuid);
#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
  if (store->physical_quota_namespace_owned)
    wyl_fact_artifact_namespace_free (store->physical_quota_namespace);
#endif
  g_free (store);
  return rc;
}

wyrelog_error_t
wyl_fact_store_close_checked (wyl_fact_store_t *store)
{
  return fact_store_close_checked (store, FALSE);
}

wyrelog_error_t
wyl_fact_store_close_final (wyl_fact_store_t *store)
{
  return fact_store_close_checked (store, TRUE);
}

void
wyl_fact_store_close (wyl_fact_store_t *store)
{
  (void) fact_store_close_checked (store, TRUE);
}

wyrelog_error_t
wyl_fact_store_connection_session_begin (wyl_fact_store_t *store,
    WylFactStoreConnectionSession *session)
{
  if (session != NULL)
    memset (session, 0, sizeof (*session));
  if (store == NULL || session == NULL)
    return WYRELOG_E_INVALID;
  WylFactStoreConnectionSession *active =
      g_private_get (&active_connection_session);
  if (active != NULL)
    return WYRELOG_E_INTERNAL;
#if defined(WYL_TEST_HANDLE_SEAMS)
  if (!g_mutex_trylock (&store->lock)) {
    if (store->session_admission_test_hook != NULL)
      store->session_admission_test_hook
        (store->session_admission_test_hook_data);
    g_mutex_lock (&store->lock);
  }
#else
  g_mutex_lock (&store->lock);
#endif
  if (store->health == WYL_FACT_STORE_POISONED) {
    g_mutex_unlock (&store->lock);
    return WYRELOG_E_INTERNAL;
  }
  if (store->session_owner != NULL) {
    g_mutex_unlock (&store->lock);
    return WYRELOG_E_INTERNAL;
  }
  session->store = store;
  session->connection = store->conn;
  session->owner = g_thread_self ();
  session->held = TRUE;
  store->session_owner = session->owner;
  g_private_set (&active_connection_session, session);
#if defined(WYL_TEST_HANDLE_SEAMS)
  store->test_session_admission_count++;
#endif
  return WYRELOG_E_OK;
}

static gboolean
connection_session_is_current (const WylFactStoreConnectionSession *session)
{
  return session != NULL && session->held && session->store != NULL
         && session->owner == g_thread_self ()
         && session->store->session_owner == session->owner
         && g_private_get (&active_connection_session) == session;
}

duckdb_connection
wyl_fact_store_connection_session_get
  (const WylFactStoreConnectionSession *session)
{
  return connection_session_is_current (session) ? session->connection : NULL;
}

void
wyl_fact_store_connection_session_end (WylFactStoreConnectionSession *session)
{
  if (session == NULL || !session->held)
    return;
  wyl_fact_store_t *store = session->store;
  g_return_if_fail (connection_session_is_current (session));
  store->session_owner = NULL;
  memset (session, 0, sizeof (*session));
  g_private_set (&active_connection_session, NULL);
  g_mutex_unlock (&store->lock);
}

wyrelog_error_t
wyl_fact_store_validate_scope (wyl_fact_store_t *store,
    const gchar *expected_tenant_id, const gchar *expected_graph_id)
{
  if (store == NULL || expected_tenant_id == NULL
      || expected_tenant_id[0] == '\0' || expected_graph_id == NULL
      || expected_graph_id[0] == '\0')
    return WYRELOG_E_INVALID;

  WylFactStoreConnectionSession session = { 0 };
  wyrelog_error_t rc = wyl_fact_store_connection_session_begin (store,
          &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = validate_store_scope_unlocked (store, expected_tenant_id,
            expected_graph_id, FALSE);
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

/* transaction_test_hook_unlocked casts positionally between these two
 * enumerations, so a kind appended to one and not the other would silently
 * misroute every hook at and past that index.  Guarded like the cast
 * itself: the test-seam enumeration only exists in that build. */
#if defined(WYL_TEST_HANDLE_SEAMS)
G_STATIC_ASSERT ((int) WYL_FACT_STORE_TRANSACTION_LOGICAL_BYTES_MIGRATION
    == (int) WYL_FACT_STORE_TRANSACTION_TEST_LOGICAL_BYTES_MIGRATION);
G_STATIC_ASSERT ((int) WYL_FACT_STORE_TRANSACTION_SCHEMA_MIGRATION
    == (int) WYL_FACT_STORE_TRANSACTION_TEST_SCHEMA_MIGRATION);
#endif

static wyrelog_error_t
transaction_test_hook_unlocked (wyl_fact_store_t *store,
    WylFactStoreTransactionKind kind, WylFactStoreTransactionPhase phase)
{
#if defined(WYL_TEST_HANDLE_SEAMS)
  if (store->transaction_test_hook != NULL)
    return store->transaction_test_hook ((WylFactStoreTransactionTestKind) kind,
               (WylFactStoreTransactionTestPhase) phase,
               store->transaction_test_hook_data);
#else
  (void) store;
  (void) kind;
  (void) phase;
#endif
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_transaction_begin (WylFactStoreConnectionSession *session,
    WylFactStoreTransactionKind kind, WylFactStoreTransaction *transaction)
{
  if (transaction != NULL)
    memset (transaction, 0, sizeof (*transaction));
  if (!connection_session_is_current (session) || transaction == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = exec_sql (session->connection,
          "BEGIN TRANSACTION;");
  if (rc != WYRELOG_E_OK)
    return rc;
  transaction->session = session;
  transaction->kind = kind;
  transaction->open = TRUE;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_transaction_finish (WylFactStoreTransaction *transaction,
    wyrelog_error_t primary_rc)
{
  if (transaction == NULL || !transaction->open
      || !connection_session_is_current (transaction->session))
    return primary_rc;
  wyl_fact_store_t *store = transaction->session->store;
  duckdb_connection connection = transaction->session->connection;
  if (primary_rc == WYRELOG_E_OK) {
    primary_rc = transaction_test_hook_unlocked (store, transaction->kind,
            WYL_FACT_STORE_TRANSACTION_BEFORE_COMMIT);
    if (primary_rc == WYRELOG_E_OK) {
      primary_rc = exec_sql (connection, "COMMIT;");
      transaction->commit_outcome_unknown = primary_rc != WYRELOG_E_OK;
    }
    if (primary_rc == WYRELOG_E_OK) {
      transaction->open = FALSE;
      return WYRELOG_E_OK;
    }
  }

  wyrelog_error_t rollback_rc = transaction_test_hook_unlocked (store,
          transaction->kind, WYL_FACT_STORE_TRANSACTION_BEFORE_ROLLBACK);
  if (rollback_rc == WYRELOG_E_OK)
    rollback_rc = exec_sql (connection, "ROLLBACK;");
  transaction->open = FALSE;
  if (rollback_rc != WYRELOG_E_OK) {
    store->health = WYL_FACT_STORE_POISONED;
    if (transaction->kind == WYL_FACT_STORE_TRANSACTION_FORGET_COMPLETE)
      WYL_LOG_ERROR (WYL_LOG_SECTION_IO,
          "fact forget transaction rollback failed");
    else
      WYL_LOG_ERROR (WYL_LOG_SECTION_IO,
          "fact store transaction rollback failed");
    return WYRELOG_E_INTERNAL;
  }
  return primary_rc;
}

#if defined(WYL_TEST_HANDLE_SEAMS)
void
wyl_fact_store_test_set_transaction_hook (wyl_fact_store_t *store,
    WylFactStoreTransactionTestHook hook, gpointer user_data)
{
  if (store == NULL)
    return;
  g_mutex_lock (&store->lock);
  store->transaction_test_hook = hook;
  store->transaction_test_hook_data = user_data;
  g_mutex_unlock (&store->lock);
}

void
wyl_fact_store_set_physical_quota_finish_hook_for_test (wyl_fact_store_t *store,
    WylFactStorePhysicalQuotaFinishTestHook hook, gpointer user_data)
{
  if (store == NULL)
    return;
  g_mutex_lock (&store->lock);
  store->physical_quota_finish_test_hook = hook;
  store->physical_quota_finish_test_hook_data = user_data;
  g_mutex_unlock (&store->lock);
}

void
wyl_fact_store_test_set_session_admission_hook (wyl_fact_store_t *store,
    WylFactStoreSessionAdmissionTestHook hook, gpointer user_data)
{
  if (store == NULL)
    return;
  g_mutex_lock (&store->lock);
  store->session_admission_test_hook = hook;
  store->session_admission_test_hook_data = user_data;
  g_mutex_unlock (&store->lock);
}

gboolean
wyl_fact_store_test_try_lock (wyl_fact_store_t *store)
{
  if (store == NULL || !g_mutex_trylock (&store->lock))
    return FALSE;
  g_mutex_unlock (&store->lock);
  return TRUE;
}

guint
wyl_fact_store_test_session_admission_count (wyl_fact_store_t *store)
{
  if (store == NULL)
    return 0;
  g_mutex_lock (&store->lock);
  guint count = store->test_session_admission_count;
  g_mutex_unlock (&store->lock);
  return count;
}

guint
wyl_fact_store_test_duckdb_call_count (wyl_fact_store_t *store)
{
  if (store == NULL)
    return 0;
  g_mutex_lock (&store->lock);
  guint count = store->test_duckdb_call_count;
  g_mutex_unlock (&store->lock);
  return count;
}

wyrelog_error_t
wyl_fact_store_test_exec_sql (wyl_fact_store_t *store, const gchar *sql)
{
  if (sql == NULL)
    return WYRELOG_E_INVALID;
  WylFactStoreConnectionSession session = { 0 };
  wyrelog_error_t rc = wyl_fact_store_connection_session_begin (store,
          &session);
  if (rc == WYRELOG_E_OK) {
    store->test_duckdb_call_count++;
    rc = exec_sql (wyl_fact_store_connection_session_get (&session), sql);
  }
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

wyrelog_error_t
wyl_fact_store_test_query_int64 (wyl_fact_store_t *store, const gchar *sql,
    gint64 *out_value)
{
  if (out_value != NULL)
    *out_value = 0;
  if (sql == NULL || out_value == NULL)
    return WYRELOG_E_INVALID;
  WylFactStoreConnectionSession session = { 0 };
  wyrelog_error_t rc = wyl_fact_store_connection_session_begin (store,
          &session);
  duckdb_result result = { 0 };
  if (rc == WYRELOG_E_OK) {
    store->test_duckdb_call_count++;
    if (duckdb_query (wyl_fact_store_connection_session_get (&session), sql,
        &result) != DuckDBSuccess)
      rc = WYRELOG_E_IO;
  }
  if (rc == WYRELOG_E_OK && duckdb_row_count (&result) != 1)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK)
    *out_value = duckdb_value_int64 (&result, 0, 0);
  duckdb_destroy_result (&result);
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

wyrelog_error_t
wyl_fact_store_test_query_text (wyl_fact_store_t *store, const gchar *sql,
    gchar **out_value)
{
  if (out_value != NULL)
    *out_value = NULL;
  if (sql == NULL || out_value == NULL)
    return WYRELOG_E_INVALID;
  WylFactStoreConnectionSession session = { 0 };
  wyrelog_error_t rc = wyl_fact_store_connection_session_begin (store,
          &session);
  duckdb_result result = { 0 };
  if (rc == WYRELOG_E_OK) {
    store->test_duckdb_call_count++;
    if (duckdb_query (wyl_fact_store_connection_session_get (&session), sql,
        &result) != DuckDBSuccess)
      rc = WYRELOG_E_IO;
  }
  if (rc == WYRELOG_E_OK && duckdb_row_count (&result) != 1)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK) {
    gchar *value = duckdb_value_varchar (&result, 0, 0);
    *out_value = g_strdup (value);
    duckdb_free (value);
    if (*out_value == NULL)
      rc = WYRELOG_E_NOMEM;
  }
  duckdb_destroy_result (&result);
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

void
wyl_fact_store_test_arm_metadata_value_column_rename_once
  (wyl_fact_store_t *store)
{
  if (store == NULL)
    return;
  g_mutex_lock (&store->lock);
  store->rename_metadata_value_column_once = TRUE;
  g_mutex_unlock (&store->lock);
}

static wyrelog_error_t
rename_metadata_value_column_once_unlocked (wyl_fact_store_t *store)
{
  if (!store->rename_metadata_value_column_once)
    return WYRELOG_E_OK;
  store->rename_metadata_value_column_once = FALSE;
  return exec_sql (store->conn,
             "ALTER TABLE fact_store_metadata RENAME COLUMN value TO value_x;");
}
#endif

/* Has this store's fact_batches already been converged to the current shape?
 *
 * Two properties, by design: they are the ones the fresh DDL and an older
 * store can disagree about, and they are what the rebuild establishes.
 * logical_bytes must be NOT NULL, which the ALTER-based migration cannot give
 * it (#1103), and the op CHECK must admit 'update', which a store created
 * before #1344 refuses.  The CHECK is matched by its text, the only place
 * DuckDB exposes it.  A store that already has both does no work at all here
 * -- not even a BEGIN -- which is what keeps this off the cost of every
 * subsequent open.
 *
 * database_name <> 'temp' excludes a same-named temp table, whose schema_name
 * is also 'main'.  Nothing in the tree creates one today; the qualification
 * costs nothing and removes the question.  Not current_database(): the
 * hardened configuration the secure DuckDB bridge opens rejects that function,
 * so a probe built on it fails closed on every open of a bridge store. */
static wyrelog_error_t
fact_batches_shape_is_current (wyl_fact_store_t *store,
    gboolean *out_current)
{
  *out_current = FALSE;
  duckdb_prepared_statement stmt = NULL;
  static const gchar *sql =
      "SELECT 1 FROM duckdb_columns() "
      "WHERE database_name <> 'temp' "
      "AND schema_name = 'main' "
      "AND table_name = 'fact_batches' "
      "AND column_name = 'logical_bytes' "
      "AND NOT is_nullable "
      "AND EXISTS (SELECT 1 FROM duckdb_constraints() "
      "  WHERE database_name <> 'temp' "
      "  AND schema_name = 'main' "
      "  AND table_name = 'fact_batches' "
      "  AND constraint_type = 'CHECK' "
      "  AND list_contains(constraint_column_names, 'op') "
      "  AND constraint_text LIKE '%''update''%');";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_result result = { 0 };
  if (duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  *out_current = duckdb_row_count (&result) > 0;
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

/* Count, before any transaction is opened, the data conditions a real store can
 * reach that the rebuild cannot survive -- so that refusing leaves the store
 * provably untouched.
 *
 * These two are not the only way the rebuild can abort.  The rule is that
 * every constraint the recreated tables declare must already hold, and any row
 * violating one of the others fails the same way: the transaction rolls back,
 * the store is unchanged, and the finish: log line names the migration.  They
 * are singled out because they are the two a store can plausibly be carrying
 * already, and because their engine-level diagnostics are the misleading
 * ones.
 *
 * out_columns is not a data condition at all: it reports how many columns
 * fact_batches actually has, so the caller can refuse a table wider than the
 * column list the rebuild copies.  It is counted here only because it shares
 * the statement.
 *
 * Both data conditions would otherwise surface as a constraint violation from
 * deep inside the rebuild, flattened by exec_sql to WYRELOG_E_IO and carrying
 * a DuckDB message that names the wrong row -- measured, for the orphan case,
 * to name a batch_id that is present rather than the one that is missing.
 *
 * Assumes fact_batches.logical_bytes exists, which the CREATE TABLE and ALTER
 * blocks of wyl_fact_store_create_schema have both already guaranteed by the
 * time this runs. */
static wyrelog_error_t
fact_batches_logical_bytes_blockers (wyl_fact_store_t *store,
    gint64 *out_unrecorded, gint64 *out_orphans, gint64 *out_columns)
{
  *out_unrecorded = 0;
  *out_orphans = 0;
  *out_columns = 0;
  duckdb_prepared_statement stmt = NULL;
  static const gchar *sql =
      "SELECT (SELECT COUNT(*) FROM fact_batches "
      "        WHERE logical_bytes IS NULL), "
      "       (SELECT COUNT(*) FROM fact_event_log e "
      "        WHERE NOT EXISTS (SELECT 1 FROM fact_batches b "
      "                          WHERE b.batch_id = e.batch_id)), "
      "       (SELECT COUNT(*) FROM duckdb_columns() "
      "        WHERE database_name <> 'temp' AND schema_name = 'main' "
      "        AND table_name = 'fact_batches');";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_result result = { 0 };
  if (duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (duckdb_row_count (&result) != 1) {
    rc = WYRELOG_E_IO;
  } else {
    *out_unrecorded = duckdb_value_int64 (&result, 0, 0);
    *out_orphans = duckdb_value_int64 (&result, 1, 0);
    *out_columns = duckdb_value_int64 (&result, 2, 0);
  }
  duckdb_destroy_result (&result);
  return rc;
}

/* Converge fact_batches so a store created before #1013 and one created after
 * it report the same logical_bytes definition (#1103), and so a store created
 * before #1344 admits an 'update' batch.  Both take the same rebuild, so one
 * pass establishes whichever the store lacks.
 *
 * Fails closed rather than repairing.  A NULL logical_bytes means no writer
 * ever recorded a cost; the -1 the #1013 migration backfills means a cost was
 * recorded as unrecoverable.  Those are different facts, and coercing the
 * first into the second would invent a record, so this refuses and says so.
 *
 * WYRELOG_E_INTERNAL rather than WYRELOG_E_POLICY: the fact HTTP route renders
 * WYRELOG_E_POLICY from wyl_fact_store_create_schema as 409
 * fact_batch_conflict, which would tell every client of an affected store that
 * their batch conflicts -- a false answer to a question they did not ask.
 * E_INTERNAL falls through to the route's generic 500, which is the honest
 * report: a server-side condition an operator has to resolve.  The log line is
 * what names the actual condition. */
static wyrelog_error_t
migrate_fact_batches_shape_unlocked (wyl_fact_store_t *store,
    WylFactStoreConnectionSession *session)
{
  gboolean current = FALSE;
  wyrelog_error_t rc = fact_batches_shape_is_current (store, &current);
  if (rc != WYRELOG_E_OK || current)
    return rc;

  gint64 unrecorded = 0;
  gint64 orphans = 0;
  gint64 columns = 0;
  rc = fact_batches_logical_bytes_blockers (store, &unrecorded, &orphans,
          &columns);
  if (rc != WYRELOG_E_OK)
    return rc;
  /* The rebuild copies exactly the columns FACT_BATCHES_COLUMN_NAMES lists, so
   * a column some later migration adds through the ALTER block above without
   * also adding it to the macros would be dropped here, with its data, and
   * neither equality proof could see it -- both sides read the same list.
   * Refusing on a column count the macro does not account for turns that into
   * a stop instead of a silent loss. */
  if (columns != FACT_BATCHES_COLUMN_COUNT) {
    WYL_LOG_ERROR (WYL_LOG_SECTION_IO,
        "fact_batches has %" G_GINT64_FORMAT " columns but the rebuild knows "
        "%d; refusing to rebuild fact_batches (#1103, #1344) rather than "
        "copy a subset.  A migration that added a column must add it to "
        "FACT_BATCHES_COLUMNS and FACT_BATCHES_COLUMN_NAMES, and raise "
        "FACT_BATCHES_COLUMN_COUNT, which the macro-consistency gate checks.",
        columns, FACT_BATCHES_COLUMN_COUNT);
    return WYRELOG_E_INTERNAL;
  }
  if (unrecorded > 0) {
    WYL_LOG_ERROR (WYL_LOG_SECTION_IO,
        "fact_batches holds %" G_GINT64_FORMAT " row(s) whose logical_bytes "
        "was never recorded; refusing to converge the column to NOT NULL "
        "(#1103).  NULL is not the -1 that records an unrecoverable cost, so "
        "no value can be inferred for them here.  Every open of this store "
        "will keep failing until an operator decides what those rows cost "
        "and writes it.", unrecorded);
    return WYRELOG_E_INTERNAL;
  }
  if (orphans > 0) {
    WYL_LOG_ERROR (WYL_LOG_SECTION_IO,
        "fact_event_log holds %" G_GINT64_FORMAT " row(s) referencing a "
        "batch_id absent from fact_batches; refusing to rebuild "
        "fact_batches (#1103, #1344) because recreating the foreign key "
        "would reject them.  Every open of this store will keep failing "
        "until an operator resolves those rows.", orphans);
    return WYRELOG_E_INTERNAL;
  }

  WylFactStoreTransaction transaction = { 0 };
  rc = wyl_fact_store_transaction_begin (session,
          WYL_FACT_STORE_TRANSACTION_LOGICAL_BYTES_MIGRATION, &transaction);
  if (rc != WYRELOG_E_OK)
    return rc;
  /* Each step gates the next: after a constraint abort the connection refuses
   * every later statement anyway, so chaining would only replace one honest
   * failure with a run of misleading ones. */
  rc = exec_sql (store->conn, fact_batches_logical_bytes_stage_sql);
  if (rc != WYRELOG_E_OK)
    goto finish;
  rc = exec_sql (store->conn, fact_batches_logical_bytes_proof_sql);
  if (rc != WYRELOG_E_OK)
    goto finish;
  rc = exec_sql (store->conn, fact_batches_logical_bytes_swap_sql);
  if (rc != WYRELOG_E_OK)
    goto finish;
  rc = exec_sql (store->conn, fact_event_log_logical_bytes_proof_sql);
  if (rc != WYRELOG_E_OK)
    goto finish;
  rc = exec_sql (store->conn, "DROP TABLE fact_event_log_stage;");
finish:
  rc = wyl_fact_store_transaction_finish (&transaction, rc);
  /* After transaction_finish, not before: a commit that fails -- the
   * realistic out-of-space case, and what the poison test injects -- arrives
   * here with rc still OK and turns non-OK only inside that call, so logging
   * earlier would miss exactly the abort most worth reporting.
   *
   * exec_sql flattens every DuckDB failure to WYRELOG_E_IO, and
   * transaction_finish itself logs only when the rollback fails.  Without
   * this line an aborted rebuild reaches the operator as a bare I/O error on
   * a store the rollback left perfectly intact, with nothing to say a
   * migration was what refused. */
  /* Branch on the health flag rather than on rc: a failed ROLLBACK is the one
   * abort after which the store is NOT what it was, and it is the flag, not
   * the return code, that records it.  Inferring it from WYRELOG_E_INTERNAL
   * would be true only for as long as transaction_finish returns that code
   * for nothing else. */
  if (store->health == WYL_FACT_STORE_POISONED)
    WYL_LOG_ERROR (WYL_LOG_SECTION_IO,
        "fact_batches convergence failed and could not be rolled back "
        "(#1103, #1344); the store is poisoned");
  else if (rc != WYRELOG_E_OK)
    WYL_LOG_ERROR (WYL_LOG_SECTION_IO,
        "fact_batches convergence failed and was rolled back (#1103, "
        "#1344); the store is unchanged");
  return rc;
}

wyrelog_error_t
wyl_fact_store_create_schema (wyl_fact_store_t *store)
{
  if (store == NULL)
    return WYRELOG_E_INVALID;
  WylFactStoreConnectionSession session = { 0 };
  wyrelog_error_t rc = wyl_fact_store_connection_session_begin (store,
          &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = exec_sql (store->conn,
            "CREATE TABLE IF NOT EXISTS fact_store_metadata ("
            "  key VARCHAR PRIMARY KEY,"
            "  value VARCHAR NOT NULL"
            ");"
            "INSERT OR IGNORE INTO fact_store_metadata (key, value) "
            "VALUES ('store_kind', 'wyrelog.fact');"
            "CREATE TABLE IF NOT EXISTS fact_batches ("
            FACT_BATCHES_COLUMNS ");"
            "CREATE TABLE IF NOT EXISTS fact_event_log ("
            FACT_EVENT_LOG_COLUMNS ");"
            "CREATE TABLE IF NOT EXISTS fact_forget_audit ("
            "  id            BIGINT PRIMARY KEY,"
            "  batch_id      VARCHAR NOT NULL,"
            "  tenant_id     VARCHAR NOT NULL,"
            "  graph_id      VARCHAR NOT NULL,"
            "  operator      VARCHAR NOT NULL,"
            "  reason        VARCHAR NOT NULL,"
            "  rows_purged   BIGINT NOT NULL,"
            "  created_at_us BIGINT NOT NULL,"
            "  actor_subject_id VARCHAR,"
            "  request_id VARCHAR,"
            "  operator_annotation VARCHAR" ");"
            /*
             * Durable forget intention: the crash-convergence anchor.  A row is
             * committed PENDING before any destructive step and flipped
             * COMPLETED in the same transaction as its audit record, so at most
             * one PENDING intent per batch ever needs replay and replay is a
             * single idempotent re-run.  op_uuid (not the reusable batch_id)
             * is the operation identity; content_hash + idempotency_key pin the
             * exact target batch so a reused identifier cannot be deleted.  It
             * stores only identifiers and the fingerprint, never fact content.
             */
            "CREATE TABLE IF NOT EXISTS fact_forget_intent ("
            FACT_FORGET_INTENT_COLUMNS ");"
            "CREATE TABLE IF NOT EXISTS fact_orphan_repair_audit ("
            "  op_uuid VARCHAR PRIMARY KEY,"
            "  batch_id VARCHAR NOT NULL,"
            "  tenant_id VARCHAR NOT NULL,"
            "  graph_id VARCHAR NOT NULL,"
            "  projection_table VARCHAR NOT NULL,"
            "  original_forget_op_uuid VARCHAR NOT NULL,"
            "  operator VARCHAR NOT NULL,"
            "  reason VARCHAR NOT NULL,"
            "  rows_purged BIGINT NOT NULL,"
            "  created_at_us BIGINT NOT NULL,"
            "  actor_subject_id VARCHAR,"
            "  request_id VARCHAR,"
            "  UNIQUE (original_forget_op_uuid, projection_table, batch_id)"
            ");");
  if (rc == WYRELOG_E_OK) {
    WylFactStoreTransaction migration = { 0 };
    rc = wyl_fact_store_transaction_begin (&session,
            WYL_FACT_STORE_TRANSACTION_SCHEMA_MIGRATION, &migration);
    if (rc == WYRELOG_E_OK)
      rc = exec_sql (store->conn,
              "ALTER TABLE fact_forget_audit ADD COLUMN IF NOT EXISTS "
              "actor_subject_id VARCHAR;"
              "ALTER TABLE fact_forget_audit ADD COLUMN IF NOT EXISTS "
              "request_id VARCHAR;"
              "ALTER TABLE fact_forget_audit ADD COLUMN IF NOT EXISTS "
              "operator_annotation VARCHAR;"
              "ALTER TABLE fact_forget_intent ADD COLUMN IF NOT EXISTS "
              "actor_subject_id VARCHAR;"
              "ALTER TABLE fact_forget_intent ADD COLUMN IF NOT EXISTS "
              "request_id VARCHAR;"
              "ALTER TABLE fact_forget_intent ADD COLUMN IF NOT EXISTS "
              "operator_annotation VARCHAR;"
              /* DuckDB refuses ADD COLUMN ... NOT NULL while
               * fact_event_log's foreign key depends on this table, so this
               * step can only add logical_bytes as nullable.
               * migrate_fact_batches_shape_unlocked below then
               * converges it to NOT NULL by rebuilding both tables, which is
               * the one route the pinned version leaves open (#1103).
               *
               * DEFAULT -1 backfills rows that predate the column with an
               * explicit "cost unknown" rather than 0, which is a real
               * charge an empty-valued batch can have.  DROP DEFAULT then
               * removes it, so an omitted bind cannot silently mint the
               * sentinel; convergence is what then makes that omission fail
               * at the write rather than at whoever later reads a NULL. */
              "ALTER TABLE fact_batches ADD COLUMN IF NOT EXISTS "
              "logical_bytes BIGINT DEFAULT -1;"
              "ALTER TABLE fact_batches ALTER COLUMN logical_bytes "
              "DROP DEFAULT;");
    rc = wyl_fact_store_transaction_finish (&migration, rc);
  }
  /* After the ALTER block, which is what creates the column and backfills the
   * sentinel, and in its own transaction: a store this refuses still keeps
   * that backfill, so refusing to converge leaves it behaving exactly as it
   * did before rather than below it. */
  if (rc == WYRELOG_E_OK)
    rc = migrate_fact_batches_shape_unlocked (store, &session);
  if (rc == WYRELOG_E_OK)
    rc = reject_audit_database_unlocked (store);
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

static wyrelog_error_t
validate_batch_compound_refs (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch)
{
  for (gsize i = 0; i < batch->n_rows; i++) {
    for (gsize j = 0; j < schema->n_columns; j++) {
      if (g_strcmp0 (schema->columns[j].column_type, "compound_ref") != 0)
        continue;
      const wyl_fact_value_t *value = &batch->rows[i].values[j];
      if (value->type == WYL_FACT_VALUE_NULL)
        continue;
      gboolean exists = FALSE;
      wyrelog_error_t rc = wyl_fact_compound_ref_exists (store,
              batch->tenant_id, batch->graph_id, batch->namespace_id,
              value->as.compound_ref, &exists);
      if (rc != WYRELOG_E_OK)
        return rc;
      if (!exists)
        return WYRELOG_E_POLICY;
    }
  }
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_table_exists (wyl_fact_store_t *store, const gchar *table_name,
    gboolean *out_exists)
{
  if (out_exists != NULL)
    *out_exists = FALSE;
  if (store == NULL || table_name == NULL || out_exists == NULL)
    return WYRELOG_E_INVALID;
  WylFactStoreConnectionSession session = { 0 };
  wyrelog_error_t rc = wyl_fact_store_connection_session_begin (store,
          &session);
  if (rc == WYRELOG_E_OK)
    rc = table_exists_unlocked (store, table_name, out_exists);
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

gchar *
wyl_fact_store_projection_table_name (const
    wyl_policy_fact_relation_schema_options_t *schema)
{
  if (validate_schema_shape (schema) != WYRELOG_E_OK)
    return NULL;
  g_autofree gchar *ns = hex_identifier ("n", schema->namespace_id);
  g_autofree gchar *rel = hex_identifier ("r", schema->relation_name);
  g_autofree gchar *tenant = hex_identifier ("t", schema->tenant_id);
  g_autofree gchar *graph = hex_identifier ("g", schema->graph_id);
  return g_strdup_printf ("rel_%s_%s_%s_%s_v%u", tenant, graph, ns, rel,
             schema->schema_version);
}

static wyrelog_error_t
validate_projection_shape_unlocked (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const gchar *table_name)
{
  duckdb_result result = { 0 };
  g_autofree gchar *sql =
      g_strdup_printf
        ("SELECT name, type, \"notnull\" FROM pragma_table_info('%s') ORDER BY cid;",
          table_name);
  if (duckdb_query (store->conn, sql, &result) != DuckDBSuccess) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }

  idx_t rows = duckdb_row_count (&result);
  if (rows != schema->n_columns + 6) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_POLICY;
  }
  for (gsize i = 0; i < schema->n_columns; i++) {
    gchar *name = duckdb_value_varchar (&result, 0, i);
    gchar *type = duckdb_value_varchar (&result, 1, i);
    gboolean notnull = duckdb_value_int64 (&result, 2, i) != 0;
    gboolean ok = g_strcmp0 (name, schema->columns[i].column_name) == 0
        && g_strcmp0 (type,
            duckdb_type_for_column (schema->columns[i].column_type)) == 0
        && notnull == !schema->columns[i].nullable;
    duckdb_free (name);
    duckdb_free (type);
    if (!ok) {
      duckdb_destroy_result (&result);
      return WYRELOG_E_POLICY;
    }
  }

  const gchar *metadata_names[] = {
    "__wyl_tenant_id",
    "__wyl_graph_id",
    "__wyl_seq",
    "__wyl_batch_id",
    "__wyl_row_index",
    "__wyl_valid",
  };
  const gchar *metadata_types[] = {
    "VARCHAR",
    "VARCHAR",
    "BIGINT",
    "VARCHAR",
    "BIGINT",
    "BOOLEAN",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (metadata_names); i++) {
    idx_t row = schema->n_columns + i;
    gchar *name = duckdb_value_varchar (&result, 0, row);
    gchar *type = duckdb_value_varchar (&result, 1, row);
    gboolean ok = g_strcmp0 (name, metadata_names[i]) == 0
        && g_strcmp0 (type, metadata_types[i]) == 0
        && duckdb_value_int64 (&result, 2, row) != 0;
    duckdb_free (name);
    duckdb_free (type);
    if (!ok) {
      duckdb_destroy_result (&result);
      return WYRELOG_E_POLICY;
    }
  }

  duckdb_destroy_result (&result);

  g_autofree gchar *unique_sql =
      g_strdup_printf
        ("SELECT COUNT(*) FROM duckdb_constraints() WHERE table_name = '%s' "
          "AND constraint_type = 'UNIQUE' "
          "AND len(constraint_column_names) = 2 "
          "AND list_contains(constraint_column_names, '__wyl_batch_id') "
          "AND list_contains(constraint_column_names, '__wyl_row_index');",
          table_name);
  if (duckdb_query (store->conn, unique_sql, &result) != DuckDBSuccess) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  gboolean has_unique = duckdb_value_int64 (&result, 0, 0) == 1;
  duckdb_destroy_result (&result);
  return has_unique ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

wyrelog_error_t
wyl_fact_store_ensure_projection (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    gchar **out_table_name)
{
  if (out_table_name != NULL)
    *out_table_name = NULL;
  if (store == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = validate_schema_shape (schema);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *table = wyl_fact_store_projection_table_name (schema);
  if (table == NULL)
    return WYRELOG_E_INVALID;

  g_autoptr (GString) ddl = g_string_new ("CREATE TABLE IF NOT EXISTS ");
  append_duckdb_identifier (ddl, table);
  g_string_append (ddl, " (");
  for (gsize i = 0; i < schema->n_columns; i++) {
    if (i > 0)
      g_string_append (ddl, ", ");
    append_duckdb_identifier (ddl, schema->columns[i].column_name);
    g_string_append_printf (ddl, " %s%s",
        duckdb_type_for_column (schema->columns[i].column_type),
        schema->columns[i].nullable ? "" : " NOT NULL");
  }
  g_string_append (ddl,
      ", __wyl_tenant_id VARCHAR NOT NULL, __wyl_graph_id VARCHAR NOT NULL, "
      "__wyl_seq BIGINT NOT NULL, __wyl_batch_id VARCHAR NOT NULL, "
      "__wyl_row_index BIGINT NOT NULL, __wyl_valid BOOLEAN NOT NULL, "
      "UNIQUE (__wyl_batch_id, __wyl_row_index));");

  WylFactStoreConnectionSession session = { 0 };
  rc = wyl_fact_store_connection_session_begin (store, &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = validate_store_scope_unlocked (store, schema->tenant_id,
            schema->graph_id, TRUE);
  if (rc == WYRELOG_E_OK)
    rc = exec_sql (store->conn, ddl->str);
  if (rc == WYRELOG_E_OK)
    rc = validate_projection_shape_unlocked (store, schema, table);
  wyl_fact_store_connection_session_end (&session);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (out_table_name != NULL)
    *out_table_name = g_steal_pointer (&table);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_validate_projection (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    gboolean *out_exists)
{
  if (out_exists != NULL)
    *out_exists = FALSE;
  if (store == NULL || out_exists == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = validate_schema_shape (schema);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *table = wyl_fact_store_projection_table_name (schema);
  if (table == NULL)
    return WYRELOG_E_INVALID;

  WylFactStoreConnectionSession session = { 0 };
  rc = wyl_fact_store_connection_session_begin (store, &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = validate_store_scope_unlocked (store, schema->tenant_id,
            schema->graph_id, FALSE);
  gboolean exists = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = table_exists_unlocked (store, table, &exists);
  if (rc == WYRELOG_E_OK)
    *out_exists = exists;
  if (rc == WYRELOG_E_OK && exists)
    rc = validate_projection_shape_unlocked (store, schema, table);
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

static wyrelog_error_t
existing_batch_matches_unlocked (wyl_fact_store_t *store,
    const wyl_fact_store_batch_t *batch, const gchar *content_hash,
    gboolean *out_exists, gint64 *out_row_count, gint64 *out_logical_bytes,
    gboolean *out_exact_absent)
{
  duckdb_prepared_statement stmt = NULL;
  duckdb_result result = { 0 };
  *out_exists = FALSE;
  if (out_exact_absent != NULL)
    *out_exact_absent = FALSE;
  static const gchar *sql =
      "SELECT batch_id, tenant_id, graph_id, namespace_id, relation_name, "
      "schema_version, source, request_id, idempotency_key, op, row_count, "
      "content_hash, logical_bytes FROM fact_batches "
      "WHERE batch_id = ? OR idempotency_key = ?;";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    /* duckdb_prepare allocates the statement even when it fails: the
     * object carries the error text.  duckdb.h:1892 requires destroying
     * it anyway. */
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_bind_varchar (stmt, 1, batch->batch_id) != DuckDBSuccess
      || duckdb_bind_varchar (stmt, 2, batch->idempotency_key)
      != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  const idx_t hits = duckdb_row_count (&result);
  if (hits != 1) {
    /* Each queried identifier is unique. Two separate hits mean that
     * neither row has both identifiers. */
    if (out_exact_absent != NULL)
      *out_exact_absent = hits == 0 || hits == 2;
    duckdb_destroy_result (&result);
    return hits == 0 ? WYRELOG_E_OK : WYRELOG_E_POLICY;
  }
  *out_exists = TRUE;
  gchar *batch_id = duckdb_value_varchar (&result, 0, 0);
  gchar *tenant = duckdb_value_varchar (&result, 1, 0);
  gchar *graph = duckdb_value_varchar (&result, 2, 0);
  gchar *namespace_id = duckdb_value_varchar (&result, 3, 0);
  gchar *relation_name = duckdb_value_varchar (&result, 4, 0);
  gchar *source = duckdb_value_varchar (&result, 6, 0);
  gchar *request = duckdb_value_varchar (&result, 7, 0);
  gchar *key = duckdb_value_varchar (&result, 8, 0);
  const gboolean source_matches = g_strcmp0 (source, batch->source) == 0;
  /* A multipart member and a single batch can share both identifiers.
   * Decoded request IDs from the same source distinguish their origins.
   * Missing provenance or other metadata mismatches leave absence unproven. */
  if (out_exact_absent != NULL)
    *out_exact_absent = (batch_id != NULL
        && strcmp (batch_id, batch->batch_id) != 0)
        || (key != NULL && strcmp (key, batch->idempotency_key) != 0)
        || (source_matches && source != NULL && request != NULL
        && batch->request_id != NULL && strcmp (request, batch->request_id) != 0);
  gchar *op = duckdb_value_varchar (&result, 9, 0);
  gchar *stored_hash = duckdb_value_varchar (&result, 11, 0);
  const gchar *expected_op = batch_op_name (batch);
  gboolean matches = g_strcmp0 (batch_id, batch->batch_id) == 0
      && g_strcmp0 (tenant, batch->tenant_id) == 0
      && g_strcmp0 (graph, batch->graph_id) == 0
      && g_strcmp0 (namespace_id, batch->namespace_id) == 0
      && g_strcmp0 (relation_name, batch->relation_name) == 0
      && duckdb_value_int64 (&result, 5, 0) == batch->schema_version
      && source_matches
      && g_strcmp0 (request, batch->request_id) == 0
      && g_strcmp0 (key, batch->idempotency_key) == 0
      && g_strcmp0 (op, expected_op) == 0
      && duckdb_value_int64 (&result, 10, 0) == (gint64) batch->n_rows
      && g_strcmp0 (stored_hash, content_hash) == 0;
  if (matches) {
    /* Read back rather than recompute.  The content hash matched, so
     * batch_logical_bytes over the supplied batch would agree today -- but a
     * change to how a value is priced would then reprice every historical
     * batch on replay while the durable row still holds the original charge,
     * and a settle that must be exactly-once across a restart must not
     * silently reprice.  The stored value is also the only one a reconciler
     * holding a batch_id rather than a payload can reach, and it is the only
     * one that can carry the -1 of a batch committed before the column
     * existed. */
    if (out_row_count != NULL)
      *out_row_count = duckdb_value_int64 (&result, 10, 0);
    if (out_logical_bytes != NULL)
      *out_logical_bytes = duckdb_value_int64 (&result, 12, 0);
  }
  duckdb_free (batch_id);
  duckdb_free (tenant);
  duckdb_free (graph);
  duckdb_free (namespace_id);
  duckdb_free (relation_name);
  duckdb_free (source);
  duckdb_free (request);
  duckdb_free (key);
  duckdb_free (op);
  duckdb_free (stored_hash);
  duckdb_destroy_result (&result);
  return matches ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t
next_sequence_unlocked (wyl_fact_store_t *store, gint64 *out_seq)
{
  duckdb_result result = { 0 };
  if (duckdb_query (store->conn,
      "SELECT COALESCE(MAX(seq), 0) + 1 FROM fact_event_log;", &result)
      != DuckDBSuccess) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  *out_seq = duckdb_value_int64 (&result, 0, 0);
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
insert_batch_unlocked (wyl_fact_store_t *store,
    const wyl_fact_store_batch_t *batch, const gchar *content_hash,
    gint64 logical_bytes, gint64 created_at_us)
{
  duckdb_prepared_statement stmt = NULL;
  static const gchar *sql =
      "INSERT INTO fact_batches "
      "(batch_id, tenant_id, graph_id, namespace_id, relation_name, "
      " schema_version, source, request_id, idempotency_key, op, row_count, "
      " logical_bytes, content_hash, created_at_us) "
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    /* duckdb_prepare allocates the statement even when it fails: the
     * object carries the error text.  duckdb.h:1892 requires destroying
     * it anyway. */
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_state ok = duckdb_bind_varchar (stmt, 1, batch->batch_id)
      | duckdb_bind_varchar (stmt, 2, batch->tenant_id)
      | duckdb_bind_varchar (stmt, 3, batch->graph_id)
      | duckdb_bind_varchar (stmt, 4, batch->namespace_id)
      | duckdb_bind_varchar (stmt, 5, batch->relation_name)
      | duckdb_bind_int64 (stmt, 6, batch->schema_version)
      | (batch->source != NULL ? duckdb_bind_varchar (stmt, 7, batch->source)
      : duckdb_bind_null (stmt, 7))
      | (batch->request_id != NULL ? duckdb_bind_varchar (stmt, 8,
      batch->request_id) : duckdb_bind_null (stmt, 8))
      | duckdb_bind_varchar (stmt, 9, batch->idempotency_key)
      | duckdb_bind_varchar (stmt, 10, batch_op_name (batch))
      | duckdb_bind_int64 (stmt, 11, (gint64) batch->n_rows)
      | duckdb_bind_int64 (stmt, 12, logical_bytes)
      | duckdb_bind_varchar (stmt, 13, content_hash)
      | duckdb_bind_int64 (stmt, 14, created_at_us);
  if (ok != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_state rc = duckdb_execute_prepared (stmt, NULL);
  duckdb_destroy_prepare (&stmt);
  return rc == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
}

static wyrelog_error_t
insert_event_unlocked (wyl_fact_store_t *store,
    const wyl_fact_store_batch_t *batch, gboolean retracts, gint64 seq,
    gint64 created_at_us)
{
  duckdb_prepared_statement stmt = NULL;
  static const gchar *sql =
      "INSERT INTO fact_event_log "
      "(seq, batch_id, tenant_id, graph_id, namespace_id, relation_name, "
      " schema_version, op, created_at_us, valid) "
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    /* duckdb_prepare allocates the statement even when it fails: the
     * object carries the error text.  duckdb.h:1892 requires destroying
     * it anyway. */
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  const gchar *op = retracts ? "retract" : "assert";
  gboolean valid = !retracts;
  duckdb_state ok = duckdb_bind_int64 (stmt, 1, seq)
      | duckdb_bind_varchar (stmt, 2, batch->batch_id)
      | duckdb_bind_varchar (stmt, 3, batch->tenant_id)
      | duckdb_bind_varchar (stmt, 4, batch->graph_id)
      | duckdb_bind_varchar (stmt, 5, batch->namespace_id)
      | duckdb_bind_varchar (stmt, 6, batch->relation_name)
      | duckdb_bind_int64 (stmt, 7, batch->schema_version)
      | duckdb_bind_varchar (stmt, 8, op)
      | duckdb_bind_int64 (stmt, 9, created_at_us)
      | duckdb_bind_boolean (stmt, 10, valid);
  if (ok != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_state rc = duckdb_execute_prepared (stmt, NULL);
  duckdb_destroy_prepare (&stmt);
  return rc == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
}

static wyrelog_error_t
append_value (duckdb_appender appender, const wyl_fact_value_t *value)
{
  /* No early NULL arm: appending duckdb_append_null here would write the one
   * thing value_matches_column and the schema validator both exist to keep
   * out, and would do it silently.  A NULL that somehow reached this point is
   * a broken invariant, so fall through to the switch and fail loudly. */
  switch (value->type) {
    case WYL_FACT_VALUE_SYMBOL:
    case WYL_FACT_VALUE_STRING:
      return duckdb_append_varchar (appender, value->as.text) == DuckDBSuccess
          ? WYRELOG_E_OK : WYRELOG_E_IO;
    case WYL_FACT_VALUE_INT64:
      return duckdb_append_int64 (appender, value->as.int64_value)
             == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
    case WYL_FACT_VALUE_BOOL:
      return duckdb_append_bool (appender, value->as.bool_value)
             == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
    case WYL_FACT_VALUE_COMPOUND_REF:
      return duckdb_append_int64 (appender, value->as.compound_ref)
             == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
    case WYL_FACT_VALUE_NULL:
    default:
      return WYRELOG_E_INVALID;
  }
}

/* Stable, backend-independent logical size of a single fact value, used for
 * quota accounting (#546, consumed by #553).  Fixed-width scalars count their
 * natural width; text counts its UTF-8 byte length.
 *
 * Every value reaching here is non-NULL by construction: validate_batch_shape
 * rejects a NULL cell before the append path prices anything, so the NULL arm
 * below is a defensive zero rather than a rule a caller can exercise.  Do not
 * read it as a price for NULL and do not write a quota rule around it (#1069). */
static gint64
fact_value_logical_bytes (const wyl_fact_value_t *value)
{
  switch (value->type) {
    case WYL_FACT_VALUE_SYMBOL:
    case WYL_FACT_VALUE_STRING:
      return value->as.text != NULL ? (gint64) strlen (value->as.text) : 0;
    case WYL_FACT_VALUE_INT64:
    case WYL_FACT_VALUE_COMPOUND_REF:
      return 8;
    case WYL_FACT_VALUE_BOOL:
      return 1;
    case WYL_FACT_VALUE_NULL:
    default:
      return 0;
  }
}

/* Logical byte size of a batch's fact payload (schema columns only; the
 * bookkeeping columns the appender adds are storage overhead, not logical
 * fact bytes). */
wyrelog_error_t
wyl_fact_store_batch_logical_bytes
  (const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch, guint64 *out_bytes)
{
  if (out_bytes != NULL)
    *out_bytes = 0;
  if (schema == NULL || batch == NULL || out_bytes == NULL
      || (batch->n_rows != 0 && batch->rows == NULL))
    return WYRELOG_E_INVALID;
  guint64 total = 0;
  for (gsize i = 0; i < batch->n_rows; i++) {
    for (gsize j = 0; j < schema->n_columns; j++) {
      if (batch->rows[i].values[j].type == WYL_FACT_VALUE_NULL)
        return WYRELOG_E_INVALID;
      gint64 value_bytes = fact_value_logical_bytes (&batch->rows[i].values[j]);
      if (value_bytes < 0 || total > G_MAXINT64 - (guint64) value_bytes)
        return WYRELOG_E_INVALID;
      total += (guint64) value_bytes;
    }
  }
  *out_bytes = total;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_append_batch (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch, gboolean *out_inserted)
{
  return wyl_fact_store_append_batch_delta (store, schema, batch, out_inserted,
             NULL);
}

#ifdef WYL_TEST_HANDLE_SEAMS
void
wyl_fact_store_set_batch_fault_once_for_test (wyl_fact_store_t *store,
    WylFactStoreBatchFault fault)
{
  if (store == NULL)
    return;
  g_mutex_lock (&store->lock);
  store->batch_fault = fault;
  g_mutex_unlock (&store->lock);
}

/* Consume the armed fault.  Called with store->lock held. */
static WylFactStoreBatchFault
take_batch_fault_unlocked (wyl_fact_store_t *store)
{
  WylFactStoreBatchFault fault = store->batch_fault;
  store->batch_fault = WYL_FACT_STORE_BATCH_FAULT_NONE;
  return fault;
}
#endif

#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
typedef struct
{
  gboolean active;
  gboolean quota_exceeded;
  WylFactArtifactPhysicalQuotaEvidence *reservation_evidence;
} WylFactPhysicalQuotaAdmission;

static wyrelog_error_t
fact_store_physical_quota_reserve (wyl_fact_store_t *store,
    const wyl_fact_store_batch_t *batch,
    WylFactPhysicalQuotaAdmission *admission)
{
  if (admission == NULL)
    return WYRELOG_E_INVALID;
  *admission = (WylFactPhysicalQuotaAdmission) { 0 };
  if (store->physical_quota_policy == NULL
      || store->physical_quota_namespace == NULL)
    return WYRELOG_E_OK;
  WylPolicyFactPhysicalQuotaStatus status = { 0 };
  wyrelog_error_t rc = wyl_policy_store_get_fact_physical_quota_status
        (store->physical_quota_policy, batch->tenant_id, &status);
  if (rc != WYRELOG_E_OK)
    return rc;
  /* An unconfigured tenant has no physical admission to perform.  Avoid
   * inventory enumeration in that case: an unstable snapshot is not a quota
   * failure, and legacy/provisioning tests may legitimately mutate artifacts
   * while no physical limit is active. */
  if (!status.has_limit)
    return WYRELOG_E_OK;
  rc = wyl_fact_artifact_namespace_export_physical_quota_evidence_with_lease
        (store->physical_quota_namespace, store->physical_quota_lease,
          &admission->reservation_evidence);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (status.committed_bytes > G_MAXUINT64 - status.pending_bytes
      || status.committed_bytes + status.pending_bytes
      > G_MAXUINT64 - status.reconciling_bytes)
    return WYRELOG_E_IO;
  guint64 used = status.committed_bytes + status.pending_bytes
      + status.reconciling_bytes;
  if (used >= status.hard_limit) {
    admission->quota_exceeded = TRUE;
    return WYRELOG_E_POLICY;
  }
  guint64 bound = status.hard_limit - used;
  WylPolicyFactPhysicalOperationStatus operation_status = { 0 };
  /* Callers reserve only after existing_batch_matches_unlocked has shown,
   * under the graph's mutation lease, that this batch is not stored; so this
   * is a new attempt, and a reservation an earlier attempt left settled or
   * cancelled is reopened rather than replayed (#1523). */
  rc = wyl_policy_store_reserve_fact_physical_quota_attempt_evidence
        (store->physical_quota_policy, batch->tenant_id, batch->graph_id,
          batch->request_id, admission->reservation_evidence, bound,
          &operation_status);
  if (rc == WYRELOG_E_POLICY)
    admission->quota_exceeded = TRUE;
  /* An attempt is always admitted and settled; a replay would let the
   * mutation write without either, so treat one as a store fault. */
  if (rc == WYRELOG_E_OK && operation_status.replay)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK)
    admission->active = TRUE;
  return rc;
}

#ifdef WYL_TEST_HANDLE_SEAMS
static wyrelog_error_t
fact_store_physical_quota_test_response (wyl_fact_store_t *store,
    WylFactStorePhysicalQuotaFinishTestPhase phase)
{
  /* Finalization follows connection_session_end. Do not hold the store lock
   * while invoking a hook, a policy transition, or a retry delay. */
  g_mutex_lock (&store->lock);
  WylFactStorePhysicalQuotaFinishTestHook hook = store->physical_quota_finish_test_hook;
  gpointer data = store->physical_quota_finish_test_hook_data;
  g_mutex_unlock (&store->lock);
  return hook == NULL ? WYRELOG_E_OK : hook (phase, data);
}
#endif

/* Match the daemon logical-settle cadence: nine calls, eight requested
 * sleeps totalling at most 191 ms, excluding policy/SQLite waits. Finalize
 * only after the connection session ended; retain the same evidence/identity. */
#define WYL_FACT_PHYSICAL_QUOTA_FINISH_BUSY_RETRIES 8u
#define WYL_FACT_PHYSICAL_QUOTA_FINISH_BUSY_DELAY_US 1000u

static wyrelog_error_t
fact_store_physical_quota_cancel (wyl_fact_store_t *store,
    const WylPolicyFactPhysicalQuotaOperation *operation,
    gboolean definite_noncommit, WylPolicyFactPhysicalOperationStatus *status)
{
  for (guint attempt = 0; ; attempt++) {
    wyrelog_error_t rc = WYRELOG_E_OK;
#ifdef WYL_TEST_HANDLE_SEAMS
    rc = fact_store_physical_quota_test_response (store,
            WYL_FACT_STORE_PHYSICAL_QUOTA_FINISH_TEST_CANCEL);
#endif
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_cancel_fact_physical_quota (store->physical_quota_policy,
              operation, definite_noncommit, status);
    if (rc != WYRELOG_E_BUSY || attempt == WYL_FACT_PHYSICAL_QUOTA_FINISH_BUSY_RETRIES)
      return rc;
    g_usleep (WYL_FACT_PHYSICAL_QUOTA_FINISH_BUSY_DELAY_US << MIN (attempt, 6u));
  }
}

static wyrelog_error_t
fact_store_physical_quota_settle (wyl_fact_store_t *store,
    const wyl_fact_store_batch_t *batch, WylFactPhysicalQuotaAdmission *admission,
    const WylFactArtifactPhysicalQuotaEvidence *observed,
    WylPolicyFactPhysicalOperationStatus *status)
{
  for (guint attempt = 0; ; attempt++) {
    wyrelog_error_t rc = WYRELOG_E_OK;
#ifdef WYL_TEST_HANDLE_SEAMS
    rc = fact_store_physical_quota_test_response (store,
            WYL_FACT_STORE_PHYSICAL_QUOTA_FINISH_TEST_SETTLE);
#endif
    if (rc == WYRELOG_E_OK)
      rc = wyl_policy_store_settle_fact_physical_quota_observation
            (store->physical_quota_policy, batch->tenant_id, batch->graph_id,
              batch->request_id, admission->reservation_evidence, observed, status);
    if (rc != WYRELOG_E_BUSY || attempt == WYL_FACT_PHYSICAL_QUOTA_FINISH_BUSY_RETRIES)
      return rc;
    g_usleep (WYL_FACT_PHYSICAL_QUOTA_FINISH_BUSY_DELAY_US << MIN (attempt, 6u));
  }
}

static wyrelog_error_t
fact_store_physical_quota_finish (wyl_fact_store_t *store,
    const wyl_fact_store_batch_t *batch,
    WylFactPhysicalQuotaAdmission *admission, gboolean definite_noncommit)
{
  if (admission == NULL || !admission->active)
    return WYRELOG_E_OK;
  WylPolicyFactPhysicalQuotaOperation operation = {
    .tenant_id = batch->tenant_id,
    .graph_id = batch->graph_id,
    .request_id = batch->request_id,
    .inventory_generation =
        wyl_fact_artifact_physical_quota_evidence_generation
          (admission->reservation_evidence),
    .inventory_digest =
        wyl_fact_artifact_physical_quota_evidence_digest
          (admission->reservation_evidence),
  };
  WylPolicyFactPhysicalOperationStatus operation_status = { 0 };
  /* Every attempt settles from the observed artifacts, whatever became of its
   * transaction: since #1509 a settle charges only growth past the graph's
   * high-water mark, so it is right for a commit, a lost commit (#1499) and a
   * rollback whose optimistic writes may still have extended the files
   * (#1523).  Only when the observation cannot be taken, or the settle
   * fails, is the reservation cancelled instead: definitely when no COMMIT
   * was issued, so nothing is held back, and as uncertain otherwise. */
  g_autoptr (WylFactArtifactPhysicalQuotaEvidence) observed = NULL;
  wyrelog_error_t rc =
      wyl_fact_artifact_namespace_export_physical_quota_evidence_with_lease
        (store->physical_quota_namespace, store->physical_quota_lease,
          &observed);
  if (rc != WYRELOG_E_OK)
    return fact_store_physical_quota_cancel (store, &operation,
               definite_noncommit, &operation_status);
  rc = fact_store_physical_quota_settle (store, batch, admission, observed,
          &operation_status);
  if (rc != WYRELOG_E_OK && rc != WYRELOG_E_BUSY)
    (void) fact_store_physical_quota_cancel (store, &operation,
        definite_noncommit, &operation_status);
  return rc;
}
#endif

/* Record one batch inside the open batch transaction: its fact_batches row,
 * its rows in the projection |table| (already ensured) and one event per
 * row.  The batch's rows take the sequence numbers that follow the log's
 * last, in order.  *out_logical_bytes is the cost the fact_batches row
 * carries: one number for the durable row and the returned delta, so the two
 * cannot drift apart (#1013). */
static wyrelog_error_t
record_batch_rows_unlocked (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch, const gchar *table,
    const gchar *content_hash, gint64 created_at_us,
    gint64 *out_logical_bytes)
{
  guint64 logical_bytes_u64 = 0;
  wyrelog_error_t rc = wyl_fact_store_batch_logical_bytes (schema, batch,
          &logical_bytes_u64);
  gint64 logical_bytes = (gint64) logical_bytes_u64;
  gint64 first_seq = 0;
  if (rc == WYRELOG_E_OK)
    rc = next_sequence_unlocked (store, &first_seq);
  if (rc == WYRELOG_E_OK)
    rc = insert_batch_unlocked (store, batch, content_hash, logical_bytes,
            created_at_us);

  duckdb_appender appender = NULL;
  if (rc == WYRELOG_E_OK
      && duckdb_appender_create (store->conn, NULL, table, &appender)
      != DuckDBSuccess)
    rc = WYRELOG_E_IO;
  for (gsize i = 0; rc == WYRELOG_E_OK && i < batch->n_rows; i++) {
    gint64 seq = first_seq + (gint64) i;
    if (duckdb_appender_begin_row (appender) != DuckDBSuccess) {
      rc = WYRELOG_E_IO;
      break;
    }
    for (gsize j = 0; rc == WYRELOG_E_OK && j < schema->n_columns; j++)
      rc = append_value (appender, &batch->rows[i].values[j]);
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_varchar (appender, batch->tenant_id)
          == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_varchar (appender, batch->graph_id)
          == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_int64 (appender, seq) == DuckDBSuccess ?
          WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_varchar (appender, batch->batch_id) == DuckDBSuccess ?
          WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_int64 (appender, (gint64) i) == DuckDBSuccess ?
          WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_bool (appender, !batch_row_retracts (batch, i))
          == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK
        && duckdb_appender_end_row (appender) != DuckDBSuccess)
      rc = WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = insert_event_unlocked (store, batch, batch_row_retracts (batch, i),
              seq, created_at_us);
  }
  if (appender != NULL
      && duckdb_appender_destroy (&appender) != DuckDBSuccess
      && rc == WYRELOG_E_OK)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && out_logical_bytes != NULL)
    *out_logical_bytes = logical_bytes;
  return rc;
}

wyrelog_error_t
wyl_fact_store_append_batch_delta (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch, gboolean *out_inserted,
    wyl_fact_commit_delta_t *out_delta)
{
  if (out_inserted != NULL)
    *out_inserted = FALSE;
  wyl_fact_commit_delta_init (out_delta);
  if (store == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = validate_batch_shape (schema, batch);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *table = NULL;
  rc = wyl_fact_store_ensure_projection (store, schema, &table);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = validate_batch_compound_refs (store, schema, batch);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *content_hash =
      wyl_fact_store_batch_content_hash (schema, batch);
  if (content_hash == NULL)
    return WYRELOG_E_NOMEM;

  WylFactStoreConnectionSession session = { 0 };
  rc = wyl_fact_store_connection_session_begin (store, &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean exists = FALSE;
  rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = validate_store_scope_unlocked (store, batch->tenant_id,
            batch->graph_id, FALSE);
  gint64 stored_rows = 0;
  gint64 stored_bytes = 0;
  gboolean exact_absent = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = existing_batch_matches_unlocked (store, batch, content_hash, &exists,
            &stored_rows, &stored_bytes, &exact_absent);
  if (out_delta != NULL && exact_absent)
    out_delta->error_evidence = WYL_FACT_COMMIT_BATCH_ABSENT;
  if (rc == WYRELOG_E_OK && exists) {
    if (out_inserted != NULL)
      *out_inserted = FALSE;
    /* Report what the batch consumed, not what this call did.  A caller that
     * crashed after the original commit and retried sees the real cost here
     * and can settle it; inserted stays FALSE, which is what tells it the
     * work was already durable (#1013). */
    if (out_delta != NULL) {
      out_delta->inserted = FALSE;
      out_delta->committed_row_delta = stored_rows;
      out_delta->logical_byte_delta = stored_bytes;
    }
    wyl_fact_store_connection_session_end (&session);
    return WYRELOG_E_OK;
  }
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_connection_session_end (&session);
    return rc;
  }

#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
  WylFactPhysicalQuotaAdmission physical_admission = { 0 };
  rc = fact_store_physical_quota_reserve (store, batch,
          &physical_admission);
  if (rc != WYRELOG_E_OK) {
    if (out_delta != NULL)
      out_delta->quota_exceeded = physical_admission.quota_exceeded;
    g_clear_pointer (&physical_admission.reservation_evidence,
        wyl_fact_artifact_physical_quota_evidence_free);
    wyl_fact_store_connection_session_end (&session);
    return rc;
  }
#endif

  WylFactStoreTransaction transaction = { 0 };
  rc = wyl_fact_store_transaction_begin (&session,
          WYL_FACT_STORE_TRANSACTION_APPEND_CORE, &transaction);
#ifdef WYL_TEST_HANDLE_SEAMS
  WylFactStoreBatchFault batch_fault = take_batch_fault_unlocked (store);
  if (rc == WYRELOG_E_OK
      && batch_fault == WYL_FACT_STORE_BATCH_FAULT_BEFORE_COMMIT)
    rc = WYRELOG_E_IO;
#endif
  gint64 logical_bytes = 0;
  if (rc == WYRELOG_E_OK)
    rc = record_batch_rows_unlocked (store, schema, batch, table, content_hash,
            g_get_real_time (), &logical_bytes);
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK
      && batch_fault == WYL_FACT_STORE_BATCH_FAULT_AT_COMMIT)
    rc = WYRELOG_E_IO;
#endif
  rc = wyl_fact_store_transaction_finish (&transaction, rc);
  const gboolean commit_may_have_applied = rc == WYRELOG_E_OK
      || transaction.commit_outcome_unknown;
  wyl_fact_store_connection_session_end (&session);
#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
  /* Settled from the observation in every case.  A failure with no COMMIT
   * issued is a definite non-commit for the fallback cancel; a COMMIT whose
   * outcome is unknown (#1499) or that succeeded is not (#1523). */
  wyrelog_error_t physical_rc = fact_store_physical_quota_finish (store, batch,
          &physical_admission, !commit_may_have_applied);
  if (rc == WYRELOG_E_OK && physical_rc != WYRELOG_E_OK)
    rc = physical_rc;
  g_clear_pointer (&physical_admission.reservation_evidence,
      wyl_fact_artifact_physical_quota_evidence_free);
#endif
  if (rc == WYRELOG_E_OK) {
    if (out_inserted != NULL)
      *out_inserted = TRUE;
    if (out_delta != NULL) {
      out_delta->inserted = TRUE;
      out_delta->committed_row_delta = (gint64) batch->n_rows;
      out_delta->logical_byte_delta = logical_bytes;
      out_delta->error_evidence = WYL_FACT_COMMIT_UNVERIFIED;
    }
  } else if (commit_may_have_applied && out_delta != NULL) {
    out_delta->error_evidence = WYL_FACT_COMMIT_MAY_HAVE_APPLIED;
  }
  return rc;
}

/* Retract (soft-delete) facts from the store using tombstone pattern.
 * Records a retract batch as append-only operation. Caller retains ownership of
 * batch.rows and batch.values members; only the struct itself is copied.
 * out_inserted=TRUE indicates batch was recorded (regardless of matching asserts).
 */
wyrelog_error_t
wyl_fact_store_retract_batch (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch, gboolean *out_inserted)
{
  return wyl_fact_store_retract_batch_delta (store, schema, batch, out_inserted,
             NULL);
}

wyrelog_error_t
wyl_fact_store_retract_batch_delta (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch, gboolean *out_inserted,
    wyl_fact_commit_delta_t *out_delta)
{
  if (out_inserted != NULL)
    *out_inserted = FALSE;
  wyl_fact_commit_delta_init (out_delta);
  if (store == NULL)
    return WYRELOG_E_INVALID;
  if (batch == NULL)
    return WYRELOG_E_INVALID;
  /* Shallow copy: struct only, not pointed-to rows/values (caller-owned). */
  wyl_fact_store_batch_t *batch_copy = g_memdup2 (batch, sizeof (*batch));
  if (batch_copy == NULL)
    return WYRELOG_E_NOMEM;
  batch_copy->op = WYL_FACT_STORE_OP_RETRACT;
  wyrelog_error_t rc = wyl_fact_store_append_batch_delta (store, schema,
          batch_copy, out_inserted, out_delta);
  g_free (batch_copy);
  return rc;
}

wyrelog_error_t
wyl_fact_store_update_batch (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch, gboolean *out_inserted)
{
  return wyl_fact_store_update_batch_delta (store, schema, batch, out_inserted,
             NULL);
}

/* The update shares the append path's one transaction, so its retract and
 * assert rows commit or roll back together, under the same store lock, fault
 * seams and idempotency check.  Unlike retract, the op is required rather
 * than forced: n_retract_rows only means something for an update, and a
 * batch that does not say it is one is not one. */
wyrelog_error_t
wyl_fact_store_update_batch_delta (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_batch_t *batch, gboolean *out_inserted,
    wyl_fact_commit_delta_t *out_delta)
{
  if (out_inserted != NULL)
    *out_inserted = FALSE;
  wyl_fact_commit_delta_init (out_delta);
  if (batch == NULL || batch->op != WYL_FACT_STORE_OP_UPDATE)
    return WYRELOG_E_INVALID;
  return wyl_fact_store_append_batch_delta (store, schema, batch, out_inserted,
             out_delta);
}

/* The checks over a graph-wide update's parts that need no store (#1393):
 * every part a well-formed update batch of one tenant and graph, no two
 * parts naming one relation, and no two sharing a batch_id or an
 * idempotency_key.  Shape errors keep validate_batch_shape's codes; the
 * cross-part rules are WYRELOG_E_INVALID. */
static wyrelog_error_t
validate_update_parts (const wyl_fact_store_update_part_t *parts,
    gsize n_parts)
{
  if (parts == NULL || n_parts == 0)
    return WYRELOG_E_INVALID;
  for (gsize i = 0; i < n_parts; i++) {
    if (parts[i].schema == NULL || parts[i].batch == NULL
        || parts[i].batch->op != WYL_FACT_STORE_OP_UPDATE)
      return WYRELOG_E_INVALID;
    wyrelog_error_t rc = validate_batch_shape (parts[i].schema,
            parts[i].batch);
    if (rc != WYRELOG_E_OK)
      return rc;
    const wyl_fact_store_batch_t *b = parts[i].batch;
    for (gsize j = 0; j < i; j++) {
      const wyl_fact_store_batch_t *a = parts[j].batch;
      if (g_strcmp0 (a->tenant_id, b->tenant_id) != 0
          || g_strcmp0 (a->graph_id, b->graph_id) != 0
          || g_strcmp0 (a->batch_id, b->batch_id) == 0
          || g_strcmp0 (a->idempotency_key, b->idempotency_key) == 0
          || (g_strcmp0 (a->namespace_id, b->namespace_id) == 0
          && g_strcmp0 (a->relation_name, b->relation_name) == 0))
        return WYRELOG_E_INVALID;
    }
  }
  return WYRELOG_E_OK;
}

gchar *
wyl_fact_store_update_group_digest (const wyl_fact_store_update_part_t *parts,
    gsize n_parts)
{
  if (validate_update_parts (parts, n_parts) != WYRELOG_E_OK)
    return NULL;
  g_autoptr (GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  if (checksum == NULL)
    return NULL;
  g_autofree gchar *count = g_strdup_printf ("%" G_GSIZE_FORMAT "\n",
          n_parts);
  g_checksum_update (checksum, (const guchar *) count, -1);
  for (gsize i = 0; i < n_parts; i++) {
    const wyl_fact_store_batch_t *batch = parts[i].batch;
    g_autofree gchar *hash = wyl_fact_store_batch_content_hash (parts[i].schema,
            batch);
    if (hash == NULL)
      return NULL;
    g_autofree gchar *line = g_strdup_printf ("%s\n%s\n%u\n%s\n",
            batch->namespace_id, batch->relation_name, batch->schema_version,
            hash);
    g_checksum_update (checksum, (const guchar *) line, -1);
  }
  return g_strdup (g_checksum_get_string (checksum));
}

/* The content hash a part is stored under: its own batch hash bound to the
 * group digest, so that the stored fingerprint of every part changes when
 * any part does.  A single-relation update of the same rows hashes to the
 * part's own batch hash and therefore never matches a stored part. */
static gchar *
update_part_content_hash (const wyl_fact_store_update_part_t *part,
    const gchar *group_digest)
{
  g_autofree gchar *own = wyl_fact_store_batch_content_hash (part->schema,
          part->batch);
  if (own == NULL)
    return NULL;
  g_autoptr (GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  if (checksum == NULL)
    return NULL;
  g_checksum_update (checksum, (const guchar *) own, -1);
  g_checksum_update (checksum, (const guchar *) "\n", 1);
  g_checksum_update (checksum, (const guchar *) group_digest, -1);
  return g_strdup (g_checksum_get_string (checksum));
}

wyrelog_error_t
wyl_fact_store_update_graph_batches (wyl_fact_store_t *store,
    const wyl_fact_store_update_part_t *parts, gsize n_parts,
    gboolean *out_inserted)
{
  return wyl_fact_store_update_graph_batches_delta (store, parts, n_parts,
             out_inserted, NULL);
}

/* The graph-wide update runs the append path's steps once per part around
 * one transaction: every part's projection is ensured and its rows checked
 * before the session opens; under the session every part is matched against
 * what is stored, so that all of them replay or none does; and the parts are
 * then recorded in order inside one transaction, under the same lock, fault
 * seams and physical admission as a single batch.  Physical admission is one
 * reservation for the request the parts share. */
wyrelog_error_t
wyl_fact_store_update_graph_batches_delta (wyl_fact_store_t *store,
    const wyl_fact_store_update_part_t *parts, gsize n_parts,
    gboolean *out_inserted, wyl_fact_commit_delta_t *out_delta)
{
  if (out_inserted != NULL)
    *out_inserted = FALSE;
  wyl_fact_commit_delta_init (out_delta);
  if (store == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = validate_update_parts (parts, n_parts);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *group_digest = wyl_fact_store_update_group_digest (parts,
          n_parts);
  if (group_digest == NULL)
    return WYRELOG_E_NOMEM;
  g_auto (GStrv) tables = g_new0 (gchar *, n_parts + 1);
  g_auto (GStrv) hashes = g_new0 (gchar *, n_parts + 1);
  for (gsize i = 0; i < n_parts; i++) {
    rc = wyl_fact_store_ensure_projection (store, parts[i].schema, &tables[i]);
    if (rc != WYRELOG_E_OK)
      return rc;
    rc = validate_batch_compound_refs (store, parts[i].schema, parts[i].batch);
    if (rc != WYRELOG_E_OK)
      return rc;
    hashes[i] = update_part_content_hash (&parts[i], group_digest);
    if (hashes[i] == NULL)
      return WYRELOG_E_NOMEM;
  }
  const wyl_fact_store_batch_t *first = parts[0].batch;

  WylFactStoreConnectionSession session = { 0 };
  rc = wyl_fact_store_connection_session_begin (store, &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = validate_store_scope_unlocked (store, first->tenant_id,
            first->graph_id, FALSE);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_connection_session_end (&session);
    return rc;
  }
  gsize n_existing = 0;
  gsize n_absent = 0;
  gint64 stored_rows_total = 0;
  gint64 stored_bytes_total = 0;
  for (gsize i = 0; i < n_parts; i++) {
    gboolean exists = FALSE;
    gboolean exact_absent = FALSE;
    gint64 stored_rows = 0;
    gint64 stored_bytes = 0;
    wyrelog_error_t part_rc = existing_batch_matches_unlocked (store,
            parts[i].batch, hashes[i], &exists, &stored_rows, &stored_bytes,
            &exact_absent);
    if (exact_absent)
      n_absent++;
    if (part_rc != WYRELOG_E_OK) {
      if (rc == WYRELOG_E_OK)
        rc = part_rc;
      /* A verified collision rules out this part. Still verify later
       * parts before an earlier reservation can be released. */
      if (!exact_absent)
        break;
    } else if (exists) {
      n_existing++;
      stored_rows_total += stored_rows;
      stored_bytes_total += stored_bytes;
    }
  }
  if (out_delta != NULL && n_absent == n_parts)
    out_delta->error_evidence = WYL_FACT_COMMIT_BATCH_ABSENT;
  if (rc == WYRELOG_E_OK && n_existing == n_parts) {
    /* Every part is stored as offered: the whole update replays, reporting
     * what it consumed (#1013). */
    if (out_delta != NULL) {
      out_delta->inserted = FALSE;
      out_delta->committed_row_delta = stored_rows_total;
      out_delta->logical_byte_delta = stored_bytes_total;
    }
    wyl_fact_store_connection_session_end (&session);
    return WYRELOG_E_OK;
  }
  /* A matching part's hash binds the whole member list. Only a complete
   * match replays; an incomplete match does not justify releasing quota. */
  if (rc != WYRELOG_E_OK) {
    wyl_fact_store_connection_session_end (&session);
    return rc;
  }

#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
  WylFactPhysicalQuotaAdmission physical_admission = { 0 };
  rc = fact_store_physical_quota_reserve (store, first, &physical_admission);
  if (rc != WYRELOG_E_OK) {
    if (out_delta != NULL)
      out_delta->quota_exceeded = physical_admission.quota_exceeded;
    g_clear_pointer (&physical_admission.reservation_evidence,
        wyl_fact_artifact_physical_quota_evidence_free);
    wyl_fact_store_connection_session_end (&session);
    return rc;
  }
#endif

  WylFactStoreTransaction transaction = { 0 };
  rc = wyl_fact_store_transaction_begin (&session,
          WYL_FACT_STORE_TRANSACTION_APPEND_CORE, &transaction);
#ifdef WYL_TEST_HANDLE_SEAMS
  WylFactStoreBatchFault batch_fault = take_batch_fault_unlocked (store);
  if (rc == WYRELOG_E_OK
      && batch_fault == WYL_FACT_STORE_BATCH_FAULT_BEFORE_COMMIT)
    rc = WYRELOG_E_IO;
#endif
  const gint64 created_at_us = g_get_real_time ();
  gint64 total_rows = 0;
  gint64 total_bytes = 0;
  for (gsize i = 0; rc == WYRELOG_E_OK && i < n_parts; i++) {
    gint64 logical_bytes = 0;
    rc = record_batch_rows_unlocked (store, parts[i].schema, parts[i].batch,
            tables[i], hashes[i], created_at_us, &logical_bytes);
    if (rc == WYRELOG_E_OK) {
      total_rows += (gint64) parts[i].batch->n_rows;
      total_bytes += logical_bytes;
    }
  }
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK
      && batch_fault == WYL_FACT_STORE_BATCH_FAULT_AT_COMMIT)
    rc = WYRELOG_E_IO;
#endif
  rc = wyl_fact_store_transaction_finish (&transaction, rc);
  const gboolean commit_may_have_applied = rc == WYRELOG_E_OK
      || transaction.commit_outcome_unknown;
  wyl_fact_store_connection_session_end (&session);
#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE)
  /* Settled from the observation in every case.  A failure with no COMMIT
   * issued is a definite non-commit for the fallback cancel; a COMMIT whose
   * outcome is unknown (#1499) or that succeeded is not (#1523). */
  wyrelog_error_t physical_rc = fact_store_physical_quota_finish (store, first,
          &physical_admission, !commit_may_have_applied);
  if (rc == WYRELOG_E_OK && physical_rc != WYRELOG_E_OK)
    rc = physical_rc;
  g_clear_pointer (&physical_admission.reservation_evidence,
      wyl_fact_artifact_physical_quota_evidence_free);
#endif
  if (rc == WYRELOG_E_OK) {
    if (out_inserted != NULL)
      *out_inserted = TRUE;
    if (out_delta != NULL) {
      out_delta->inserted = TRUE;
      out_delta->committed_row_delta = total_rows;
      out_delta->logical_byte_delta = total_bytes;
      out_delta->error_evidence = WYL_FACT_COMMIT_UNVERIFIED;
    }
  } else if (commit_may_have_applied && out_delta != NULL) {
    out_delta->error_evidence = WYL_FACT_COMMIT_MAY_HAVE_APPLIED;
  }
  return rc;
}

/* Tier-2 retract-by-batch-id: SELECT trigger metadata + valid rows, then
 * INSERT a fresh retract batch tombstone — all under one mutex+transaction.
 * Must NOT call wyl_fact_store_retract_batch (that would require lock release
 * between SELECT and INSERT, opening a race window). */

typedef struct
{
  gchar *tenant_id;
  gchar *graph_id;
  gchar *namespace_id;
  gchar *relation_name;
  gint64 schema_version;
  gchar *op;
} TriggerBatchScope;

static void
trigger_batch_scope_clear (TriggerBatchScope *scope)
{
  if (scope == NULL)
    return;
  g_free (scope->tenant_id);
  g_free (scope->graph_id);
  g_free (scope->namespace_id);
  g_free (scope->relation_name);
  g_free (scope->op);
  memset (scope, 0, sizeof (*scope));
}

static wyrelog_error_t
lookup_batch_scope_unlocked (wyl_fact_store_t *store,
    const gchar *trigger_batch_id, TriggerBatchScope *out_scope,
    gboolean *out_found)
{
  duckdb_prepared_statement stmt = NULL;
  duckdb_result result = { 0 };
  *out_found = FALSE;
  memset (out_scope, 0, sizeof (*out_scope));
  static const gchar *sql =
      "SELECT tenant_id, graph_id, namespace_id, relation_name, "
      "schema_version, op FROM fact_batches WHERE batch_id = ?;";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    /* duckdb_prepare allocates the statement even when it fails: the
     * object carries the error text.  duckdb.h:1892 requires destroying
     * it anyway. */
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_bind_varchar (stmt, 1, trigger_batch_id) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  if (duckdb_row_count (&result) == 0) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_OK;
  }
  if (duckdb_row_count (&result) != 1) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_POLICY;
  }
  gchar *tenant = duckdb_value_varchar (&result, 0, 0);
  gchar *graph = duckdb_value_varchar (&result, 1, 0);
  gchar *namespace_id = duckdb_value_varchar (&result, 2, 0);
  gchar *relation_name = duckdb_value_varchar (&result, 3, 0);
  gint64 schema_version = duckdb_value_int64 (&result, 4, 0);
  gchar *op = duckdb_value_varchar (&result, 5, 0);
  out_scope->tenant_id = g_strdup (tenant);
  out_scope->graph_id = g_strdup (graph);
  out_scope->namespace_id = g_strdup (namespace_id);
  out_scope->relation_name = g_strdup (relation_name);
  out_scope->schema_version = schema_version;
  out_scope->op = g_strdup (op);
  duckdb_free (tenant);
  duckdb_free (graph);
  duckdb_free (namespace_id);
  duckdb_free (relation_name);
  duckdb_free (op);
  duckdb_destroy_result (&result);
  if (out_scope->tenant_id == NULL || out_scope->graph_id == NULL
      || out_scope->namespace_id == NULL || out_scope->relation_name == NULL
      || out_scope->op == NULL) {
    trigger_batch_scope_clear (out_scope);
    return WYRELOG_E_NOMEM;
  }
  *out_found = TRUE;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
read_projection_value (duckdb_result *result, idx_t col, idx_t row,
    const wyl_policy_fact_relation_schema_column_t *column,
    wyl_fact_value_t *out_value, gchar **out_owned_text)
{
  *out_owned_text = NULL;
  if (duckdb_value_is_null (result, col, row)) {
    if (!column->nullable)
      return WYRELOG_E_POLICY;
    out_value->type = WYL_FACT_VALUE_NULL;
    return WYRELOG_E_OK;
  }
  if (g_strcmp0 (column->column_type, "symbol") == 0
      || g_strcmp0 (column->column_type, "string") == 0) {
    gchar *raw = duckdb_value_varchar (result, col, row);
    if (raw == NULL)
      return WYRELOG_E_NOMEM;
    *out_owned_text = g_strdup (raw);
    duckdb_free (raw);
    if (*out_owned_text == NULL)
      return WYRELOG_E_NOMEM;
    out_value->type = g_strcmp0 (column->column_type, "symbol") == 0
        ? WYL_FACT_VALUE_SYMBOL : WYL_FACT_VALUE_STRING;
    out_value->as.text = *out_owned_text;
    return WYRELOG_E_OK;
  }
  if (g_strcmp0 (column->column_type, "int64") == 0) {
    out_value->type = WYL_FACT_VALUE_INT64;
    out_value->as.int64_value = duckdb_value_int64 (result, col, row);
    return WYRELOG_E_OK;
  }
  if (g_strcmp0 (column->column_type, "bool") == 0) {
    out_value->type = WYL_FACT_VALUE_BOOL;
    out_value->as.bool_value = duckdb_value_boolean (result, col, row);
    return WYRELOG_E_OK;
  }
  if (g_strcmp0 (column->column_type, "compound_ref") == 0) {
    out_value->type = WYL_FACT_VALUE_COMPOUND_REF;
    out_value->as.compound_ref = duckdb_value_int64 (result, col, row);
    return WYRELOG_E_OK;
  }
  return WYRELOG_E_INVALID;
}

static wyrelog_error_t
select_valid_rows_for_batch_unlocked (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const gchar *projection_table, const gchar *trigger_batch_id,
    wyl_fact_value_t **out_values, gchar ***out_owned_strings,
    wyl_fact_row_t **out_rows, gsize *out_n_rows)
{
  *out_values = NULL;
  *out_owned_strings = NULL;
  *out_rows = NULL;
  *out_n_rows = 0;

  g_autoptr (GString) sql = g_string_new ("SELECT ");
  for (gsize i = 0; i < schema->n_columns; i++) {
    if (i > 0)
      g_string_append (sql, ", ");
    append_duckdb_identifier (sql, schema->columns[i].column_name);
  }
  g_string_append (sql, " FROM ");
  append_duckdb_identifier (sql, projection_table);
  g_string_append (sql, " WHERE __wyl_batch_id = ? AND __wyl_valid = TRUE "
      "ORDER BY __wyl_row_index;");

  duckdb_prepared_statement stmt = NULL;
  duckdb_result result = { 0 };
  if (duckdb_prepare (store->conn, sql->str, &stmt) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_bind_varchar (stmt, 1, trigger_batch_id) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);

  idx_t n_rows = duckdb_row_count (&result);
  if (n_rows == 0) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_OK;
  }
  if ((gint64) n_rows > WYL_FACT_STORE_RETRACT_BY_BATCH_MAX_ROWS) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_POLICY;
  }

  wyl_fact_value_t *values = g_new0 (wyl_fact_value_t,
          (gsize) n_rows * schema->n_columns);
  gchar **owned_strings = g_new0 (gchar *,
          (gsize) n_rows * schema->n_columns);
  wyl_fact_row_t *rows = g_new0 (wyl_fact_row_t, (gsize) n_rows);
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (idx_t r = 0; rc == WYRELOG_E_OK && r < n_rows; r++) {
    for (gsize c = 0; rc == WYRELOG_E_OK && c < schema->n_columns; c++) {
      gsize idx = (gsize) r * schema->n_columns + c;
      rc = read_projection_value (&result, c, r, &schema->columns[c],
              &values[idx], &owned_strings[idx]);
    }
    rows[r].values = &values[(gsize) r * schema->n_columns];
    rows[r].n_values = schema->n_columns;
  }
  duckdb_destroy_result (&result);
  if (rc != WYRELOG_E_OK) {
    for (gsize i = 0; i < (gsize) n_rows * schema->n_columns; i++)
      g_free (owned_strings[i]);
    g_free (owned_strings);
    g_free (values);
    g_free (rows);
    return rc;
  }
  *out_values = values;
  *out_owned_strings = owned_strings;
  *out_rows = rows;
  *out_n_rows = (gsize) n_rows;
  return WYRELOG_E_OK;
}

static void
free_projection_rows (wyl_fact_value_t *values, gchar **owned_strings,
    wyl_fact_row_t *rows, gsize n_rows, gsize n_columns)
{
  if (owned_strings != NULL) {
    for (gsize i = 0; i < n_rows * n_columns; i++)
      g_free (owned_strings[i]);
    g_free (owned_strings);
  }
  g_free (values);
  g_free (rows);
}

wyrelog_error_t
wyl_fact_store_retract_by_batch_id (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const gchar *trigger_batch_id, const gchar *new_batch_id,
    const gchar *source, const gchar *request_id,
    const gchar *idempotency_key, gboolean *out_inserted, gint64 *out_row_count)
{
  wyrelog_error_t rc;
  g_autofree gchar *table = NULL;
  TriggerBatchScope scope = { 0 };
  gboolean found = FALSE;
  wyl_fact_value_t *select_values = NULL;
  gchar **owned_strings = NULL;
  wyl_fact_row_t *select_rows = NULL;
  gsize n_select_rows = 0;
  g_autofree gchar *content_hash = NULL;
  duckdb_appender appender = NULL;
  gint64 first_seq = 0;
  gint64 created_at_us = 0;
  wyl_fact_store_batch_t batch_meta;
  gboolean existing = FALSE;
  gboolean attempted_insert = FALSE;
  WylFactStoreTransaction transaction = { 0 };

  if (out_inserted != NULL)
    *out_inserted = FALSE;
  if (out_row_count != NULL)
    *out_row_count = 0;
  if (store == NULL || schema == NULL || trigger_batch_id == NULL
      || trigger_batch_id[0] == '\0' || new_batch_id == NULL
      || new_batch_id[0] == '\0' || idempotency_key == NULL
      || idempotency_key[0] == '\0')
    return WYRELOG_E_INVALID;
  rc = validate_schema_shape (schema);
  if (rc != WYRELOG_E_OK)
    return rc;
  table = wyl_fact_store_projection_table_name (schema);
  if (table == NULL)
    return WYRELOG_E_INVALID;

  memset (&batch_meta, 0, sizeof (batch_meta));
  batch_meta.batch_id = new_batch_id;
  batch_meta.tenant_id = schema->tenant_id;
  batch_meta.graph_id = schema->graph_id;
  batch_meta.namespace_id = schema->namespace_id;
  batch_meta.relation_name = schema->relation_name;
  batch_meta.schema_version = schema->schema_version;
  batch_meta.source = source;
  batch_meta.request_id = request_id;
  batch_meta.idempotency_key = idempotency_key;
  batch_meta.op = WYL_FACT_STORE_OP_RETRACT;

  WylFactStoreConnectionSession session = { 0 };
  rc = wyl_fact_store_connection_session_begin (store, &session);
  if (rc != WYRELOG_E_OK)
    return rc;

  rc = reject_audit_database_unlocked (store);
  if (rc != WYRELOG_E_OK)
    goto unlock_return;
  rc = validate_store_scope_unlocked (store, schema->tenant_id,
          schema->graph_id, FALSE);
  if (rc != WYRELOG_E_OK)
    goto unlock_return;

  rc = lookup_batch_scope_unlocked (store, trigger_batch_id, &scope, &found);
  if (rc != WYRELOG_E_OK)
    goto unlock_return;
  if (!found) {
    rc = WYRELOG_E_NOT_FOUND;
    goto unlock_return;
  }
  if (g_strcmp0 (scope.op, "assert") != 0) {
    rc = WYRELOG_E_POLICY;
    goto unlock_return;
  }
  if (g_strcmp0 (scope.tenant_id, schema->tenant_id) != 0
      || g_strcmp0 (scope.graph_id, schema->graph_id) != 0
      || g_strcmp0 (scope.namespace_id, schema->namespace_id) != 0
      || g_strcmp0 (scope.relation_name, schema->relation_name) != 0
      || (guint32) scope.schema_version != schema->schema_version) {
    rc = WYRELOG_E_POLICY;
    goto unlock_return;
  }

  rc = select_valid_rows_for_batch_unlocked (store, schema, table,
          trigger_batch_id, &select_values, &owned_strings, &select_rows,
          &n_select_rows);
  if (rc != WYRELOG_E_OK)
    goto unlock_return;

  batch_meta.rows = select_rows;
  batch_meta.n_rows = n_select_rows;

  /* Legacy stores may contain nullable NULL rows written before the tuple
   * format's limitation was enforced.  Do not create a tombstone batch that
   * replay cannot represent; leave the original assertion untouched. */
  for (gsize i = 0; i < n_select_rows; i++) {
    for (gsize j = 0; j < schema->n_columns; j++) {
      if (!value_matches_column (&select_rows[i].values[j], &schema->columns[j])) {
        rc = WYRELOG_E_POLICY;
        goto unlock_return;
      }
    }
  }

  content_hash = wyl_fact_store_batch_content_hash (schema, &batch_meta);
  if (content_hash == NULL) {
    rc = WYRELOG_E_NOMEM;
    goto unlock_return;
  }

  rc = existing_batch_matches_unlocked (store, &batch_meta, content_hash,
          &existing, NULL, NULL, NULL);
  if (rc != WYRELOG_E_OK)
    goto unlock_return;
  if (existing) {
    /* Idempotent replay: same batch_id + idempotency_key match an existing
    * retract row with identical content. Report the recorded row_count. */
    if (out_row_count != NULL)
      *out_row_count = (gint64) n_select_rows;
    rc = WYRELOG_E_OK;
    goto unlock_return;
  }

  rc = wyl_fact_store_transaction_begin (&session,
          WYL_FACT_STORE_TRANSACTION_RETRACT_BY_BATCH, &transaction);
  if (rc != WYRELOG_E_OK)
    goto unlock_return;
  attempted_insert = TRUE;
  created_at_us = g_get_real_time ();
  guint64 logical_bytes_u64 = 0;
  rc = wyl_fact_store_batch_logical_bytes (schema, &batch_meta,
          &logical_bytes_u64);
  if (rc == WYRELOG_E_OK)
    rc = insert_batch_unlocked (store, &batch_meta, content_hash,
            (gint64) logical_bytes_u64, created_at_us);
  if (rc == WYRELOG_E_OK && n_select_rows > 0)
    rc = next_sequence_unlocked (store, &first_seq);
  if (rc == WYRELOG_E_OK && n_select_rows > 0
      && duckdb_appender_create (store->conn, NULL, table, &appender)
      != DuckDBSuccess)
    rc = WYRELOG_E_IO;
  for (gsize i = 0; rc == WYRELOG_E_OK && i < n_select_rows; i++) {
    gint64 seq = first_seq + (gint64) i;
    if (duckdb_appender_begin_row (appender) != DuckDBSuccess) {
      rc = WYRELOG_E_IO;
      break;
    }
    for (gsize j = 0; rc == WYRELOG_E_OK && j < schema->n_columns; j++)
      rc = append_value (appender, &select_rows[i].values[j]);
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_varchar (appender, schema->tenant_id)
          == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_varchar (appender, schema->graph_id)
          == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_int64 (appender, seq) == DuckDBSuccess ?
          WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_varchar (appender, new_batch_id) == DuckDBSuccess ?
          WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_int64 (appender, (gint64) i) == DuckDBSuccess ?
          WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = duckdb_append_bool (appender, FALSE) == DuckDBSuccess ?
          WYRELOG_E_OK : WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK
        && duckdb_appender_end_row (appender) != DuckDBSuccess)
      rc = WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK)
      rc = insert_event_unlocked (store, &batch_meta, TRUE, seq,
              created_at_us);
  }
  if (appender != NULL) {
    if (duckdb_appender_destroy (&appender) != DuckDBSuccess
        && rc == WYRELOG_E_OK)
      rc = WYRELOG_E_IO;
    appender = NULL;
  }
unlock_return:
  if (appender != NULL
      && duckdb_appender_destroy (&appender) != DuckDBSuccess
      && rc == WYRELOG_E_OK)
    rc = WYRELOG_E_IO;
  rc = wyl_fact_store_transaction_finish (&transaction, rc);
  if (rc == WYRELOG_E_OK && attempted_insert) {
    if (out_inserted != NULL)
      *out_inserted = TRUE;
    if (out_row_count != NULL)
      *out_row_count = (gint64) n_select_rows;
  }
  trigger_batch_scope_clear (&scope);
  free_projection_rows (select_values, owned_strings, select_rows,
      n_select_rows, schema->n_columns);
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

/*
 * Tier-3 hard delete, crash-convergent.  DuckDB cannot delete an FK parent and
 * its children inside one transaction (the parent DELETE aborts on the
 * still-visible child rows), so the three destructive DELETEs stay autocommit
 * and forward-only.  Convergence rides a durable intention instead: a PENDING
 * fact_forget_intent row is committed before any delete, and it is flipped
 * COMPLETED in the same transaction as its fact_forget_audit record.  So a
 * crash leaves at most one PENDING intent, and wyl_fact_store_forget_reconcile
 * replays it to exactly one fully-forgotten (or already-reused, no-op) result.
 */

static wyrelog_error_t
forget_run_checkpoint (wyrelog_error_t (*checkpoint) (const gchar *, gpointer),
    gpointer user_data, const gchar *point)
{
  if (checkpoint == NULL)
    return WYRELOG_E_OK;
  return checkpoint (point, user_data);
}

typedef struct
{
  gchar *op_uuid;
  gchar *batch_id;
  gchar *tenant_id;
  gchar *graph_id;
  gchar *namespace_id;
  gchar *relation_name;
  gint64 schema_version;
  gchar *projection_table;
  gchar *content_hash;
  gchar *idempotency_key;
  gchar *operator_id;
  gchar *reason;
  gchar *actor_subject_id;
  gchar *request_id;
  gchar *operator_annotation;
  gint64 rows_purged;
  gchar *state;
} ForgetIntent;

static void
forget_intent_clear (ForgetIntent *intent)
{
  if (intent == NULL)
    return;
  g_free (intent->op_uuid);
  g_free (intent->batch_id);
  g_free (intent->tenant_id);
  g_free (intent->graph_id);
  g_free (intent->namespace_id);
  g_free (intent->relation_name);
  g_free (intent->projection_table);
  g_free (intent->content_hash);
  g_free (intent->idempotency_key);
  g_free (intent->operator_id);
  g_free (intent->reason);
  g_free (intent->actor_subject_id);
  g_free (intent->request_id);
  g_free (intent->operator_annotation);
  g_free (intent->state);
  memset (intent, 0, sizeof (*intent));
}

static void
forget_intent_free (ForgetIntent *intent)
{
  if (intent == NULL)
    return;
  forget_intent_clear (intent);
  g_free (intent);
}

/* A batch identifier is graph-wide, so the requested relation must match the
 * durable batch identity before any forget intent or deletion is written. */
static wyrelog_error_t
batch_matches_relation_unlocked (wyl_fact_store_t *store,
    const gchar *batch_id,
    const wyl_policy_fact_relation_schema_options_t *schema,
    gboolean *out_matches)
{
  *out_matches = FALSE;
  duckdb_prepared_statement stmt = NULL;
  duckdb_result result = { 0 };
  static const gchar *sql =
      "SELECT COUNT(*) FROM fact_batches WHERE batch_id = ? "
      "AND tenant_id = ? AND graph_id = ? AND namespace_id = ? "
      "AND relation_name = ? AND schema_version = ?;";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_state bound = duckdb_bind_varchar (stmt, 1, batch_id)
      | duckdb_bind_varchar (stmt, 2, schema->tenant_id)
      | duckdb_bind_varchar (stmt, 3, schema->graph_id)
      | duckdb_bind_varchar (stmt, 4, schema->namespace_id)
      | duckdb_bind_varchar (stmt, 5, schema->relation_name)
      | duckdb_bind_int64 (stmt, 6, (gint64) schema->schema_version);
  if (bound != DuckDBSuccess
      || duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  *out_matches = duckdb_value_int64 (&result, 0, 0) == 1;
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

/* Read the reuse-guard fingerprint (content_hash + idempotency_key) of the
 * batch row.  found=FALSE when no such batch row exists. */
static wyrelog_error_t
load_batch_forget_fingerprint_unlocked (wyl_fact_store_t *store,
    const gchar *batch_id, gboolean *out_found, gchar **out_content_hash,
    gchar **out_idempotency_key)
{
  *out_found = FALSE;
  if (out_content_hash != NULL)
    *out_content_hash = NULL;
  if (out_idempotency_key != NULL)
    *out_idempotency_key = NULL;
  duckdb_prepared_statement stmt = NULL;
  duckdb_result result = { 0 };
  static const gchar *sql =
      "SELECT content_hash, idempotency_key FROM fact_batches "
      "WHERE batch_id = ?;";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    /* duckdb_prepare allocates the statement even when it fails: the
     * object carries the error text.  duckdb.h:1892 requires destroying
     * it anyway. */
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_bind_varchar (stmt, 1, batch_id) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  if (duckdb_row_count (&result) == 0) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_OK;
  }
  if (duckdb_row_count (&result) != 1) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_POLICY;
  }
  gchar *hash = duckdb_value_varchar (&result, 0, 0);
  gchar *idem = duckdb_value_varchar (&result, 1, 0);
  if (out_content_hash != NULL)
    *out_content_hash = g_strdup (hash);
  if (out_idempotency_key != NULL)
    *out_idempotency_key = g_strdup (idem);
  duckdb_free (hash);
  duckdb_free (idem);
  duckdb_destroy_result (&result);
  if ((out_content_hash != NULL && *out_content_hash == NULL)
      || (out_idempotency_key != NULL && *out_idempotency_key == NULL)) {
    g_clear_pointer (out_content_hash, g_free);
    g_clear_pointer (out_idempotency_key, g_free);
    return WYRELOG_E_NOMEM;
  }
  *out_found = TRUE;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
count_projection_rows_unlocked (wyl_fact_store_t *store, const gchar *table,
    const gchar *batch_id, gint64 *out_rows)
{
  duckdb_prepared_statement stmt = NULL;
  duckdb_result result = { 0 };
  g_autoptr (GString) sql = g_string_new ("SELECT COUNT(*) FROM ");
  append_duckdb_identifier (sql, table);
  g_string_append (sql, " WHERE __wyl_batch_id = ?;");
  if (duckdb_prepare (store->conn, sql->str, &stmt) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_bind_varchar (stmt, 1, batch_id) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  *out_rows = duckdb_value_int64 (&result, 0, 0);
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_count_projection_batch_rows (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const gchar *batch_id, gint64 *out_rows)
{
  if (out_rows != NULL)
    *out_rows = 0;
  if (store == NULL || schema == NULL || batch_id == NULL
      || batch_id[0] == '\0' || out_rows == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = validate_schema_shape (schema);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *table = wyl_fact_store_projection_table_name (schema);
  if (table == NULL)
    return WYRELOG_E_NOMEM;
  WylFactStoreConnectionSession session = { 0 };
  rc = wyl_fact_store_connection_session_begin (store, &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = validate_store_scope_unlocked (store, schema->tenant_id,
            schema->graph_id, FALSE);
  if (rc == WYRELOG_E_OK)
    rc = count_projection_rows_unlocked (store, table, batch_id, out_rows);
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

static wyrelog_error_t
insert_forget_intent_unlocked (wyl_fact_store_t *store,
    const ForgetIntent *intent, gint64 created_at_us)
{
  duckdb_prepared_statement stmt = NULL;
  static const gchar *sql =
      "INSERT INTO fact_forget_intent "
      "(op_uuid, batch_id, tenant_id, graph_id, namespace_id, relation_name, "
      " schema_version, projection_table, content_hash, idempotency_key, "
      " operator, reason, rows_purged, state, created_at_us, completed_at_us, "
      " actor_subject_id, request_id, operator_annotation) "
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, NULL, "
      "?, ?, ?);";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    /* duckdb_prepare allocates the statement even when it fails: the
     * object carries the error text.  duckdb.h:1892 requires destroying
     * it anyway. */
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_state ok = duckdb_bind_varchar (stmt, 1, intent->op_uuid)
      | duckdb_bind_varchar (stmt, 2, intent->batch_id)
      | duckdb_bind_varchar (stmt, 3, intent->tenant_id)
      | duckdb_bind_varchar (stmt, 4, intent->graph_id)
      | duckdb_bind_varchar (stmt, 5, intent->namespace_id)
      | duckdb_bind_varchar (stmt, 6, intent->relation_name)
      | duckdb_bind_int64 (stmt, 7, intent->schema_version)
      | duckdb_bind_varchar (stmt, 8, intent->projection_table)
      | duckdb_bind_varchar (stmt, 9, intent->content_hash)
      | duckdb_bind_varchar (stmt, 10, intent->idempotency_key)
      | duckdb_bind_varchar (stmt, 11, intent->operator_id)
      | duckdb_bind_varchar (stmt, 12, intent->reason)
      | duckdb_bind_int64 (stmt, 13, intent->rows_purged)
      | duckdb_bind_int64 (stmt, 14, created_at_us)
      | bind_optional_varchar (stmt, 15, intent->actor_subject_id)
      | bind_optional_varchar (stmt, 16, intent->request_id)
      | bind_optional_varchar (stmt, 17, intent->operator_annotation);
  if (ok != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_state rc = duckdb_execute_prepared (stmt, NULL);
  duckdb_destroy_prepare (&stmt);
  return rc == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
}

static wyrelog_error_t
prepared_delete_batch_unlocked (wyl_fact_store_t *store, const gchar *sql,
    const gchar *batch_id)
{
  duckdb_prepared_statement stmt = NULL;
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    /* duckdb_prepare allocates the statement even when it fails: the
     * object carries the error text.  duckdb.h:1892 requires destroying
     * it anyway. */
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  if (duckdb_bind_varchar (stmt, 1, batch_id) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_state rc = duckdb_execute_prepared (stmt, NULL);
  duckdb_destroy_prepare (&stmt);
  return rc == DuckDBSuccess ? WYRELOG_E_OK : WYRELOG_E_IO;
}

/* Final step: record the audit row and flip the intent COMPLETED in one
 * transaction (no FK-delete, so DuckDB commits it atomically). */
static wyrelog_error_t
complete_forget_intent_unlocked (wyl_fact_store_t *store,
    const ForgetIntent *intent, WylFactStoreConnectionSession *session)
{
  WylFactStoreTransaction transaction = { 0 };
  wyrelog_error_t rc = wyl_fact_store_transaction_begin (session,
          WYL_FACT_STORE_TRANSACTION_FORGET_COMPLETE, &transaction);
  if (rc != WYRELOG_E_OK)
    return rc;
#if defined(WYL_TEST_HANDLE_SEAMS)
  rc = forget_transaction_test_hook_unlocked (store,
          WYL_FACT_STORE_FORGET_TRANSACTION_AFTER_BEGIN);
  if (rc != WYRELOG_E_OK)
    goto finish;
  rc = rename_metadata_value_column_once_unlocked (store);
  if (rc != WYRELOG_E_OK)
    goto finish;
#endif
  gint64 now_us = g_get_real_time ();
  duckdb_prepared_statement stmt = NULL;
  static const gchar *audit_sql =
      "INSERT INTO fact_forget_audit "
      "(id, batch_id, tenant_id, graph_id, operator, reason, rows_purged, "
      " created_at_us, actor_subject_id, request_id, operator_annotation) "
      "VALUES ("
      "(SELECT COALESCE(MAX(id), 0) + 1 FROM fact_forget_audit), "
      "?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
  if (duckdb_prepare (store->conn, audit_sql, &stmt) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    rc = WYRELOG_E_IO;
    goto finish;
  }
  duckdb_state ok = duckdb_bind_varchar (stmt, 1, intent->batch_id)
      | duckdb_bind_varchar (stmt, 2, intent->tenant_id)
      | duckdb_bind_varchar (stmt, 3, intent->graph_id)
      | duckdb_bind_varchar (stmt, 4, intent->operator_id)
      | duckdb_bind_varchar (stmt, 5, intent->reason)
      | duckdb_bind_int64 (stmt, 6, intent->rows_purged)
      | duckdb_bind_int64 (stmt, 7, now_us)
      | bind_optional_varchar (stmt, 8, intent->actor_subject_id)
      | bind_optional_varchar (stmt, 9, intent->request_id)
      | bind_optional_varchar (stmt, 10, intent->operator_annotation);
  if (ok != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    rc = WYRELOG_E_IO;
    goto finish;
  }
  duckdb_state exec = duckdb_execute_prepared (stmt, NULL);
  duckdb_destroy_prepare (&stmt);
  if (exec != DuckDBSuccess) {
    rc = WYRELOG_E_IO;
    goto finish;
  }
  duckdb_prepared_statement ustmt = NULL;
  static const gchar *update_sql =
      "UPDATE fact_forget_intent SET state = 'COMPLETED', "
      "completed_at_us = ? WHERE op_uuid = ?;";
  if (duckdb_prepare (store->conn, update_sql, &ustmt) != DuckDBSuccess) {
    duckdb_destroy_prepare (&ustmt);
    rc = WYRELOG_E_IO;
    goto finish;
  }
  duckdb_state uok = duckdb_bind_int64 (ustmt, 1, now_us)
      | duckdb_bind_varchar (ustmt, 2, intent->op_uuid);
  if (uok != DuckDBSuccess) {
    duckdb_destroy_prepare (&ustmt);
    rc = WYRELOG_E_IO;
    goto finish;
  }
  duckdb_state uexec = duckdb_execute_prepared (ustmt, NULL);
  duckdb_destroy_prepare (&ustmt);
  if (uexec != DuckDBSuccess) {
    rc = WYRELOG_E_IO;
    goto finish;
  }
finish:
  return wyl_fact_store_transaction_finish (&transaction, rc);
}

/* Drive one intent to its terminal COMPLETED record.  Idempotent: an already
 * COMPLETED intent is a no-op; a batch whose fingerprint no longer matches was
 * deleted then had its identifier reused, so completion is recorded WITHOUT
 * touching the new batch (closing the identifier-reuse hole). */
static wyrelog_error_t
execute_forget_intent_unlocked (wyl_fact_store_t *store,
    const ForgetIntent *intent,
    wyrelog_error_t (*checkpoint) (const gchar *, gpointer),
    gpointer checkpoint_data, gint64 *out_rows_purged,
    WylFactStoreConnectionSession *session)
{
  if (g_strcmp0 (intent->state, "COMPLETED") == 0) {
    if (out_rows_purged != NULL)
      *out_rows_purged = intent->rows_purged;
    return WYRELOG_E_OK;
  }

  gboolean found = FALSE;
  g_autofree gchar *live_hash = NULL;
  g_autofree gchar *live_idem = NULL;
  wyrelog_error_t rc = load_batch_forget_fingerprint_unlocked (store,
          intent->batch_id, &found, &live_hash, &live_idem);
  if (rc != WYRELOG_E_OK)
    return rc;
  gboolean run_deletes = found
      && g_strcmp0 (live_hash, intent->content_hash) == 0
      && g_strcmp0 (live_idem, intent->idempotency_key) == 0;

  if (run_deletes) {
    rc = forget_run_checkpoint (checkpoint, checkpoint_data,
            "before_delete_projection");
    if (rc != WYRELOG_E_OK)
      return rc;
    g_autoptr (GString) proj_sql = g_string_new ("DELETE FROM ");
    append_duckdb_identifier (proj_sql, intent->projection_table);
    g_string_append (proj_sql, " WHERE __wyl_batch_id = ?;");
    rc = prepared_delete_batch_unlocked (store, proj_sql->str,
            intent->batch_id);
    if (rc != WYRELOG_E_OK)
      return rc;

    rc = forget_run_checkpoint (checkpoint, checkpoint_data,
            "before_delete_events");
    if (rc != WYRELOG_E_OK)
      return rc;
    rc = prepared_delete_batch_unlocked (store,
            "DELETE FROM fact_event_log WHERE batch_id = ?;", intent->batch_id);
    if (rc != WYRELOG_E_OK)
      return rc;

    rc = forget_run_checkpoint (checkpoint, checkpoint_data,
            "before_delete_batch");
    if (rc != WYRELOG_E_OK)
      return rc;
    rc = prepared_delete_batch_unlocked (store,
            "DELETE FROM fact_batches WHERE batch_id = ?;", intent->batch_id);
    if (rc != WYRELOG_E_OK)
      return rc;
  }

  rc = forget_run_checkpoint (checkpoint, checkpoint_data, "before_completion");
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = complete_forget_intent_unlocked (store, intent, session);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (out_rows_purged != NULL)
    *out_rows_purged = intent->rows_purged;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
load_pending_forget_intents_unlocked (wyl_fact_store_t *store, GPtrArray *out)
{
  duckdb_result result = { 0 };
  static const gchar *sql =
      "SELECT op_uuid, batch_id, tenant_id, graph_id, namespace_id, "
      "relation_name, schema_version, projection_table, content_hash, "
      "idempotency_key, operator, reason, rows_purged, state, "
      "actor_subject_id, request_id, operator_annotation "
      "FROM fact_forget_intent WHERE state = 'PENDING' "
      "ORDER BY created_at_us;";
  if (duckdb_query (store->conn, sql, &result) != DuckDBSuccess) {
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  gint64 n_rows = (gint64) duckdb_row_count (&result);
  for (gint64 r = 0; r < n_rows; r++) {
    ForgetIntent *intent = g_new0 (ForgetIntent, 1);
    gchar *op_uuid = duckdb_value_varchar (&result, 0, r);
    gchar *batch_id = duckdb_value_varchar (&result, 1, r);
    gchar *tenant_id = duckdb_value_varchar (&result, 2, r);
    gchar *graph_id = duckdb_value_varchar (&result, 3, r);
    gchar *namespace_id = duckdb_value_varchar (&result, 4, r);
    gchar *relation_name = duckdb_value_varchar (&result, 5, r);
    gchar *projection_table = duckdb_value_varchar (&result, 7, r);
    gchar *content_hash = duckdb_value_varchar (&result, 8, r);
    gchar *idempotency_key = duckdb_value_varchar (&result, 9, r);
    gchar *operator_id = duckdb_value_varchar (&result, 10, r);
    gchar *reason = duckdb_value_varchar (&result, 11, r);
    gchar *state = duckdb_value_varchar (&result, 13, r);
    gchar *actor_subject_id = duckdb_value_varchar (&result, 14, r);
    gchar *request_id = duckdb_value_varchar (&result, 15, r);
    gchar *operator_annotation = duckdb_value_varchar (&result, 16, r);
    intent->op_uuid = g_strdup (op_uuid);
    intent->batch_id = g_strdup (batch_id);
    intent->tenant_id = g_strdup (tenant_id);
    intent->graph_id = g_strdup (graph_id);
    intent->namespace_id = g_strdup (namespace_id);
    intent->relation_name = g_strdup (relation_name);
    intent->schema_version = duckdb_value_int64 (&result, 6, r);
    intent->projection_table = g_strdup (projection_table);
    intent->content_hash = g_strdup (content_hash);
    intent->idempotency_key = g_strdup (idempotency_key);
    intent->operator_id = g_strdup (operator_id);
    intent->reason = g_strdup (reason);
    intent->actor_subject_id = g_strdup (actor_subject_id);
    intent->request_id = g_strdup (request_id);
    intent->operator_annotation = g_strdup (operator_annotation);
    intent->rows_purged = duckdb_value_int64 (&result, 12, r);
    intent->state = g_strdup (state);
    duckdb_free (op_uuid);
    duckdb_free (batch_id);
    duckdb_free (tenant_id);
    duckdb_free (graph_id);
    duckdb_free (namespace_id);
    duckdb_free (relation_name);
    duckdb_free (projection_table);
    duckdb_free (content_hash);
    duckdb_free (idempotency_key);
    duckdb_free (operator_id);
    duckdb_free (reason);
    duckdb_free (state);
    duckdb_free (actor_subject_id);
    duckdb_free (request_id);
    duckdb_free (operator_annotation);
    g_ptr_array_add (out, intent);
  }
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_forget (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const wyl_fact_store_forget_options_t *opts, gsize *out_rows_purged)
{
  if (out_rows_purged != NULL)
    *out_rows_purged = 0;
  if (store == NULL || schema == NULL || opts == NULL)
    return WYRELOG_E_INVALID;
  if (opts->batch_id == NULL || opts->batch_id[0] == '\0'
      || opts->operator_id == NULL || opts->operator_id[0] == '\0'
      || opts->reason == NULL || opts->reason[0] == '\0')
    return WYRELOG_E_INVALID;

  wyrelog_error_t rc = validate_schema_shape (schema);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autofree gchar *table = wyl_fact_store_projection_table_name (schema);
  if (table == NULL)
    return WYRELOG_E_INVALID;

  g_autofree gchar *minted_uuid = NULL;
  const gchar *op_uuid = opts->op_uuid;
  if (op_uuid == NULL || op_uuid[0] == '\0') {
    minted_uuid = g_uuid_string_random ();
    op_uuid = minted_uuid;
  }

  WylFactStoreConnectionSession session = { 0 };
  rc = wyl_fact_store_connection_session_begin (store, &session);
  if (rc != WYRELOG_E_OK)
    return rc;

  ForgetIntent intent = { 0 };
  gboolean found = FALSE;
  g_autofree gchar *content_hash = NULL;
  g_autofree gchar *idempotency_key = NULL;
  rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = validate_store_scope_unlocked (store, schema->tenant_id,
            schema->graph_id, FALSE);
  if (rc != WYRELOG_E_OK)
    goto forget_unlock;
  rc = load_batch_forget_fingerprint_unlocked (store, opts->batch_id, &found,
          &content_hash, &idempotency_key);
  if (rc != WYRELOG_E_OK)
    goto forget_unlock;
  if (!found) {
    rc = WYRELOG_E_NOT_FOUND;
    goto forget_unlock;
  }
  gboolean same_relation = FALSE;
  rc = batch_matches_relation_unlocked (store, opts->batch_id, schema,
          &same_relation);
  if (rc != WYRELOG_E_OK)
    goto forget_unlock;
  if (!same_relation) {
    rc = WYRELOG_E_NOT_FOUND;
    goto forget_unlock;
  }

  gint64 rows = 0;
  rc = count_projection_rows_unlocked (store, table, opts->batch_id, &rows);
  if (rc != WYRELOG_E_OK)
    goto forget_unlock;

  intent.op_uuid = g_strdup (op_uuid);
  intent.batch_id = g_strdup (opts->batch_id);
  intent.tenant_id = g_strdup (schema->tenant_id);
  intent.graph_id = g_strdup (schema->graph_id);
  intent.namespace_id = g_strdup (schema->namespace_id);
  intent.relation_name = g_strdup (schema->relation_name);
  intent.schema_version = (gint64) schema->schema_version;
  intent.projection_table = g_strdup (table);
  intent.content_hash = g_strdup (content_hash);
  intent.idempotency_key = g_strdup (idempotency_key);
  intent.operator_id = g_strdup (opts->operator_id);
  intent.reason = g_strdup (opts->reason);
  intent.actor_subject_id = g_strdup (opts->authenticated_actor_subject_id);
  intent.request_id = g_strdup (opts->request_id);
  intent.operator_annotation = g_strdup (opts->operator_annotation);
  intent.rows_purged = rows;
  intent.state = g_strdup ("PENDING");

  rc = forget_run_checkpoint (opts->checkpoint, opts->checkpoint_data,
          "before_intent");
  if (rc != WYRELOG_E_OK)
    goto forget_unlock;

  rc = insert_forget_intent_unlocked (store, &intent, g_get_real_time ());
  if (rc != WYRELOG_E_OK)
    goto forget_unlock;

  rc = forget_run_checkpoint (opts->checkpoint, opts->checkpoint_data,
          "after_intent");
  if (rc != WYRELOG_E_OK)
    goto forget_unlock;

  gint64 purged = 0;
  rc = execute_forget_intent_unlocked (store, &intent, opts->checkpoint,
          opts->checkpoint_data, &purged, &session);
  if (rc == WYRELOG_E_OK && out_rows_purged != NULL)
    *out_rows_purged = (gsize) purged;

forget_unlock:
  forget_intent_clear (&intent);
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

/* Deliberately conservative: a missing batch alone is not evidence of the
 * historical bug. The original operation wrote the audit row and completed
 * timestamp in one transaction, using the same timestamp for both. */
static wyrelog_error_t
orphan_repair_census_unlocked (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const gchar *table, const gchar *batch_id, gint64 *out_batches,
    gint64 *out_rows)
{
  gboolean repair_audit_exists = FALSE;
  wyrelog_error_t rc = table_exists_unlocked (store,
          "fact_orphan_repair_audit", &repair_audit_exists);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (GString) sql = g_string_new (
    "SELECT COUNT(DISTINCT p.__wyl_batch_id), COUNT(*) FROM ");
  append_duckdb_identifier (sql, table);
  g_string_append (sql,
      " p WHERE p.__wyl_tenant_id = ? AND p.__wyl_graph_id = ? "
      "AND (? IS NULL OR p.__wyl_batch_id = ?) "
      "AND NOT EXISTS (SELECT 1 FROM fact_batches b "
      " WHERE b.batch_id = p.__wyl_batch_id) "
      "AND NOT EXISTS (SELECT 1 FROM fact_event_log e "
      " WHERE e.batch_id = p.__wyl_batch_id) "
      "AND (SELECT COUNT(*) FROM fact_forget_intent i "
      " WHERE i.batch_id = p.__wyl_batch_id) = 1 "
      "AND (SELECT COUNT(*) FROM fact_forget_audit a "
      " WHERE a.batch_id = p.__wyl_batch_id) = 1 "
      "AND EXISTS (SELECT 1 FROM fact_forget_intent i "
      " JOIN fact_forget_audit a ON a.batch_id = i.batch_id "
      " WHERE i.batch_id = p.__wyl_batch_id "
      " AND i.tenant_id = ? AND i.graph_id = ? "
      " AND i.projection_table <> ? "
      " AND i.state = 'COMPLETED' AND i.rows_purged = 0 "
      " AND i.completed_at_us IS NOT NULL "
      " AND a.tenant_id = i.tenant_id AND a.graph_id = i.graph_id "
      " AND a.operator = i.operator AND a.reason = i.reason "
      " AND a.rows_purged = 0 "
      " AND a.created_at_us = i.completed_at_us ");
  /* Existing graph databases predate the repair ledger. Read-only verify
   * must still discover their candidates without attempting a migration. */
  if (repair_audit_exists)
    g_string_append (sql,
        " AND NOT EXISTS (SELECT 1 FROM fact_orphan_repair_audit r "
        " WHERE r.original_forget_op_uuid = i.op_uuid "
        " AND r.projection_table = ? "
        " AND r.batch_id = p.__wyl_batch_id) ");
  g_string_append (sql,
      ");");
  duckdb_prepared_statement stmt = NULL;
  duckdb_result result = { 0 };
  if (duckdb_prepare (store->conn, sql->str, &stmt) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_state bound = duckdb_bind_varchar (stmt, 1, schema->tenant_id)
      | duckdb_bind_varchar (stmt, 2, schema->graph_id)
      | (batch_id != NULL ? duckdb_bind_varchar (stmt, 3, batch_id)
          : duckdb_bind_null (stmt, 3))
      | (batch_id != NULL ? duckdb_bind_varchar (stmt, 4, batch_id)
          : duckdb_bind_null (stmt, 4))
      | duckdb_bind_varchar (stmt, 5, schema->tenant_id)
      | duckdb_bind_varchar (stmt, 6, schema->graph_id)
      | duckdb_bind_varchar (stmt, 7, table);
  if (repair_audit_exists)
    bound |= duckdb_bind_varchar (stmt, 8, table);
  if (bound != DuckDBSuccess
      || duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  *out_batches = duckdb_value_int64 (&result, 0, 0);
  *out_rows = duckdb_value_int64 (&result, 1, 0);
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_orphan_repair_candidates (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    guint64 *out_batches, guint64 *out_rows)
{
  if (out_batches != NULL)
    *out_batches = 0;
  if (out_rows != NULL)
    *out_rows = 0;
  if (store == NULL || schema == NULL || out_batches == NULL
      || out_rows == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = validate_schema_shape (schema);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *table = wyl_fact_store_projection_table_name (schema);
  if (table == NULL)
    return WYRELOG_E_INVALID;
  WylFactStoreConnectionSession session = { 0 };
  rc = wyl_fact_store_connection_session_begin (store, &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (rc == WYRELOG_E_OK)
    rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = validate_store_scope_unlocked (store, schema->tenant_id,
            schema->graph_id, FALSE);
  gboolean exists = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = table_exists_unlocked (store, table, &exists);
  if (rc == WYRELOG_E_OK && exists)
    rc = validate_projection_shape_unlocked (store, schema, table);
  gint64 batches = 0, rows = 0;
  if (rc == WYRELOG_E_OK && exists)
    rc = orphan_repair_census_unlocked (store, schema, table, NULL,
            &batches, &rows);
  wyl_fact_store_connection_session_end (&session);
  if (rc == WYRELOG_E_OK) {
    *out_batches = (guint64) batches;
    *out_rows = (guint64) rows;
  }
  return rc;
}

wyrelog_error_t
wyl_fact_store_repair_orphaned_forget (wyl_fact_store_t *store,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const gchar *batch_id, const gchar *operator_id, const gchar *reason,
    const gchar *authenticated_actor_subject_id, const gchar *request_id,
    guint64 *out_rows_purged)
{
  if (out_rows_purged != NULL)
    *out_rows_purged = 0;
  if (store == NULL || schema == NULL || batch_id == NULL
      || batch_id[0] == '\0' || operator_id == NULL || operator_id[0] == '\0'
      || reason == NULL || reason[0] == '\0')
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = validate_schema_shape (schema);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *table = wyl_fact_store_projection_table_name (schema);
  g_autofree gchar *repair_uuid = g_uuid_string_random ();
  if (table == NULL || repair_uuid == NULL)
    return WYRELOG_E_NOMEM;
  WylFactStoreConnectionSession session = { 0 };
  rc = wyl_fact_store_connection_session_begin (store, &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = reject_audit_database_unlocked (store);
  if (rc == WYRELOG_E_OK)
    rc = validate_store_scope_unlocked (store, schema->tenant_id,
            schema->graph_id, FALSE);
  if (rc == WYRELOG_E_OK)
    rc = validate_projection_shape_unlocked (store, schema, table);
  WylFactStoreTransaction transaction = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_store_transaction_begin (&session,
            WYL_FACT_STORE_TRANSACTION_FORGET_COMPLETE, &transaction);
  if (rc == WYRELOG_E_OK) {
    gint64 batches = 0, rows = 0;
    rc = orphan_repair_census_unlocked (store, schema, table, batch_id,
            &batches, &rows);
    if (rc == WYRELOG_E_OK && (batches != 1 || rows < 1))
      rc = WYRELOG_E_NOT_FOUND;
    if (rc == WYRELOG_E_OK) {
      g_autoptr (GString) sql = g_string_new ("DELETE FROM ");
      append_duckdb_identifier (sql, table);
      g_string_append (sql, " WHERE __wyl_batch_id = ? "
          "AND __wyl_tenant_id = ? AND __wyl_graph_id = ?;");
      duckdb_prepared_statement stmt = NULL;
      if (duckdb_prepare (store->conn, sql->str, &stmt) != DuckDBSuccess) {
        duckdb_destroy_prepare (&stmt);
        rc = WYRELOG_E_IO;
      } else {
        duckdb_state bound = duckdb_bind_varchar (stmt, 1, batch_id)
            | duckdb_bind_varchar (stmt, 2, schema->tenant_id)
            | duckdb_bind_varchar (stmt, 3, schema->graph_id);
        if (bound != DuckDBSuccess
            || duckdb_execute_prepared (stmt, NULL) != DuckDBSuccess)
          rc = WYRELOG_E_IO;
        duckdb_destroy_prepare (&stmt);
      }
    }
    if (rc == WYRELOG_E_OK) {
      duckdb_prepared_statement stmt = NULL;
      static const gchar *audit_sql =
          "INSERT INTO fact_orphan_repair_audit "
          "(op_uuid, batch_id, tenant_id, graph_id, projection_table, "
          " original_forget_op_uuid, operator, reason, rows_purged, "
          " created_at_us, actor_subject_id, request_id) "
          "SELECT ?, ?, ?, ?, ?, i.op_uuid, ?, ?, ?, ?, ?, ? "
          "FROM fact_forget_intent i WHERE i.batch_id = ?;";
      if (duckdb_prepare (store->conn, audit_sql, &stmt) != DuckDBSuccess) {
        duckdb_destroy_prepare (&stmt);
        rc = WYRELOG_E_IO;
      } else {
        duckdb_state bound = duckdb_bind_varchar (stmt, 1, repair_uuid)
            | duckdb_bind_varchar (stmt, 2, batch_id)
            | duckdb_bind_varchar (stmt, 3, schema->tenant_id)
            | duckdb_bind_varchar (stmt, 4, schema->graph_id)
            | duckdb_bind_varchar (stmt, 5, table)
            | duckdb_bind_varchar (stmt, 6, operator_id)
            | duckdb_bind_varchar (stmt, 7, reason)
            | duckdb_bind_int64 (stmt, 8, rows)
            | duckdb_bind_int64 (stmt, 9, g_get_real_time ())
            | bind_optional_varchar (stmt, 10, authenticated_actor_subject_id)
            | bind_optional_varchar (stmt, 11, request_id)
            | duckdb_bind_varchar (stmt, 12, batch_id);
        if (bound != DuckDBSuccess
            || duckdb_execute_prepared (stmt, NULL) != DuckDBSuccess)
          rc = WYRELOG_E_IO;
        duckdb_destroy_prepare (&stmt);
      }
    }
    rc = wyl_fact_store_transaction_finish (&transaction, rc);
    if (rc == WYRELOG_E_OK && out_rows_purged != NULL)
      *out_rows_purged = (guint64) rows;
  }
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

/* Widening a CHECK means rebuilding the table: every ALTER TABLE in this tree
 * is ADD COLUMN, and DuckDB has no ADD/DROP CONSTRAINT.
 *
 * Version is read from the constraint text rather than from a metadata key,
 * because fact_store_metadata is pinned to exactly six rows by
 * validate_identity_values and a seventh fails every provisioned open.  Reading
 * the stored constraint is what the policy store already does for its own
 * predecessor migration.
 *
 * Unrecognised text fails closed.  A store whose constraint we cannot identify
 * is not one to rewrite. */
static wyrelog_error_t
forget_intent_state_check_is_current (wyl_fact_store_t *store,
    gboolean *out_current)
{
  *out_current = FALSE;
  duckdb_prepared_statement stmt = NULL;
  static const gchar *sql =
      "SELECT constraint_text FROM duckdb_constraints() "
      "WHERE table_name = 'fact_forget_intent' "
      "AND constraint_text LIKE '%QUARANTINED%';";
  if (duckdb_prepare (store->conn, sql, &stmt) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    return WYRELOG_E_IO;
  }
  duckdb_result result;
  if (duckdb_execute_prepared (stmt, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&stmt);
    duckdb_destroy_result (&result);
    return WYRELOG_E_IO;
  }
  duckdb_destroy_prepare (&stmt);
  *out_current = duckdb_row_count (&result) > 0;
  duckdb_destroy_result (&result);
  return WYRELOG_E_OK;
}

/* Rebuild fact_forget_intent with the widened CHECK.
 *
 * One covering transaction is enough: DuckDB DDL participates in it, measured
 * against the pinned library -- a rollback after CREATE/copy/DROP/RENAME
 * restores the original table with its original constraint and leaves no
 * orphan.  The head drop is therefore defensive rather than the recovery
 * mechanism.
 *
 * Deliberately far smaller than the policy store's equivalent rebuild, which
 * carries a checkpoint ladder, an authorizer fence and a fresh-image
 * re-verifier.  There is no DuckDB authorizer, and this is one CHECK on one
 * table with no triggers, no views and no foreign-key children.  What is kept
 * from it: the single transaction, the orphan drop, and an equality proof
 * before commit. */
static wyrelog_error_t
migrate_forget_intent_state_check_unlocked (wyl_fact_store_t *store,
    WylFactStoreConnectionSession *session)
{
  gboolean current = FALSE;
  wyrelog_error_t rc = forget_intent_state_check_is_current (store, &current);
  if (rc != WYRELOG_E_OK || current)
    return rc;

  WylFactStoreTransaction transaction = { 0 };
  rc = wyl_fact_store_transaction_begin (session,
          WYL_FACT_STORE_TRANSACTION_FORGET_STATE_MIGRATION, &transaction);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = exec_sql (store->conn, fact_forget_intent_rebuild_sql);
  if (rc == WYRELOG_E_OK)
    rc = exec_sql (store->conn,
            "SELECT CASE WHEN ("
            "  (SELECT COUNT(*) FROM ("
            "     SELECT * FROM fact_forget_intent"
            "     EXCEPT SELECT * FROM fact_forget_intent_rebuild)) = 0"
            "  AND (SELECT COUNT(*) FROM ("
            "     SELECT * FROM fact_forget_intent_rebuild"
            "     EXCEPT SELECT * FROM fact_forget_intent)) = 0"
            ") THEN 1 ELSE error('forget intent rebuild lost rows') END;");
  if (rc != WYRELOG_E_OK)
    goto finish;
  rc = exec_sql (store->conn,
          "DROP TABLE fact_forget_intent;"
          "ALTER TABLE fact_forget_intent_rebuild "
          "  RENAME TO fact_forget_intent;");
finish:
  return wyl_fact_store_transaction_finish (&transaction, rc);
}

/* Retire an intent that can never converge.  The row stays: it is the record
 * that an erasure was promised and cannot be honoured by this store, and the
 * issue that asked for this put deleting it explicitly out of scope. */
static wyrelog_error_t
quarantine_forget_intent_unlocked (wyl_fact_store_t *store,
    const gchar *batch_id, WylFactStoreConnectionSession *session)
{
  wyrelog_error_t rc = migrate_forget_intent_state_check_unlocked (store,
          session);
  if (rc != WYRELOG_E_OK)
    return rc;
  return prepared_delete_batch_unlocked (store,
             "UPDATE fact_forget_intent SET state = 'QUARANTINED' "
             "WHERE batch_id = ?;", batch_id);
}

/* The read-only prefix of the reconciler: everything above its first write.
 * The boot probe stops here and the reconciler continues past it, so the
 * predicate that decides whether to take a write lease and the predicate that
 * decides what to execute are one predicate and cannot disagree.  Two copies
 * could, and their failure modes are asymmetric: a spurious escalation wastes
 * a lease, a missed escalation strands an erasure.
 *
 * The caller holds store->lock.  Order matters and is not a convenience:
 *
 *  - the ledger check comes first because a store whose schema has never been
 *    materialized has no ledger and so has nothing to converge.  Boot
 *    deliberately does not create one, so that state is success rather than a
 *    missing-table error.
 *  - the scope guard comes AFTER the pending count because a store whose
 *    schema was materialized but never appended to has a ledger and no bound
 *    identity: create_schema creates fact_forget_intent, while tenant/graph
 *    metadata is written lazily by ensure_projection.  Refusing that store
 *    would report a failed erasure for a graph that has never held a fact, on
 *    every boot, in the branch with the strongest wording.  Within the
 *    pending > 0 branch a pending intent implies bound identity, so the guard
 *    performs a real comparison and can never spuriously refuse.
 *
 * Line lengths here are constrained by #872; re-run ./tools/format-c after
 * editing this comment. */
static wyrelog_error_t
forget_survey_unlocked (wyl_fact_store_t *store,
    const gchar *expected_tenant_id, const gchar *expected_graph_id,
    GPtrArray *pending)
{
  gboolean has_ledger = FALSE;
  wyrelog_error_t rc = table_exists_unlocked (store, "fact_forget_intent",
          &has_ledger);
  if (rc != WYRELOG_E_OK || !has_ledger)
    return rc;
  rc = load_pending_forget_intents_unlocked (store, pending);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (pending->len == 0)
    return WYRELOG_E_OK;
  /* Refuse a store that is not the one the caller meant to open.  A
   * mis-pointed path opens a store whose own identity and whose intents agree
   * with each other, so only an expectation held outside this file can tell
   * them apart.
   *
   * Propagate the real rc rather than flattening it to POLICY.
   * validate_store_scope_unlocked returns E_IO as well as E_POLICY, and a
   * store that could not be read has not told us it is the wrong store -- it
   * has told us nothing.  Since #869 U2 the caller reports a POLICY refusal
   * as "every loaded intent refused as out of scope", so flattening an I/O
   * failure into POLICY would put a false verdict, with a count behind it, on
   * the boot line. */
  return validate_store_scope_unlocked (store, expected_tenant_id,
             expected_graph_id, FALSE);
}

wyrelog_error_t
wyl_fact_store_forget_pending_count (wyl_fact_store_t *store,
    const gchar *expected_tenant_id, const gchar *expected_graph_id,
    gsize *out_pending)
{
  if (out_pending == NULL)
    return WYRELOG_E_INVALID;
  /* Zero before the remaining argument checks, not after: the header promises
   * the count is zeroed on every non-OK outcome, and returning INVALID with
   * the caller's value untouched would break that promise on the one path a
   * caller is most likely to reach by mistake. */
  *out_pending = 0;
  if (store == NULL || expected_tenant_id == NULL || expected_graph_id == NULL)
    return WYRELOG_E_INVALID;
  WylFactStoreConnectionSession session = { 0 };
  wyrelog_error_t rc = wyl_fact_store_connection_session_begin (store,
          &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (GPtrArray) pending =
      g_ptr_array_new_with_free_func ((GDestroyNotify) forget_intent_free);
  rc = forget_survey_unlocked (store, expected_tenant_id,
          expected_graph_id, pending);
  if (rc == WYRELOG_E_OK)
    *out_pending = pending->len;
  wyl_fact_store_connection_session_end (&session);
  return rc;
}

wyrelog_error_t
wyl_fact_store_has_durable_batches (wyl_fact_store_t *store,
    gboolean *out_has_batches)
{
  if (out_has_batches != NULL)
    *out_has_batches = FALSE;
  if (store == NULL || store->conn == NULL || out_has_batches == NULL)
    return WYRELOG_E_INVALID;

  WylFactStoreConnectionSession session = { 0 };
  wyrelog_error_t rc = wyl_fact_store_connection_session_begin (store,
          &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  duckdb_result result = { 0 };
  if (duckdb_query (store->conn, "SELECT COUNT(*) FROM fact_batches;",
      &result) != DuckDBSuccess || duckdb_row_count (&result) != 1) {
    duckdb_destroy_result (&result);
    wyl_fact_store_connection_session_end (&session);
    return WYRELOG_E_IO;
  }
  *out_has_batches = duckdb_value_int64 (&result, 0, 0) > 0;
  duckdb_destroy_result (&result);
  wyl_fact_store_connection_session_end (&session);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_store_forget_reconcile (wyl_fact_store_t *store,
    const gchar *expected_tenant_id, const gchar *expected_graph_id,
    wyrelog_error_t (*checkpoint) (const gchar *, gpointer),
    gpointer checkpoint_data, wyl_fact_forget_outcome_t *out_outcome)
{
  if (out_outcome == NULL)
    return WYRELOG_E_INVALID;
  /* Zeroed before the remaining argument checks, so a caller that ignores the
   * return value cannot read a stale count as work done. */
  memset (out_outcome, 0, sizeof (*out_outcome));
  if (store == NULL || expected_tenant_id == NULL || expected_graph_id == NULL)
    return WYRELOG_E_INVALID;
  WylFactStoreConnectionSession session = { 0 };
  wyrelog_error_t rc = wyl_fact_store_connection_session_begin (store,
          &session);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (GPtrArray) pending =
      g_ptr_array_new_with_free_func ((GDestroyNotify) forget_intent_free);
  rc = forget_survey_unlocked (store, expected_tenant_id,
          expected_graph_id, pending);
  /* Unconditionally, whatever the survey returned.  The survey materializes
   * the rows BEFORE it runs the store-scope guard, so a POLICY refusal comes
   * back with the array already filled -- reporting zero there would hide
   * exactly the load-without-disposition divergence this count exists to
   * expose.  The other survey exits fill nothing, so they give zero on their
   * own: a missing ledger adds no rows, and the loader either adds every row
   * or fails before adding any. */
  wyl_fact_forget_outcome_t outcome = { .loaded = pending->len };
  /* Declared above the goto below: jumping past an initialised declaration is
   * legal only while nothing at the label reads it, which is a property a
   * later edit can silently break with no diagnostic. */
  gboolean out_of_scope = FALSE;
  gboolean broke = FALSE;
  if (rc != WYRELOG_E_OK || pending->len == 0) {
    /* Every loaded intent needs a disposition here, or the equality below
     * fires and overwrites this rc with E_INTERNAL -- turning a diagnosable
     * I/O failure into "wyrelog-side invariant violation" on the boot line,
     * which is a worse misdiagnosis than the one propagating the real rc was
     * meant to prevent.
     *
     * The two survey failures that arrive with a full array differ in what
     * they justify saying.  A store-scope refusal is a verdict about the
     * intents: none of them may be deleted through, so every one is refused.
     * Any other failure is not a verdict at all -- the survey could not
     * finish, so nothing was decided about any intent and they are abandoned
     * for the same reason a post-failure intent is: the pass could not
     * proceed. */
    if (rc == WYRELOG_E_POLICY)
      outcome.refused = outcome.loaded;
    else if (rc != WYRELOG_E_OK)
      outcome.abandoned = outcome.loaded;
    goto done;
  }
  for (guint i = 0; i < pending->len; i++) {
    ForgetIntent *intent = g_ptr_array_index (pending, i);
    if (broke) {
      /* Loaded, never attempted, because an earlier intent failed.  Visited
       * and tallied rather than skipped by a break, so every loaded intent
       * reaches exactly one disposition.
       *
       * Deriving this as loaded - (executed + refused + failed) yields the
       * same numbers on every path the tests exercise, so no assertion
       * distinguishes the two.
       *
       * What the counter buys is that |abandoned| reports what happened
       * rather than what must arithmetically be left over.  Measured: put a
       * break back in the failure branch and this counter reports abandoned=0
       * for a pass that skipped two intents, which
       * check_fact_forget_reconcile_abandoned_outranks_refused catches at
       * 2464; the derivation reports 2 either way and the suite stays green.
       *
       * Note what that does NOT show.  Past this point the body only
       * increments: no I/O, no store state, no effect on rc.  So the break is
       * unobservable to a caller who reads only rc, and the derived value is
       * not "wrong" -- it is right by construction, which is exactly the
       * problem.  A derived count cannot disagree with the loop, so it cannot
       * report that the loop stopped doing its job. */
      outcome.abandoned++;
      continue;
    }
    /* The pending query is not scoped, and the executor trusts the intent's
     * own projection table.  One store serves one graph, so an intent naming
     * another scope means this file is not what its identity claims: skip it
     * rather than delete through it, and report so the caller degrades.
     *
     * Branch on the rc.  validate_store_scope_unlocked returns E_IO as well
     * as E_POLICY, and a store that cannot answer a scope question has not
     * told us the intent is out of scope -- it has told us it is unreadable.
     * Deleting through it is unsafe and labelling it "refused as out of
     * scope" is a false operator-facing verdict, so it counts as a failure
     * and stops the pass. */
    wyrelog_error_t scope_rc = validate_store_scope_unlocked (store,
            intent->tenant_id, intent->graph_id, FALSE);
    if (scope_rc == WYRELOG_E_POLICY) {
      outcome.refused++;
      out_of_scope = TRUE;
      /* Retire it.  E_POLICY here is never a transient failure -- the branch
       * below takes E_IO, and every path that produces E_POLICY does so only
       * after a successful read reported an identity mismatch, which cannot
       * become a match later on this store.  So this row would otherwise be
       * loaded and refused on every boot forever, and the ERROR line that
       * reports loaded > executed would fire for it every time, burying a
       * genuinely new stuck erasure in permanent noise.
       *
       * Counted refused exactly once, on the pass that quarantines it, and
       * neither loaded nor refused afterwards.  The outcome equality holds on
       * both passes without a new term.
       *
       * The refusal remains a valid disposition if retirement fails, but the
       * pass must stop: a migration cleanup failure can poison the shared
       * connection, and even an ordinary I/O failure must not be hidden behind
       * the eventual POLICY result.  Later loaded intents are accounted as
       * abandoned without issuing more DuckDB work. */
      wyrelog_error_t quarantine_rc = quarantine_forget_intent_unlocked (store,
              intent->batch_id, &session);
      if (quarantine_rc != WYRELOG_E_OK) {
        rc = quarantine_rc;
        broke = TRUE;
      }
      continue;
    }
    if (scope_rc != WYRELOG_E_OK) {
      rc = scope_rc;
      outcome.failed++;
      broke = TRUE;
      continue;
    }
    rc = execute_forget_intent_unlocked (store, intent, checkpoint,
            checkpoint_data, NULL, &session);
    if (rc != WYRELOG_E_OK) {
      outcome.failed++;
      broke = TRUE;
      continue;
    }
    outcome.executed++;
  }
done:
  /* Not an assertion: boot must never abort on a graph.
   *
   * Only when rc is already OK.  An equality violation means the counts are
   * untrustworthy, but a real error rc is more useful to the operator than
   * knowing the counts disagree -- and overwriting one cost this unit a live
   * misdiagnosis, reporting a metadata read failure as rc=-7, "wyrelog-side
   * invariant violation", on the commonest configuration.  The cost of the
   * narrower guard is that a violation on a non-OK path is not surfaced at
   * all; the loop body is structurally total, so reaching one requires adding
   * a path that increments nothing. */
  if (outcome.executed + outcome.refused + outcome.failed + outcome.abandoned
      != outcome.loaded && rc == WYRELOG_E_OK)
    rc = WYRELOG_E_INTERNAL;
  /* The rc == OK term is load-bearing: a refusal seen before a later failure
   * must not overwrite that failure's rc with POLICY.  Do not simplify this
   * to "if (refused) rc = POLICY" -- dropping the term is caught at 2442.
   *
   * That hazard is NOT new to the sticky flag, and an earlier draft of this
   * comment wrongly said it was.  The old loop also continued on refusal and
   * only broke on failure, so refusal-then-failure was always reachable and
   * this term was already load-bearing at f7bdba9c.  The sticky flag adds no
   * new ordering -- the if (broke) block precedes the scope check, so a
   * refusal still cannot follow a failure.  What this unit adds is the test
   * that pins it.
   *
   * Promoted AFTER the equality, not before.  Promoting first meant the guard
   * read a POLICY rc and disarmed itself on every pass that refused anything:
   * measured at 14 of 22 reconcile calls armed before the move and 16 of 22
   * after, the two additions being exactly the loop-refusal shapes.  The six
   * still disarmed are genuinely non-OK.  A refusal is a routine outcome, not
   * an error path, and it was the one interesting shape the guard was missing.
   * Safe here because out_of_scope is FALSE on every goto done path: it is set
   * only inside the loop. */
  if (rc == WYRELOG_E_OK && out_of_scope)
    rc = WYRELOG_E_POLICY;
  *out_outcome = outcome;
  wyl_fact_store_connection_session_end (&session);
  return rc;
}
