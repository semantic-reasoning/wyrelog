/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _WIN32
/* c_std=c17 is strict ISO C, so glibc hides truncate() unless a feature-test
 * macro is set before the first system header. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#include "human-user-test-support.h"
#include "test-exit-status.h"
#include <duckdb.h>
#include <glib.h>
#include <glib/gstdio.h>
#include <sqlite3.h>

#include <string.h>
#ifndef G_OS_WIN32
#include <unistd.h>
#endif

#include "daemon/delta.h"
#include "daemon/http.h"
#include "fact-test-support.h"
#include "wyrelog/client.h"
#include "wyrelog/fact/store-private.h"
#include "wyrelog/fact/store-open-private.h"
#include "wyrelog/fact/store-test-seams-private.h"
#include "wyrelog/fact/replay-private.h"
#include "wyrelog/fact/graph-locator-private.h"
#include "wyrelog/fact/graph-seal-private.h"
#include "wyrelog/fact/offline-backup-manifest-private.h"
#include "wyrelog/fact/offline-restore-journal-private.h"
#include "wyrelog/fact/offline-restore-journal-store-private.h"
#include "wyrelog/fact/provisioning-run-private.h"
#include "wyrelog/policy/store-private.h"
#include "wyrelog/wyl-common-private.h"
#include "wyrelog/wyl-handle-private.h"
#include "wyrelog/wyl-engine-private.h"
#include "wyrelog/wyl-request-id-private.h"
#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE) && !defined(G_OS_WIN32)
#include "wyrelog/fact/secure-duckdb-bridge-private.h"
G_GNUC_INTERNAL wyrelog_error_t
wyl_fact_artifact_namespace_open_provisioned_pair_internal
  (WylFactGraphProvisionedPair *, WylFactArtifactNamespace **);
#endif

#ifndef WYL_TEST_TEMPLATE_DIR
#error "WYL_TEST_TEMPLATE_DIR must be defined by the build."
#endif

#define FACT_GUARD "guard_timestamp=123&guard_loc_class=trusted&guard_risk=29"

typedef struct
{
  SoupServer *server;
  GMainLoop *loop;
} TestHttpServer;

static gpointer
test_http_server_thread (gpointer data)
{
  TestHttpServer *http = data;
  g_main_loop_run (http->loop);
  return NULL;
}

static void
remove_tree (const gchar *path)
{
  if (path == NULL)
    return;
  g_autoptr (GDir) dir = g_dir_open (path, 0, NULL);
  if (dir != NULL) {
    const gchar *name = NULL;
    while ((name = g_dir_read_name (dir)) != NULL) {
      g_autofree gchar *child = g_build_filename (path, name, NULL);
      if (g_file_test (child, G_FILE_TEST_IS_DIR))
        remove_tree (child);
      else
        (void) g_remove (child);
    }
  }
  (void) g_rmdir (path);
}

static gboolean
is_request_id_shape (const gchar *request_id)
{
  if (request_id == NULL || strlen (request_id) != WYL_REQUEST_ID_STRING_LEN)
    return FALSE;
  for (gsize i = 0; i < WYL_REQUEST_ID_STRING_LEN; i++) {
    if (!g_ascii_isalnum (request_id[i]))
      return FALSE;
  }
  return TRUE;
}

static gint
check_response_request_id_header (SoupMessage *msg, gint failure_code)
{
  const gchar *request_id = soup_message_headers_get_one
        (soup_message_get_response_headers (msg), "X-Wyrelog-Request-Id");
  return is_request_id_shape (request_id) ? 0 : failure_code;
}

static gchar *
build_uri (const gchar *base_url, const gchar *path, const gchar *query)
{
  g_autofree gchar *trimmed = g_strdup (base_url);
  while (trimmed[0] != '\0' && g_str_has_suffix (trimmed, "/"))
    trimmed[strlen (trimmed) - 1] = '\0';
  if (query == NULL || query[0] == '\0')
    return g_strdup_printf ("%s%s", trimmed, path);
  return g_strdup_printf ("%s%s?%s", trimmed, path, query);
}

static gint
send_raw_with_headers (SoupSession *session, const gchar *method, const gchar *base_url,
    const gchar *path, const gchar *query, const gchar *access_token,
    const gchar *request_body, guint *out_status, gchar **out_body,
    gchar **out_request_id, gchar **out_retry_after, gchar **out_mutation)
{
  /* The output pointers own the previous response.  Clear them before a
   * request so callers may safely reuse one response slot across requests;
   * otherwise assigning the new response leaks the old allocation. */
  if (out_body != NULL)
    g_clear_pointer (out_body, g_free);
  if (out_request_id != NULL)
    g_clear_pointer (out_request_id, g_free);
  if (out_retry_after != NULL)
    g_clear_pointer (out_retry_after, g_free);
  if (out_mutation != NULL)
    g_clear_pointer (out_mutation, g_free);
  g_autofree gchar *uri = build_uri (base_url, path, query);
  g_autoptr (SoupMessage) msg = soup_message_new (method, uri);
  if (msg == NULL)
    return 100;
  if (access_token != NULL) {
    g_autofree gchar *authorization = g_strdup_printf ("Bearer %s",
            access_token);
    soup_message_headers_replace (soup_message_get_request_headers (msg),
        "Authorization", authorization);
  }
  if (request_body != NULL) {
    g_autoptr (GBytes) bytes = g_bytes_new_static (request_body,
            strlen (request_body));
    soup_message_set_request_body_from_bytes (msg,
        "text/tab-separated-values", bytes);
  }

  g_autoptr (GError) error = NULL;
  g_autoptr (GBytes) bytes = soup_session_send_and_read (session, msg, NULL,
          &error);
  if (bytes == NULL)
    return 101;
  gint rc = check_response_request_id_header (msg, 102);
  if (rc != 0)
    return rc;
  if (out_request_id != NULL)
    *out_request_id = g_strdup (soup_message_headers_get_one (
              soup_message_get_response_headers (msg), "X-Wyrelog-Request-Id"));
  if (out_retry_after != NULL)
    *out_retry_after = g_strdup (soup_message_headers_get_one (
              soup_message_get_response_headers (msg), "Retry-After"));
  if (out_mutation != NULL)
    *out_mutation = g_strdup (soup_message_headers_get_one (
              soup_message_get_response_headers (msg), "X-Wyrelog-Mutation"));
  gsize size = 0;
  const gchar *data = g_bytes_get_data (bytes, &size);
  *out_status = soup_message_get_status (msg);
  *out_body = g_strndup (data, size);
  return 0;
}

static gint
send_raw_with_request_id (SoupSession *session, const gchar *method,
    const gchar *base_url, const gchar *path, const gchar *query,
    const gchar *access_token, const gchar *request_body, guint *out_status,
    gchar **out_body, gchar **out_request_id, gchar **out_retry_after)
{
  return send_raw_with_headers (session, method, base_url, path, query,
             access_token, request_body, out_status, out_body, out_request_id,
             out_retry_after, NULL);
}

static gint
send_raw (SoupSession *session, const gchar *method, const gchar *base_url,
    const gchar *path, const gchar *query, const gchar *access_token,
    const gchar *request_body, guint *out_status, gchar **out_body)
{
  return send_raw_with_request_id (session, method, base_url, path, query,
             access_token, request_body, out_status, out_body, NULL, NULL);
}

typedef struct
{
  GMutex *lock;
  GCond *changed;
  guint ready;
  gboolean start;
  const gchar *base_url;
  const gchar *access_token;
  const gchar *graph;
  gint rc;
  guint status;
  gchar *body;
} QuotaCreateRace;

static gpointer
quota_create_race_thread (gpointer user_data)
{
  QuotaCreateRace *race = user_data;
  g_mutex_lock (race->lock);
  race->ready++;
  g_cond_broadcast (race->changed);
  while (!race->start)
    g_cond_wait (race->changed, race->lock);
  g_mutex_unlock (race->lock);

  g_autoptr (SoupSession) session = soup_session_new ();
  g_autofree gchar *query = g_strdup_printf ("tenant=%s&graph=%s&%s",
          WYL_TENANT_DEFAULT, race->graph, FACT_GUARD);
  race->rc = send_raw (session, "POST", race->base_url, "/graphs/create",
          query, race->access_token, NULL, &race->status, &race->body);
  return NULL;
}

static gchar *
dup_safe_api_error_code (const gchar *body)
{
  static const gchar marker[] = "\"error\":\"";
  const gchar *start = body != NULL ? strstr (body, marker) : NULL;
  if (start == NULL)
    return NULL;
  start += sizeof marker - 1;
  const gchar *end = strchr (start, '"');
  if (end == NULL || end == start || (gsize) (end - start) > 64)
    return NULL;
  gsize length = (gsize) (end - start);
  for (gsize i = 0; i < length; i++) {
    gchar c = start[i];
    if (!(g_ascii_isalnum (c) || c == '_' || c == '-' || c == '.'))
      return NULL;
  }
  return g_strndup (start, length);
}

#if defined(WYL_HAS_FACT_STORE) && defined(WYL_TEST_HANDLE_SEAMS)
/* Fails the S4 durable write with the rc the handler maps to 404.  The abort
 * path fills outcome.status before returning, so this is what puts owned
 * strings in the outcome on a route that answers an error. */
static wyrelog_error_t
seal_durable_write_not_found (const gchar *phase, gpointer user_data)
{
  (void) user_data;
  if (g_strcmp0 (phase, WYL_FACT_GRAPH_SEAL_PHASE_DURABLE_WRITE) == 0)
    return WYRELOG_E_NOT_FOUND;
  return WYRELOG_E_OK;
}
#endif

static wyrelog_error_t
grant_fact_http_authority (WylHandle *handle, const gchar *subject)
{
  static const gchar *const perms[] = {
    "wr.graph.manage",
    "wr.tenant.manage",
    "wr.schema.manage",
    "wr.fact.append",
    "wr.fact.retract",
    "wr.fact.update",
    "wr.fact.forget",
    "wr.fact.repair",
    "wr.fact.read",
    "wr.datalog.query",
    "wr.datalog.infer",
  };
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  register_test_human (store, subject);
  for (gsize i = 0; i < G_N_ELEMENTS (perms); i++) {
    wyrelog_error_t rc = wyl_policy_store_grant_direct_permission (store,
            subject, perms[i], WYL_TENANT_DEFAULT);
    if (rc != WYRELOG_E_OK)
      return rc;
    rc = wyl_policy_store_set_permission_state (store, subject, perms[i],
            WYL_TENANT_DEFAULT, "armed");
    if (rc != WYRELOG_E_OK)
      return rc;
  }
  wyrelog_error_t rc = wyl_policy_store_set_session_state (store,
          WYL_TENANT_DEFAULT, "active");
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_handle_reload_engine_pair (handle);
}

typedef struct
{
  const gchar *graph_id;
  gboolean found;
} GraphExistenceProbe;

static wyrelog_error_t
find_graph (const wyl_policy_fact_graph_info_t *info, gpointer user_data)
{
  GraphExistenceProbe *probe = user_data;
  if (g_strcmp0 (info->graph_id, probe->graph_id) == 0)
    probe->found = TRUE;
  return WYRELOG_E_OK;
}

static gboolean
graph_state_matches (wyl_policy_store_t *store, const gchar *tenant,
    const gchar *graph, gboolean expected_exists, gboolean expected_active)
{
  GraphExistenceProbe probe = {
    .graph_id = graph,
  };
  if (wyl_policy_store_foreach_fact_graph (store, tenant, find_graph, &probe)
      != WYRELOG_E_OK || probe.found != expected_exists)
    return FALSE;
  if (!probe.found)
    return TRUE;
  gboolean active = FALSE;
  return wyl_policy_store_fact_graph_is_active (store, tenant, graph, &active)
         == WYRELOG_E_OK && active == expected_active;
}

static gboolean
count_i64 (wyl_fact_store_t *store, const gchar *sql, gint64 *out_value)
{
  return wyl_fact_store_test_query_int64 (store, sql, out_value)
         == WYRELOG_E_OK;
}

#ifdef WYL_HAS_AUDIT
/* The control-plane record for a fact lifecycle operation.  Matched on the
 * fields supplied by the test. */
typedef struct
{
  const gchar *subject_id;
  const gchar *action;
  const gchar *resource_id;
  const gchar *deny_reason;
  const gchar *deny_origin;
  const gchar *request_id;
  gboolean require_allow;
  guint matches;
} LifecycleAuditProbe;

static wyrelog_error_t
lifecycle_audit_probe_cb (const gchar *id, gint64 created_at_us,
    const gchar *subject_id, const gchar *action, const gchar *resource_id,
    const gchar *deny_reason, const gchar *deny_origin,
    const gchar *request_id, wyl_decision_t decision, gpointer user_data)
{
  (void) id;
  (void) created_at_us;
  LifecycleAuditProbe *probe = user_data;
  if (g_strcmp0 (subject_id, probe->subject_id) == 0
      && g_strcmp0 (action, probe->action) == 0
      && g_strcmp0 (resource_id, probe->resource_id) == 0
      && (probe->deny_reason == NULL
      || g_strcmp0 (deny_reason, probe->deny_reason) == 0)
      && (probe->deny_origin == NULL
      || g_strcmp0 (deny_origin, probe->deny_origin) == 0)
      && (probe->request_id == NULL
      || g_strcmp0 (request_id, probe->request_id) == 0)
      && (!probe->require_allow || decision == WYL_DECISION_ALLOW))
    probe->matches++;
  return WYRELOG_E_OK;
}

#endif

/* The response ID must identify the authorization and both deletion records.
 * Only actor_subject_id is authenticated; the distinct body label is not. */
static void
check_forget_attribution (const gchar *fact_root, wyl_policy_store_t *policy,
    const gchar *batch, const gchar *request_id, gboolean lifecycle_written)
{
  g_assert_true (is_request_id_shape (request_id));
  WylFactGraphLocator locator = { 0 };
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, WYL_TENANT_DEFAULT,
      "orders"), ==, WYRELOG_E_OK);
  g_autofree gchar *path =
      wyl_fact_graph_locator_descriptive_path (fact_root, &locator);
  wyl_fact_graph_locator_clear (&locator);
  g_assert_nonnull (path);
  g_autofree gchar *db_path = g_build_filename (path, "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (db_path, &store), ==, WYRELOG_E_OK);
  const gchar *tables[] = { "fact_forget_intent", "fact_forget_audit" };
  for (guint i = 0; i < G_N_ELEMENTS (tables); i++) {
    g_autofree gchar *sql = g_strdup_printf (
      "SELECT COUNT(*) FROM %s WHERE batch_id = '%s' "
      "AND actor_subject_id = 'facts-admin' AND request_id = '%s' "
      "AND operator = 'spoofed-operator' "
      "AND operator_annotation = 'spoofed-operator'%s;",
      tables[i], batch, request_id, i == 0 ? " AND state = 'COMPLETED'" : "");
    gint64 count = -1;
    g_assert_true (count_i64 (store, sql, &count));
    g_assert_cmpint (count, ==, 1);
  }
#ifdef WYL_HAS_AUDIT
  LifecycleAuditProbe authorization = {
    .subject_id = "facts-admin",
    .action = "wr.fact.forget",
    .resource_id = WYL_TENANT_DEFAULT,
    .request_id = request_id,
    .require_allow = TRUE,
  };
  LifecycleAuditProbe lifecycle = {
    .subject_id = "facts-admin",
    .action = "fact_forget",
    .resource_id = "__wr_default/orders",
    .deny_reason = batch,
    .request_id = request_id,
    .require_allow = TRUE,
  };
  g_assert_cmpint (wyl_policy_store_foreach_audit_event (policy,
      lifecycle_audit_probe_cb, &authorization), ==, WYRELOG_E_OK);
  g_assert_cmpuint (authorization.matches, ==, 1);
  g_assert_cmpint (wyl_policy_store_foreach_audit_event (policy,
      lifecycle_audit_probe_cb, &lifecycle), ==, WYRELOG_E_OK);
  g_assert_cmpuint (lifecycle.matches, ==, lifecycle_written ? 1 : 0);
#else
  (void) policy;
  (void) lifecycle_written;
#endif
}

static gint
read_fact_projection_row_count (const gchar *fact_root,
    const gchar *graph_id, gint64 *out_count)
{
  WylFactGraphLocator locator = { 0 };
  if (wyl_fact_graph_locator_init (&locator, WYL_TENANT_DEFAULT, graph_id)
      != WYRELOG_E_OK)
    return 300;
  g_autofree gchar *path =
      wyl_fact_graph_locator_descriptive_path (fact_root, &locator);
  wyl_fact_graph_locator_clear (&locator);
  if (path == NULL)
    return 301;
  g_autofree gchar *db_path = g_build_filename (path, "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  if (wyl_fact_store_open (db_path, &store) != WYRELOG_E_OK)
    return 302;
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = WYL_TENANT_DEFAULT,
    .graph_id = graph_id,
    .namespace_id = "shop",
    .relation_name = "orders",
    .schema_version = 1,
    .relation_visible = TRUE,
    .columns = columns,
    .n_columns = G_N_ELEMENTS (columns),
  };
  g_autofree gchar *table = wyl_fact_store_projection_table_name (&schema);
  if (table == NULL)
    return 302;
  gint64 count = 0;
  g_autofree gchar *sql = g_strdup_printf ("SELECT COUNT(*) FROM %s;", table);
  if (!count_i64 (store, sql, &count))
    return 303;
  *out_count = count;
  return 0;
}

static gint
read_write_rate_tokens (sqlite3 *db, const gchar *tenant, gboolean *out_exists,
    guint64 *out_tokens)
{
  sqlite3_stmt *statement = NULL;
  if (out_exists != NULL)
    *out_exists = FALSE;
  if (out_tokens != NULL)
    *out_tokens = 0;
  if (sqlite3_prepare_v2 (db,
      "SELECT tokens FROM fact_tenant_write_rate_state WHERE tenant_id=?;",
      -1, &statement, NULL) != SQLITE_OK)
    return 1;
  if (sqlite3_bind_text (statement, 1, tenant, -1, SQLITE_TRANSIENT)
      != SQLITE_OK) {
    sqlite3_finalize (statement);
    return 2;
  }
  int step_rc = sqlite3_step (statement);
  if (step_rc == SQLITE_ROW) {
    if (out_exists != NULL)
      *out_exists = TRUE;
    if (out_tokens != NULL)
      *out_tokens = (guint64) sqlite3_column_int64 (statement, 0);
  }
  sqlite3_finalize (statement);
  return step_rc == SQLITE_ROW || step_rc == SQLITE_DONE ? 0 : 3;
}

static gint
check_fact_projection_row_count (const gchar *fact_root,
    const gchar *graph_id, gint64 expected_rows)
{
  WylFactGraphLocator locator = { 0 };
  if (wyl_fact_graph_locator_init (&locator, WYL_TENANT_DEFAULT, graph_id)
      != WYRELOG_E_OK)
    return 300;
  g_autofree gchar *path =
      wyl_fact_graph_locator_descriptive_path (fact_root, &locator);
  wyl_fact_graph_locator_clear (&locator);
  if (path == NULL)
    return 301;
  g_autofree gchar *db_path = g_build_filename (path, "facts.duckdb", NULL);
  /* A rejected first append must not create the graph's fact store at all. */
  if (!g_file_test (db_path, G_FILE_TEST_EXISTS))
    return expected_rows == 0 ? 0 : 305;
  gint64 count = 0;
  gint rc = read_fact_projection_row_count (fact_root, graph_id, &count);
  if (rc != 0)
    return rc;
  return count == expected_rows ? 0 : 304;
}

static gint
check_fact_batch_absent (const gchar *fact_root, const gchar *graph_id,
    const gchar *batch_id)
{
  WylFactGraphLocator locator = { 0 };
  if (wyl_fact_graph_locator_init (&locator, WYL_TENANT_DEFAULT, graph_id)
      != WYRELOG_E_OK)
    return 300;
  g_autofree gchar *path =
      wyl_fact_graph_locator_descriptive_path (fact_root, &locator);
  wyl_fact_graph_locator_clear (&locator);
  if (path == NULL)
    return 301;
  g_autofree gchar *db_path = g_build_filename (path, "facts.duckdb", NULL);
  if (!g_file_test (db_path, G_FILE_TEST_EXISTS))
    return 0;

  duckdb_config config = NULL;
  duckdb_database database = NULL;
  duckdb_connection connection = NULL;
  duckdb_result result = { 0 };
  duckdb_prepared_statement statement = NULL;
  char *open_error = NULL;
  gboolean have_result = FALSE;
  gint rc = 302;
  if (duckdb_create_config (&config) != DuckDBSuccess)
    goto out;
  if (duckdb_set_config (config, "access_mode", "READ_ONLY")
      != DuckDBSuccess
      || duckdb_set_config (config, "autoinstall_known_extensions", "false")
      != DuckDBSuccess)
    goto out;
  if (duckdb_open_ext (db_path, &database, config, &open_error)
      != DuckDBSuccess)
    goto out;
  if (duckdb_connect (database, &connection) != DuckDBSuccess) {
    rc = 303;
    goto out;
  }
  if (duckdb_query (connection,
      "SELECT COUNT(*) FROM information_schema.tables "
      "WHERE table_schema = 'main' AND table_name = 'fact_batches';",
      &result) != DuckDBSuccess) {
    duckdb_destroy_result (&result);
    rc = 304;
    goto out;
  }
  have_result = TRUE;
  gint64 table_count = duckdb_value_int64 (&result, 0, 0);
  duckdb_destroy_result (&result);
  have_result = FALSE;
  /* Secure graph provisioning creates an identity-bearing store before any
   * fact batch or its metadata tables exist. */
  if (table_count == 0) {
    rc = 0;
    goto out;
  }
  if (duckdb_prepare (connection,
      "SELECT COUNT(*) FROM main.fact_batches WHERE batch_id = ?;",
      &statement) != DuckDBSuccess) {
    rc = 305;
    goto out;
  }
  if (duckdb_bind_varchar (statement, 1, batch_id) != DuckDBSuccess
      || duckdb_execute_prepared (statement, &result) != DuckDBSuccess) {
    duckdb_destroy_result (&result);
    rc = 306;
    goto out;
  }
  have_result = TRUE;
  gint64 batch_count = duckdb_value_int64 (&result, 0, 0);
  rc = batch_count == 0 ? 0 : 307;

out:
  if (have_result)
    duckdb_destroy_result (&result);
  duckdb_destroy_prepare (&statement);
  duckdb_disconnect (&connection);
  duckdb_close (&database);
  duckdb_destroy_config (&config);
  duckdb_free (open_error);
  return rc;
}

static gint
check_fact_projection_batch_rows (const gchar *fact_root,
    const gchar *graph_id, const gchar *batch_id, gint64 expected_rows)
{
  WylFactGraphLocator locator = { 0 };
  if (wyl_fact_graph_locator_init (&locator, WYL_TENANT_DEFAULT, graph_id)
      != WYRELOG_E_OK)
    return 300;
  g_autofree gchar *path =
      wyl_fact_graph_locator_descriptive_path (fact_root, &locator);
  wyl_fact_graph_locator_clear (&locator);
  if (path == NULL)
    return 301;
  g_autofree gchar *db_path = g_build_filename (path, "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  if (wyl_fact_store_open (db_path, &store) != WYRELOG_E_OK)
    return 302;
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
  };
  const wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = WYL_TENANT_DEFAULT,
    .graph_id = graph_id,
    .namespace_id = "shop",
    .relation_name = "orders",
    .schema_version = 1,
    .relation_visible = TRUE,
    .columns = columns,
    .n_columns = G_N_ELEMENTS (columns),
  };
  gint64 rows = 0;
  if (wyl_fact_store_count_projection_batch_rows (store, &schema, batch_id,
      &rows) != WYRELOG_E_OK)
    return 303;
  return rows == expected_rows ? 0 : 304;
}

#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
static gint
seed_legacy_fact_metadata (const gchar *fact_root, const gchar *graph_id,
    const gchar *sql)
{
  WylFactGraphLocator locator = { 0 };
  if (wyl_fact_graph_locator_init (&locator, WYL_TENANT_DEFAULT, graph_id)
      != WYRELOG_E_OK)
    return 4100;
  g_autofree gchar *path =
      wyl_fact_graph_locator_descriptive_path (fact_root, &locator);
  wyl_fact_graph_locator_clear (&locator);
  if (path == NULL)
    return 4101;
  g_autofree gchar *db_path = g_build_filename (path, "facts.duckdb", NULL);
  {
    g_autoptr (wyl_fact_store_t) store = NULL;
    if (wyl_fact_store_open (db_path, &store) != WYRELOG_E_OK
        || wyl_fact_store_create_schema (store) != WYRELOG_E_OK)
      return 4102;
  }
  duckdb_database database = NULL;
  duckdb_connection connection = NULL;
  duckdb_result result = { 0 };
  if (duckdb_open (db_path, &database) != DuckDBSuccess
      || duckdb_connect (database, &connection) != DuckDBSuccess
      || duckdb_query (connection, sql, &result) != DuckDBSuccess) {
    duckdb_destroy_result (&result);
    duckdb_disconnect (&connection);
    duckdb_close (&database);
    return 4103;
  }
  duckdb_destroy_result (&result);
  duckdb_disconnect (&connection);
  duckdb_close (&database);
  g_autoptr (GError) error = NULL;
  if (!wyl_test_secure_regular_file (db_path, &error))
    return 4104;
  return 0;
}

static gint
check_legacy_metadata_key_count (const gchar *fact_root,
    const gchar *graph_id, const gchar *key, gint64 expected)
{
  WylFactGraphLocator locator = { 0 };
  if (wyl_fact_graph_locator_init (&locator, WYL_TENANT_DEFAULT, graph_id)
      != WYRELOG_E_OK)
    return 4110;
  g_autofree gchar *path =
      wyl_fact_graph_locator_descriptive_path (fact_root, &locator);
  wyl_fact_graph_locator_clear (&locator);
  if (path == NULL)
    return 4111;
  g_autofree gchar *db_path = g_build_filename (path, "facts.duckdb", NULL);
  duckdb_database database = NULL;
  duckdb_connection connection = NULL;
  if (duckdb_open (db_path, &database) != DuckDBSuccess
      || duckdb_connect (database, &connection) != DuckDBSuccess) {
    duckdb_disconnect (&connection);
    duckdb_close (&database);
    return 4112;
  }
  duckdb_prepared_statement statement = NULL;
  duckdb_result result = { 0 };
  if (duckdb_prepare (connection,
      "SELECT COUNT(*) FROM fact_store_metadata WHERE key=?;", &statement)
      != DuckDBSuccess) {
    duckdb_destroy_prepare (&statement);
    duckdb_disconnect (&connection);
    duckdb_close (&database);
    return 4113;
  }
  if (duckdb_bind_varchar (statement, 1, key) != DuckDBSuccess
      || duckdb_execute_prepared (statement, &result) != DuckDBSuccess) {
    duckdb_destroy_prepare (&statement);
    duckdb_destroy_result (&result);
    duckdb_disconnect (&connection);
    duckdb_close (&database);
    return 4114;
  }
  duckdb_destroy_prepare (&statement);
  gint64 count = duckdb_value_int64 (&result, 0, 0);
  duckdb_destroy_result (&result);
  duckdb_disconnect (&connection);
  duckdb_close (&database);
  return count == expected ? 0 : 4115;
}
#endif

static void
identity_http_post (SoupSession *session, const gchar *base_url,
    const gchar *token, const gchar *path, const gchar *query,
    const gchar *payload, guint expected_status, const gchar *expected_body)
{
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_assert_cmpint (send_raw (session, "POST", base_url, path, query, token,
      payload, &status, &body), ==, 0);
  if (status != expected_status)
    g_printerr ("HTTP %s: status=%u body=%s\n", path, status, body);
  g_assert_cmpuint (status, ==, expected_status);
  g_assert_nonnull (strstr (body, expected_body));
}

#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE) && !defined(G_OS_WIN32)
static void
identity_http_post_committed (SoupSession *session, const gchar *base_url,
    const gchar *token, const gchar *path, const gchar *query,
    const gchar *payload)
{
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_assert_cmpint (send_raw (session, "POST", base_url, path, query, token,
      payload, &status, &body), ==, 0);
  g_assert_true (status == 200 || status == 202);
  g_assert_nonnull (strstr (body, "\"committed\":true"));
  if (status == 202) {
    g_assert_nonnull (strstr (body, "\"operation_id\":"));
    g_assert_nonnull (strstr (body, "\"quota_state\":\"reconciling\""));
  } else {
    g_assert_nonnull (strstr (body, "\"inserted\":true"));
  }
}

static gchar *
identity_http_snapshot (duckdb_connection conn, const gchar *table)
{
  g_autofree gchar *projection = g_strdup_printf
        ("SELECT * FROM %s ORDER BY 1;", table);
  const gchar *queries[] = {
    "SELECT key,value FROM fact_store_metadata ORDER BY key;",
    "SELECT * FROM fact_batches ORDER BY batch_id;", projection
  };
  GString *snapshot = g_string_new (NULL);
  for (gsize i = 0; i < G_N_ELEMENTS (queries); i++) {
    duckdb_result result;
    duckdb_state state = duckdb_query (conn, queries[i], &result);
    if (state != DuckDBSuccess)
      g_printerr ("identity snapshot query %s: %s\n", queries[i],
          duckdb_result_error (&result));
    g_assert_cmpint (state, ==, DuckDBSuccess);
    g_string_append_printf (snapshot, "%zu/%llu/%llu:", i,
        (unsigned long long) duckdb_row_count (&result),
        (unsigned long long) duckdb_column_count (&result));
    for (idx_t row = 0; row < duckdb_row_count (&result); row++)
      for (idx_t col = 0; col < duckdb_column_count (&result); col++) {
        gchar *value = duckdb_value_varchar (&result, col, row);
        g_string_append_printf (snapshot, "%d/%zu:%s;", value != NULL,
            value == NULL ? 0 : strlen (value), value == NULL ? "" : value);
        duckdb_free (value);
      }
    duckdb_destroy_result (&result);
  }
  return g_string_free (snapshot, FALSE);
}

static void
check_provisioned_http_identity (WylHandle *handle, SoupSession *session,
    const gchar *root, const gchar *base_url, const gchar *token,
    const gchar *schema_body)
{
  const gchar *graph = "identity-1000";
  const gchar *path = "/facts/__wr_default/identity-1000/orders:append";
  const gchar *create_query = "tenant=__wr_default&graph=identity-1000&" FACT_GUARD;
  const gchar *schema_query = "tenant=__wr_default&graph=identity-1000&"
      "namespace=shop&relation=orders&schema_version=1&" FACT_GUARD;
  const gchar *control_query = "tenant=__wr_default&namespace=shop&schema_version=1&"
      "batch_id=identity-control&idempotency_key=identity-control&" FACT_GUARD;
  const gchar *retry_query = "tenant=__wr_default&namespace=shop&schema_version=1&"
      "batch_id=identity-retry&idempotency_key=identity-retry&" FACT_GUARD;
  const gchar *payload = "order_id\tamount\nidentity-retry\t23\n";
  identity_http_post (session, base_url, token, "/graphs/create", create_query,
      NULL, 200, "\"created\":true");
  identity_http_post (session, base_url, token, "/facts/schema/register",
      schema_query, schema_body, 200, "\"ok\":true");
  identity_http_post_committed (session, base_url, token, path, control_query,
      "order_id\tamount\nidentity-control\t17\n");

  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);
  GPtrArray *records = NULL;
  g_assert_cmpint (wyl_policy_store_graph_provisioning_list (policy,
      WYL_TENANT_DEFAULT, &records), ==, WYRELOG_E_OK);
  WylPolicyGraphProvisioningRecord *record = NULL;
  for (guint i = 0; i < records->len; i++) {
    WylPolicyGraphProvisioningRecord *item = g_ptr_array_index (records, i);
    if (g_strcmp0 (item->graph_id, graph) == 0) {
      g_assert_null (record);
      record = item;
    }
  }
  g_assert_nonnull (record);
  g_assert_cmpint (record->phase, ==, WYL_POLICY_GRAPH_PROVISIONING_ACTIVE);
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_policy_store_open_fact_graph_directory (policy, root,
      WYL_TENANT_DEFAULT, graph, FALSE, &directory), ==, WYRELOG_E_OK);
  WylFactGraphProvisionedPair *pair = NULL;
#ifdef __APPLE__
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  gsize length = 0;
  const guint8 *bytes = g_bytes_get_data (record->darwin_operation_evidence,
          &length);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_decode (bytes, length,
      record->op_uuid, &evidence), ==, WYRELOG_E_OK);
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&directory, record->op_uuid, &evidence, &pair), ==, WYRELOG_E_OK);
#else
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&directory, record->op_uuid, &pair), ==, WYRELOG_E_OK);
#endif
  WylFactArtifactNamespace *namespace_ = NULL;
  g_assert_cmpint (wyl_fact_artifact_namespace_open_provisioned_pair_internal
        (pair, &namespace_), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
  };
  const wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = WYL_TENANT_DEFAULT, .graph_id = graph,
    .namespace_id = "shop", .relation_name = "orders", .schema_version = 1,
    .columns = columns, .n_columns = G_N_ELEMENTS (columns),
  };
  g_autofree gchar *table = wyl_fact_store_projection_table_name (&schema);
  g_assert_nonnull (table);
  WylFactGraphRuntimeStatus before = { 0 }, after = { 0 };
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (handle,
      WYL_TENANT_DEFAULT, graph, &before), ==, WYRELOG_E_OK);
  WylSecureDuckdbBridge *bridge = NULL;
  duckdb_database db = NULL;
  duckdb_connection conn = NULL;
  g_assert_cmpint (wyl_secure_duckdb_bridge_open_live_pair (namespace_, TRUE,
      &bridge, &db, &conn), ==, WYRELOG_E_OK);
  duckdb_result result;
  g_assert_cmpint (duckdb_query (conn, "UPDATE fact_store_metadata SET "
      "value='01890f47-3c4b-7cc2-b8c4-dc0c0c079999' "
      "WHERE key='store_uuid';", &result), ==, DuckDBSuccess);
  duckdb_destroy_result (&result);
  g_autofree gchar *snapshot = identity_http_snapshot (conn, table);
  duckdb_disconnect (&conn);
  duckdb_close (&db);
  g_assert_cmpint (wyl_secure_duckdb_bridge_release_live (bridge), ==,
      WYRELOG_E_OK);

  identity_http_post (session, base_url, token, path, retry_query, payload,
      409, "\"fact_batch_conflict\"");
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (handle,
      WYL_TENANT_DEFAULT, graph, &after), ==, WYRELOG_E_OK);
  g_assert_cmpuint (before.engine_generation, ==, after.engine_generation);
  g_assert_cmpuint (before.operation_generation, ==, after.operation_generation);
  wyl_fact_graph_runtime_status_clear (&before);
  wyl_fact_graph_runtime_status_clear (&after);
  g_assert_cmpint (wyl_secure_duckdb_bridge_open_live_pair (namespace_, TRUE,
      &bridge, &db, &conn), ==, WYRELOG_E_OK);
  g_autofree gchar *unchanged = identity_http_snapshot (conn, table);
  g_assert_cmpstr (snapshot, ==, unchanged);
  g_autofree gchar *restore = g_strdup_printf
        ("UPDATE fact_store_metadata SET value='%s' WHERE key='store_uuid';",
          record->store_uuid);
  g_assert_cmpint (duckdb_query (conn, restore, &result), ==, DuckDBSuccess);
  duckdb_destroy_result (&result);
  duckdb_disconnect (&conn);
  duckdb_close (&db);
  g_assert_cmpint (wyl_secure_duckdb_bridge_release_live (bridge), ==,
      WYRELOG_E_OK);
  identity_http_post (session, base_url, token, path, retry_query, payload,
      200, "\"inserted\":true");
  g_assert_cmpint (wyl_secure_duckdb_bridge_open_live_pair (namespace_, TRUE,
      &bridge, &db, &conn), ==, WYRELOG_E_OK);
  g_autofree gchar *count_sql = g_strdup_printf
        ("SELECT (SELECT COUNT(*) FROM fact_batches),"
          "(SELECT COUNT(*) FROM %s);", table);
  g_assert_cmpint (duckdb_query (conn, count_sql, &result), ==, DuckDBSuccess);
  g_assert_cmpint (duckdb_value_int64 (&result, 0, 0), ==, 2);
  g_assert_cmpint (duckdb_value_int64 (&result, 1, 0), ==, 2);
  duckdb_destroy_result (&result);
  duckdb_disconnect (&conn);
  duckdb_close (&db);
  g_assert_cmpint (wyl_secure_duckdb_bridge_release_live (bridge), ==,
      WYRELOG_E_OK);
  wyl_fact_artifact_namespace_free (namespace_);
  wyl_fact_graph_provisioned_pair_free (pair);
  wyl_fact_graph_directory_clear (&directory);
  g_ptr_array_unref (records);
}
#endif

/* Explicit lengths are essential: strlen would hide the NUL regression. */
static void
tsv_post (SoupSession *session, const gchar *base_url, const gchar *token,
    const gchar *path, const gchar *query, const gchar *payload, gsize length,
    guint expected_status, const gchar *expected_body)
{
  g_autofree gchar *uri = build_uri (base_url, path, query);
  g_autoptr (SoupMessage) msg = soup_message_new ("POST", uri);
  g_autofree gchar *authorization = g_strdup_printf ("Bearer %s", token);
  soup_message_headers_replace (soup_message_get_request_headers (msg),
      "Authorization", authorization);
  g_autoptr (GBytes) request = g_bytes_new (payload, length);
  soup_message_set_request_body_from_bytes (msg,
      "text/tab-separated-values", request);
  g_autoptr (GError) error = NULL;
  g_autoptr (GBytes) response = soup_session_send_and_read (session, msg,
          NULL, &error);
  g_assert_no_error (error);
  g_assert_nonnull (response);
  gsize size = 0;
  const gchar *data = g_bytes_get_data (response, &size);
  g_autofree gchar *body = g_strndup (data, size);
  if (soup_message_get_status (msg) != expected_status
      || strstr (body, expected_body) == NULL)
    g_printerr ("TSV response: %s\n", body);
  g_assert_cmpuint (soup_message_get_status (msg), ==, expected_status);
  g_assert_nonnull (strstr (body, expected_body));
}

/* Read-only proof covers durable rows, events and batch accounting, without
 * provisioning a missing table as a side effect of the assertion. */
/* Check a projection's rows and the store-wide batch and event-log counts.
 * The event-log count is explicit here; tsv_check_store derives it. */
static void
tsv_check_store_counts (const gchar *root, const gchar *relation,
    const gchar *expected_a, const gchar *expected_b, gint64 expected_rows,
    gint64 expected_batches, gint64 expected_events)
{
  WylFactGraphLocator locator = { 0 };
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator,
      WYL_TENANT_DEFAULT, "tsv"), ==, WYRELOG_E_OK);
  g_autofree gchar *path = wyl_fact_graph_locator_descriptive_path (root,
          &locator);
  wyl_fact_graph_locator_clear (&locator);
  g_autofree gchar *db_path = g_build_filename (path, "facts.duckdb", NULL);
  duckdb_config config = NULL;
  duckdb_database db = NULL;
  duckdb_connection conn = NULL;
  g_assert_cmpint (duckdb_create_config (&config), ==, DuckDBSuccess);
  g_assert_cmpint (duckdb_set_config (config, "access_mode", "READ_ONLY"),
      ==, DuckDBSuccess);
  g_assert_cmpint (duckdb_open_ext (db_path, &db, config, NULL), ==,
      DuckDBSuccess);
  g_assert_cmpint (duckdb_connect (db, &conn), ==, DuckDBSuccess);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    { "a", "string", FALSE, TRUE }, { "b", "string", FALSE, TRUE }
  };
  const wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = WYL_TENANT_DEFAULT, .graph_id = "tsv",
    .namespace_id = "shop", .relation_name = relation, .schema_version = 1,
    .columns = columns, .n_columns = 2, .relation_visible = TRUE,
  };
  g_autofree gchar *table = wyl_fact_store_projection_table_name (&schema);
  g_autofree gchar *sql = g_strdup_printf ("SELECT * FROM %s ORDER BY "
          "__wyl_batch_id, __wyl_row_index;", table);
  duckdb_result result = { 0 };
  g_assert_cmpint (duckdb_query (conn, sql, &result), ==, DuckDBSuccess);
  g_assert_cmpuint (duckdb_row_count (&result), ==, expected_rows);
  if (expected_a != NULL) {
    gchar *a = duckdb_value_varchar (&result, 0, 0);
    g_assert_cmpstr (a, ==, expected_a);
    duckdb_free (a);
  }
  if (expected_b != NULL) {
    gchar *b = duckdb_value_varchar (&result, 1, 0);
    g_assert_cmpstr (b, ==, expected_b);
    duckdb_free (b);
  }
  if (g_strcmp0 (relation, "single") == 0) {
    const gchar *values[] = { "   ", "NULL", "v", "last\r" };
    for (gsize i = 0; i < G_N_ELEMENTS (values); i++) {
      gchar *value = duckdb_value_varchar (&result, 0, i);
      g_assert_cmpstr (value, ==, values[i]);
      duckdb_free (value);
    }
  }
  duckdb_destroy_result (&result);
  g_assert_cmpint (duckdb_query (conn,
      "SELECT (SELECT count(*) FROM fact_batches), "
      "(SELECT count(*) FROM fact_event_log);", &result), ==, DuckDBSuccess);
  g_assert_cmpint (duckdb_value_int64 (&result, 0, 0), ==, expected_batches);
  g_assert_cmpint (duckdb_value_int64 (&result, 1, 0), ==, expected_events);
  duckdb_destroy_result (&result);
  /* Nullable writes are all rejected. Check their target projection directly,
   * including the legitimate case where no physical table was ever created. */
  wyl_policy_fact_relation_schema_options_t nullable_schema = schema;
  nullable_schema.relation_name = "nullable";
  g_autofree gchar *nullable_table =
      wyl_fact_store_projection_table_name (&nullable_schema);
  g_autofree gchar *exists_sql = g_strdup_printf (
    "SELECT count(*) FROM information_schema.tables WHERE "
    "table_schema='main' AND table_name='%s';", nullable_table);
  g_assert_cmpint (duckdb_query (conn, exists_sql, &result), ==, DuckDBSuccess);
  gboolean exists = duckdb_value_int64 (&result, 0, 0) != 0;
  duckdb_destroy_result (&result);
  if (exists) {
    g_autofree gchar *empty_sql = g_strdup_printf (
      "SELECT count(*) FROM %s;", nullable_table);
    g_assert_cmpint (duckdb_query (conn, empty_sql, &result), ==, DuckDBSuccess);
    g_assert_cmpint (duckdb_value_int64 (&result, 0, 0), ==, 0);
    duckdb_destroy_result (&result);
  }
  duckdb_disconnect (&conn);
  duckdb_close (&db);
  duckdb_destroy_config (&config);
}

static void
tsv_check_store (const gchar *root, const gchar *relation,
    const gchar *expected_a, const gchar *expected_b, gint64 expected_rows,
    gint64 expected_batches)
{
  tsv_check_store_counts (root, relation, expected_a, expected_b,
      expected_rows, expected_batches,
      expected_rows + (g_strcmp0 (relation, "single") == 0 ? 2 : 0));
}

static void
tsv_check_schema_absent (WylHandle *handle)
{
  wyl_policy_fact_relation_schema_column_info_t *columns = NULL;
  gsize n_columns = 0;
  gboolean visible = FALSE;
  g_assert_cmpint (wyl_policy_store_load_fact_relation_schema_columns (
        wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT, "tsv",
        "shop", "single", 1, &visible, &columns, &n_columns), ==,
      WYRELOG_E_NOT_FOUND);
  wyl_policy_fact_relation_schema_columns_free (columns, n_columns);
}

static void
schema_status_expect (SoupSession *session, const gchar *base_url,
    const gchar *method, const gchar *query, const gchar *token,
    guint expected_status, const gchar *expected_body)
{
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_assert_cmpint (send_raw (session, method, base_url, "/facts/schema/status",
      query, token, NULL, &status, &body), ==, 0);
  if (status != expected_status || g_strcmp0 (body, expected_body) != 0)
    g_printerr ("schema status response %u: %s\n", status, body);
  g_assert_cmpuint (status, ==, expected_status);
  g_assert_cmpstr (body, ==, expected_body);
}

/*
 * #1335: the registered schema reads back, so an operator can confirm what a
 * timed-out or refused registration left behind.  It reports every version
 * with its columns in order, and the row limit of the relation's own query:
 * max_rows when one was given, the default for a visible relation, or null
 * for a hidden relation registered without one.  It is guarded like the
 * registration it reads back.
 */
static void
check_schema_status (SoupSession *session, const gchar *base_url,
    const gchar *token, const gchar *deny_token)
{
  const gchar *hidden_query = "tenant=__wr_default&graph=tsv&namespace=shop&"
      "relation=hidden&schema_version=3&relation_visible=false&" FACT_GUARD;
  const gchar *hidden_schema = "h\tint64\tfalse\tfalse\n";
  tsv_post (session, base_url, token, "/facts/schema/register", hidden_query,
      hidden_schema, strlen (hidden_schema), 200, "\"ok\":true");
  const gchar *limited_query = "tenant=__wr_default&graph=tsv&namespace=shop&"
      "relation=limited&schema_version=1&max_rows=25&" FACT_GUARD;
  const gchar *limited_schema = "l\tsymbol\tfalse\ttrue\n";
  tsv_post (session, base_url, token, "/facts/schema/register", limited_query,
      limited_schema, strlen (limited_schema), 200, "\"ok\":true");

  schema_status_expect (session, base_url, "GET",
      "tenant=__wr_default&graph=tsv&namespace=shop&relation=pair&"
      FACT_GUARD, token, 200,
      "{\"tenant_id\":\"__wr_default\",\"graph_id\":\"tsv\","
      "\"namespace_id\":\"shop\",\"relation_name\":\"pair\","
      "\"schemas\":[{\"schema_version\":1,\"relation_visible\":true,"
      "\"max_rows\":1000,\"columns\":["
      "{\"column_name\":\"a\",\"column_type\":\"string\","
      "\"nullable\":false,\"visible\":true},"
      "{\"column_name\":\"b\",\"column_type\":\"string\","
      "\"nullable\":false,\"visible\":true}]}]}");
  schema_status_expect (session, base_url, "GET",
      "tenant=__wr_default&graph=tsv&namespace=shop&relation=nullable&"
      FACT_GUARD, token, 200,
      "{\"tenant_id\":\"__wr_default\",\"graph_id\":\"tsv\","
      "\"namespace_id\":\"shop\",\"relation_name\":\"nullable\","
      "\"schemas\":[{\"schema_version\":1,\"relation_visible\":true,"
      "\"max_rows\":1000,\"columns\":["
      "{\"column_name\":\"a\",\"column_type\":\"string\","
      "\"nullable\":true,\"visible\":true},"
      "{\"column_name\":\"b\",\"column_type\":\"symbol\","
      "\"nullable\":true,\"visible\":true}]}]}");
  schema_status_expect (session, base_url, "GET",
      "tenant=__wr_default&graph=tsv&namespace=shop&relation=hidden&"
      FACT_GUARD, token, 200,
      "{\"tenant_id\":\"__wr_default\",\"graph_id\":\"tsv\","
      "\"namespace_id\":\"shop\",\"relation_name\":\"hidden\","
      "\"schemas\":[{\"schema_version\":3,\"relation_visible\":false,"
      "\"max_rows\":null,\"columns\":["
      "{\"column_name\":\"h\",\"column_type\":\"int64\","
      "\"nullable\":false,\"visible\":false}]}]}");
  schema_status_expect (session, base_url, "GET",
      "tenant=__wr_default&graph=tsv&namespace=shop&relation=limited&"
      FACT_GUARD, token, 200,
      "{\"tenant_id\":\"__wr_default\",\"graph_id\":\"tsv\","
      "\"namespace_id\":\"shop\",\"relation_name\":\"limited\","
      "\"schemas\":[{\"schema_version\":1,\"relation_visible\":true,"
      "\"max_rows\":25,\"columns\":["
      "{\"column_name\":\"l\",\"column_type\":\"symbol\","
      "\"nullable\":false,\"visible\":true}]}]}");

  schema_status_expect (session, base_url, "GET",
      "tenant=__wr_default&graph=tsv&namespace=shop&relation=absent&"
      FACT_GUARD, token, 404, "{\"error\":\"schema_not_found\"}");
  schema_status_expect (session, base_url, "GET",
      "tenant=__wr_default&graph=nograph&namespace=shop&relation=pair&"
      FACT_GUARD, token, 404, "{\"error\":\"graph_not_found\"}");
  schema_status_expect (session, base_url, "GET",
      "tenant=__wr_default&graph=tsv&namespace=shop&" FACT_GUARD, token, 400,
      "{\"error\":\"invalid_schema_request\"}");
  schema_status_expect (session, base_url, "POST",
      "tenant=__wr_default&graph=tsv&namespace=shop&relation=pair&"
      FACT_GUARD, token, 405, "{\"error\":\"method_not_allowed\"}");
  schema_status_expect (session, base_url, "GET",
      "tenant=__wr_default&graph=tsv&namespace=shop&relation=pair&"
      FACT_GUARD, NULL, 401, "{\"error\":\"schema_auth_required\"}");
  schema_status_expect (session, base_url, "GET",
      "tenant=__wr_default&graph=tsv&namespace=shop&relation=pair&"
      FACT_GUARD, deny_token, 403, "{\"error\":\"schema_denied\"}");
}

static void
schema_list_expect (SoupSession *session, const gchar *base_url,
    const gchar *method, const gchar *query, const gchar *token,
    guint expected_status, const gchar *expected_body)
{
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_assert_cmpint (send_raw (session, method, base_url, "/facts/schema/list",
      query, token, NULL, &status, &body), ==, 0);
  if (status != expected_status || g_strcmp0 (body, expected_body) != 0)
    g_printerr ("schema list response %u: %s\n", status, body);
  g_assert_cmpuint (status, ==, expected_status);
  g_assert_cmpstr (body, ==, expected_body);
}

static void
check_schema_list (WylHandle *handle, SoupSession *session, const gchar *base_url,
    const gchar *token, const gchar *deny_token)
{
  const gchar *target = "tenant=__wr_default&graph=schema_list&";
  const gchar *query = "tenant=__wr_default&graph=schema_list&" FACT_GUARD;
  tsv_post (session, base_url, token, "/graphs/create", query, "", 0, 200,
      "\"created\":true");
  const gchar *empty = "{\"tenant_id\":\"__wr_default\",\"graph_id\":\"schema_list\","
      "\"relations\":[],\"next\":null}";
  schema_list_expect (session, base_url, "GET", query, token, 200, empty);

  const gchar *const registrations[] = {
    "namespace=shop&relation=items&schema_version=1&max_rows=25&",
    "namespace=alpha&relation=stock&schema_version=1&",
    "namespace=alpha&relation=items&schema_version=2&relation_visible=false&",
  };
  const gchar *column = "name\tsymbol\tfalse\ttrue\n";
  for (gsize i = 0; i < G_N_ELEMENTS (registrations); i++) {
    g_autofree gchar *schema_query = g_strconcat (target, registrations[i], FACT_GUARD, NULL);
    tsv_post (session, base_url, token, "/facts/schema/register", schema_query,
        column, strlen (column), 200, "\"ok\":true");
  }

  /* Stored staged versions can coexist even when HTTP registration refuses
   * adding another version of an existing relation. */
  const wyl_policy_fact_relation_schema_column_t staged_column = {
    .column_name = "name", .column_type = "symbol", .visible = TRUE,
  };
  const wyl_policy_fact_relation_schema_options_t staged = {
    .tenant_id = WYL_TENANT_DEFAULT, .graph_id = "schema_list",
    .namespace_id = "alpha", .relation_name = "items", .schema_version = 1,
    .columns = &staged_column, .n_columns = 1,
  };
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (
        wyl_handle_get_policy_store (handle), &staged), ==, WYRELOG_E_OK);

  const gchar *prefix = "{\"tenant_id\":\"__wr_default\",\"graph_id\":\"schema_list\",\"relations\":[";
  const gchar *first = "{\"namespace_id\":\"alpha\",\"relation_name\":\"items\",\"schemas\":["
      "{\"schema_version\":1,\"relation_visible\":false,\"max_rows\":null,"
      "\"columns\":[{\"column_name\":\"name\",\"column_type\":\"symbol\",\"nullable\":false,\"visible\":true}]},"
      "{\"schema_version\":2,\"relation_visible\":false,\"max_rows\":null,"
      "\"columns\":[{\"column_name\":\"name\",\"column_type\":\"symbol\",\"nullable\":false,\"visible\":true}]}]}";
  const gchar *second = "{\"namespace_id\":\"alpha\",\"relation_name\":\"stock\",\"schemas\":["
      "{\"schema_version\":1,\"relation_visible\":true,\"max_rows\":1000,"
      "\"columns\":[{\"column_name\":\"name\",\"column_type\":\"symbol\",\"nullable\":false,\"visible\":true}]}]}";
  const gchar *third = "{\"namespace_id\":\"shop\",\"relation_name\":\"items\",\"schemas\":["
      "{\"schema_version\":1,\"relation_visible\":true,\"max_rows\":25,"
      "\"columns\":[{\"column_name\":\"name\",\"column_type\":\"symbol\",\"nullable\":false,\"visible\":true}]}]}";
  g_autofree gchar *all = g_strconcat (prefix, first, ",", second, ",", third, "],\"next\":null}", NULL);
  schema_list_expect (session, base_url, "GET", query, token, 200, all);

  g_autofree gchar *page1 = g_strconcat (prefix, first,
          "],\"next\":{\"after_namespace\":\"alpha\",\"after_relation\":\"items\"}}", NULL);
  schema_list_expect (session, base_url, "GET", "tenant=__wr_default&graph=schema_list&limit=1&" FACT_GUARD,
      token, 200, page1);
  g_autofree gchar *page2 = g_strconcat (prefix, second,
          "],\"next\":{\"after_namespace\":\"alpha\",\"after_relation\":\"stock\"}}", NULL);
  schema_list_expect (session, base_url, "GET", "tenant=__wr_default&graph=schema_list&limit=1&"
      "after_namespace=alpha&after_relation=items&" FACT_GUARD, token, 200, page2);
  g_autofree gchar *page3 = g_strconcat (prefix, third, "],\"next\":null}", NULL);
  schema_list_expect (session, base_url, "GET", "tenant=__wr_default&graph=schema_list&limit=1&"
      "after_namespace=alpha&after_relation=stock&" FACT_GUARD, token, 200, page3);
  schema_list_expect (session, base_url, "GET", "tenant=__wr_default&graph=schema_list&limit=1&"
      "after_namespace=alpha&after_relation=zzzz&" FACT_GUARD, token, 200, page3);
  schema_list_expect (session, base_url, "GET", "tenant=__wr_default&graph=schema_list&"
      "after_namespace=shop&after_relation=items&" FACT_GUARD, token, 200, empty);

  const gchar *const malformed[] = {
    "limit=0&", "limit=101&", "limit=1x&", "limit=&",
    "after_namespace=alpha&", "after_relation=items&", "after_namespace=&after_relation=items&",
    "after_namespace=alpha&after_relation=%2F&",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (malformed); i++) {
    g_autofree gchar *bad_query = g_strconcat (target, malformed[i], FACT_GUARD, NULL);
    schema_list_expect (session, base_url, "GET", bad_query, token, 400,
        "{\"error\":\"invalid_schema_request\"}");
  }
  schema_list_expect (session, base_url, "POST", query, token, 405, "{\"error\":\"method_not_allowed\"}");
  schema_list_expect (session, base_url, "GET", query, NULL, 401, "{\"error\":\"schema_auth_required\"}");
  schema_list_expect (session, base_url, "GET", query, deny_token, 403, "{\"error\":\"schema_denied\"}");
  schema_list_expect (session, base_url, "GET", "tenant=__wr_default&graph=nograph&" FACT_GUARD,
      token, 404, "{\"error\":\"graph_not_found\"}");
  schema_list_expect (session, base_url, "GET", "tenant=__wr_default&graph=nograph&" FACT_GUARD,
      deny_token, 403, "{\"error\":\"schema_denied\"}");
}

#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
/* The physical bytes charged so far to a default-tenant graph (#1509); 0 for
 * a graph never settled. */
static gint64
physical_graph_charge (wyl_policy_store_t *store, const gchar *graph_id)
{
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
      "SELECT COALESCE((SELECT charged_bytes FROM "
      "fact_physical_quota_graph_charges WHERE tenant_id=?1 AND "
      "graph_id=?2),0);", -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 1, WYL_TENANT_DEFAULT, -1,
      SQLITE_STATIC), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 2, graph_id, -1, SQLITE_STATIC),
      ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  gint64 charged = sqlite3_column_int64 (stmt, 0);
  sqlite3_finalize (stmt);
  return charged;
}
#endif

/* A tenant restore's replacement rows fence graph creation for that tenant
 * (#1569); the route answers the retryable 503 a graph seal uses for BUSY,
 * not 500.  The row is planted with its owner guard and foreign keys off,
 * then removed, and both guards are re-created from their saved SQL. */
static void
check_graph_create_tenant_restore_fence (WylHandle *handle,
    SoupSession *session, const gchar *base_url, const gchar *token)
{
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  sqlite3 *db = wyl_policy_store_get_db (store);
  tsv_post (session, base_url, token, "/graphs/create",
      "tenant=__wr_default&graph=fence_seed&" FACT_GUARD, "", 0, 200,
      "\"created\":true");
  g_autofree gchar *guards = NULL;
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT group_concat(sql || ';','') FROM sqlite_master WHERE name IN("
      "'fact_tenant_restore_replacement_insert_guard',"
      "'fact_tenant_restore_replacement_delete_guard');", -1, &stmt, NULL),
      ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  guards = g_strdup ((const gchar *) sqlite3_column_text (stmt, 0));
  sqlite3_finalize (stmt);
  g_assert_nonnull (guards);
  g_assert_cmpint (sqlite3_exec (db,
      "PRAGMA foreign_keys=OFF;"
      "DROP TRIGGER fact_tenant_restore_replacement_insert_guard;"
      "INSERT INTO fact_tenant_restore_replacements("
      "restore_operation_uuid,tenant_id,graph_id,replacement_uuid,"
      "old_provisioning_uuid,store_uuid,tenant_lifecycle_generation,"
      "tenant_reconciliation_generation,graph_lifecycle_generation,"
      "graph_reconciliation_generation,journal_revision,companion_basename,"
      "phase,created_at,updated_at) VALUES("
      "'00000000-0000-7000-8000-000000000201','__wr_default','fence_seed',"
      "'00000000-0000-7000-8000-000000000202',"
      "'00000000-0000-7000-8000-000000000203',"
      "'00000000-0000-7000-8000-000000000204',1,1,1,0,1,"
      "'provision-00000000-0000-7000-8000-000000000202.sqlite',"
      "'verified',unixepoch(),unixepoch());"
      "PRAGMA foreign_keys=ON;", NULL, NULL, NULL), ==, SQLITE_OK);
  tsv_post (session, base_url, token, "/graphs/create",
      "tenant=__wr_default&graph=fence_late&" FACT_GUARD, "", 0, 503,
      "\"graph_mutation_unavailable\"");
  g_assert_cmpint (sqlite3_exec (db,
      "DROP TRIGGER fact_tenant_restore_replacement_delete_guard;"
      "DELETE FROM fact_tenant_restore_replacements;", NULL, NULL, NULL),
      ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, guards, NULL, NULL, NULL), ==,
      SQLITE_OK);
  tsv_post (session, base_url, token, "/graphs/create",
      "tenant=__wr_default&graph=fence_late&" FACT_GUARD, "", 0, 200,
      "\"created\":true");
}

static void
check_tsv_fidelity (WylHandle *handle, SoupSession *session, const gchar *base_url,
    const gchar *token, const gchar *root)
{
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  const gchar *create = "tenant=__wr_default&graph=tsv&" FACT_GUARD;
  tsv_post (session, base_url, token, "/graphs/create", create, "", 0,
      200, "\"created\":true");
  const gchar *schema_query = "tenant=__wr_default&graph=tsv&namespace=shop&"
      "relation=pair&schema_version=1&" FACT_GUARD;
  const gchar *schema = "column_name\tcolumn_type\tnullable\tvisible\r\n"
      "a\tstring\tfalse\ttrue\r\nb\tstring\tfalse\ttrue\r\n";
  tsv_post (session, base_url, token, "/facts/schema/register", schema_query,
      schema, strlen (schema), 200, "\"ok\":true");
  const gchar *append = "/facts/__wr_default/tsv/pair:append";
  const gchar *batch = "tenant=__wr_default&namespace=shop&schema_version=1&"
      "batch_id=pad&idempotency_key=pad&" FACT_GUARD;
  const gchar *padding = "a\tb\r\npad   \tpad   \r\n";
  tsv_post (session, base_url, token, append, batch, padding,
      strlen (padding), 200, "\"logical_byte_delta\":12");
  tsv_check_store (root, "pair", "pad   ", "pad   ", 1, 1);

  /*
   * Replaying the same batch reports the cost it committed, not zero, so a
   * client that lost its accounting to a crash can settle from the retry
   * response (#1013).  "inserted":false is what still marks it a replay, and
   * is what a client summing these must key on.  The store is unchanged: one
   * row, one batch.
   */
  tsv_post (session, base_url, token, append, batch, padding,
      strlen (padding), 200, "\"logical_byte_delta\":12");
  tsv_post (session, base_url, token, append, batch, padding,
      strlen (padding), 200, "\"inserted\":false");
  tsv_check_store (root, "pair", "pad   ", "pad   ", 1, 1);

  const gchar *bad_rows[] = { "a\tb\nok\tok\n\nbad\tbad\n",
                              "a\tb\nok\tok\n\n", "a\tb\r\nok\tok\r\n\r\n",
                              "a\tb\nok\tok\nwrong\twidth\textra\n" };
  const gchar *reject_batch = "tenant=__wr_default&namespace=shop&schema_version=1&"
      "batch_id=reject&idempotency_key=reject&" FACT_GUARD;
  for (gsize i = 0; i < G_N_ELEMENTS (bad_rows); i++) {
    tsv_post (session, base_url, token, append, reject_batch, bad_rows[i],
        strlen (bad_rows[i]), 400, "invalid_fact_payload");
    tsv_check_store (root, "pair", "pad   ", "pad   ", 1, 1);
  }
  static const gchar nul_rows[] = "a\tb\nok\tok\n\0ignored\trow\n";
  tsv_post (session, base_url, token, append, reject_batch, nul_rows,
      sizeof nul_rows - 1, 400, "invalid_fact_payload");
  tsv_check_store (root, "pair", "pad   ", "pad   ", 1, 1);

  /* Nullable text rejects ambiguous cells atomically, after a valid row. */
  const gchar *nullable_schema = "a\tstring\ttrue\ttrue\n"
      "b\tsymbol\ttrue\ttrue";
  const gchar *nullable_query = "tenant=__wr_default&graph=tsv&namespace=shop&"
      "relation=nullable&schema_version=1&" FACT_GUARD;
  tsv_post (session, base_url, token, "/facts/schema/register", nullable_query,
      nullable_schema, strlen (nullable_schema), 200, "\"ok\":true");
  const gchar *nullable_rows[] = { "a\tb\nok\tok\nNULL\tx\n",
                                   "a\tb\nok\tok\n\tx\n", "a\tb\nok\tok\nx\tNULL\n",
                                   "a\tb\nok\tok\nx\t\n" };
  for (gsize i = 0; i < G_N_ELEMENTS (nullable_rows); i++) {
    tsv_post (session, base_url, token,
        "/facts/__wr_default/tsv/nullable:append", reject_batch,
        nullable_rows[i], strlen (nullable_rows[i]), 400,
        "invalid_fact_payload");
    tsv_check_store (root, "pair", "pad   ", "pad   ", 1, 1);
  }

  const gchar *header_batch = "tenant=__wr_default&namespace=shop&schema_version=1&"
      "batch_id=header&idempotency_key=header&" FACT_GUARD;
  const gchar *header_rows = "a\tb\na\tb";
  tsv_post (session, base_url, token, append, header_batch, header_rows,
      strlen (header_rows), 200, "\"committed_row_delta\":1");
  tsv_check_store (root, "pair", "a", "b", 2, 2);

  /* Physical admission is implemented by the secure DuckDB bridge.  The
   * portable HTTP fixture also runs in builds without that bridge, where the
   * quota status API remains available but cannot reserve artifact evidence.
   * Keep this boundary assertion with the implementation it exercises. The
   * bridge block below also commits the refused batch on retry, which the
   * store-wide batch count at the end of this check must include. */
  gint64 bridge_reopened_batches = 0;
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  WylPolicyFactPhysicalQuotaStatus physical_before_guard = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_physical_quota_status (store,
      WYL_TENANT_DEFAULT, &physical_before_guard), ==, WYRELOG_E_OK);
  g_assert_true (physical_before_guard.has_limit);
  g_assert_cmpuint (physical_before_guard.pending_bytes, ==, 0);
  g_assert_cmpuint (physical_before_guard.reconciling_bytes, ==, 0);
  WylPolicyFactQuotaConfig physical_guard_quota = {
    .has_limit = TRUE,
    .hard_limit = physical_before_guard.committed_bytes,
  };
  g_assert_cmpint (wyl_policy_store_set_fact_quota_config (store,
      WYL_TENANT_DEFAULT, WYL_POLICY_FACT_QUOTA_PHYSICAL_BYTES,
      &physical_guard_quota), ==, WYRELOG_E_OK);
  g_autofree gchar *physical_guard_query = g_strdup_printf (
    "tenant=%s&namespace=shop&schema_version=1&"
    "batch_id=quota-physical-boundary-9f4c&"
    "idempotency_key=quota-physical-boundary-9f4c&%s", WYL_TENANT_DEFAULT,
    FACT_GUARD);
  tsv_post (session, base_url, token, append, physical_guard_query,
      "a\tb\nphysical\tguard\n", strlen ("a\tb\nphysical\tguard\n"),
      429, "\"dimension\":\"physical_bytes\"");
  tsv_check_store (root, "pair", "a", "b", 2, 2);
  WylPolicyFactPhysicalQuotaStatus physical_after_guard = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_physical_quota_status (store,
      WYL_TENANT_DEFAULT, &physical_after_guard), ==, WYRELOG_E_OK);
  g_assert_cmpuint (physical_after_guard.committed_bytes, ==,
      physical_before_guard.committed_bytes);
  g_assert_cmpuint (physical_after_guard.pending_bytes, ==, 0);
  g_assert_cmpuint (physical_after_guard.reconciling_bytes, ==, 0);
  WylPolicyFactQuotaConfig restore_physical_quota = {
    .has_limit = TRUE,
    .hard_limit = G_MAXINT64,
  };
  g_assert_cmpint (wyl_policy_store_set_fact_quota_config (store,
      WYL_TENANT_DEFAULT, WYL_POLICY_FACT_QUOTA_PHYSICAL_BYTES,
      &restore_physical_quota), ==, WYRELOG_E_OK);
  /* #553: the physical refusal cancelled the batch's logical reservation on
   * the production path. Once the limit admits it, the identical request
   * reopens that reservation, commits, and is charged exactly once: one row,
   * and the 13 logical bytes of the two string values. */
  WylPolicyFactLogicalQuotaStatus logical_before_reopen = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &logical_before_reopen), ==, WYRELOG_E_OK);
  tsv_post (session, base_url, token, append, physical_guard_query,
      "a\tb\nphysical\tguard\n", strlen ("a\tb\nphysical\tguard\n"),
      200, "\"inserted\":true");
  tsv_check_store (root, "pair", NULL, NULL, 3, 3);
  bridge_reopened_batches = 1;
  WylPolicyFactLogicalQuotaStatus logical_after_reopen = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &logical_after_reopen), ==, WYRELOG_E_OK);
  g_assert_cmpuint (logical_after_reopen.committed_rows, ==,
      logical_before_reopen.committed_rows + 1);
  g_assert_cmpuint (logical_after_reopen.committed_bytes, ==,
      logical_before_reopen.committed_bytes + 13);
  g_assert_cmpuint (logical_after_reopen.pending_rows, ==,
      logical_before_reopen.pending_rows);
  g_assert_cmpuint (logical_after_reopen.pending_bytes, ==,
      logical_before_reopen.pending_bytes);

  /* #1509: an append is charged for the growth of its graph's allocation
   * past the highest observation already charged to that graph, not for the
   * whole allocation again.  Two appends to one graph and one to another
   * leave committed bytes moving exactly with the graphs' charges. */
  const gchar *hw_graphs[] = { "physical-hw-a", "physical-hw-b" };
  for (gsize i = 0; i < G_N_ELEMENTS (hw_graphs); i++) {
    g_autofree gchar *hw_create = g_strdup_printf (
      "tenant=__wr_default&graph=%s&%s", hw_graphs[i], FACT_GUARD);
    tsv_post (session, base_url, token, "/graphs/create", hw_create, "", 0,
        200, "\"created\":true");
    g_autofree gchar *hw_schema_query = g_strdup_printf (
      "tenant=__wr_default&graph=%s&namespace=shop&relation=pair&"
      "schema_version=1&%s", hw_graphs[i], FACT_GUARD);
    tsv_post (session, base_url, token, "/facts/schema/register",
        hw_schema_query, schema, strlen (schema), 200, "\"ok\":true");
  }
  const struct
  {
    const gchar *graph;
    const gchar *batch;
  } hw_appends[] = {
    { "physical-hw-a", "physical-hw-1" },
    { "physical-hw-a", "physical-hw-2" },
    { "physical-hw-b", "physical-hw-3" },
  };
  for (gsize i = 0; i < G_N_ELEMENTS (hw_appends); i++) {
    WylPolicyFactPhysicalQuotaStatus hw_before = { 0 };
    g_assert_cmpint (wyl_policy_store_get_fact_physical_quota_status (store,
        WYL_TENANT_DEFAULT, &hw_before), ==, WYRELOG_E_OK);
    gint64 charge_before = physical_graph_charge (store, hw_appends[i].graph);
    g_autofree gchar *hw_path = g_strdup_printf (
      "/facts/__wr_default/%s/pair:append", hw_appends[i].graph);
    g_autofree gchar *hw_query = g_strdup_printf (
      "tenant=__wr_default&namespace=shop&schema_version=1&batch_id=%s&"
      "idempotency_key=%s&%s", hw_appends[i].batch, hw_appends[i].batch,
      FACT_GUARD);
    g_autofree gchar *hw_rows = g_strdup_printf ("a\tb\nrow\t%s\n",
            hw_appends[i].batch);
    tsv_post (session, base_url, token, hw_path, hw_query, hw_rows,
        strlen (hw_rows), 200, "\"inserted\":true");
    WylPolicyFactPhysicalQuotaStatus hw_after = { 0 };
    g_assert_cmpint (wyl_policy_store_get_fact_physical_quota_status (store,
        WYL_TENANT_DEFAULT, &hw_after), ==, WYRELOG_E_OK);
    gint64 charge_after = physical_graph_charge (store, hw_appends[i].graph);
    g_assert_cmpint (charge_after, >, 0);
    g_assert_cmpint (charge_after, >=, charge_before);
    g_assert_cmpuint (hw_after.pending_bytes, ==, 0);
    g_assert_cmpuint (hw_after.reconciling_bytes, ==, 0);
    g_assert_cmpuint (hw_after.committed_bytes - hw_before.committed_bytes,
        ==, (guint64) (charge_after - charge_before));
  }
#endif

  const gchar *bad_schemas[] = { "v\tstring\tfalse\ttrue   \n",
                                 "v\tstring\tfalse\ttrue\n\n", "\nv\tstring\tfalse\ttrue\n",
                                 "v\tstring\tfalse\ttrue\r\n\r\n",
                                 "v\tstring\tfalse\ttrue\ncolumn_name\tcolumn_type\tnullable\tvisible\n" };
  const gchar *single_query = "tenant=__wr_default&graph=tsv&namespace=shop&"
      "relation=single&schema_version=1&" FACT_GUARD;
  for (gsize i = 0; i < G_N_ELEMENTS (bad_schemas); i++) {
    tsv_post (session, base_url, token, "/facts/schema/register", single_query,
        bad_schemas[i], strlen (bad_schemas[i]), 400, "invalid_schema_payload");
    tsv_check_schema_absent (handle);
  }
  static const gchar nul_schema[] = "v\tstring\tfalse\ttrue\n\0ignored";
  tsv_post (session, base_url, token, "/facts/schema/register", single_query,
      nul_schema, sizeof nul_schema - 1, 400, "invalid_schema_payload");
  tsv_check_schema_absent (handle);
  const gchar *single_schema = "v\tstring\tfalse\ttrue";
  tsv_post (session, base_url, token, "/facts/schema/register", single_query,
      single_schema, strlen (single_schema), 200, "\"ok\":true");
  const gchar *single_path = "/facts/__wr_default/tsv/single:append";
  const gchar *single_rows = "v\n   \nNULL\nv\nlast\r";
  const gchar *single_batch = "tenant=__wr_default&namespace=shop&schema_version=1&"
      "batch_id=single&idempotency_key=single&" FACT_GUARD;
  tsv_post (session, base_url, token, single_path, single_batch, single_rows,
      strlen (single_rows), 200, "\"committed_row_delta\":4");
  /* On bridge builds the reopened physical batch adds one batch and one
   * event to the store-wide counts. */
  tsv_check_store_counts (root, "single", "   ", NULL, 4,
      3 + bridge_reopened_batches, 6 + bridge_reopened_batches);
}

/* The digest the daemon binds to a one-row batch on graph seam: the store's
 * canonical content hash over the same schema-typed values, computed with the
 * daemon's own function. Identifiers are not part of it. Caller owns the
 * result. */
static gchar *
seam_batch_payload_digest (wyl_fact_store_op_t op, const gchar *batch_id,
    const gchar *key, const gchar *order_id, gint64 amount)
{
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
  };
  const wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = WYL_TENANT_DEFAULT,
    .graph_id = "seam",
    .namespace_id = "shop",
    .relation_name = "orders",
    .schema_version = 1,
    .relation_visible = TRUE,
    .columns = columns,
    .n_columns = G_N_ELEMENTS (columns),
  };
  const wyl_fact_value_t values[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = order_id},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = amount},
  };
  const wyl_fact_row_t rows[] = {
    {values, G_N_ELEMENTS (values)},
  };
  const wyl_fact_store_batch_t batch = {
    .batch_id = batch_id,
    .tenant_id = WYL_TENANT_DEFAULT,
    .graph_id = "seam",
    .namespace_id = "shop",
    .relation_name = "orders",
    .schema_version = 1,
    .source = "http",
    .request_id = key,
    .idempotency_key = key,
    .op = op,
    .rows = rows,
    .n_rows = G_N_ELEMENTS (rows),
  };
  return wyl_fact_store_batch_content_hash (&schema, &batch);
}

#define RULE_PACK_QUERY "tenant=__wr_default&graph=rule-packs&" FACT_GUARD

/* The stored pack's version and digest, as the route reports them. */
static gchar *
expected_rule_pack_identity (const gchar *const *rules, guint32 version)
{
  guint8 digest[WYL_POLICY_FACT_RULE_PACK_DIGEST_SIZE];
  if (wyl_policy_fact_rule_pack_digest (rules, g_strv_length ((gchar **)
      rules), digest) != WYRELOG_E_OK)
    return NULL;
  g_autoptr (GString) hex = g_string_new (NULL);
  for (gsize i = 0; i < sizeof digest; i++)
    g_string_append_printf (hex, "%02x", digest[i]);
  return g_strdup_printf ("\"pack_version\":%u,\"rule_count\":%u,"
             "\"pack_digest\":\"%s\"", version, g_strv_length ((gchar **) rules),
             hex->str);
}

/* #1213: a rule pack is checked against the graph's relations, stored as
 * canonical rules, and a refusal names the rule. */
/* Exact set comparisons are independent of the provider's row order. */
static void
recursive_http_query (SoupSession *session, const gchar *base_url,
    const gchar *token, const gchar *const *expected, guint n)
{
  guint status = 0;
  g_autofree gchar *body = NULL;
  gint before = wyl_engine_fact_snapshot_count_for_test ();
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/datalog/__wr_default/recursive-http/query",
      "tenant=__wr_default&" FACT_GUARD, token,
      "{\"query\":\"reachable(X,Y)\",\"limit\":100}", &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), >, before);
  g_autofree gchar *count = g_strdup_printf ("\"row_count\":%u", n);
  g_assert_nonnull (strstr (body, count));
  for (guint i = 0; i < n; i++) {
    const gchar *at = strstr (body, expected[i]);
    g_assert_nonnull (at);
    g_assert_null (strstr (at + strlen (expected[i]), expected[i]));
  }
}

static void
check_recursive_http_mutations (SoupSession *session, const gchar *base_url,
    const gchar *token)
{
  const gchar *graph = "tenant=__wr_default&graph=recursive-http&" FACT_GUARD;
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_assert_cmpint (send_raw (session, "POST", base_url, "/graphs/create",
      graph, token, NULL, &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  const gchar *relations[] = { "edge", "reachable" };
  for (guint i = 0; i < G_N_ELEMENTS (relations); i++) {
    g_autofree gchar *query = g_strdup_printf (
      "%s&namespace=shop&relation=%s&schema_version=1&max_rows=100",
      graph, relations[i]);
    g_assert_cmpint (send_raw (session, "POST", base_url,
        "/facts/schema/register", query, token,
        "column_name\tcolumn_type\tnullable\tvisible\n"
        "src\tsymbol\tfalse\ttrue\ndst\tsymbol\tfalse\ttrue\n",
        &status, &body), ==, 0);
    g_assert_cmpuint (status, ==, 200);
  }
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/facts/rule-pack/register", graph, token,
      "reachable(X,Y):-edge(X,Y).\nreachable(X,Z):-reachable(X,Y),edge(Y,Z).",
      &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  recursive_http_query (session, base_url, token, NULL, 0);
  const gchar *ab = "{\"X\":\"a\",\"Y\":\"b\"}";
  const gchar *all[] = { ab, "{\"X\":\"b\",\"Y\":\"c\"}",
                         "{\"X\":\"a\",\"Y\":\"c\"}" };
  const gchar *mutation = "tenant=__wr_default&namespace=shop&schema_version=1&"
      "batch_id=recursive-seed&idempotency_key=recursive-seed&" FACT_GUARD;
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/facts/__wr_default/recursive-http/edge:append", mutation, token,
      "src\tdst\na\tb\nb\tc\n", &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  recursive_http_query (session, base_url, token, all, 3);
  recursive_http_query (session, base_url, token, all, 3);
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/facts/__wr_default/recursive-http/edge:retract",
      "tenant=__wr_default&namespace=shop&schema_version=1&"
      "batch_id=recursive-retract&idempotency_key=recursive-retract&" FACT_GUARD,
      token, "src\tdst\nb\tc\n", &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  recursive_http_query (session, base_url, token, &ab, 1);
  g_assert_cmpint (send_raw (session, "DELETE", base_url,
      "/facts/__wr_default/recursive-http/edge:forget",
      "tenant=__wr_default&namespace=shop&schema_version=1&" FACT_GUARD,
      token, "{\"batch_id\":\"recursive-seed\",\"operator\":\"facts-admin\",\"reason\":\"test cleanup\"}",
      &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  recursive_http_query (session, base_url, token, NULL, 0);
}

static gint
check_rule_pack_http_contract (WylHandle *handle, SoupSession *session,
    const gchar *base_url, const gchar *admin_token, const gchar *deny_token)
{
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_autofree gchar *request_id = NULL;
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);

  gint rc = send_raw (session, "POST", base_url, "/graphs/create",
          RULE_PACK_QUERY, admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200)
    return 4501;
  static const gchar *const relations[] = { "orders", "big" };
  static const gchar *const columns[] = {
    "column_name\tcolumn_type\tnullable\tvisible\n"
    "order_id\tstring\tfalse\ttrue\namount\tint64\tfalse\ttrue\n",
    "column_name\tcolumn_type\tnullable\tvisible\n"
    "order_id\tstring\tfalse\ttrue\n",
  };
  for (guint i = 0; i < G_N_ELEMENTS (relations); i++) {
    g_autofree gchar *schema_query = g_strdup_printf ("%s&namespace=shop&"
            "relation=%s&schema_version=1&max_rows=10", RULE_PACK_QUERY, relations[i]);
    rc = send_raw (session, "POST", base_url, "/facts/schema/register",
            schema_query, admin_token, columns[i], &status, &body);
    if (rc != 0 || status != 200)
      return 4502;
  }

  /* Accepted: stored as canonical text, the response and the audit record
   * both cite the version and the digest. */
  rc = send_raw_with_request_id (session, "POST", base_url,
          "/facts/rule-pack/register", RULE_PACK_QUERY, admin_token,
          "# large orders\nbig(O) :- orders(O, Amount),  shop.orders(O, 1000).\nbig(O):-big(O).\n",
          &status, &body, &request_id, NULL);
  const gchar *const stored[] = {
    "big(O):-orders(O,Amount),shop.orders(O,1000).", "big(O):-big(O).", NULL
  };
  g_autofree gchar *identity = expected_rule_pack_identity (stored, 1);
  if (rc != 0 || status != 200 || identity == NULL
      || strstr (body, "\"ok\":true") == NULL
      || strstr (body, "\"graph_id\":\"rule-packs\"") == NULL
      || strstr (body, identity) == NULL) {
    g_printerr ("rule pack register: %u %s\n", status, body);
    return 4503;
  }
  wyl_policy_fact_rule_pack_info_t info = { 0 };
  if (wyl_policy_store_load_fact_rule_pack (policy, WYL_TENANT_DEFAULT,
      "rule-packs", &info) != WYRELOG_E_OK || info.pack_version != 1
      || !g_strv_equal ((const gchar * const *) info.rules, stored)) {
    wyl_policy_fact_rule_pack_info_clear (&info);
    return 4504;
  }
  wyl_policy_fact_rule_pack_info_clear (&info);
#ifdef WYL_HAS_AUDIT
  g_autofree gchar *digest_hex = NULL;
  {
    const gchar *at = strstr (identity, "\"pack_digest\":\"");
    digest_hex = g_strndup (at + strlen ("\"pack_digest\":\""), 64);
  }
  g_autofree gchar *audit_reason = g_strdup_printf ("1:%s", digest_hex);
  LifecycleAuditProbe register_audit = {
    .subject_id = "facts-admin",
    .action = "rule_pack_register",
    .resource_id = "__wr_default/rule-packs",
    .deny_reason = audit_reason,
    .request_id = request_id,
    .require_allow = TRUE,
  };
  if (wyl_policy_store_foreach_audit_event (policy, lifecycle_audit_probe_cb,
      &register_audit) != WYRELOG_E_OK || register_audit.matches != 1)
    return 4505;
#endif

  g_assert_nonnull (strstr (body, "\"mutation_class\":\"committed_ready\""));
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/rule-packs/orders:append",
          "tenant=__wr_default&namespace=shop&schema_version=1&batch_id=pack-seed&"
          "idempotency_key=pack-seed&" FACT_GUARD, admin_token,
          "order_id\tamount\nlarge\t1000\nsmall\t22\n", &status, &body);
  g_assert_cmpint (rc, ==, 0);
  g_assert_cmpuint (status, ==, 200);
  const gchar *query_path = "/datalog/__wr_default/rule-packs/query";
  const gchar *derived_query = "{\"query\":\"big(O)\",\"limit\":10}";
  const gchar *stored_query = "{\"infer\":false,\"query\":\"big(O)\"}";
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/facts/__wr_default/rule-packs/big:append",
      "tenant=__wr_default&namespace=shop&schema_version=1&batch_id=big-seed&"
      "idempotency_key=big-seed&" FACT_GUARD, admin_token,
      "order_id\nstored\n", &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  gint before = wyl_engine_fact_snapshot_count_for_test ();
  g_clear_pointer (&request_id, g_free);
  g_assert_cmpint (send_raw_with_request_id (session, "POST", base_url,
      query_path, "tenant=__wr_default&" FACT_GUARD, admin_token, stored_query,
      &status, &body, &request_id, NULL), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"inferred\":false"));
  g_assert_nonnull (strstr (body, "\"rows\":[{\"O\":\"stored\"}]"));
  g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), ==, before);
#ifdef WYL_HAS_AUDIT
  LifecycleAuditProbe stored_audit = {
    .subject_id = "facts-admin",
    .action = "datalog_query",
    .resource_id = "__wr_default/rule-packs/big",
    .deny_reason = "allow",
    .deny_origin = "rows=1 truncated=false mode=stored",
    .request_id = request_id,
    .require_allow = TRUE,
  };
  g_assert_true (is_request_id_shape (request_id));
  g_assert_cmpint (wyl_policy_store_foreach_audit_event (policy,
      lifecycle_audit_probe_cb, &stored_audit), ==, WYRELOG_E_OK);
  g_assert_cmpuint (stored_audit.matches, ==, 1);
#endif
  rc = send_raw (session, "POST", base_url, query_path,
          "tenant=__wr_default&" FACT_GUARD, admin_token, derived_query,
          &status, &body);
  g_assert_cmpint (rc, ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"row_count\":2"));
  g_assert_nonnull (strstr (body, "{\"O\":\"large\"}"));
  g_assert_nonnull (strstr (body, "{\"O\":\"stored\"}"));
  g_assert_null (strstr (body, "\"inferred\""));
  g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), >, before);

  /* Query-only and infer-only subjects cannot evaluate a packed graph.
   * Base relation snapshots also evaluate the whole program. */
  const gchar *permissions[] = { "wr.datalog.query", "wr.datalog.infer" };
  for (guint i = 0; i < G_N_ELEMENTS (permissions); i++) {
    g_autofree gchar *subject = g_strdup_printf ("pack-only-%u", i);
    register_test_human (policy, subject);
    g_assert_cmpint (wyl_policy_store_grant_direct_permission (policy,
        subject, permissions[i], WYL_TENANT_DEFAULT), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_set_permission_state (policy,
        subject, permissions[i], WYL_TENANT_DEFAULT, "armed"), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_handle_reload_engine_pair (handle), ==, WYRELOG_E_OK);
    g_autoptr (WylClient) client = NULL;
    g_assert_cmpint (wyl_client_new (base_url, &client), ==, WYRELOG_E_OK);
    wyl_handle_set_login_skip_mfa_allowed (handle, TRUE);
    g_assert_cmpint (wyl_client_login_skip_mfa (client, subject), ==,
        WYRELOG_E_OK);
    wyl_handle_set_login_skip_mfa_allowed (handle, FALSE);
    g_autofree gchar *token = wyl_client_dup_access_token (client);
    g_assert_cmpint (send_raw (session, "POST", base_url, query_path,
        "tenant=__wr_default&" FACT_GUARD, token, stored_query, &status,
        &body), ==, 0);
    g_assert_cmpuint (status, ==, i == 0 ? 200 : 403);
    if (i == 0)
      g_assert_nonnull (strstr (body, "\"rows\":[{\"O\":\"stored\"}]"));
    const gchar *queries[] = { derived_query, "{\"query\":\"orders(O,A)\"}",
                               "{\"query\":\"big(O)\",\"infer\":true}" };
    for (guint q = 0; q < G_N_ELEMENTS (queries); q++) {
      gint before = wyl_engine_fact_snapshot_count_for_test ();
      g_assert_cmpint (send_raw (session, "POST", base_url, query_path,
          "tenant=__wr_default&" FACT_GUARD, token, queries[q], &status,
          &body), ==, 0);
      g_assert_cmpuint (status, ==, 403);
      g_assert_null (strstr (body, "rows"));
      g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), ==, before);
    }
  }
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/facts/__wr_default/rule-packs/big:retract",
      "tenant=__wr_default&namespace=shop&schema_version=1&batch_id=big-retract&"
      "idempotency_key=big-retract&" FACT_GUARD, admin_token,
      "order_id\nstored\n", &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_cmpint (send_raw (session, "POST", base_url, query_path,
      "tenant=__wr_default&" FACT_GUARD, admin_token, stored_query,
      &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"rows\":[]"));

  /* Refused: the reason, the rule and the atom; nothing is stored. */
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          RULE_PACK_QUERY, admin_token,
          "big(O) :- orders(O, _).\nbig(O) :- refunds(O).\n", &status, &body);
  if (rc != 0 || status != 400 || g_strcmp0 (body,
      "{\"error\":\"rule_pack_rejected\","
      "\"reason\":\"rule_pack_unknown_relation\","
      "\"rule_index\":2,\"atom_index\":1}") != 0) {
    g_printerr ("rule pack refusal: %u %s\n", status, body);
    return 4506;
  }
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          RULE_PACK_QUERY, admin_token,
          "big(O) :- orders(O, _).\nbig(O) :- orders(O,_), !big(O).\n", &status, &body);
  if (rc != 0 || status != 400 || g_strcmp0 (body,
      "{\"error\":\"rule_pack_rejected\",\"reason\":\"rule_pack_negative_cycle\","
      "\"rule_index\":2,\"atom_index\":2,\"cycle_rules\":[2]}") != 0) {
    g_printerr ("rule pack cycle: %u %s\n", status, body);
    return 4507;
  }
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          RULE_PACK_QUERY, admin_token, "# nothing yet\n", &status, &body);
  if (rc != 0 || status != 400 || g_strcmp0 (body,
      "{\"error\":\"rule_pack_rejected\",\"reason\":\"rule_pack_empty\","
      "\"rule_index\":0,\"atom_index\":0}") != 0)
    return 4508;
  if (wyl_policy_store_load_fact_rule_pack (policy, WYL_TENANT_DEFAULT,
      "rule-packs", &info) != WYRELOG_E_OK || info.pack_version != 1) {
    wyl_policy_fact_rule_pack_info_clear (&info);
    return 4509;
  }
  wyl_policy_fact_rule_pack_info_clear (&info);

  /* A replacement is the next version. */
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          RULE_PACK_QUERY, admin_token, "big(O) :- orders(O, _).\nbig(O):-big(O).", &status,
          &body);
  const gchar *const replaced[] = { "big(O):-orders(O,_).", "big(O):-big(O).", NULL };
  g_autofree gchar *replaced_identity =
      expected_rule_pack_identity (replaced, 2);
  if (rc != 0 || status != 200 || replaced_identity == NULL
      || strstr (body, replaced_identity) == NULL)
    return 4510;

  rc = send_raw (session, "POST", base_url, query_path,
          "tenant=__wr_default&" FACT_GUARD, admin_token, derived_query,
          &status, &body);
  g_assert_cmpint (rc, ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"row_count\":2"));
#ifdef WYL_TEST_HANDLE_SEAMS
  /* The pack is durable even if publication fails; report that distinction
   * and continue to serve the old generation. */
  wyl_fact_replay_set_test_fault (WYL_FACT_REPLAY_TEST_FAULT_OPEN_GRAPH_ENGINE);
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          RULE_PACK_QUERY, admin_token, "big(O):-orders(O,999).\nbig(O):-big(O).", &status, &body);
  g_assert_cmpint (rc, ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "committed_degraded"));
  g_assert_nonnull (strstr (body, "\"queryable\":true"));
  rc = send_raw (session, "POST", base_url, query_path,
          "tenant=__wr_default&" FACT_GUARD, admin_token, derived_query,
          &status, &body);
  g_assert_cmpint (rc, ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"row_count\":2"));
#endif

  check_recursive_http_mutations (session, base_url, admin_token);

  /* Request shape, authority and graph state. */
  rc = send_raw (session, "GET", base_url, "/facts/rule-pack/register",
          RULE_PACK_QUERY, admin_token, NULL, &status, &body);
  if (rc != 0 || status != 405)
    return 4511;
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          "tenant=__wr_default&" FACT_GUARD, admin_token, "big(O) :- big(O).",
          &status, &body);
  if (rc != 0 || status != 400
      || strstr (body, "\"invalid_rule_pack_request\"") == NULL)
    return 4512;
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          RULE_PACK_QUERY, deny_token, "big(O) :- orders(O, _).", &status,
          &body);
  if (rc != 0 || status != 403)
    return 4513;
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          "tenant=__wr_default&graph=no-such-graph&" FACT_GUARD, admin_token,
          "big(O) :- orders(O, _).", &status, &body);
  if (rc != 0 || status != 404
      || strstr (body, "\"graph_not_found\"") == NULL)
    return 4514;
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          RULE_PACK_QUERY, admin_token, "", &status, &body);
  if (rc != 0 || status != 400
      || strstr (body, "\"invalid_rule_pack_payload\"") == NULL)
    return 4515;
  rc = send_raw (session, "POST", base_url, "/graphs/seal", RULE_PACK_QUERY,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200)
    return 4516;
  rc = send_raw (session, "POST", base_url, "/facts/rule-pack/register",
          RULE_PACK_QUERY, admin_token, "big(O) :- orders(O, _).", &status,
          &body);
  if (rc != 0 || status != 409 || strstr (body, "\"graph_sealed\"") == NULL)
    return 4517;
  return 0;
}

/* #1343: each fact route checks the permission for its own operation.  A
 * subject holding exactly one of them reaches past authorization on that
 * route only; every other route refuses it with fact_denied.  The graph does
 * not exist, so a request that is authorized fails later and changes
 * nothing. */
/* Read a graph's store, opened read-only: the first column of every row
 * |sql| returns, in its order, joined with ','.  |sql| may name |schema|'s
 * projection as %s.  The rows are joined here because the secure-bridge
 * build's DuckDB has no core_functions extension, so no string_agg. */
static gchar *
graph_store_rows (const gchar *root, const gchar *graph_id,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const gchar *sql_format)
{
  WylFactGraphLocator locator = { 0 };
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator,
      WYL_TENANT_DEFAULT, graph_id), ==, WYRELOG_E_OK);
  g_autofree gchar *path = wyl_fact_graph_locator_descriptive_path (root,
          &locator);
  wyl_fact_graph_locator_clear (&locator);
  g_autofree gchar *db_path = g_build_filename (path, "facts.duckdb", NULL);
  g_autofree gchar *table = wyl_fact_store_projection_table_name (schema);
  g_autofree gchar *sql = g_strdup_printf (sql_format, table);
  duckdb_config config = NULL;
  duckdb_database db = NULL;
  duckdb_connection conn = NULL;
  g_assert_cmpint (duckdb_create_config (&config), ==, DuckDBSuccess);
  g_assert_cmpint (duckdb_set_config (config, "access_mode", "READ_ONLY"),
      ==, DuckDBSuccess);
  g_assert_cmpint (duckdb_open_ext (db_path, &db, config, NULL), ==,
      DuckDBSuccess);
  g_assert_cmpint (duckdb_connect (db, &conn), ==, DuckDBSuccess);
  duckdb_result result = { 0 };
  g_assert_cmpint (duckdb_query (conn, sql, &result), ==, DuckDBSuccess);
  GString *joined = g_string_new (NULL);
  for (idx_t row = 0; row < duckdb_row_count (&result); row++) {
    gchar *value = duckdb_value_varchar (&result, 0, row);
    g_assert_nonnull (value);
    if (row > 0)
      g_string_append_c (joined, ',');
    g_string_append (joined, value);
    duckdb_free (value);
  }
  duckdb_destroy_result (&result);
  duckdb_disconnect (&conn);
  duckdb_close (&db);
  duckdb_destroy_config (&config);
  return g_string_free (joined, FALSE);
}

/* The upd graph's store; |sql| may name the kv projection as %s. */
static gchar *
update_store_rows (const gchar *root, const gchar *sql_format)
{
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    { "k", "string", FALSE, TRUE }, { "v", "string", FALSE, TRUE }
  };
  const wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = WYL_TENANT_DEFAULT, .graph_id = "upd",
    .namespace_id = "shop", .relation_name = "kv", .schema_version = 1,
    .columns = columns, .n_columns = 2, .relation_visible = TRUE,
  };
  return graph_store_rows (root, "upd", &schema, sql_format);
}

/* The kv relation as replay folds it: each (k, v) whose last row is valid,
 * rendered "k=v,..." sorted. */
static void
update_check_state (const gchar *root, const gchar *expected)
{
  g_autofree gchar *state = update_store_rows (root,
          "SELECT k || '=' || v FROM (SELECT k, v, __wyl_valid, row_number() "
          "OVER (PARTITION BY k, v ORDER BY __wyl_seq DESC, "
          "__wyl_row_index DESC) AS rn FROM %s) WHERE rn = 1 AND __wyl_valid "
          "ORDER BY k, v;");
  g_assert_cmpstr (state, ==, expected);
}

static void
update_check_batches (const gchar *root, const gchar *expected)
{
  g_autofree gchar *batches = update_store_rows (root,
          "SELECT batch_id || ':' || op || ':' || CAST(row_count AS VARCHAR) "
          "FROM fact_batches ORDER BY batch_id;");
  g_assert_cmpstr (batches, ==, expected);
}

static gchar *
update_query (const gchar *batch_id)
{
  return g_strdup_printf ("tenant=%s&namespace=shop&schema_version=1&"
             "batch_id=%s&idempotency_key=%s&%s", WYL_TENANT_DEFAULT, batch_id,
             batch_id, FACT_GUARD);
}

#ifdef WYL_HAS_AUDIT
static guint
count_update_audit (WylHandle *handle, const gchar *batch_id)
{
  LifecycleAuditProbe probe = {
    .subject_id = "facts-admin",
    .action = "fact_update",
    .resource_id = WYL_TENANT_DEFAULT "/upd/shop/kv",
    .deny_reason = batch_id,
    .require_allow = TRUE,
  };
  g_assert_cmpint (wyl_policy_store_foreach_audit_event
        (wyl_handle_get_policy_store (handle), lifecycle_audit_probe_cb,
      &probe), ==, WYRELOG_E_OK);
  return probe.matches;
}
#endif

/* #1344: POST /facts/{tenant}/{graph}/{relation}:update retracts and asserts
 * rows of one relation in one batch.  Each body row starts with an op field,
 * "retract" or "assert", and an optional header names it "op".  The daemon
 * orders the retract rows first whatever order they arrive in, so a row in
 * both sets is present afterwards; the order within each set is kept.
 *
 * Both sets are charged to the logical quota, as the two batches they replace
 * would be: an update the remaining budget cannot hold is refused before the
 * commit, with nothing changed, even when its asserts alone would fit. */
static void
check_fact_update_route (WylHandle *handle, SoupSession *session,
    const gchar *base_url, const gchar *token, const gchar *root)
{
  const gchar *create = "tenant=__wr_default&graph=upd&" FACT_GUARD;
  tsv_post (session, base_url, token, "/graphs/create", create, "", 0,
      200, "\"created\":true");
  const gchar *schema_query = "tenant=__wr_default&graph=upd&namespace=shop&"
      "relation=kv&schema_version=1&" FACT_GUARD;
  const gchar *schema = "k\tstring\tfalse\ttrue\nv\tstring\tfalse\ttrue\n";
  tsv_post (session, base_url, token, "/facts/schema/register", schema_query,
      schema, strlen (schema), 200, "\"ok\":true");
  const gchar *append = "/facts/__wr_default/upd/kv:append";
  const gchar *update = "/facts/__wr_default/upd/kv:update";
  g_autofree gchar *seed_query = update_query ("seed");
  const gchar *seed = "k\tv\na\t1\nb\t2\n";
  tsv_post (session, base_url, token, append, seed_query, seed,
      strlen (seed), 200, "\"inserted\":true");

  /* The assert arrives first and is still ordered after the retract. */
  g_autofree gchar *u1_query = update_query ("u1");
  const gchar *u1 = "op\tk\tv\nassert\ta\t10\nretract\ta\t1\nassert\tc\t3\n";
  tsv_post (session, base_url, token, update, u1_query, u1, strlen (u1),
      200, "\"committed_row_delta\":3");
  update_check_state (root, "a=10,b=2,c=3");
  update_check_batches (root, "seed:assert:2,u1:update:3");
  g_autofree gchar *events = update_store_rows (root,
          "SELECT op FROM fact_event_log WHERE batch_id = 'u1' ORDER BY seq;");
  g_assert_cmpstr (events, ==, "retract,assert,assert");

  /* A replay is a no-op; the same keys with other rows are a conflict. */
  tsv_post (session, base_url, token, update, u1_query, u1, strlen (u1),
      200, "\"inserted\":false");
  const gchar *u1_changed = "op\tk\tv\nretract\ta\t1\nassert\ta\t10\n";
  tsv_post (session, base_url, token, update, u1_query, u1_changed,
      strlen (u1_changed), 409, "fact_batch_conflict");
  update_check_batches (root, "seed:assert:2,u1:update:3");
#ifdef WYL_HAS_AUDIT
  /* One record per request that reached the commit: the original and its
   * replay, not the refused conflict. */
  g_assert_cmpuint (count_update_audit (handle, "u1"), ==, 2);
#endif

  /* No header; the same row on both sides stays present. */
  g_autofree gchar *u2_query = update_query ("u2");
  const gchar *u2 = "assert\tb\t2\nretract\tb\t2\n";
  tsv_post (session, base_url, token, update, u2_query, u2, strlen (u2),
      200, "\"inserted\":true");
  update_check_state (root, "a=10,b=2,c=3");

  g_autofree gchar *bad_query = update_query ("bad");
  const gchar *bad_bodies[] = {
    "upsert\ta\t1\n",           /* an op that is neither */
    "a\t1\n",                   /* no op field */
    "op\tk\tv\n",               /* a header and no rows */
    "assert\ta\n",              /* a row too short */
    "kind\tk\tv\nassert\ta\t1\n", /* a header whose first field is not op */
  };
  for (gsize i = 0; i < G_N_ELEMENTS (bad_bodies); i++)
    tsv_post (session, base_url, token, update, bad_query, bad_bodies[i],
        strlen (bad_bodies[i]), 400, "invalid_fact_payload");
  g_autofree gchar *op_query = g_strdup_printf ("%s&op=assert", bad_query);
  tsv_post (session, base_url, token, update, op_query, u2, strlen (u2),
      400, "invalid_fact_request");
  update_check_batches (root, "seed:assert:2,u1:update:3,u2:update:2");

  /* Leave room for two more rows: three are refused even though only two
   * of them assert. */
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  WylPolicyFactLogicalQuotaStatus before = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &before), ==, WYRELOG_E_OK);
  const WylPolicyFactLogicalQuotaConfig tight = {
    .has_limit = TRUE,
    .logical_row_limit = before.committed_rows + before.pending_rows + 2,
    .logical_byte_limit = G_MAXINT64,
  };
  g_assert_cmpint (wyl_policy_store_set_fact_logical_quota (store,
      WYL_TENANT_DEFAULT, &tight), ==, WYRELOG_E_OK);
  g_autofree gchar *quota_query = update_query ("u-quota");
  const gchar *over = "retract\tc\t3\nassert\tc\t4\nassert\td\t5\n";
  tsv_post (session, base_url, token, update, quota_query, over,
      strlen (over), 429, "fact_quota_exceeded");
  update_check_state (root, "a=10,b=2,c=3");
  update_check_batches (root, "seed:assert:2,u1:update:3,u2:update:2");
  WylPolicyFactLogicalQuotaStatus after = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &after), ==, WYRELOG_E_OK);
  g_assert_cmpuint (after.committed_rows, ==, before.committed_rows);
  g_assert_cmpuint (after.pending_rows, ==, before.pending_rows);
  /* Positive control: the same update within the budget applies. */
  const WylPolicyFactLogicalQuotaConfig roomy = {
    .has_limit = TRUE,
    .logical_row_limit = before.committed_rows + before.pending_rows + 3,
    .logical_byte_limit = G_MAXINT64,
  };
  g_assert_cmpint (wyl_policy_store_set_fact_logical_quota (store,
      WYL_TENANT_DEFAULT, &roomy), ==, WYRELOG_E_OK);
  tsv_post (session, base_url, token, update, quota_query, over,
      strlen (over), 200, "\"inserted\":true");
  update_check_state (root, "a=10,b=2,c=4,d=5");
  const WylPolicyFactLogicalQuotaConfig restore = {
    .has_limit = before.has_limit,
    .logical_row_limit = before.logical_row_limit,
    .logical_byte_limit = before.logical_byte_limit,
  };
  g_assert_cmpint (wyl_policy_store_set_fact_logical_quota (store,
      WYL_TENANT_DEFAULT, &restore), ==, WYRELOG_E_OK);
}

/* The gupd graph's two relations: kv (k, v) and st (k, s), both of
 * strings, in namespace shop. */
static const wyl_policy_fact_relation_schema_column_t gupd_kv_columns[] = {
  { "k", "string", FALSE, TRUE }, { "v", "string", FALSE, TRUE }
};
static const wyl_policy_fact_relation_schema_column_t gupd_st_columns[] = {
  { "k", "string", FALSE, TRUE }, { "s", "string", FALSE, TRUE }
};
static const wyl_policy_fact_relation_schema_options_t gupd_kv_schema = {
  .tenant_id = WYL_TENANT_DEFAULT, .graph_id = "gupd",
  .namespace_id = "shop", .relation_name = "kv", .schema_version = 1,
  .columns = gupd_kv_columns, .n_columns = 2, .relation_visible = TRUE,
};
static const wyl_policy_fact_relation_schema_options_t gupd_st_schema = {
  .tenant_id = WYL_TENANT_DEFAULT, .graph_id = "gupd",
  .namespace_id = "shop", .relation_name = "st", .schema_version = 1,
  .columns = gupd_st_columns, .n_columns = 2, .relation_visible = TRUE,
};

/* A relation of gupd as replay folds it: each row whose last event is
 * valid, rendered "k=<second column>,..." sorted. */
static void
graph_update_check_state (const gchar *root,
    const wyl_policy_fact_relation_schema_options_t *schema,
    const gchar *expected)
{
  g_autofree gchar *sql = g_strdup_printf (
    "SELECT k || '=' || %s FROM (SELECT k, %s, __wyl_valid, row_number() "
    "OVER (PARTITION BY k, %s ORDER BY __wyl_seq DESC, "
    "__wyl_row_index DESC) AS rn FROM %%s) WHERE rn = 1 AND __wyl_valid "
    "ORDER BY k, %s;", schema->columns[1].column_name,
    schema->columns[1].column_name, schema->columns[1].column_name,
    schema->columns[1].column_name);
  g_autofree gchar *state = graph_store_rows (root, "gupd", schema, sql);
  g_assert_cmpstr (state, ==, expected);
}

static void
graph_update_check_batches (const gchar *root, const gchar *expected)
{
  g_autofree gchar *batches = graph_store_rows (root, "gupd",
          &gupd_kv_schema,
          "SELECT batch_id || ':' || op || ':' || CAST(row_count AS VARCHAR) "
          "FROM fact_batches ORDER BY batch_id;");
  g_assert_cmpstr (batches, ==, expected);
}

static gchar *
gupd_relation_query (const gchar *batch_id)
{
  return g_strdup_printf ("tenant=%s&namespace=shop&schema_version=1&"
             "batch_id=%s&idempotency_key=%s&%s", WYL_TENANT_DEFAULT, batch_id,
             batch_id, FACT_GUARD);
}

/* The graph-level update names no relation and no schema version in its
 * query: every row of the body carries its own. */
static gchar *
gupd_graph_query (const gchar *batch_id)
{
  return g_strdup_printf ("tenant=%s&namespace=shop&batch_id=%s&"
             "idempotency_key=%s&%s", WYL_TENANT_DEFAULT, batch_id, batch_id,
             FACT_GUARD);
}

#ifdef WYL_HAS_AUDIT
static guint
count_graph_update_audit (WylHandle *handle, const gchar *batch_id)
{
  LifecycleAuditProbe probe = {
    .subject_id = "facts-admin",
    .action = "fact_update",
    .resource_id = WYL_TENANT_DEFAULT "/gupd/shop/kv,st",
    .deny_reason = batch_id,
    .require_allow = TRUE,
  };
  g_assert_cmpint (wyl_policy_store_foreach_audit_event
        (wyl_handle_get_policy_store (handle), lifecycle_audit_probe_cb,
      &probe), ==, WYRELOG_E_OK);
  return probe.matches;
}
#endif

#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
typedef enum
{
  QUOTA_DURABLE_COMMIT_ERROR,
  QUOTA_REVERTED_COMMIT_ERROR,
  QUOTA_PRECOMMIT_ERROR,
  QUOTA_UNVERIFIED_RETRY_ERROR,
} LogicalQuotaCommitFault;

static wyrelog_error_t
arm_logical_quota_commit_fault (wyl_fact_store_t *store, gpointer data)
{
  LogicalQuotaCommitFault fault = GPOINTER_TO_INT (data);
  if (fault == QUOTA_UNVERIFIED_RETRY_ERROR)
    return WYRELOG_E_IO;
  if (fault == QUOTA_PRECOMMIT_ERROR) {
    wyl_fact_store_set_batch_fault_once_for_test (store,
        WYL_FACT_STORE_BATCH_FAULT_BEFORE_COMMIT);
    return WYRELOG_E_OK;
  }
  if (fault == QUOTA_REVERTED_COMMIT_ERROR) {
    g_assert_cmpint (wyl_fact_store_test_exec_sql (store,
        "SET debug_force_commit_failure=true"), ==, WYRELOG_E_OK);
    return WYRELOG_E_OK;
  }
  const gchar *settings[] = {
    "SET auto_checkpoint_skip_wal_threshold=9999999999",
    "SET wal_autocheckpoint_entries=1",
    "SET debug_checkpoint_abort='before_header'",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (settings); i++)
    g_assert_cmpint (wyl_fact_store_test_exec_sql (store, settings[i]), ==,
        WYRELOG_E_OK);
  return WYRELOG_E_OK;
}

static void
check_logical_quota_after_commit_error (wyl_policy_store_t *store,
    SoupServer *server, SoupSession *session, const gchar *base_url,
    const gchar *token, const gchar *root, gboolean multipart, gboolean durable)
{
  const gchar *id = durable
      ? (multipart ? "quota-durable-update" : "quota-durable-append")
      : (multipart ? "quota-reverted-update" : "quota-reverted-append");
  const gchar *route = multipart ? "/facts/__wr_default/gupd:update"
      : "/facts/__wr_default/gupd/kv:append";
  const gchar *payload = multipart
      ? "assert\tkv\t1\tq\t1\nassert\tst\t1\tq\t2\n" : "q\t1\n";
  const guint64 rows = multipart ? 2 : 1;
  const guint64 bytes = rows * 2;
  const gchar *failure = multipart ? "fact_update_failed" : "fact_append_failed";
  g_autofree gchar *query = multipart ? gupd_graph_query (id)
      : gupd_relation_query (id);
  g_autofree gchar *sql = g_strdup_printf (
    "SELECT batch_id || ':' || CAST(row_count AS VARCHAR) || ':' || "
    "CAST(logical_bytes AS VARCHAR) FROM fact_batches "
    "WHERE batch_id IN ('%s', '%s#kv', '%s#st') ORDER BY batch_id;",
    id, id, id);
  g_autofree gchar *expected = multipart ? g_strdup_printf ("%s#kv:1:2,%s#st:1:2",
          id, id) : g_strdup_printf ("%s:1:2", id);
  WylPolicyFactLogicalQuotaStatus before = { 0 }, after = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &before), ==, WYRELOG_E_OK);
  wyl_daemon_http_set_next_fact_store_setup_for_test (server,
      arm_logical_quota_commit_fault, GINT_TO_POINTER (durable
          ? QUOTA_DURABLE_COMMIT_ERROR : QUOTA_REVERTED_COMMIT_ERROR));
  tsv_post (session, base_url, token, route, query, payload, strlen (payload),
      500, failure);
  g_autofree gchar *observed = graph_store_rows (root, "gupd", &gupd_kv_schema,
          sql);
  g_assert_cmpstr (observed, ==, durable ? expected : "");
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &after), ==, WYRELOG_E_OK);
  g_assert_cmpuint (after.committed_rows, ==, before.committed_rows);
  g_assert_cmpuint (after.committed_bytes, ==, before.committed_bytes);
  g_assert_cmpuint (after.pending_rows, ==, before.pending_rows + rows);
  g_assert_cmpuint (after.pending_bytes, ==, before.pending_bytes + bytes);

  if (durable) {
    /* A cancelled operation cannot be readmitted under these limits. */
    const WylPolicyFactLogicalQuotaConfig tight = {
      .has_limit = TRUE,
      .logical_row_limit = before.committed_rows,
      .logical_byte_limit = before.committed_bytes,
    };
    g_assert_cmpint (wyl_policy_store_set_fact_logical_quota (store,
        WYL_TENANT_DEFAULT, &tight), ==, WYRELOG_E_OK);
    /* This retry fails without inspecting the batch. Its error cannot
     * establish that the earlier request did not commit. */
    wyl_daemon_http_set_next_fact_store_setup_for_test (server,
        arm_logical_quota_commit_fault,
        GINT_TO_POINTER (QUOTA_UNVERIFIED_RETRY_ERROR));
    tsv_post (session, base_url, token, route, query, payload, strlen (payload),
        500, failure);
    g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
        WYL_TENANT_DEFAULT, &after), ==, WYRELOG_E_OK);
    g_assert_cmpuint (after.pending_rows, ==, before.pending_rows + rows);
    g_assert_cmpuint (after.pending_bytes, ==, before.pending_bytes + bytes);
  } else if (multipart) {
    /* This retry verifies every part is absent and then fails before COMMIT.
     * It can release the reservation. */
    wyl_daemon_http_set_next_fact_store_setup_for_test (server,
        arm_logical_quota_commit_fault, GINT_TO_POINTER (QUOTA_PRECOMMIT_ERROR));
    tsv_post (session, base_url, token, route, query, payload, strlen (payload),
        500, failure);
    g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
        WYL_TENANT_DEFAULT, &after), ==, WYRELOG_E_OK);
    g_assert_cmpuint (after.pending_rows, ==, before.pending_rows);
    g_assert_cmpuint (after.pending_bytes, ==, before.pending_bytes);
  }

  for (guint replay = 0; replay < 2; replay++) {
    tsv_post (session, base_url, token, route, query, payload, strlen (payload),
        200, durable || replay > 0 ? "\"inserted\":false" : "\"inserted\":true");
    g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
        WYL_TENANT_DEFAULT, &after), ==, WYRELOG_E_OK);
    g_assert_cmpuint (after.committed_rows, ==, before.committed_rows + rows);
    g_assert_cmpuint (after.committed_bytes, ==, before.committed_bytes + bytes);
    g_assert_cmpuint (after.pending_rows, ==, before.pending_rows);
    g_assert_cmpuint (after.pending_bytes, ==, before.pending_bytes);
  }
  g_clear_pointer (&observed, g_free);
  observed = graph_store_rows (root, "gupd", &gupd_kv_schema, sql);
  g_assert_cmpstr (observed, ==, expected);

  const WylPolicyFactLogicalQuotaConfig restored = {
    .has_limit = before.has_limit,
    .logical_row_limit = before.logical_row_limit,
    .logical_byte_limit = before.logical_byte_limit,
  };
  g_assert_cmpint (wyl_policy_store_set_fact_logical_quota (store,
      WYL_TENANT_DEFAULT, &restored), ==, WYRELOG_E_OK);
}

static void
check_logical_quota_commit_conflict (wyl_policy_store_t *store,
    SoupServer *server, SoupSession *session, const gchar *base_url,
    const gchar *token, gboolean multipart, gboolean shared_identifiers)
{
  g_autofree gchar *id = g_strdup_printf ("quota-conflict-%s-%s",
          multipart ? "update" : "append", shared_identifiers ? "shared" : "split");
  g_autofree gchar *member_id = g_strconcat (id, "%23kv", NULL);
  const gchar *append = "/facts/__wr_default/gupd/kv:append";
  const gchar *update = "/facts/__wr_default/gupd:update";
  const gchar *route = multipart ? update : append;
  const gchar *payload = multipart
      ? "assert\tkv\t1\tr\t1\nassert\tst\t1\tr\t2\n" : "r\t1\n";
  g_autofree gchar *query = multipart ? gupd_graph_query (id)
      : gupd_relation_query (shared_identifiers ? member_id : id);
  WylPolicyFactLogicalQuotaStatus before = { 0 }, after = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &before), ==, WYRELOG_E_OK);
  wyl_daemon_http_set_next_fact_store_setup_for_test (server,
      arm_logical_quota_commit_fault, GINT_TO_POINTER (QUOTA_REVERTED_COMMIT_ERROR));
  tsv_post (session, base_url, token, route, query, payload, strlen (payload),
      500, multipart ? "fact_update_failed" : "fact_append_failed");
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &after), ==, WYRELOG_E_OK);
  g_assert_cmpuint (after.pending_rows, ==, before.pending_rows + (multipart ? 2 : 1));

  const gchar *other_payload = "c\t5\n";
  if (shared_identifiers) {
    /* A single write and an update member can share both identifiers while
     * their original HTTP request IDs differ. Test both origins. */
    g_autofree gchar *other_query = multipart ? gupd_relation_query (member_id)
        : gupd_graph_query (id);
    const gchar *other_route = multipart ? append : update;
    if (!multipart)
      other_payload = "assert\tkv\t1\tc\t5\n";
    tsv_post (session, base_url, token, other_route, other_query, other_payload,
        strlen (other_payload), 200, "\"inserted\":true");
  } else {
    g_autofree gchar *other_query = g_strdup_printf (
      "tenant=%s&namespace=shop&schema_version=1&batch_id=%s&"
      "idempotency_key=%s-other&%s", WYL_TENANT_DEFAULT,
      multipart ? member_id : id, id, FACT_GUARD);
    tsv_post (session, base_url, token, append, other_query, other_payload,
        strlen (other_payload), 200, "\"inserted\":true");
  }
  const gboolean split_member_identifiers = multipart && !shared_identifiers;
  if (split_member_identifiers) {
    /* A second write claims that member's key under a different batch ID.
     * The two lookup hits exclude an exact match on both identifiers. */
    g_autofree gchar *other_key_query = g_strdup_printf (
      "tenant=%s&namespace=shop&schema_version=1&batch_id=%s-other&"
      "idempotency_key=%s%%23kv&%s", WYL_TENANT_DEFAULT, id, id, FACT_GUARD);
    tsv_post (session, base_url, token, append, other_key_query, other_payload,
        strlen (other_payload), 200, "\"inserted\":true");
  }
  tsv_post (session, base_url, token, route, query, payload, strlen (payload),
      409, "fact_batch_conflict");
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &after), ==, WYRELOG_E_OK);
  const guint64 other_rows = split_member_identifiers ? 2 : 1;
  g_assert_cmpuint (after.committed_rows, ==, before.committed_rows + other_rows);
  g_assert_cmpuint (after.committed_bytes, ==, before.committed_bytes + 2 * other_rows);
  g_assert_cmpuint (after.pending_rows, ==, before.pending_rows);
  g_assert_cmpuint (after.pending_bytes, ==, before.pending_bytes);
}
#endif

/* #1393: POST /facts/{tenant}/{graph}:update retracts and asserts rows of
 * several relations of one graph in one commit.  Each body row carries its
 * op, its relation and that relation's schema version before the relation's
 * columns; there is no header.  The rows of each relation are one part,
 * recorded as its own batch named <batch_id>#<relation>, and the parts
 * commit together: a replay is one no-op, a change to any relation's rows or
 * a relation left out is one conflict, and the audit record names every
 * relation.  The logical quota is charged for every row of every relation
 * before the commit. */
static void
check_fact_graph_update_route (WylHandle *handle, SoupServer *server,
    SoupSession *session, const gchar *base_url, const gchar *token,
    const gchar *root)
{
  const gchar *create = "tenant=__wr_default&graph=gupd&" FACT_GUARD;
  tsv_post (session, base_url, token, "/graphs/create", create, "", 0,
      200, "\"created\":true");
  const gchar *kv_schema_query = "tenant=__wr_default&graph=gupd&"
      "namespace=shop&relation=kv&schema_version=1&" FACT_GUARD;
  const gchar *kv_schema = "k\tstring\tfalse\ttrue\nv\tstring\tfalse\ttrue\n";
  tsv_post (session, base_url, token, "/facts/schema/register",
      kv_schema_query, kv_schema, strlen (kv_schema), 200, "\"ok\":true");
  const gchar *st_schema_query = "tenant=__wr_default&graph=gupd&"
      "namespace=shop&relation=st&schema_version=1&" FACT_GUARD;
  const gchar *st_schema = "k\tstring\tfalse\ttrue\ns\tstring\tfalse\ttrue\n";
  tsv_post (session, base_url, token, "/facts/schema/register",
      st_schema_query, st_schema, strlen (st_schema), 200, "\"ok\":true");
  const gchar *update = "/facts/__wr_default/gupd:update";
  g_autofree gchar *seed_kv_query = gupd_relation_query ("seed-kv");
  const gchar *seed_kv = "k\tv\na\t1\nb\t2\n";
  tsv_post (session, base_url, token, "/facts/__wr_default/gupd/kv:append",
      seed_kv_query, seed_kv, strlen (seed_kv), 200, "\"inserted\":true");
  g_autofree gchar *seed_st_query = gupd_relation_query ("seed-st");
  const gchar *seed_st = "k\ts\na\tx\n";
  tsv_post (session, base_url, token, "/facts/__wr_default/gupd/st:append",
      seed_st_query, seed_st, strlen (seed_st), 200, "\"inserted\":true");

  /* Rows of the two relations interleaved, the assert of kv first: each
   * relation's retracts are still ordered before its asserts. */
  /* Reuse the ordinary orders append key in another graph. Multipart
   * updates share the same graph-scoped quota identity contract. */
  g_autofree gchar *u1_query = g_strdup_printf (
    "tenant=%s&namespace=shop&batch_id=g1&idempotency_key=key-1&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  const gchar *u1 = "assert\tkv\t1\ta\t10\nretract\tkv\t1\ta\t1\n"
      "retract\tst\t1\ta\tx\nassert\tst\t1\ta\ty\n";
  tsv_post (session, base_url, token, update, u1_query, u1, strlen (u1),
      200, "\"batch_id\":\"g1\",\"committed\":true");
  tsv_post (session, base_url, token, update, u1_query, u1, strlen (u1),
      200, "\"committed_row_delta\":4");
  graph_update_check_state (root, &gupd_kv_schema, "a=10,b=2");
  graph_update_check_state (root, &gupd_st_schema, "a=y");
  graph_update_check_batches (root,
      "g1#kv:update:2,g1#st:update:2,seed-kv:assert:2,seed-st:assert:1");
  g_autofree gchar *events = graph_store_rows (root, "gupd", &gupd_kv_schema,
          "SELECT batch_id || ':' || op FROM fact_event_log "
          "WHERE batch_id LIKE 'g1%%' ORDER BY seq;");
  g_assert_cmpstr (events, ==,
      "g1#kv:retract,g1#kv:assert,g1#st:retract,g1#st:assert");

  /* The second post above was a replay: one no-op, not two. */
  tsv_post (session, base_url, token, update, u1_query, u1, strlen (u1),
      200, "\"inserted\":false");
#ifdef WYL_HAS_AUDIT
  /* One record per request that reached the commit, naming both relations:
   * the original and its two replays. */
  g_assert_cmpuint (count_graph_update_audit (handle, "g1"), ==, 3);
#endif
  /* The same keys with one relation's rows changed, or with a relation left
   * out, are conflicts that record nothing. */
  const gchar *u1_changed = "retract\tkv\t1\ta\t1\nassert\tkv\t1\ta\t10\n"
      "retract\tst\t1\ta\tx\nassert\tst\t1\ta\tz\n";
  tsv_post (session, base_url, token, update, u1_query, u1_changed,
      strlen (u1_changed), 409, "fact_batch_conflict");
  const gchar *u1_short = "retract\tkv\t1\ta\t1\nassert\tkv\t1\ta\t10\n";
  tsv_post (session, base_url, token, update, u1_query, u1_short,
      strlen (u1_short), 409, "fact_batch_conflict");
  /* A part's own name replayed as a single-relation update is not it
   * (the '#' of the name travels URL-escaped). */
  g_autofree gchar *part_query = g_strdup_printf (
    "tenant=%s&namespace=shop&schema_version=1&batch_id=g1%%23kv&"
    "idempotency_key=key-1%%23kv&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  tsv_post (session, base_url, token, "/facts/__wr_default/gupd/kv:update",
      part_query, "retract\ta\t1\nassert\ta\t10\n",
      strlen ("retract\ta\t1\nassert\ta\t10\n"), 409, "fact_batch_conflict");
  graph_update_check_batches (root,
      "g1#kv:update:2,g1#st:update:2,seed-kv:assert:2,seed-st:assert:1");
#ifdef WYL_HAS_AUDIT
  g_assert_cmpuint (count_graph_update_audit (handle, "g1"), ==, 3);
#endif

  /* One relation is a graph-level update too. */
  g_autofree gchar *u2_query = gupd_graph_query ("g2");
  const gchar *u2 = "retract\tkv\t1\tb\t2\nassert\tkv\t1\tb\t3\n";
  tsv_post (session, base_url, token, update, u2_query, u2, strlen (u2),
      200, "\"committed_row_delta\":2");
  graph_update_check_state (root, &gupd_kv_schema, "a=10,b=3");
  graph_update_check_state (root, &gupd_st_schema, "a=y");

  g_autofree gchar *bad_query = gupd_graph_query ("g-bad");
  const gchar *bad_bodies[] = {
    "upsert\tkv\t1\ta\t1\n",      /* an op that is neither */
    "kv\t1\ta\t1\n",              /* no op field */
    "assert\tkv\ta\t1\n",         /* no schema version */
    "assert\tkv\t0\ta\t1\n",      /* a schema version that is not one */
    "assert\tkv\t1\ta\n",         /* a row too short for kv */
    "assert\tkv\t1\ta\t1\t2\n",   /* a row too long for kv */
    "assert\tkv\t1\ta\t1\nassert\tkv\t2\tb\t2\n", /* kv at two versions */
    "op\trelation\tschema_version\tk\tv\nassert\tkv\t1\ta\t1\n", /* a header */
    "assert\tkv\t1\ta\t1\n\nassert\tst\t1\ta\tz\n", /* a blank line */
    "",                           /* nothing */
  };
  for (gsize i = 0; i < G_N_ELEMENTS (bad_bodies); i++)
    tsv_post (session, base_url, token, update, bad_query, bad_bodies[i],
        strlen (bad_bodies[i]), 400, "invalid_fact_payload");
  /* A relation, or a version of it, that the graph does not have. */
  const gchar *no_relation = "assert\tnope\t1\ta\t1\n";
  tsv_post (session, base_url, token, update, bad_query, no_relation,
      strlen (no_relation), 404, "fact_schema_not_found");
  const gchar *no_version = "assert\tkv\t1\ta\t1\nassert\tst\t7\ta\tz\n";
  tsv_post (session, base_url, token, update, bad_query, no_version,
      strlen (no_version), 404, "fact_schema_not_found");
  /* The query names the operation as :update does, or not at all. */
  g_autofree gchar *op_query = g_strdup_printf ("%s&op=assert", bad_query);
  tsv_post (session, base_url, token, update, op_query, u2, strlen (u2),
      400, "invalid_fact_request");
  g_autofree gchar *no_namespace = g_strdup_printf ("tenant=%s&batch_id=g-bad&"
          "idempotency_key=g-bad&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  tsv_post (session, base_url, token, update, no_namespace, u2, strlen (u2),
      400, "invalid_fact_request");
  graph_update_check_batches (root,
      "g1#kv:update:2,g1#st:update:2,g2#kv:update:2,seed-kv:assert:2,"
      "seed-st:assert:1");

  /* Leave room for three more rows: four across two relations are refused
   * whole, although each relation's part alone would fit. */
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  WylPolicyFactLogicalQuotaStatus before = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &before), ==, WYRELOG_E_OK);
  const WylPolicyFactLogicalQuotaConfig tight = {
    .has_limit = TRUE,
    .logical_row_limit = before.committed_rows + before.pending_rows + 3,
    .logical_byte_limit = G_MAXINT64,
  };
  g_assert_cmpint (wyl_policy_store_set_fact_logical_quota (store,
      WYL_TENANT_DEFAULT, &tight), ==, WYRELOG_E_OK);
  g_autofree gchar *quota_query = gupd_graph_query ("g-quota");
  const gchar *over = "retract\tkv\t1\ta\t10\nassert\tkv\t1\ta\t11\n"
      "retract\tst\t1\ta\ty\nassert\tst\t1\ta\tz\n";
  tsv_post (session, base_url, token, update, quota_query, over,
      strlen (over), 429, "fact_quota_exceeded");
  graph_update_check_state (root, &gupd_kv_schema, "a=10,b=3");
  graph_update_check_state (root, &gupd_st_schema, "a=y");
  WylPolicyFactLogicalQuotaStatus after = { 0 };
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &after), ==, WYRELOG_E_OK);
  g_assert_cmpuint (after.committed_rows, ==, before.committed_rows);
  g_assert_cmpuint (after.pending_rows, ==, before.pending_rows);
  /* Positive control: the same update within the budget applies, and the
   * budget then holds exactly it. */
  const WylPolicyFactLogicalQuotaConfig roomy = {
    .has_limit = TRUE,
    .logical_row_limit = before.committed_rows + before.pending_rows + 4,
    .logical_byte_limit = G_MAXINT64,
  };
  g_assert_cmpint (wyl_policy_store_set_fact_logical_quota (store,
      WYL_TENANT_DEFAULT, &roomy), ==, WYRELOG_E_OK);
  tsv_post (session, base_url, token, update, quota_query, over,
      strlen (over), 200, "\"inserted\":true");
  graph_update_check_state (root, &gupd_kv_schema, "a=11,b=3");
  graph_update_check_state (root, &gupd_st_schema, "a=z");
  g_assert_cmpint (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &after), ==, WYRELOG_E_OK);
  g_assert_cmpuint (after.committed_rows, ==, before.committed_rows + 4);
  const WylPolicyFactLogicalQuotaConfig restore = {
    .has_limit = before.has_limit,
    .logical_row_limit = before.logical_row_limit,
    .logical_byte_limit = before.logical_byte_limit,
  };
  g_assert_cmpint (wyl_policy_store_set_fact_logical_quota (store,
      WYL_TENANT_DEFAULT, &restore), ==, WYRELOG_E_OK);

#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  for (guint multipart = 0; multipart < 2; multipart++) {
    check_logical_quota_after_commit_error (store, server, session, base_url,
        token, root, multipart, TRUE);
    check_logical_quota_after_commit_error (store, server, session, base_url,
        token, root, multipart, FALSE);
    check_logical_quota_commit_conflict (store, server, session, base_url,
        token, multipart, FALSE);
    check_logical_quota_commit_conflict (store, server, session, base_url,
        token, multipart, TRUE);
  }
#else
  (void) server;
#endif

  /* A sealed graph refuses the graph-level update as it refuses any write. */
  g_autofree gchar *seal_query = g_strdup_printf ("tenant=%s&graph=gupd&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  tsv_post (session, base_url, token, "/graphs/seal", seal_query, "", 0,
      200, "\"sealed\":true");
  g_autofree gchar *sealed_query = gupd_graph_query ("g-sealed");
  tsv_post (session, base_url, token, update, sealed_query, u2, strlen (u2),
      409, "graph_sealed");
}


static gint
check_fact_operation_permissions (WylHandle *handle, SoupSession *session,
    const gchar *base_url)
{
  static const struct
  {
    const gchar *permission;
    const gchar *method;
    const gchar *route;
  } routes[] = {
    {"wr.fact.append", "POST", "/facts/__wr_default/op-perms/rows:append"},
    {"wr.fact.retract", "POST", "/facts/__wr_default/op-perms/rows:retract"},
    {"wr.fact.update", "POST", "/facts/__wr_default/op-perms/rows:update"},
    {"wr.fact.update", "POST", "/facts/__wr_default/op-perms:update"},
    {"wr.fact.forget", "DELETE", "/facts/__wr_default/op-perms/rows:forget"},
    {"wr.fact.repair", "POST", "/facts/__wr_default/op-perms/rows:repair"},
  };
  static const gchar *const holders[] = {
    "wr.fact.append", "wr.fact.retract", "wr.fact.update", "wr.fact.forget",
    "wr.fact.repair", "wr.fact.read", "wr.datalog.query", "wr.datalog.infer",
  };
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  g_autofree gchar *mutation_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=op-perms&"
          "idempotency_key=op-perms&%s", WYL_TENANT_DEFAULT, FACT_GUARD);

  for (gsize h = 0; h < G_N_ELEMENTS (holders); h++) {
    g_autofree gchar *subject = g_strdup_printf ("facts-only-%s", holders[h]);
    register_test_human (store, subject);
    if (wyl_policy_store_grant_direct_permission (store, subject, holders[h],
        WYL_TENANT_DEFAULT) != WYRELOG_E_OK
        || wyl_policy_store_set_permission_state (store, subject, holders[h],
        WYL_TENANT_DEFAULT, "armed") != WYRELOG_E_OK
        || wyl_handle_reload_engine_pair (handle) != WYRELOG_E_OK)
      return 4601;
    g_autoptr (WylClient) client = NULL;
    if (wyl_client_new (base_url, &client) != WYRELOG_E_OK)
      return 4602;
    wyl_handle_set_login_skip_mfa_allowed (handle, TRUE);
    wyrelog_error_t login_rc = wyl_client_login_skip_mfa (client, subject);
    wyl_handle_set_login_skip_mfa_allowed (handle, FALSE);
    g_autofree gchar *token = wyl_client_dup_access_token (client);
    if (login_rc != WYRELOG_E_OK || token == NULL)
      return 4603;

    for (gsize r = 0; r < G_N_ELEMENTS (routes); r++) {
      gboolean own = g_str_equal (routes[r].permission, holders[h]);
      const gchar *body = g_str_has_suffix (routes[r].route, ":append")
          || g_str_has_suffix (routes[r].route, ":retract")
          ? "order_id\tamount\no-1\t42\n"
          : g_str_has_suffix (routes[r].route, "/rows:update")
          ? "op\torder_id\tamount\nassert\to-1\t42\n"
          : g_str_has_suffix (routes[r].route, ":update")
          ? "assert\trows\t1\to-1\t42\n"
          : "{\"batch_id\":\"op-perms\",\"operator\":\"admin\","
          "\"reason\":\"permission probe\"}";
      guint status = 0;
      g_autofree gchar *response = NULL;
      if (send_raw (session, routes[r].method, base_url, routes[r].route,
          mutation_query, token, body, &status, &response) != 0)
        return 4604;
      gboolean denied = status == 403 && response != NULL
          && strstr (response, "\"fact_denied\"") != NULL;
      if (own == denied) {
        g_printerr ("%s on %s: status=%u body=%s\n", holders[h],
            routes[r].route, status, response != NULL ? response : "(null)");
        return own ? 4605 : 4606;
      }
    }
  }
  return 0;
}

static gint
check_fact_http_contract (WylHandle *handle, SoupServer *server,
    const gchar *fact_root, const gchar *base_url)
{
  g_autoptr (SoupSession) session = soup_session_new ();
  g_autoptr (WylClient) admin_client = NULL;
  g_autoptr (WylClient) deny_client = NULL;
  if (wyl_client_new (base_url, &admin_client) != WYRELOG_E_OK ||
      wyl_client_new (base_url, &deny_client) != WYRELOG_E_OK)
    return 10;

  wyl_handle_set_login_skip_mfa_allowed (handle, TRUE);
  if (wyl_client_login_skip_mfa (admin_client, "facts-admin")
      != WYRELOG_E_OK) {
    wyl_handle_set_login_skip_mfa_allowed (handle, FALSE);
    return 11;
  }
  register_test_human (wyl_handle_get_policy_store (handle), "facts-deny");
  if (wyl_client_login_skip_mfa (deny_client, "facts-deny")
      != WYRELOG_E_OK) {
    wyl_handle_set_login_skip_mfa_allowed (handle, FALSE);
    return 12;
  }
  wyl_handle_set_login_skip_mfa_allowed (handle, FALSE);
  g_autofree gchar *admin_token = wyl_client_dup_access_token (admin_client);
  g_autofree gchar *deny_token = wyl_client_dup_access_token (deny_client);
  if (admin_token == NULL || deny_token == NULL)
    return 13;
  /* Restore requests are decoded strictly before authentication and never
   * disclose a caller supplied bundle path in the refusal response. */
  guint restore_status = 0;
  g_autofree gchar *restore_body = NULL;
  const gchar *restore_request =
      "{\"scope\":\"tenant\",\"tenant_id\":\"__wr_default\","
      "\"graph_id\":\"\",\"bundle_path\":\"/private/backup\","
      "\"trusted_manifest_sha256\":\"00000000000000000000000000000000"
      "00000000000000000000000000000000\",\"operation_uuid\":\"\","
      "\"expected_revision\":\"0\",\"confirmed\":\"false\"}";
  gint restore_rc = send_raw (session, "POST", base_url,
          "/facts/restore/dry-run", "tenant=__wr_default&" FACT_GUARD,
          NULL, restore_request, &restore_status, &restore_body);
  if (restore_rc != 0 || restore_status != 401
      || strstr (restore_body, "restore_auth_required") == NULL
      || strstr (restore_body, "/private/backup") != NULL)
    return 1301;
  g_clear_pointer (&restore_body, g_free);
  g_autofree gchar *scope_mismatch_query = g_strdup_printf ("tenant=tenant-b&%s",
          FACT_GUARD);
  restore_rc = send_raw (session, "POST", base_url,
          "/facts/restore/dry-run", scope_mismatch_query, admin_token,
          restore_request, &restore_status, &restore_body);
  if (restore_rc != 0 || restore_status != 403
      || strstr (restore_body, "tenant_denied") == NULL
      || strstr (restore_body, "/private/backup") != NULL)
    return 1302;
  g_clear_pointer (&restore_body, g_free);
  restore_rc = send_raw (session, "POST", base_url,
          "/facts/restore/dry-run", "tenant=__wr_default&" FACT_GUARD,
          admin_token,
          "{\"scope\":\"tenant\",\"tenant_id\":\"__wr_default\","
          "\"graph_id\":\"\",\"bundle_path\":\"/private/backup\","
          "\"trusted_manifest_sha256\":\"00000000000000000000000000000000"
          "00000000000000000000000000000000\",\"operation_uuid\":\"\","
          "\"expected_revision\":\"0\",\"confirmed\":\"false\","
          "\"unexpected\":\"field\"}", &restore_status, &restore_body);
  if (restore_rc != 0 || restore_status != 400
      || strstr (restore_body, "/private/backup") != NULL)
    return 1303;
  g_clear_pointer (&restore_body, g_free);
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  /* Seed a durable terminal abort receipt to exercise HTTP status and abort
   * retries after the original terminal response has been lost. */
  WylFactOfflineBackupManifest restore_manifest = { 0 };
  GBytes *restore_manifest_bytes = NULL;
  GPtrArray *restore_targets = g_ptr_array_new_with_free_func
        ((GDestroyNotify) wyl_fact_offline_restore_target_graph_free);
  WylFactOfflineRestoreTargetGraph *restore_target = g_new0
        (WylFactOfflineRestoreTargetGraph, 1);
  restore_target->graph_id = g_strdup ("restore-status-graph");
  restore_target->lifecycle_generation = 1;
  restore_target->reconciliation_generation = 1;
  restore_target->expected_main_absent = TRUE;
  g_ptr_array_add (restore_targets, restore_target);
  if (wyl_fact_offline_backup_manifest_init (&restore_manifest,
      WYL_TENANT_DEFAULT, 1) != WYRELOG_E_OK)
    return 1304;
  WylFactOfflineBackupArtifact restore_artifact = {
    .graph_id = "restore-status-graph",
    .store_uuid = "restore-status-store",
    .format_version = 1,
    .path_encoding_version = 1,
    .schema_digest = "restore-status-schema",
    .logical_bytes = 1,
    .physical_bytes = 4096,
    .checksum = "sha256:restore-status",
  };
  if (wyl_fact_offline_backup_manifest_add (&restore_manifest,
      &restore_artifact) != WYRELOG_E_OK
      || wyl_fact_offline_backup_manifest_encode (&restore_manifest,
      &restore_manifest_bytes) != WYRELOG_E_OK)
    return 1305;
  WylFactOfflineRestoreJournal terminal_journal = { 0 };
  const gchar *terminal_uuid = "01890c10-2e3f-7000-8000-000000000009";
  if (wyl_fact_offline_restore_journal_init (&terminal_journal,
      restore_manifest_bytes, terminal_uuid,
      WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 1, 1, restore_targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED) != WYRELOG_E_OK)
    return 1306;
  WylFactOfflineRestoreStoreResult terminal_result = 0;
  WylFactOfflineRestoreJournal terminal_committed = { 0 };
  wyrelog_error_t terminal_create_rc =
      wyl_fact_offline_restore_journal_store_create (store, &terminal_journal,
          &terminal_result, &terminal_committed);
  if (terminal_create_rc != WYRELOG_E_OK) {
    g_printerr ("terminal restore test journal setup failed: %d\n",
        terminal_create_rc);
    return 1307;
  }
  WylFactOfflineRestoreJournal rollback = { 0 };
  GBytes *rollback_bytes = NULL;
  if (wyl_fact_offline_restore_journal_encode (&terminal_committed,
      &rollback_bytes) != WYRELOG_E_OK
      || wyl_fact_offline_restore_journal_decode (rollback_bytes,
      &rollback) != WYRELOG_E_OK
      || wyl_fact_offline_restore_journal_decide (&rollback,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK) != WYRELOG_E_OK)
    return 1307;
  WylFactOfflineRestoreJournal rollback_committed = { 0 };
  if (wyl_fact_offline_restore_journal_store_cas (store, 1, &rollback,
      &terminal_result, &rollback_committed) != WYRELOG_E_OK
      || wyl_fact_offline_restore_journal_store_release (store, 2,
      terminal_uuid, &terminal_result) != WYRELOG_E_OK)
    return 1307;
  g_autofree gchar *terminal_status_request = g_strdup_printf (
    "{\"scope\":\"tenant\",\"tenant_id\":\"%s\","
    "\"graph_id\":\"\",\"bundle_path\":\"\","
    "\"trusted_manifest_sha256\":\"\",\"operation_uuid\":\"%s\","
    "\"expected_revision\":\"0\",\"confirmed\":\"false\"}",
    WYL_TENANT_DEFAULT, terminal_uuid);
  restore_rc = send_raw (session, "POST", base_url,
          "/facts/restore/status", "tenant=__wr_default&" FACT_GUARD,
          admin_token, terminal_status_request, &restore_status, &restore_body);
  if (restore_rc != 0 || restore_status != 200
      || strstr (restore_body, "\"state\":\"aborted\"") == NULL) {
    g_printerr ("restore status route failed rc=%d status=%u body=%s\n",
        restore_rc, restore_status, restore_body != NULL ? restore_body : "(null)");
    return 1308;
  }
  g_clear_pointer (&restore_body, g_free);
  g_autofree gchar *abort_retry_request = g_strdup_printf (
    "{\"scope\":\"tenant\",\"tenant_id\":\"%s\","
    "\"graph_id\":\"\",\"bundle_path\":\"\","
    "\"trusted_manifest_sha256\":\"\",\"operation_uuid\":\"%s\","
    "\"expected_revision\":\"2\",\"confirmed\":\"false\"}",
    WYL_TENANT_DEFAULT, terminal_uuid);
  restore_rc = send_raw (session, "POST", base_url,
          "/facts/restore/status", "tenant=__wr_default&" FACT_GUARD,
          admin_token, terminal_status_request, &restore_status, &restore_body);
  if (restore_rc != 0 || restore_status != 200
      || strstr (restore_body, "\"state\":\"aborted\"") == NULL)
    return 1308;
  g_clear_pointer (&restore_body, g_free);
  restore_rc = send_raw (session, "POST", base_url,
          "/facts/restore/abort", "tenant=__wr_default&" FACT_GUARD,
          admin_token, abort_retry_request, &restore_status, &restore_body);
  if (restore_rc != 0 || restore_status != 200
      || strstr (restore_body, "\"state\":\"aborted\"") == NULL)
    return 1308;
  g_clear_pointer (&restore_body, g_free);
  g_autofree gchar *wrong_scope_request = g_strdup_printf (
    "{\"scope\":\"graph\",\"tenant_id\":\"%s\","
    "\"graph_id\":\"restore-status-graph\",\"bundle_path\":\"\","
    "\"trusted_manifest_sha256\":\"\",\"operation_uuid\":\"%s\","
    "\"expected_revision\":\"0\",\"confirmed\":\"false\"}",
    WYL_TENANT_DEFAULT, terminal_uuid);
  restore_rc = send_raw (session, "POST", base_url,
          "/facts/restore/status", "tenant=__wr_default&" FACT_GUARD,
          admin_token, wrong_scope_request, &restore_status, &restore_body);
  if (restore_rc != 0 || restore_status != 404
      || strstr (restore_body, "aborted") != NULL)
    return 1309;
  wyl_fact_offline_restore_journal_clear (&terminal_committed);
  wyl_fact_offline_restore_journal_clear (&terminal_journal);
  wyl_fact_offline_restore_journal_clear (&rollback);
  wyl_fact_offline_restore_journal_clear (&rollback_committed);
  g_bytes_unref (rollback_bytes);
  g_bytes_unref (restore_manifest_bytes);
  g_ptr_array_unref (restore_targets);
  wyl_fact_offline_backup_manifest_clear (&restore_manifest);
  g_clear_pointer (&restore_body, g_free);
  register_test_human (wyl_handle_get_policy_store (handle), "tenant-owner");
  gboolean tenant_b_created = FALSE;
  if (wyl_policy_store_create_tenant (store, "tenant-b",
      "tenant-owner", &tenant_b_created)
      != WYRELOG_E_OK)
    return 131;
  WylPolicyFactQuotaConfig tenant_b_quota = {
    .has_limit = TRUE,
    .rate_per_second = 3,
    .burst = 4,
  };
  if (wyl_policy_store_set_fact_quota_config (store, "tenant-b",
      WYL_POLICY_FACT_QUOTA_WRITE_RATE, &tenant_b_quota) != WYRELOG_E_OK)
    return 132;

  /* Graph-management capability alone must not expose quota controls. */
  guint quota_status = 0;
  g_autofree gchar *quota_body = NULL;
  g_autofree gchar *quota_query = g_strdup_printf ("tenant=%s&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  gint quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          quota_query, NULL, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 401 ||
      strstr (quota_body, "\"fact_quota_auth_required\"") == NULL)
    return 14;
  g_clear_pointer (&quota_body, g_free);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          quota_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 403 ||
      strstr (quota_body, "\"fact_quota_denied\"") == NULL)
    return 15;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *unauthorized_configure_query = g_strdup_printf (
    "tenant=%s&limit=1000&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          unauthorized_configure_query, admin_token, NULL, &quota_status,
          &quota_body);
  if (quota_rc != 0 || quota_status != 403 ||
      strstr (quota_body, "\"fact_quota_denied\"") == NULL)
    return 151;

  /* The dedicated system-admin role is the only tested grant for quota
   * configuration; it is added after graph-only denial is established. */
  if (wyl_policy_store_grant_role_membership (store, "facts-admin",
      "wr.system_admin", WYL_TENANT_DEFAULT) != WYRELOG_E_OK ||
      wyl_handle_reload_engine_pair (handle) != WYRELOG_E_OK)
    return 16;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *configure_query = g_strdup_printf (
    "tenant=%s&limit=1000&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          configure_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200 ||
      strstr (quota_body, "\"dimension\":\"graph_count\"") == NULL ||
      strstr (quota_body, "\"limit\":1000") == NULL ||
      strstr (quota_body, "\"committed\":0") == NULL ||
      strstr (quota_body, "\"pending\":0") == NULL)
    return 17;
  g_clear_pointer (&quota_body, g_free);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          quota_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200 ||
      strstr (quota_body, "\"limit\":1000") == NULL) {
    g_printerr ("quota GET mismatch rc=%d status=%u body=%s\n", quota_rc,
        quota_status, quota_body != NULL ? quota_body : "(null)");
    return 18;
  }
  g_clear_pointer (&quota_body, g_free);
  WylClientFactLogicalQuotaStatus logical_quota_status = { 0 };
  if (wyl_client_fact_logical_quota_configure (admin_client,
      WYL_TENANT_DEFAULT, 1000, 100000, 0, "trusted", 0,
      &logical_quota_status) != WYRELOG_E_OK
      || !logical_quota_status.has_limit
      || logical_quota_status.logical_row_limit != 1000
      || logical_quota_status.logical_byte_limit != 100000) {
    wyl_client_fact_logical_quota_status_clear (&logical_quota_status);
    return 182;
  }
  wyl_client_fact_logical_quota_status_clear (&logical_quota_status);
  if (wyl_client_fact_logical_quota_status (admin_client, WYL_TENANT_DEFAULT,
      0, "trusted", 0, &logical_quota_status) != WYRELOG_E_OK
      || logical_quota_status.committed_rows != 0
      || logical_quota_status.committed_bytes != 0) {
    wyl_client_fact_logical_quota_status_clear (&logical_quota_status);
    return 183;
  }
  wyl_client_fact_logical_quota_status_clear (&logical_quota_status);
  g_autofree gchar *graph_get_legacy_limit_query = g_strdup_printf (
    "tenant=%s&limit=1000&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          graph_get_legacy_limit_query, admin_token, NULL, &quota_status,
          &quota_body);
  if (quota_rc != 0 || quota_status != 200
      || strstr (quota_body, "\"dimension\":\"graph_count\"") == NULL)
    return 181;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *schema_quota_configure_query = g_strdup_printf (
    "tenant=%s&dimension=schema_count&limit=1000&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          schema_quota_configure_query, admin_token, NULL, &quota_status,
          &quota_body);
  if (quota_rc != 0 || quota_status != 200
      || strstr (quota_body, "\"dimension\":\"schema_count\"") == NULL
      || strstr (quota_body, "\"limit\":1000") == NULL
      || strstr (quota_body, "\"registered\":") == NULL)
    return 182;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *schema_quota_status_query = g_strdup_printf (
    "tenant=%s&dimension=schema_count&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          schema_quota_status_query, admin_token, NULL, &quota_status,
          &quota_body);
  if (quota_rc != 0 || quota_status != 200
      || strstr (quota_body, "\"dimension\":\"schema_count\"") == NULL
      || strstr (quota_body, "\"registered\":") == NULL)
    return 183;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *physical_quota_configure_query = g_strdup_printf (
    "tenant=%s&dimension=physical_bytes&limit=4096&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          physical_quota_configure_query, admin_token, NULL, &quota_status,
          &quota_body);
  if (quota_rc != 0 || quota_status != 200
      || strstr (quota_body, "\"dimension\":\"physical_bytes\"") == NULL
      || strstr (quota_body, "\"limit\":4096") == NULL
      || strstr (quota_body, "\"committed_bytes\":0") == NULL
      || strstr (quota_body, "\"pending_bytes\":0") == NULL
      || strstr (quota_body, "\"reconciling_bytes\":0") == NULL)
    return 184;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *physical_quota_status_query = g_strdup_printf (
    "tenant=%s&dimension=physical_bytes&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          physical_quota_status_query, admin_token, NULL, &quota_status,
          &quota_body);
  if (quota_rc != 0 || quota_status != 200
      || strstr (quota_body, "\"dimension\":\"physical_bytes\"") == NULL
      || strstr (quota_body, "\"limit\":4096") == NULL
      || strstr (quota_body, "\"reconciling_bytes\":0") == NULL)
    return 185;
  WylClientFactQuotaStatus quota_client_status = { 0 };
  if (wyl_client_fact_quota_status (admin_client, WYL_TENANT_DEFAULT,
      0, "trusted", 0, &quota_client_status) != WYRELOG_E_OK ||
      !quota_client_status.has_limit || quota_client_status.hard_limit != 1000 ||
      quota_client_status.committed != 0 || quota_client_status.pending != 0) {
    wyl_client_fact_quota_status_clear (&quota_client_status);
    return 19;
  }
  wyl_client_fact_quota_status_clear (&quota_client_status);
  WylClientFactPhysicalQuotaStatus physical_client_status = { 0 };
  if (wyl_client_fact_physical_quota_status (admin_client,
      WYL_TENANT_DEFAULT, 0, "trusted", 0, &physical_client_status)
      != WYRELOG_E_OK || !physical_client_status.has_limit
      || physical_client_status.hard_limit != 4096
      || physical_client_status.committed_bytes != 0
      || physical_client_status.pending_bytes != 0
      || physical_client_status.reconciling_bytes != 0) {
    wyl_client_fact_physical_quota_status_clear (&physical_client_status);
    return 186;
  }
  wyl_client_fact_physical_quota_status_clear (&physical_client_status);

  /* The fidelity fixture intentionally exercises many writes.  Keep the
   * endpoint contract assertion above at 4096, then give that fixture a
   * generous bound; the focused admission check below restores the boundary
   * against the actual committed usage. */
  WylPolicyFactQuotaConfig fidelity_physical_quota = {
    .has_limit = TRUE,
    .hard_limit = G_MAXINT64,
  };
  if (wyl_policy_store_set_fact_quota_config (store, WYL_TENANT_DEFAULT,
      WYL_POLICY_FACT_QUOTA_PHYSICAL_BYTES, &fidelity_physical_quota)
      != WYRELOG_E_OK)
    return 1861;

  /* Write-rate configuration uses the same guarded endpoint but a distinct
   * typed response and storage dimension. */
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_configure_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=7&burst=11&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_configure_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200
      || strstr (quota_body, "\"dimension\":\"write_rate\"") == NULL
      || strstr (quota_body, "\"rate_per_second\":7") == NULL
      || strstr (quota_body, "\"burst\":11") == NULL)
    return 191;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_status_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          rate_status_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200
      || strstr (quota_body, "\"rate_per_second\":7") == NULL
      || strstr (quota_body, "\"burst\":11") == NULL)
    return 192;
  WylClientFactWriteRateQuotaStatus write_rate_client_status = { 0 };
  if (wyl_client_fact_write_rate_quota_status (admin_client,
      WYL_TENANT_DEFAULT, 123, "trusted", 0, &write_rate_client_status)
      != WYRELOG_E_OK || !write_rate_client_status.has_limit
      || write_rate_client_status.rate_per_second != 7
      || write_rate_client_status.burst != 11) {
    wyl_client_fact_write_rate_quota_status_clear (&write_rate_client_status);
    return 1921;
  }
  wyl_client_fact_write_rate_quota_status_clear (&write_rate_client_status);
  if (wyl_client_fact_write_rate_quota_configure (admin_client,
      WYL_TENANT_DEFAULT, 8, 12, 123, "trusted", 0,
      &write_rate_client_status) != WYRELOG_E_OK
      || !write_rate_client_status.has_limit
      || write_rate_client_status.rate_per_second != 8
      || write_rate_client_status.burst != 12) {
    wyl_client_fact_write_rate_quota_status_clear (&write_rate_client_status);
    return 1922;
  }
  wyl_client_fact_write_rate_quota_status_clear (&write_rate_client_status);
  g_clear_pointer (&quota_body, g_free);
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "DROP TABLE fact_tenant_quota_limits;", NULL, NULL, NULL) != SQLITE_OK)
    return 1920;
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          quota_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 500
      || strstr (quota_body, "\"fact_quota_status_failed\"") == NULL)
    return 19201;
  g_clear_pointer (&quota_body, g_free);
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 19202;
  WylPolicyFactQuotaConfig restore_graph_quota = {
    .has_limit = TRUE,
    .hard_limit = 1000,
  };
  WylPolicyFactQuotaConfig restore_rate_quota = {
    .has_limit = TRUE,
    .rate_per_second = 7,
    .burst = 11,
  };
  if (wyl_policy_store_set_fact_quota_config (store, WYL_TENANT_DEFAULT,
      WYL_POLICY_FACT_QUOTA_GRAPH_COUNT, &restore_graph_quota) != WYRELOG_E_OK
      || wyl_policy_store_set_fact_quota_config (store, WYL_TENANT_DEFAULT,
      WYL_POLICY_FACT_QUOTA_WRITE_RATE, &restore_rate_quota) != WYRELOG_E_OK)
    return 19203;
  if (wyl_policy_store_set_fact_quota_config (store, "tenant-b",
      WYL_POLICY_FACT_QUOTA_WRITE_RATE, &tenant_b_quota) != WYRELOG_E_OK)
    return 19204;
  g_autofree gchar *rate_max_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=%" G_GUINT64_FORMAT
    "&burst=%" G_GUINT64_FORMAT "&%s", WYL_TENANT_DEFAULT,
    (guint64) G_MAXINT64, (guint64) G_MAXINT64, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_max_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200)
    return 1921;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_overflow_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=9223372036854775808"
    "&burst=11&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_overflow_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400)
    return 1922;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *burst_overflow_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=7&"
    "burst=9223372036854775808&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          burst_overflow_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400)
    return 1924;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_restore_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=7&burst=11&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_restore_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200)
    return 1923;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_invalid_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=0&burst=11&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_invalid_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400
      || strstr (quota_body, "\"invalid_fact_quota_request\"") == NULL)
    return 193;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_mixed_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=7&burst=11&limit=9&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_mixed_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400
      || strstr (quota_body, "\"invalid_fact_quota_request\"") == NULL)
    return 194;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *unknown_dimension_query = g_strdup_printf (
    "tenant=%s&dimension=unknown&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          unknown_dimension_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400
      || strstr (quota_body, "\"invalid_fact_quota_request\"") == NULL)
    return 195;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_negative_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=-1&burst=11&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_negative_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400)
    return 196;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_non_numeric_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=NaN&burst=11&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_non_numeric_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400)
    return 197;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_get_mixed_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=7&burst=11&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          rate_get_mixed_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400)
    return 198;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_burst_zero_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=7&burst=0&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_burst_zero_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400)
    return 199;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_burst_negative_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=7&burst=-1&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_burst_negative_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 400)
    return 200;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_burst_non_numeric_query = g_strdup_printf (
    "tenant=%s&dimension=write_rate&rate_per_second=7&burst=NaN&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_burst_non_numeric_query, admin_token, NULL, &quota_status,
          &quota_body);
  if (quota_rc != 0 || quota_status != 400)
    return 201;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_cross_tenant_query = g_strdup_printf (
    "tenant=tenant-b&dimension=write_rate&%s", FACT_GUARD);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          rate_cross_tenant_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 403
      || strstr (quota_body, "\"tenant_denied\"") == NULL) {
    g_printerr ("write-rate cross-tenant mismatch rc=%d status=%u body=%s\n",
        quota_rc, quota_status, quota_body != NULL ? quota_body : "(null)");
    return 202;
  }
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *rate_cross_tenant_post_query = g_strdup_printf (
    "tenant=tenant-b&dimension=write_rate&rate_per_second=99&burst=99&%s",
    FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_cross_tenant_post_query, admin_token, NULL, &quota_status,
          &quota_body);
  if (quota_rc != 0 || quota_status != 403
      || strstr (quota_body, "\"tenant_denied\"") == NULL)
    return 203;
  WylPolicyFactQuotaConfig cross_status = { 0 };
  wyrelog_error_t cross_status_rc = wyl_policy_store_get_fact_quota_config
        (store, "tenant-b", WYL_POLICY_FACT_QUOTA_WRITE_RATE, &cross_status);
  if (cross_status_rc != WYRELOG_E_OK || !cross_status.has_limit
      || cross_status.rate_per_second != 3 || cross_status.burst != 4) {
    g_printerr ("cross quota state rc=%d has=%d rate=%" G_GUINT64_FORMAT
        " burst=%" G_GUINT64_FORMAT "\n", cross_status_rc,
        cross_status.has_limit, cross_status.rate_per_second,
        cross_status.burst);
    return 2031;
  }
  g_clear_pointer (&quota_body, g_free);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          rate_status_query, NULL, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 401
      || strstr (quota_body, "\"fact_quota_auth_required\"") == NULL)
    return 204;
  g_clear_pointer (&quota_body, g_free);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          rate_restore_query, NULL, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 401
      || strstr (quota_body, "\"fact_quota_auth_required\"") == NULL)
    return 205;

  guint status = 0;
  g_autofree gchar *body = NULL;
  gint rc = 0;
  check_tsv_fidelity (handle, session, base_url, admin_token, fact_root);
  check_graph_create_tenant_restore_fence (handle, session, base_url,
      admin_token);
  check_schema_status (session, base_url, admin_token, deny_token);
  check_schema_list (handle, session, base_url, admin_token, deny_token);

  g_autofree gchar *graphs_query = g_strdup_printf ("tenant=%s&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "GET", base_url, "/graphs", graphs_query,
          NULL, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 401 || strstr (body, "\"graph_auth_required\"") == NULL)
    return 20;

  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "GET", base_url, "/graphs", graphs_query,
          deny_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 403 || strstr (body, "\"graph_denied\"") == NULL)
    return 21;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *create_query = g_strdup_printf ("tenant=%s&graph=orders&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  static const gchar *const graph_create_aliases[] = {
    "/graphs/create/x",
    "/graphs/createx",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (graph_create_aliases); i++) {
    rc = send_raw (session, "POST", base_url, graph_create_aliases[i],
            create_query, admin_token, NULL, &status, &body);
    if (rc != 0)
      return rc;
    if (status != 404 || g_strcmp0 (body, "{\"error\":\"not_found\"}") != 0
        || !graph_state_matches (store, WYL_TENANT_DEFAULT, "orders", FALSE,
        FALSE))
      return 520 + (gint) i;
    g_clear_pointer (&body, g_free);
  }
  rc = send_raw (session, "POST", base_url, "/graphs/create", create_query,
          admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"created\":true") == NULL ||
      strstr (body, "storage_path") != NULL || strstr (body, "facts.duckdb")
      != NULL) {
    g_printerr ("quota-enabled graph create mismatch rc=%d status=%u body=%s\n",
        rc, status, body != NULL ? body : "(null)");
    return 22;
  }

  /* The admission check and durable graph row share one SQLite write
   * transaction. At the boundary, refusal is typed and no graph/artifact is
   * left behind. */
  WylPolicyGraphQuotaStatus admission_status = { 0 };
  if (wyl_policy_store_get_graph_quota_status (store, WYL_TENANT_DEFAULT,
      &admission_status) != WYRELOG_E_OK || !admission_status.has_limit)
    return 220;
  guint64 graph_count = admission_status.committed + admission_status.pending;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *boundary_limit_query = g_strdup_printf (
    "tenant=%s&limit=%" G_GUINT64_FORMAT "&%s", WYL_TENANT_DEFAULT,
    graph_count, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          boundary_limit_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200)
    return 2201;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *overlimit_query = g_strdup_printf (
    "tenant=%s&graph=overlimit&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  g_autofree gchar *boundary_limit_json = g_strdup_printf
        ("\"limit\":%" G_GUINT64_FORMAT, graph_count);
  g_autofree gchar *boundary_observed_json = g_strdup_printf
        ("\"observed\":%" G_GUINT64_FORMAT, graph_count);
  rc = send_raw (session, "POST", base_url, "/graphs/create", overlimit_query,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 429 ||
      strstr (body, "\"error\":\"fact_quota_exceeded\"") == NULL ||
      strstr (body, "\"dimension\":\"graph_count\"") == NULL ||
      strstr (body, boundary_limit_json) == NULL ||
      strstr (body, boundary_observed_json) == NULL ||
      !graph_state_matches (store, WYL_TENANT_DEFAULT, "overlimit", FALSE,
      FALSE)) {
    g_printerr ("quota admission mismatch rc=%d status=%u count=%" G_GUINT64_FORMAT
        " committed=%" G_GUINT64_FORMAT " pending=%" G_GUINT64_FORMAT
        " body=%s graph_exists=%u\n", rc, status, graph_count,
        admission_status.committed, admission_status.pending,
        body != NULL ? body : "(null)",
        (guint) !graph_state_matches (store, WYL_TENANT_DEFAULT, "overlimit",
        FALSE, FALSE));
    return 2202;
  }
  if (wyl_client_graph_create (admin_client, WYL_TENANT_DEFAULT,
      "client-overlimit", 0, "trusted", 0) != WYRELOG_E_BUSY
      || wyl_client_get_last_http_status (admin_client) != 429)
    return 22021;
  g_autofree gchar *quota_client_error =
      wyl_client_dup_last_error_code (admin_client);
  if (g_strcmp0 (quota_client_error, "fact_quota_exceeded") != 0
      || !graph_state_matches (store, WYL_TENANT_DEFAULT,
      "client-overlimit", FALSE, FALSE)) {
    g_printerr ("quota client mismatch status=%u code=%s exists=%u\n",
        wyl_client_get_last_http_status (admin_client),
        quota_client_error != NULL ? quota_client_error : "(null)",
        (guint) !graph_state_matches (store, WYL_TENANT_DEFAULT,
        "client-overlimit", FALSE, FALSE));
    return 22022;
  }
  g_clear_pointer (&body, g_free);
  g_autofree gchar *race_limit_query = g_strdup_printf (
    "tenant=%s&limit=%" G_GUINT64_FORMAT "&%s", WYL_TENANT_DEFAULT,
    graph_count + 1, FACT_GUARD);
  g_clear_pointer (&quota_body, g_free);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          race_limit_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200)
    return 2204;

  QuotaCreateRace races[] = {
    {.base_url = base_url, .access_token = admin_token,
     .graph = "quota-race-a"},
    {.base_url = base_url, .access_token = admin_token,
     .graph = "quota-race-b"},
  };
  g_autofree gchar *race_limit_json = g_strdup_printf
        ("\"limit\":%" G_GUINT64_FORMAT, graph_count + 1);
  g_autofree gchar *race_observed_json = g_strdup_printf
        ("\"observed\":%" G_GUINT64_FORMAT, graph_count + 1);
  GThread *race_threads[G_N_ELEMENTS (races)];
  GMutex race_lock;
  GCond race_changed;
  g_mutex_init (&race_lock);
  g_cond_init (&race_changed);
  for (gsize i = 0; i < G_N_ELEMENTS (races); i++) {
    races[i].lock = &race_lock;
    races[i].changed = &race_changed;
    race_threads[i] = g_thread_new ("quota-create-race",
            quota_create_race_thread, &races[i]);
  }
  g_mutex_lock (&race_lock);
  while (races[0].ready + races[1].ready < G_N_ELEMENTS (races))
    g_cond_wait (&race_changed, &race_lock);
  races[0].start = TRUE;
  races[1].start = TRUE;
  g_cond_broadcast (&race_changed);
  g_mutex_unlock (&race_lock);
  for (gsize i = 0; i < G_N_ELEMENTS (races); i++)
    g_thread_join (race_threads[i]);
  guint admitted = 0;
  guint refused = 0;
  for (gsize i = 0; i < G_N_ELEMENTS (races); i++) {
    if (races[i].rc == 0 && races[i].status == 200
        && races[i].body != NULL
        && strstr (races[i].body, "\"created\":true") != NULL)
      admitted++;
    else if (races[i].rc == 0 && races[i].status == 429
        && races[i].body != NULL
        && strstr (races[i].body, "\"fact_quota_exceeded\"") != NULL
        && strstr (races[i].body, race_limit_json) != NULL
        && strstr (races[i].body, race_observed_json) != NULL)
      refused++;
    g_free (races[i].body);
  }
  g_cond_clear (&race_changed);
  g_mutex_clear (&race_lock);
  if (admitted != 1 || refused != 1)
    return 2205;
  WylPolicyGraphQuotaStatus after_race = { 0 };
  if (wyl_policy_store_get_graph_quota_status (store, WYL_TENANT_DEFAULT,
      &after_race) != WYRELOG_E_OK || after_race.committed != graph_count + 1
      || after_race.pending != 0)
    return 2206;
  gboolean race_a_active = graph_state_matches (store, WYL_TENANT_DEFAULT,
          "quota-race-a", TRUE, TRUE);
  gboolean race_b_active = graph_state_matches (store, WYL_TENANT_DEFAULT,
          "quota-race-b", TRUE, TRUE);
  if (race_a_active == race_b_active)
    return 2207;

  /* A configured limit cannot be lowered below durable committed+pending
   * usage; the attempted change is typed and leaves the old limit intact. */
  g_autofree gchar *below_usage_query = g_strdup_printf (
    "tenant=%s&limit=%" G_GUINT64_FORMAT "&%s", WYL_TENANT_DEFAULT,
    graph_count, FACT_GUARD);
  g_clear_pointer (&quota_body, g_free);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          below_usage_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 409 ||
      strstr (quota_body, "\"fact_quota_limit_below_usage\"") == NULL)
    return 2208;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *preserved_limit_json = g_strdup_printf
        ("\"limit\":%" G_GUINT64_FORMAT, graph_count + 1);
  quota_rc = send_raw (session, "GET", base_url, "/facts/quota",
          quota_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200 ||
      strstr (quota_body, preserved_limit_json) == NULL)
    return 2210;

  const gchar *admitted_race_graph = race_a_active
      ? "quota-race-a" : "quota-race-b";
  g_clear_pointer (&body, g_free);
  g_autofree gchar *race_schema_query = g_strdup_printf (
    "tenant=%s&graph=%s&namespace=shop&relation=probe&schema_version=1&%s",
    WYL_TENANT_DEFAULT, admitted_race_graph, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          race_schema_query, admin_token,
          "column_name\tcolumn_type\tnullable\tvisible\n"
          "value\tstring\tfalse\ttrue\n", &status, &body);
  if (rc != 0 || status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 2211;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *race_append_query = g_strdup_printf (
    "tenant=%s&namespace=shop&schema_version=1&batch_id=quota-race&"
    "idempotency_key=quota-race&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  g_autofree gchar *race_append_path = g_strdup_printf (
    "/facts/%s/%s/probe:append", WYL_TENANT_DEFAULT, admitted_race_graph);
  rc = send_raw (session, "POST", base_url, race_append_path,
          race_append_query, admin_token, "value\nquota-race\n", &status,
          &body);
  if (rc != 0 || status != 200)
    return 2209;

  g_autofree gchar *restore_quota_query = g_strdup_printf (
    "tenant=%s&limit=1000&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  g_clear_pointer (&quota_body, g_free);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          restore_quota_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200)
    return 2203;

  if (sqlite3_exec (wyl_policy_store_get_db (wyl_handle_get_policy_store
        (handle)),
      "UPDATE fact_graphs SET storage_path='/outside/redirect' "
      "WHERE tenant_id='__wr_default' AND graph_id='orders';",
      NULL, NULL, NULL) != SQLITE_OK)
    return 221;

  static const gchar *const graph_list_aliases[] = {
    "/graphs/x",
    "/graphsx",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (graph_list_aliases); i++) {
    g_clear_pointer (&body, g_free);
    rc = send_raw (session, "GET", base_url, graph_list_aliases[i],
            graphs_query, admin_token, NULL, &status, &body);
    if (rc != 0)
      return rc;
    if (status != 404 || g_strcmp0 (body, "{\"error\":\"not_found\"}") != 0
        || !graph_state_matches (store, WYL_TENANT_DEFAULT, "orders", TRUE,
        TRUE))
      return 522 + (gint) i;
  }
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "GET", base_url, "/graphs", graphs_query,
          admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"graph_id\":\"orders\"") == NULL
      || strstr (body, "storage_path") != NULL || strstr (body,
      "facts.duckdb") != NULL)
    return 23;

  const gchar *schema_body =
      "column_name\tcolumn_type\tnullable\tvisible\n"
      "order_id\tsymbol\ttrue\ttrue\n" "amount\tint64\ttrue\ttrue\n";
  g_clear_pointer (&body, g_free);
  g_autofree gchar *schema_query = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=shop&relation=orders&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  static const gchar *const schema_aliases[] = {
    "/facts/schema/register/x",
    "/facts/schema/registerx",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (schema_aliases); i++) {
    rc = send_raw (session, "POST", base_url, schema_aliases[i], schema_query,
            admin_token, schema_body, &status, &body);
    if (rc != 0)
      return rc;
    if (status != 404 || g_strcmp0 (body, "{\"error\":\"not_found\"}") != 0)
      return 222 + (gint) i;
    gboolean visible = FALSE;
    wyl_policy_fact_relation_schema_column_info_t *columns = NULL;
    gsize n_columns = 0;
    if (wyl_policy_store_load_fact_relation_schema_columns
          (wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT, "orders",
        "shop", "orders", 1, &visible, &columns, &n_columns)
        != WYRELOG_E_NOT_FOUND) {
      wyl_policy_fact_relation_schema_columns_free (columns, n_columns);
      return 224 + (gint) i;
    }
    g_clear_pointer (&body, g_free);
  }
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          schema_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 24;

  /* The relation accepts a first schema version of any positive value. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *first_v2_query = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=shop&relation=first_v2&"
          "schema_version=2&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          first_v2_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 240;

  /* A later version is rejected even before any facts have been appended. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *empty_schema_query = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=shop&relation=empty&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          empty_schema_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 241;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *empty_evolution_query = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=shop&relation=empty&"
          "schema_version=2&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          empty_evolution_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 409 || strstr (body, "\"schema_already_registered\"") == NULL)
    return 242;
  gboolean schema_exists = FALSE;
  if (wyl_policy_store_fact_relation_schema_exists
        (wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT, "orders",
      "shop", "empty", 2, &schema_exists) != WYRELOG_E_OK
      || schema_exists)
    return 243;

  /* Even an exact repeat is a typed conflict once the relation is registered.
   * Stage a hidden v2 internally to prove the public rule does not mistake an
   * activation-owned row for permission to register it again. */
  const wyl_policy_fact_relation_schema_column_t staged_columns[] = {
    {"order_id", "symbol", TRUE, TRUE},
    {"amount", "int64", TRUE, TRUE},
  };
  const wyl_policy_fact_relation_schema_options_t staged_schema = {
    .tenant_id = WYL_TENANT_DEFAULT,
    .graph_id = "orders",
    .namespace_id = "shop",
    .relation_name = "orders",
    .schema_version = 2,
    .relation_visible = FALSE,
    .columns = staged_columns,
    .n_columns = G_N_ELEMENTS (staged_columns),
  };
  if (wyl_policy_store_register_fact_relation_schema
        (wyl_handle_get_policy_store (handle), &staged_schema) != WYRELOG_E_OK)
    return 244;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *staged_version_query = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=shop&relation=orders&"
          "schema_version=2&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          staged_version_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 409 || strstr (body, "\"schema_already_registered\"") == NULL)
    return 245;
  if (wyl_policy_store_fact_relation_schema_exists
        (wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT, "orders",
      "shop", "orders", 2, &schema_exists) != WYRELOG_E_OK
      || !schema_exists)
    return 246;

  /* Exact repeats are also rejected before reaching the store duplicate path. */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          schema_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 409 || strstr (body, "\"schema_already_registered\"") == NULL)
    return 247;

  /* The query allowlist has a graph-wide query-name key. A collision from a
   * distinct relation is a client conflict, not an internal-server error. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *query_name_collision = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=other&relation=orders&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          query_name_collision, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 409
      || strstr (body, "\"schema_registration_conflict\"") == NULL)
    return 248;
  schema_exists = TRUE;
  if (wyl_policy_store_fact_relation_schema_exists
        (wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT, "orders",
      "other", "orders", 1, &schema_exists) != WYRELOG_E_OK
      || schema_exists)
    return 249;
  sqlite3_stmt *rollback_stmt = NULL;
  sqlite3 *policy_db = wyl_policy_store_get_db
        (wyl_handle_get_policy_store (handle));
  const gchar *rollback_sql =
      "SELECT "
      " (SELECT count(*) FROM fact_namespaces WHERE tenant_id='__wr_default'"
      "  AND graph_id='orders' AND namespace_id='other') +"
      " (SELECT count(*) FROM fact_relation_schemas WHERE tenant_id='__wr_default'"
      "  AND graph_id='orders' AND namespace_id='other'"
      "  AND relation_name='orders' AND schema_version=1) +"
      " (SELECT count(*) FROM fact_relation_schema_columns WHERE tenant_id='__wr_default'"
      "  AND graph_id='orders' AND namespace_id='other'"
      "  AND relation_name='orders' AND schema_version=1) +"
      " (SELECT count(*) FROM fact_relation_query_allowlist WHERE tenant_id='__wr_default'"
      "  AND graph_id='orders' AND namespace_id='other'"
      "  AND relation_name='orders' AND schema_version=1),"
      " (SELECT count(*) FROM fact_relation_query_allowlist WHERE tenant_id='__wr_default'"
      "  AND graph_id='orders' AND namespace_id='shop' AND relation_name='orders'"
      "  AND schema_version=1 AND query_name='orders');";
  if (sqlite3_prepare_v2 (policy_db, rollback_sql, -1, &rollback_stmt, NULL)
      != SQLITE_OK)
    return 250;
  gint rollback_step = sqlite3_step (rollback_stmt);
  gboolean rollback_is_clean = rollback_step == SQLITE_ROW
      && sqlite3_column_int64 (rollback_stmt, 0) == 0
      && sqlite3_column_int64 (rollback_stmt, 1) == 1;
  sqlite3_finalize (rollback_stmt);
  if (!rollback_is_clean)
    return 251;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *bad_schema_query = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=shop&relation=bad&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          bad_schema_query, admin_token, "column_name\tcolumn_type\nonly_name\n",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 400 || strstr (body, "\"invalid_schema_payload\"") == NULL)
    return 25;
  gboolean bad_visible = FALSE;
  wyl_policy_fact_relation_schema_column_info_t *bad_cols = NULL;
  gsize n_bad_cols = 0;
  if (wyl_policy_store_load_fact_relation_schema_columns
        (wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT, "orders",
      "shop", "bad", 1, &bad_visible, &bad_cols, &n_bad_cols)
      != WYRELOG_E_NOT_FOUND)
    return 26;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *bad_max_rows_query = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=shop&relation=bad_rows&"
          "schema_version=1&max_rows=0&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          bad_max_rows_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 400 || strstr (body, "\"invalid_schema_request\"") == NULL)
    return 260;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *too_many_max_rows_query = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=shop&relation=too_many_rows&"
          "schema_version=1&max_rows=1000001&%s", WYL_TENANT_DEFAULT,
          FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          too_many_max_rows_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 400 || strstr (body, "\"invalid_schema_request\"") == NULL)
    return 261;

  const gchar *fact_body = "order_id\tamount\no-1\t42\n";
  g_clear_pointer (&body, g_free);
  g_autofree gchar *append_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-1&"
          "idempotency_key=key-1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", append_query, admin_token,
          fact_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":true") == NULL) {
    g_printerr ("first fact append mismatch: status=%u body=%s\n", status,
        body != NULL ? body : "(null)");
    return 27;
  }
  rc = check_fact_projection_batch_rows (fact_root, "orders", "batch-1", 1);
  if (rc != 0)
    return rc;
  WylPolicyGraphMaterializationState materialization_state;
  if (wyl_policy_store_read_fact_graph_materialization (
        wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT, "orders",
        &materialization_state) != WYRELOG_E_OK
      || materialization_state
      != WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED)
    return 276;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *logical_tight_query = g_strdup_printf
        ("tenant=%s&dimension=logical_bytes&row_limit=1&limit=12&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/quota",
          logical_tight_query, admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200)
    return 277;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *logical_over_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=logical-over&"
          "idempotency_key=logical-over&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", logical_over_query,
          admin_token, "order_id\tamount\no-2\t84\n", &status, &body);
  if (rc != 0 || status != 429
      || strstr (body, "\"dimension\":\"logical_bytes\"") == NULL)
    return 278;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *logical_restore_query = g_strdup_printf
        ("tenant=%s&dimension=logical_bytes&row_limit=10000&limit=100000&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/quota",
          logical_restore_query, admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200)
    return 279;

  /* #1093: operation status is authenticated and requires the complete
   * durable identity, so a reused operation id cannot disclose another
   * operation. */
  const WylPolicyFactLogicalQuotaOperation status_operation = {
    .tenant_id = WYL_TENANT_DEFAULT,
    .graph_id = "orders",
    .batch_id = "status-batch",
    .request_id = "status-operation",
    .payload_digest =
        "0000000000000000000000000000000000000000000000000000000000000000",
  };
  WylPolicyFactLogicalOperationStatus status_operation_state = { 0 };
  if (wyl_policy_store_reserve_fact_logical_quota (store,
      &status_operation, 3, 12, &status_operation_state) != WYRELOG_E_OK)
    return 280;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *operation_status_query = g_strdup_printf (
    "tenant=%s&graph=orders&batch_id=status-batch&"
    "operation_id=status-operation&payload_digest=%s&%s",
    WYL_TENANT_DEFAULT, status_operation.payload_digest, FACT_GUARD);
  rc = send_raw (session, "GET", base_url,
          "/facts/quota/operation-status", operation_status_query, admin_token,
          NULL, &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"state\":\"pending\"") == NULL
      || strstr (body, "\"requested_rows\":3") == NULL
      || strstr (body, "\"requested_bytes\":12") == NULL)
    return 281;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *operation_conflict_query = g_strdup_printf (
    "tenant=%s&graph=other&batch_id=status-batch&"
    "operation_id=status-operation&payload_digest=%s&%s",
    WYL_TENANT_DEFAULT, status_operation.payload_digest, FACT_GUARD);
  rc = send_raw (session, "GET", base_url,
          "/facts/quota/operation-status", operation_conflict_query, admin_token,
          NULL, &status, &body);
  if (rc != 0 || status != 404
      || strstr (body, "\"error\":\"fact_quota_operation_not_found\"") == NULL)
    return 282;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *same_scope_conflict_query = g_strdup_printf (
    "tenant=%s&graph=orders&batch_id=changed-batch&"
    "operation_id=status-operation&payload_digest=%s&%s",
    WYL_TENANT_DEFAULT, status_operation.payload_digest, FACT_GUARD);
  rc = send_raw (session, "GET", base_url,
          "/facts/quota/operation-status", same_scope_conflict_query,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 409
      || strstr (body, "\"error\":\"fact_quota_operation_conflict\"") == NULL)
    return 282;
  if (wyl_policy_store_cancel_fact_logical_quota (store, &status_operation,
      TRUE, &status_operation_state) != WYRELOG_E_OK)
    return 283;

  /* #553: the committed-but-reconciling response discloses the payload
   * digest, completing the identity the operation-status route requires,
   * and the identical retry converges the operation exactly once. The real
   * 202 responder is reached through the store's settle fault seam: the
   * store commits, the one-shot settlement failure leaves the operation
   * pending, and the retry replays the reservation, deduplicates the batch,
   * settles it and charges it once. Kept on a dedicated graph so the
   * absolute row counts on orders are untouched. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *seam_create_query = g_strdup_printf
        ("tenant=%s&graph=seam&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/graphs/create",
          seam_create_query, admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200 || strstr (body, "\"created\":true") == NULL)
    return 367;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *seam_schema_query = g_strdup_printf
        ("tenant=%s&graph=seam&namespace=shop&relation=orders&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          seam_schema_query, admin_token,
          "column_name\tcolumn_type\tnullable\tvisible\n"
          "order_id\tsymbol\tfalse\ttrue\n" "amount\tint64\tfalse\ttrue\n",
          &status, &body);
  if (rc != 0 || status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 368;
  g_autofree gchar *seam_digest = seam_batch_payload_digest
        (WYL_FACT_STORE_OP_RETRACT, "seam-1", "seam-1", "o-9", 9);
  if (seam_digest == NULL)
    return 369;
  WylPolicyFactLogicalQuotaStatus seam_usage_before = { 0 };
  if (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &seam_usage_before) != WYRELOG_E_OK)
    return 370;
  wyl_policy_store_fail_next_fact_logical_settle_for_test (store);
  g_clear_pointer (&body, g_free);
  g_autofree gchar *seam_retract_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=seam-1&"
          "idempotency_key=seam-1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/seam/orders:retract", seam_retract_query,
          admin_token, "order_id\tamount\no-9\t9\n", &status, &body);
  g_autofree gchar *seam_digest_json = g_strdup_printf
        ("\"payload_digest\":\"%s\"", seam_digest);
  if (rc != 0 || status != 202
      || strstr (body, "\"committed\":true") == NULL
      || strstr (body, "\"quota_state\":\"reconciling\"") == NULL
      || strstr (body, "\"operation_id\":\"seam-1\"") == NULL
      || strstr (body, "\"batch_id\":\"seam-1\"") == NULL
      || strstr (body, seam_digest_json) == NULL)
    return 372;
  /* The disclosed digest is the one the status route accepts, and the
   * operation is still pending: committed, not yet charged. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *seam_status_query = g_strdup_printf (
    "tenant=%s&graph=seam&batch_id=seam-1&operation_id=seam-1&"
    "payload_digest=%s&%s", WYL_TENANT_DEFAULT, seam_digest, FACT_GUARD);
  rc = send_raw (session, "GET", base_url,
          "/facts/quota/operation-status", seam_status_query, admin_token,
          NULL, &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"state\":\"pending\"") == NULL)
    return 373;
  /* The identical retry deduplicates the batch and settles the operation. */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/seam/orders:retract", seam_retract_query,
          admin_token, "order_id\tamount\no-9\t9\n", &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"inserted\":false") == NULL
      || strstr (body, "\"quota_state\"") != NULL)
    return 371;
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "GET", base_url,
          "/facts/quota/operation-status", seam_status_query, admin_token,
          NULL, &status, &body);
  WylPolicyFactLogicalQuotaStatus seam_usage_after = { 0 };
  if (rc != 0 || status != 200
      || strstr (body, "\"state\":\"settled\"") == NULL
      || strstr (body, "\"applied_rows\":1") == NULL
      || strstr (body, "\"applied_bytes\":11") == NULL
      || wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &seam_usage_after) != WYRELOG_E_OK
      || seam_usage_after.committed_rows != seam_usage_before.committed_rows + 1
      || seam_usage_after.committed_bytes
      != seam_usage_before.committed_bytes + 11
      || seam_usage_after.pending_rows != seam_usage_before.pending_rows
      || seam_usage_after.pending_bytes != seam_usage_before.pending_bytes)
    return 374;

  /* #1098 at the HTTP boundary: a per-tenant concurrent-open limit of zero
   * refuses the physical open every append needs, with the common quota
   * envelope from the real responder. The refusal precedes the logical
   * reservation and commits nothing, leaves no charged reservation behind,
   * and the limit is then raised far above anything the rest of this
   * function opens; it cannot be unset once configured. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *open_zero_query = g_strdup_printf
        ("tenant=%s&dimension=concurrent_opens&limit=0&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/quota", open_zero_query,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"dimension\":\"concurrent_opens\",\"limit\":0")
      == NULL
      || strstr (body, "\"charged\":0") == NULL)
    return 375;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *open_over_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=open-over&"
          "idempotency_key=open-over&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", open_over_query,
          admin_token, "order_id\tamount\no-8\t8\n", &status, &body);
  if (rc != 0 || status != 429
      || g_strcmp0 (body, "{\"error\":\"fact_quota_exceeded\","
      "\"dimension\":\"concurrent_opens\",\"limit\":0,\"observed\":0}")
      != 0)
    return 376;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *open_over_status_query = g_strdup_printf (
    "tenant=%s&graph=orders&batch_id=open-over&operation_id=open-over&"
    "payload_digest=%s&%s", WYL_TENANT_DEFAULT,
    "0000000000000000000000000000000000000000000000000000000000000000",
    FACT_GUARD);
  rc = send_raw (session, "GET", base_url,
          "/facts/quota/operation-status", open_over_status_query,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 404
      || strstr (body, "\"error\":\"fact_quota_operation_not_found\"")
      == NULL)
    return 377;
  rc = check_fact_projection_batch_rows (fact_root, "orders", "open-over", 0);
  if (rc != 0)
    return rc;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *open_status_query = g_strdup_printf
        ("tenant=%s&dimension=concurrent_opens&%s", WYL_TENANT_DEFAULT,
          FACT_GUARD);
  rc = send_raw (session, "GET", base_url, "/facts/quota", open_status_query,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200 || strstr (body, "\"charged\":0") == NULL)
    return 378;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *open_restore_query = g_strdup_printf
        ("tenant=%s&dimension=concurrent_opens&limit=1000&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/quota",
          open_restore_query, admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"dimension\":\"concurrent_opens\",\"limit\":1000")
      == NULL
      || strstr (body, "\"charged\":0") == NULL)
    return 379;

  /* #553: a reservation cancelled after a failed commit (what the daemon does
   * on a physical_bytes refusal or a store error) is reopened by the
   * identical request, which then commits, settles and is charged exactly
   * once; a further identical request is a dedupe replay. The cancel is
   * driven through the store API exactly as the handler drives it. */
  g_autofree gchar *reopen_digest = seam_batch_payload_digest
        (WYL_FACT_STORE_OP_ASSERT, "reopen-1", "reopen-1", "o-7", 7);
  if (reopen_digest == NULL)
    return 380;
  const WylPolicyFactLogicalQuotaOperation reopen_operation = {
    .tenant_id = WYL_TENANT_DEFAULT,
    .graph_id = "seam",
    .batch_id = "reopen-1",
    .request_id = "reopen-1",
    .payload_digest = reopen_digest,
  };
  WylPolicyFactLogicalOperationStatus reopen_state = { 0 };
  if (wyl_policy_store_reserve_fact_logical_quota (store, &reopen_operation,
      1, 11, &reopen_state) != WYRELOG_E_OK
      || wyl_policy_store_cancel_fact_logical_quota (store, &reopen_operation,
      TRUE, &reopen_state) != WYRELOG_E_OK
      || reopen_state.state != WYL_POLICY_FACT_LOGICAL_OPERATION_CANCELLED)
    return 381;
  WylPolicyFactLogicalQuotaStatus usage_before = { 0 };
  if (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &usage_before) != WYRELOG_E_OK)
    return 382;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *reopen_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=reopen-1&"
          "idempotency_key=reopen-1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/seam/orders:append", reopen_query, admin_token,
          "order_id\tamount\no-7\t7\n", &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"inserted\":true") == NULL
      || strstr (body, "\"quota_state\"") != NULL)
    return 383;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *reopen_status_query = g_strdup_printf (
    "tenant=%s&graph=seam&batch_id=reopen-1&operation_id=reopen-1&"
    "payload_digest=%s&%s", WYL_TENANT_DEFAULT, reopen_digest, FACT_GUARD);
  rc = send_raw (session, "GET", base_url,
          "/facts/quota/operation-status", reopen_status_query, admin_token,
          NULL, &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"state\":\"settled\"") == NULL
      || strstr (body, "\"applied_rows\":1") == NULL
      || strstr (body, "\"applied_bytes\":11") == NULL)
    return 384;
  WylPolicyFactLogicalQuotaStatus usage_after = { 0 };
  if (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &usage_after) != WYRELOG_E_OK
      || usage_after.committed_rows != usage_before.committed_rows + 1
      || usage_after.committed_bytes != usage_before.committed_bytes + 11
      || usage_after.pending_rows != usage_before.pending_rows
      || usage_after.pending_bytes != usage_before.pending_bytes)
    return 385;
  /* The identical request again is a dedupe replay: nothing more is
   * charged and the batch is reported as already present. */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/seam/orders:append", reopen_query, admin_token,
          "order_id\tamount\no-7\t7\n", &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"inserted\":false") == NULL)
    return 386;
  WylPolicyFactLogicalQuotaStatus usage_replay = { 0 };
  if (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &usage_replay) != WYRELOG_E_OK
      || usage_replay.committed_rows != usage_after.committed_rows
      || usage_replay.committed_bytes != usage_after.committed_bytes
      || usage_replay.pending_rows != usage_after.pending_rows
      || usage_replay.pending_bytes != usage_after.pending_bytes)
    return 387;
  /* The handler's own cancel: the same batch id under a new idempotency key
   * is refused by the store as a batch conflict after its logical reservation
   * was taken, and the handler cancels that reservation. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *reopen_conflict_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=reopen-1&"
          "idempotency_key=reopen-conflict&%s", WYL_TENANT_DEFAULT,
          FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/seam/orders:append", reopen_conflict_query,
          admin_token, "order_id\tamount\no-7\t7\n", &status, &body);
  if (rc != 0 || status != 409
      || strstr (body, "\"error\":\"fact_batch_conflict\"") == NULL)
    return 388;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *reopen_conflict_status_query = g_strdup_printf (
    "tenant=%s&graph=seam&batch_id=reopen-1&operation_id=reopen-conflict&"
    "payload_digest=%s&%s", WYL_TENANT_DEFAULT, reopen_digest, FACT_GUARD);
  rc = send_raw (session, "GET", base_url,
          "/facts/quota/operation-status", reopen_conflict_status_query,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"state\":\"cancelled\"") == NULL)
    return 389;
  WylPolicyFactLogicalQuotaStatus usage_conflict = { 0 };
  if (wyl_policy_store_get_fact_logical_quota_status (store,
      WYL_TENANT_DEFAULT, &usage_conflict) != WYRELOG_E_OK
      || usage_conflict.committed_rows != usage_after.committed_rows
      || usage_conflict.committed_bytes != usage_after.committed_bytes
      || usage_conflict.pending_rows != usage_after.pending_rows
      || usage_conflict.pending_bytes != usage_after.pending_bytes)
    return 390;

  /* The same conflict remains typed after the relation contains facts. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *evolution_with_facts_query = g_strdup_printf
        ("tenant=%s&graph=orders&namespace=shop&relation=orders&"
          "schema_version=3&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          evolution_with_facts_query, admin_token, schema_body, &status,
          &body);
  if (rc != 0)
    return rc;
  if (status != 409 || strstr (body, "\"schema_already_registered\"") == NULL)
    return 28;
  schema_exists = TRUE;
  if (wyl_policy_store_fact_relation_schema_exists
        (wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT, "orders",
      "shop", "orders", 3, &schema_exists) != WYRELOG_E_OK
      || schema_exists)
    return 29;

  /* Nullable schema metadata is accepted, but NULL values cannot be encoded
   * in the logical tuple store. Refuse before creating a durable batch. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *null_append_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=null-one&"
          "idempotency_key=null-one-key&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", null_append_query,
          admin_token, "order_id\tamount\nnull-one\tNULL\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 400 || strstr (body, "\"invalid_fact_payload\"") == NULL)
    return 271;
  if (check_fact_projection_batch_rows (fact_root, "orders", "null-one", 0)
      != 0)
    return 272;

  if (wyl_handle_replay_fact_graphs (handle, NULL) != WYRELOG_E_OK)
    return 273;
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "GET", base_url, "/facts/status", NULL, NULL,
          NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"status\":\"ready\"") == NULL) {
    g_printerr ("fact status after quota create race mismatch status=%u body=%s\n",
        status, body != NULL ? body : "(null)");
    return 274;
  }

  WylPolicyFactSchemaQuotaStatus schema_quota_status = { 0 };
  if (wyl_policy_store_get_fact_schema_quota_status (store,
      WYL_TENANT_DEFAULT, &schema_quota_status) != WYRELOG_E_OK)
    return 206;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *schema_quota_full_query = g_strdup_printf (
    "tenant=%s&dimension=schema_count&limit=%" G_GUINT64_FORMAT "&%s",
    WYL_TENANT_DEFAULT, schema_quota_status.registered, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          schema_quota_full_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200)
    return 207;
  g_clear_pointer (&quota_body, g_free);
  /* Refusal happens before any durable row is written, so the exhausted quota
   * is exercised on the graph that already carries facts.  A graph created
   * only to be refused would never materialize, and would leave the tenant
   * status degraded for the readiness assertion above. */
  g_autofree gchar *schema_quota_register_query = g_strdup_printf (
    "tenant=%s&graph=orders&namespace=shop&"
    "relation=quota_full&schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          schema_quota_register_query, admin_token,
          "value\tstring\tfalse\ttrue\n", &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 429
      || strstr (quota_body, "\"error\":\"fact_quota_exceeded\"") == NULL
      || strstr (quota_body, "\"dimension\":\"schema_count\"") == NULL
      || strstr (quota_body, "\"observed\":\"") != NULL)
    return 208;
  gboolean schema_429_exists = FALSE;
  if (wyl_policy_store_fact_relation_schema_exists (store, WYL_TENANT_DEFAULT,
      "orders", "shop", "quota_full", 1, &schema_429_exists)
      != WYRELOG_E_OK || schema_429_exists)
    return 209;
  g_clear_pointer (&quota_body, g_free);
  g_autofree gchar *schema_quota_restore_query = g_strdup_printf (
    "tenant=%s&dimension=schema_count&limit=1000&%s",
    WYL_TENANT_DEFAULT, FACT_GUARD);
  quota_rc = send_raw (session, "POST", base_url, "/facts/quota",
          schema_quota_restore_query, admin_token, NULL, &quota_status, &quota_body);
  if (quota_rc != 0 || quota_status != 200)
    return 210;
  g_clear_pointer (&quota_body, g_free);
  g_clear_pointer (&body, g_free);
  g_autofree gchar *null_verify_query = g_strdup_printf
        ("tenant=%s&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/orders/query", null_verify_query, admin_token,
          "{\"query\":\"orders(O,A)\",\"output\":\"json\",\"limit\":10}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"row_count\":1") == NULL
      || strstr (body, "{\"O\":\"o-1\",\"A\":42}") == NULL)
    return 275;

  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", append_query, admin_token,
          fact_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":false") == NULL)
    return 28;
  rc = check_fact_projection_batch_rows (fact_root, "orders", "batch-1", 1);
  if (rc != 0)
    return rc;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *datalog_query = g_strdup_printf ("tenant=%s&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/orders/query", datalog_query, NULL,
          "{\"query\":\"orders(O,A)\",\"output\":\"json\",\"limit\":10}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 401 || strstr (body, "\"datalog_auth_required\"") == NULL)
    return 330;

  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/orders/query", datalog_query, deny_token,
          "{\"query\":\"orders(O,A)\",\"output\":\"json\",\"limit\":10}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 403 || strstr (body, "\"datalog_denied\"") == NULL)
    return 331;

  const gchar *invalid_datalog_bodies[] = {
    "{\"query\":\"orders(O,A) :- orders(O,A)\",\"output\":\"json\"}",
    "{\"query\":\".decl orders(O:symbol,A:int64)\",\"output\":\"json\"}",
    "{\"query\":\"orders(O,A);orders(O,A)\",\"output\":\"json\"}",
    "{\"query\":\"SELECT * FROM orders\",\"output\":\"json\"}",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (invalid_datalog_bodies); i++) {
    g_clear_pointer (&body, g_free);
    rc = send_raw (session, "POST", base_url,
            "/datalog/__wr_default/orders/query", datalog_query, admin_token,
            invalid_datalog_bodies[i], &status, &body);
    if (rc != 0)
      return rc;
    if (status != 400 || strstr (body, "\"invalid_datalog_request\"") == NULL)
      return 340 + (gint) i;
  }

  const gchar *invalid_infer_bodies[] = {
    "{\"query\":\"orders(O,A)\",\"infer\":null}",
    "{\"query\":\"orders(O,A)\",\"infer\":\"false\"}",
    "{\"query\":\"orders(O,A)\",\"infer\":0}",
    "{\"query\":\"orders(O,A)\",\"infer\":{}}",
    "{\"query\":\"orders(O,A)\",\"infer\":[]}",
    "{\"query\":\"orders(O,A)\",\"infer\":falsejunk}",
    "{\"query\":\"orders(O,A)\",\"infer\":false,\"in\\u0066er\":true}",
    "{\"query\":\"orders(O,A)\",\"infer\":false} false",
    "{\"query\":\"orders(O,A)\",\"unknown\":[1e+2,{\"bad\":}]}",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (invalid_infer_bodies); i++) {
    g_assert_cmpint (send_raw (session, "POST", base_url,
        "/datalog/__wr_default/orders/query", datalog_query, admin_token,
        invalid_infer_bodies[i], &status, &body), ==, 0);
    g_assert_cmpuint (status, ==, 400);
    g_assert_nonnull (strstr (body, "\"invalid_datalog_request\""));
  }

  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/orders/query", datalog_query, admin_token,
          "{\"query\":\"orders(O,A)\",\"output\":\"json\",\"limit\":10}",
          &status, &body);
  if (rc != 0)
    return rc;
  gboolean status_ok = status == 200;
  gboolean relation_ok = body != NULL
      && strstr (body, "\"relation\":\"orders\"") != NULL;
  gboolean columns_ok = body != NULL
      && strstr (body, "\"columns\":[\"O\",\"A\"]") != NULL;
  gboolean row_ok = body != NULL
      && strstr (body, "{\"O\":\"o-1\",\"A\":42}") != NULL;
  gboolean path_absent = body == NULL || strstr (body, "facts.duckdb") == NULL;
  if (!status_ok || !relation_ok || !columns_ok || !row_ok || !path_absent) {
    g_autofree gchar *error_code = dup_safe_api_error_code (body);
    g_printerr ("first authorized datalog query mismatch: status=%u "
        "status-ok=%u relation-ok=%u columns-ok=%u row-ok=%u "
        "path-absent=%u error=%s\n", status, (guint) status_ok,
        (guint) relation_ok, (guint) columns_ok, (guint) row_ok,
        (guint) path_absent, error_code != NULL ? error_code : "(none)");
    return 332;
  }

  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/datalog/__wr_default/orders/query", datalog_query, admin_token,
      "{\"query\":\"orders(O,42)\",\"in\\u0066er\":false,\"limit\":1.0,"
      "\"client_context\":[-1.5e+2,{\"infer\":true},null]}",
      &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"columns\":[\"O\"],\"rows\":[{\"O\":\"o-1\"}]"));
  g_assert_nonnull (strstr (body, "\"truncated\":false,\"inferred\":false"));
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/datalog/__wr_default/orders/query", datalog_query, admin_token,
      "{\"query\":\"orders(O,_)\",\"client_context\":{\"infer\":false},\"limit\":1.0}",
      &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"rows\":[{\"O\":\"o-1\"}]"));
  g_assert_null (strstr (body, "\"inferred\""));
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/datalog/__wr_default/orders/query", datalog_query, admin_token,
      "{\"query\":\"orders(O,_)\",\"infer\":true}", &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"columns\":[\"O\"],\"rows\":[{\"O\":\"o-1\"}]"));

  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/orders/query", datalog_query, admin_token,
          "{\"query\":\"payments(P)\",\"output\":\"json\",\"limit\":10}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 403 || strstr (body, "\"datalog_relation_denied\"") == NULL)
    return 333;

  if (wyl_handle_replay_fact_graphs (handle, NULL) != WYRELOG_E_OK)
    return 334;
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/orders/query", datalog_query, admin_token,
          "{\"query\":\"orders(\\\"o-1\\\",A)\",\"output\":\"json\",\"limit\":10}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "{\"A\":42}") == NULL ||
      strstr (body, "\"row_count\":1") == NULL)
    return 335;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *append_query_2 = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-7&"
          "idempotency_key=key-7&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", append_query_2,
          admin_token, "order_id\tamount\no-2\t84\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":true") == NULL)
    return 336;
  rc = check_fact_projection_batch_rows (fact_root, "orders", "batch-7", 1);
  if (rc != 0)
    return rc;
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/orders/query", datalog_query, admin_token,
          "{\"query\":\"orders(O,A)\",\"output\":\"json\",\"limit\":1}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"row_count\":1") == NULL ||
      strstr (body, "\"truncated\":true") == NULL)
    return 337;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *create_bulk_query = g_strdup_printf
        ("tenant=%s&graph=bulk&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/graphs/create",
          create_bulk_query, admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"created\":true") == NULL)
    return 350;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *bulk_schema_query = g_strdup_printf
        ("tenant=%s&graph=bulk&namespace=shop&relation=orders&"
          "schema_version=1&max_rows=1100&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          bulk_schema_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 351;

  g_autoptr (GString) bulk_rows = g_string_new ("order_id\tamount\n");
  for (guint i = 0; i < 1105; i++)
    g_string_append_printf (bulk_rows, "bulk-%u\t%u\n", i, i);
  g_clear_pointer (&body, g_free);
  g_autofree gchar *bulk_append_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=bulk-1&"
          "idempotency_key=bulk-key-1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/bulk/orders:append", bulk_append_query,
          admin_token, bulk_rows->str, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":true") == NULL)
    return 352;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *bulk_datalog_query = g_strdup_printf ("tenant=%s&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/bulk/query", bulk_datalog_query, admin_token,
          "{\"query\":\"orders(O,A)\",\"output\":\"json\",\"limit\":1005}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"row_count\":1005") == NULL ||
      strstr (body, "\"truncated\":true") == NULL)
    return 353;

  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/bulk/query", bulk_datalog_query, admin_token,
          "{\"query\":\"orders(O,A)\",\"output\":\"json\"}", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"row_count\":1100") == NULL ||
      strstr (body, "\"truncated\":true") == NULL)
    return 354;
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/datalog/__wr_default/bulk/query", bulk_datalog_query, admin_token,
      "{\"query\":\"orders(O,_)\",\"infer\":false,\"limit\":1101}",
      &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"row_count\":1100,\"truncated\":true,"));

  g_clear_pointer (&body, g_free);
  g_autofree gchar *create_null_bulk_query = g_strdup_printf
        ("tenant=%s&graph=null-bulk&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/graphs/create",
          create_null_bulk_query, admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"created\":true") == NULL)
    return 355;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *null_bulk_schema_query = g_strdup_printf
        ("tenant=%s&graph=null-bulk&namespace=shop&relation=orders&"
          "schema_version=1&max_rows=2500&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          null_bulk_schema_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 356;
  g_autoptr (GString) null_bulk_rows = g_string_new ("order_id\tamount\n");
  for (guint i = 0; i < 2000; i++)
    g_string_append (null_bulk_rows, "\t\n");
  g_clear_pointer (&body, g_free);
  g_autofree gchar *null_bulk_append_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=null-bulk-1&"
          "idempotency_key=null-bulk-key-1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/null-bulk/orders:append", null_bulk_append_query,
          admin_token, null_bulk_rows->str, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 400 || strstr (body, "\"invalid_fact_payload\"") == NULL)
    return 357;
  if (check_fact_batch_absent (fact_root, "null-bulk", "null-bulk-1") != 0)
    return 358;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *create_unary_query = g_strdup_printf
        ("tenant=%s&graph=unary&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/graphs/create",
          create_unary_query, admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"created\":true") == NULL)
    return 360;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *unary_missing_schema_query = g_strdup_printf
        ("tenant=%s&namespace=examples&schema_version=1&batch_id=fact-raw-1&"
          "idempotency_key=fact-raw-1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/unary/fact:retract", unary_missing_schema_query,
          admin_token, "value\n1\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 404 || strstr (body, "\"fact_schema_not_found\"") == NULL)
    return 361;

  const gchar *unary_schema_body =
      "column_name\tcolumn_type\tnullable\tvisible\n"
      "value\tint64\tfalse\ttrue\n";
  g_clear_pointer (&body, g_free);
  g_autofree gchar *unary_schema_query = g_strdup_printf
        ("tenant=%s&graph=unary&namespace=examples&relation=fact&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          unary_schema_query, admin_token, unary_schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 362;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *unary_append_query = g_strdup_printf
        ("tenant=%s&namespace=examples&schema_version=1&batch_id=fact-1&"
          "idempotency_key=fact-1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/unary/fact:append", unary_append_query,
          admin_token, "value\n1\n2\n3\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":true") == NULL)
    return 363;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *unary_datalog_query = g_strdup_printf ("tenant=%s&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/unary/query", unary_datalog_query, admin_token,
          "{\"query\":\"fact(V)\",\"output\":\"json\",\"limit\":10}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"relation\":\"fact\"") == NULL ||
      strstr (body, "\"columns\":[\"V\"]") == NULL ||
      strstr (body, "{\"V\":1}") == NULL ||
      strstr (body, "{\"V\":2}") == NULL ||
      strstr (body, "{\"V\":3}") == NULL ||
      strstr (body, "\"row_count\":3") == NULL)
    return 364;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *unary_retract_query = g_strdup_printf
        ("tenant=%s&namespace=examples&schema_version=1&batch_id=fact-r1&"
          "idempotency_key=fact-r1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/unary/fact:retract", unary_retract_query,
          admin_token, "value\n1\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":true") == NULL)
    return 365;

  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/unary/query", unary_datalog_query, admin_token,
          "{\"query\":\"fact(V)\",\"output\":\"json\",\"limit\":10}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"row_count\":2") == NULL ||
      strstr (body, "{\"V\":2}") == NULL ||
      strstr (body, "{\"V\":3}") == NULL || strstr (body, "{\"V\":1}") != NULL)
    return 366;

  /* Retract case 1: normal retract of o-2 -> 200 inserted=true. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *retract_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-r1&"
          "idempotency_key=key-r1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:retract", retract_query,
          admin_token, "order_id\tamount\no-2\t84\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":true") == NULL ||
      strstr (body, "\"batch_id\":\"batch-r1\"") == NULL)
    return 400;
  if (wyl_handle_replay_fact_graphs (handle, NULL) != WYRELOG_E_OK)
    return 401;
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/datalog/__wr_default/orders/query", datalog_query, admin_token,
          "{\"query\":\"orders(O,A)\",\"output\":\"json\",\"limit\":10}",
          &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"row_count\":1") == NULL ||
      strstr (body, "{\"O\":\"o-1\",\"A\":42}") == NULL ||
      strstr (body, "\"o-2\"") != NULL)
    return 402;

  /* Retract case 2: idempotent replay -> 200 inserted=false. */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:retract", retract_query,
          admin_token, "order_id\tamount\no-2\t84\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":false") == NULL)
    return 403;

  /* Retract case 3: content_hash mismatch (same batch_id, different rows). */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:retract", retract_query,
          admin_token, "order_id\tamount\no-3\t99\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 409 || strstr (body, "\"fact_batch_conflict\"") == NULL)
    return 404;

  /* Retract case 4: op/path mismatch (path :retract + query op=assert). */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *mismatch_op_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-r4&"
          "idempotency_key=key-r4&op=assert&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:retract", mismatch_op_query,
          admin_token, "order_id\tamount\no-1\t42\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 400 || strstr (body, "\"invalid_fact_request\"") == NULL)
    return 405;

  /* Retract case 5: no permission -> 403 fact_denied. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *retract_deny_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-r5&"
          "idempotency_key=key-r5&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:retract", retract_deny_query,
          deny_token, "order_id\tamount\no-1\t42\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 403 || strstr (body, "\"fact_denied\"") == NULL)
    return 406;

  /* Retract case 7: missing schema -> 404 fact_schema_not_found.
   * (Case 6 sealed-graph retract is tested after seal_query below.) */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *retract_missing_schema_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=99&batch_id=batch-r7&"
          "idempotency_key=key-r7&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:retract",
          retract_missing_schema_query, admin_token,
          "order_id\tamount\no-1\t42\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 404 || strstr (body, "\"fact_schema_not_found\"") == NULL)
    return 407;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *bad_append_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-2&"
          "idempotency_key=key-2&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", bad_append_query,
          admin_token, "order_id\tamount\no-2\tnot-int\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 400 || strstr (body, "\"invalid_fact_payload\"") == NULL)
    return 29;
  for (const gchar *const *batch = (const gchar *const[]) {
    "batch-1", "batch-7", "batch-r1", NULL
  }; *batch != NULL; batch++) {
    rc = check_fact_projection_batch_rows (fact_root, "orders", *batch, 1);
    if (rc != 0)
      return rc;
  }
  g_clear_pointer (&body, g_free);
  g_autofree gchar *bad_path_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-3&"
          "idempotency_key=key-3&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/wr.bad:append", bad_path_query,
          admin_token, fact_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 400 || strstr (body, "\"invalid_fact_request\"") == NULL)
    return 306;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *malformed_tenant_query = g_strdup_printf
        ("tenant=bad%%20tenant&namespace=shop&schema_version=1&"
          "batch_id=batch-4&idempotency_key=key-4&%s", FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", malformed_tenant_query,
          admin_token, fact_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 400 || strstr (body, "\"tenant_invalid\"") == NULL)
    return 307;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *mismatch_query = g_strdup_printf
        ("tenant=tenant-b&namespace=shop&schema_version=1&batch_id=batch-5&"
          "idempotency_key=key-5&%s", FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", mismatch_query,
          admin_token, fact_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 403 || strstr (body, "\"tenant_denied\"") == NULL)
    return 30;

#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
  /* A malformed tenant-only legacy identity with durable batches is an
   * internal store invariant failure (500), not a complete identity conflict
   * (409).  The failed request must not repair graph_id. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *partial_create_query = g_strdup_printf
        ("tenant=%s&graph=partial-identity&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/graphs/create",
          partial_create_query, admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"created\":true") == NULL)
    return 4120;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *partial_schema_query = g_strdup_printf
        ("tenant=%s&graph=partial-identity&namespace=shop&relation=orders&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          partial_schema_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 4121;
  rc = seed_legacy_fact_metadata (fact_root, "partial-identity",
          "INSERT INTO fact_store_metadata VALUES "
          "('tenant_id','__wr_default');"
          "INSERT INTO fact_batches VALUES ('existing','__wr_default',"
          "'partial-identity','shop','orders',1,NULL,NULL,'existing:1',"
          "'assert',0,0,'hash',1);");
  if (rc != 0)
    return rc;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *partial_append_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=partial-1&"
          "idempotency_key=partial:1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/partial-identity/orders:append",
          partial_append_query, admin_token, fact_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 500 || strstr (body, "\"fact_append_failed\"") == NULL)
    return 4122;
  rc = check_legacy_metadata_key_count (fact_root, "partial-identity",
          "graph_id", 0);
  if (rc != 0)
    return rc;

  /* A complete but foreign legacy tuple remains a normal policy mismatch and
   * therefore keeps the established 409 fact_batch_conflict response. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *foreign_create_query = g_strdup_printf
        ("tenant=%s&graph=identity-mismatch&%s", WYL_TENANT_DEFAULT,
          FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/graphs/create",
          foreign_create_query, admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"created\":true") == NULL)
    return 4123;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *foreign_schema_query = g_strdup_printf
        ("tenant=%s&graph=identity-mismatch&namespace=shop&relation=orders&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          foreign_schema_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 4124;
  rc = seed_legacy_fact_metadata (fact_root, "identity-mismatch",
          "INSERT INTO fact_store_metadata VALUES "
          "('tenant_id','__wr_default'),('graph_id','other');");
  if (rc != 0)
    return rc;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *foreign_append_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=foreign-1&"
          "idempotency_key=foreign:1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/identity-mismatch/orders:append",
          foreign_append_query, admin_token, fact_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 409 || strstr (body, "\"fact_batch_conflict\"") == NULL)
    return 4125;
#endif
#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE) && !defined(G_OS_WIN32)
  check_provisioned_http_identity (handle, session, fact_root, base_url,
      admin_token, schema_body);
#endif
  /* Issue #546: a post-commit audit failure must not be reported as a failed
   * append.  The audit result used to overwrite the commit result and then
   * drive the 409/400/500 mapping, so a durably committed batch could be
   * answered with 409 fact_batch_conflict, 400 invalid_fact_payload, or 500
   * fact_append_failed -- all three claiming the mutation did not happen.
   *
   * Asserted as a DELTA rather than an absolute count: this runs after the
   * retract and forget cases above, so the running total is not a fixed
   * number and an absolute assertion here would be coupled to them. */
  g_clear_pointer (&body, g_free);
  gint64 rows_before_audit = 0;
  rc = read_fact_projection_row_count (fact_root, "orders",
          &rows_before_audit);
  if (rc != 0)
    return rc;

  const gchar *audit_fact_body = "order_id\tamount\no-audit\t77\n";
  g_autofree gchar *audit_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-audit-1&"
          "idempotency_key=key-audit-1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  /* Readiness is clean before the fault: without this the assertion after it
   * would pass against a daemon that was already degraded for some other
   * reason, which is the vacuous version of this check. */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "GET", base_url, "/readyz", "format=json",
          admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || (body != NULL && strstr (body, "audit_degraded")
      != NULL)) {
    g_printerr ("readiness was not clean before the audit fault: status=%u "
        "body=%s\n", status, body != NULL ? body : "(null)");
    return 340;
  }

  g_clear_pointer (&body, g_free);
  wyl_daemon_http_fail_next_fact_op_audit_for_test (server);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", audit_query, admin_token,
          audit_fact_body, &status, &body);
  if (rc != 0)
    return rc;
  /* Still an error -- a product that cannot record what it did must not
   * answer 200 -- but it must admit the batch is durable. */
  if (status != 500 || strstr (body, "\"fact_audit_failed\"") == NULL) {
    g_printerr ("audit-failure status/code mismatch: status=%u body=%s\n",
        status, body != NULL ? body : "(null)");
    return 290;
  }
  if (strstr (body, "\"committed\":true") == NULL) {
    g_printerr ("audit failure denied the commit: body=%s\n",
        body != NULL ? body : "(null)");
    return 291;
  }
  /* A successful refresh whose audit failed leaves the engine READY, so the
   * class must not be downgraded to committed_degraded. */
  if (strstr (body, "\"mutation_class\":\"committed_ready\"") == NULL) {
    g_printerr ("audit failure mislabelled the mutation class: body=%s\n",
        body != NULL ? body : "(null)");
    return 293;
  }
  /* It really did commit: the row landed despite the 500. */
  gint64 rows_after_audit = 0;
  rc = read_fact_projection_row_count (fact_root, "orders",
          &rows_after_audit);
  if (rc != 0)
    return rc;
  if (rows_after_audit != rows_before_audit + 1) {
    g_printerr ("audit-failed append did not commit: before=%" G_GINT64_FORMAT
        " after=%" G_GINT64_FORMAT "\n", rows_before_audit, rows_after_audit);
    return 294;
  }

#ifdef WYL_HAS_AUDIT
  /* The count only moves where the audit subsystem is compiled in.  Without
   * it mark_runtime_audit_degraded does not exist, so the injected emission
   * failure still answers 500 -- the seam runs ahead of the audit guard --
   * but nothing increments audit_errors and these assertions would be
   * asserting the absence of a subsystem rather than its behaviour. */
  /* The client was told the audit was lost.  The operator must be told too --
   * but not by the status, because a one-shot emission failure self-heals and
   * the very next probe finds a healthy store and clears the flag.  What
   * carries a one-shot loss is the count, which is monotonic and never
   * cleared.  Asserting a 503 here would be asserting that the daemon stays
   * withdrawn after losing a single record, which is not the contract and
   * would be a worse one. */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "GET", base_url, "/readyz", "format=json",
          admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (body == NULL || strstr (body, "\"audit_errors\":0") != NULL
      || strstr (body, "\"audit_errors\":") == NULL) {
    g_printerr ("a lost fact audit was not counted: status=%u body=%s\n",
        status, body != NULL ? body : "(null)");
    return 341;
  }

  /* And it converges.  With the fault disarmed and the store healthy, the
   * next readiness probe clears the flag -- but audit_errors stays non-zero,
   * because a repaired store does not un-lose the record.  This is the
   * degrade-repair-recover sequence end to end, on the one path where the
   * count is genuinely non-zero: the fixtures that set the flag by hand can
   * only ever report it as zero. */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "GET", base_url, "/readyz", "format=json",
          admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || body == NULL
      || strstr (body, "\"status\":\"ready\"") == NULL) {
    g_printerr ("readiness did not converge after the audit store recovered: "
        "status=%u body=%s\n", status, body != NULL ? body : "(null)");
    return 342;
  }
  if (strstr (body, "\"audit_errors\":0") != NULL) {
    g_printerr ("recovery erased the record of the loss: body=%s\n", body);
    return 343;
  }
#endif

  /* Retrying the same idempotency key cannot double-apply, and with the fault
   * disarmed the retry records the audit and reports success. */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", audit_query, admin_token,
          audit_fact_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":false") == NULL) {
    g_printerr ("audit-failure retry mismatch: status=%u body=%s\n", status,
        body != NULL ? body : "(null)");
    return 292;
  }
  gint64 rows_after_retry = 0;
  rc = read_fact_projection_row_count (fact_root, "orders",
          &rows_after_retry);
  if (rc != 0)
    return rc;
  if (rows_after_retry != rows_after_audit) {
    g_printerr ("idempotent retry double-applied: %" G_GINT64_FORMAT " -> %"
        G_GINT64_FORMAT "\n", rows_after_audit, rows_after_retry);
    return 295;
  }

  rc = check_rule_pack_http_contract (handle, session, base_url, admin_token,
          deny_token);
  if (rc != 0)
    return rc;
  rc = check_fact_operation_permissions (handle, session, base_url);
  if (rc != 0)
    return rc;
  check_fact_update_route (handle, session, base_url, admin_token, fact_root);
  check_fact_graph_update_route (handle, server, session, base_url,
      admin_token, fact_root);

  g_clear_pointer (&body, g_free);
  g_autofree gchar *seal_query = g_strdup_printf ("tenant=%s&graph=orders&%s",
          WYL_TENANT_DEFAULT, FACT_GUARD);
  static const gchar *const graph_seal_aliases[] = {
    "/graphs/seal/x",
    "/graphs/sealx",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (graph_seal_aliases); i++) {
    rc = send_raw (session, "POST", base_url, graph_seal_aliases[i],
            seal_query, admin_token, NULL, &status, &body);
    if (rc != 0)
      return rc;
    if (status != 404 || g_strcmp0 (body, "{\"error\":\"not_found\"}") != 0
        || !graph_state_matches (store, WYL_TENANT_DEFAULT, "orders", TRUE,
        TRUE))
      return 524 + (gint) i;
    g_clear_pointer (&body, g_free);
  }
  /* Forget case 1: normal forget of batch-1 -> 200 rows_purged 1.  This runs
   * BEFORE the seal: a sealed graph refuses forget and there is no graph
   * unseal API to undo it.  Cases 3 and 2 follow the seal below. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *forget_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&%s", WYL_TENANT_DEFAULT,
          FACT_GUARD);
  g_autofree gchar *verify_query = g_strdup_printf
        ("tenant=%s&graph=orders&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "GET", base_url, "/facts/verify", verify_query,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"orphan_repair_candidate_batches\":0") == NULL
      || strstr (body, "\"orphan_repair_candidate_rows\":0") == NULL)
    return 2136;
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:repair", forget_query,
          admin_token,
          "{\"batch_id\":\"batch-1\",\"operator\":\"admin\","
          "\"reason\":\"no orphan\"}", &status, &body);
  if (rc != 0 || status != 404
      || strstr (body, "fact_orphan_repair_candidate_not_found") == NULL)
    return 2137;
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:repair", forget_query,
          deny_token,
          "{\"batch_id\":\"batch-1\",\"operator\":\"admin\","
          "\"reason\":\"denied\"}", &status, &body);
  if (rc != 0 || status != 403)
    return 2138;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *orphan_append_query = g_strdup_printf (
    "tenant=%s&namespace=shop&schema_version=1&batch_id=orphan-http&"
    "idempotency_key=orphan-http&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", orphan_append_query,
          admin_token, "order_id\tamount\norphan-http\t23\n", &status,
          &body);
  if (rc != 0 || status != 200)
    return 2140;
  {
    WylFactGraphLocator locator = { 0 };
    if (wyl_fact_graph_locator_init (&locator, WYL_TENANT_DEFAULT, "orders")
        != WYRELOG_E_OK)
      return 2141;
    g_autofree gchar *graph_path =
        wyl_fact_graph_locator_descriptive_path (fact_root, &locator);
    wyl_fact_graph_locator_clear (&locator);
    g_autofree gchar *db_path = g_build_filename (graph_path,
            "facts.duckdb", NULL);
    g_autoptr (wyl_fact_store_t) orphan_store = NULL;
    if (wyl_fact_store_open (db_path, &orphan_store) != WYRELOG_E_OK)
      return 2142;
    const gchar *old_sql =
        "INSERT INTO fact_forget_intent (op_uuid, batch_id, tenant_id, "
        "graph_id, namespace_id, relation_name, schema_version, "
        "projection_table, content_hash, idempotency_key, operator, reason, "
        "rows_purged, state, created_at_us, completed_at_us) "
        "SELECT 'orphan-http-op', batch_id, tenant_id, graph_id, "
        "'other-ns', 'other', 2, 'old-wrong-projection', content_hash, "
        "idempotency_key, 'old-admin', 'old wrong relation', 0, "
        "'COMPLETED', 100, 101 FROM fact_batches "
        "WHERE batch_id = 'orphan-http';"
        "INSERT INTO fact_forget_audit (id, batch_id, tenant_id, graph_id, "
        "operator, reason, rows_purged, created_at_us) "
        "VALUES ((SELECT COALESCE(MAX(id), 0) + 1 FROM fact_forget_audit), "
        "'orphan-http', '__wr_default', 'orders', 'old-admin', "
        "'old wrong relation', 0, 101);"
        "DELETE FROM fact_event_log WHERE batch_id = 'orphan-http';"
        "DELETE FROM fact_batches WHERE batch_id = 'orphan-http';"
        "DROP TABLE fact_orphan_repair_audit;";
    if (wyl_fact_store_test_exec_sql (orphan_store, old_sql) != WYRELOG_E_OK)
      return 2143;
  }
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "GET", base_url, "/facts/verify", verify_query,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"orphan_repair_candidate_batches\":1") == NULL
      || strstr (body, "\"orphan_repair_candidate_rows\":1") == NULL)
    return 2144;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *repair_request_id = NULL;
  rc = send_raw_with_request_id (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:repair", forget_query,
          admin_token,
          "{\"batch_id\":\"orphan-http\",\"operator\":\"repair-admin\","
          "\"reason\":\"repair old defect\"}", &status, &body,
          &repair_request_id, NULL);
  if (rc != 0 || status != 200
      || strstr (body, "\"rows_purged\":1") == NULL
      || !is_request_id_shape (repair_request_id))
    return 2145;
  {
    WylFactGraphLocator locator = { 0 };
    if (wyl_fact_graph_locator_init (&locator, WYL_TENANT_DEFAULT, "orders")
        != WYRELOG_E_OK)
      return 2147;
    g_autofree gchar *graph_path =
        wyl_fact_graph_locator_descriptive_path (fact_root, &locator);
    wyl_fact_graph_locator_clear (&locator);
    g_autofree gchar *db_path = g_build_filename (graph_path,
            "facts.duckdb", NULL);
    g_autoptr (wyl_fact_store_t) audit_store = NULL;
    if (wyl_fact_store_open (db_path, &audit_store) != WYRELOG_E_OK)
      return 2148;
    g_autofree gchar *audit_sql = g_strdup_printf (
      "SELECT COUNT(*) FROM fact_orphan_repair_audit "
      "WHERE batch_id = 'orphan-http' AND rows_purged = 1 "
      "AND original_forget_op_uuid = 'orphan-http-op' "
      "AND actor_subject_id = 'facts-admin' AND request_id = '%s';",
      repair_request_id);
    gint64 audit_count = 0;
    if (!count_i64 (audit_store, audit_sql, &audit_count)
        || audit_count != 1)
      return 2149;
  }
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "GET", base_url, "/facts/verify", verify_query,
          admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200
      || strstr (body, "\"orphan_repair_candidate_batches\":0") == NULL
      || strstr (body, "\"orphan_repair_candidate_rows\":0") == NULL)
    return 2146;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *forget_request_id = NULL;
  rc = send_raw_with_request_id (session, "DELETE", base_url,
          "/facts/__wr_default/orders/orders:forget", forget_query, admin_token,
          "{\"batch_id\":\"batch-1\",\"operator\":\"spoofed-operator\","
          "\"reason\":\"gdpr-erasure\"}", &status, &body, &forget_request_id,
          NULL);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL ||
      strstr (body, "\"rows_purged\":1") == NULL)
    return 500;
  /* Pin the post-state: Forget case 3 asserts this exact count, so a silent
   * change here would make that assertion meaningless.  The count includes
   * the row the audit-failure case above committed: that append really did
   * commit, which is the whole point of answering it 500 fact_audit_failed
   * with "committed":true rather than fact_append_failed. */
  rc = check_fact_projection_row_count (fact_root, "orders", 3);
  if (rc != 0)
    return rc;

  check_forget_attribution (fact_root, wyl_handle_get_policy_store (handle),
      "batch-1", forget_request_id, TRUE);

  /* The lifecycle event is a separate commit.  Losing it cannot erase or
   * misattribute the durable completion record, nor claim a rolled-back delete. */
  g_autofree gchar *lost_audit_query = g_strdup_printf (
    "tenant=%s&namespace=shop&schema_version=1&batch_id=forget-audit-failed&"
    "idempotency_key=forget-audit-failed&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  g_clear_pointer (&body, g_free);
  g_assert_cmpint (send_raw (session, "POST", base_url,
      "/facts/__wr_default/orders/orders:append", lost_audit_query,
      admin_token, "order_id\tamount\naudit-delete\t17\n", &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  g_assert_nonnull (strstr (body, "\"inserted\":true"));
  g_assert_cmpint (check_fact_projection_row_count (fact_root, "orders", 4), ==, 0);
  wyl_daemon_http_fail_next_fact_op_audit_for_test (server);
  g_clear_pointer (&body, g_free);
  g_autofree gchar *failed_forget_request_id = NULL;
  g_assert_cmpint (send_raw_with_request_id (session, "DELETE", base_url,
      "/facts/__wr_default/orders/orders:forget", forget_query, admin_token,
      "{\"batch_id\":\"forget-audit-failed\",\"operator\":\"spoofed-operator\","
      "\"reason\":\"audit-failure-test\"}", &status, &body,
      &failed_forget_request_id, NULL), ==, 0);
  g_assert_cmpuint (status, ==, 500);
  g_assert_nonnull (strstr (body, "\"fact_forget_audit_failed\""));
  g_assert_nonnull (strstr (body, "\"purged\":true"));
  g_assert_nonnull (strstr (body, "\"rows_purged\":1"));
  g_assert_cmpint (check_fact_projection_row_count (fact_root, "orders", 3), ==, 0);
  check_forget_attribution (fact_root, wyl_handle_get_policy_store (handle),
      "forget-audit-failed", failed_forget_request_id, FALSE);

#if defined(WYL_HAS_FACT_STORE) && defined(WYL_TEST_HANDLE_SEAMS)
  /* A seal that answers 404 must still release the outcome it was handed.
   * The abort path fills outcome.status, whose key owns two strings, so a
   * return that skips the clear leaks them -- caught by the sanitizer job
   * rather than by an assertion here.  The durable write never commits, so
   * the graph is left admitting and the successful seal below is unaffected.
   */
  g_clear_pointer (&body, g_free);
  wyl_fact_graph_seal_set_test_hook (seal_durable_write_not_found, NULL);
  rc = send_raw (session, "POST", base_url, "/graphs/seal", seal_query,
          admin_token, NULL, &status, &body);
  wyl_fact_graph_seal_set_test_hook (NULL, NULL);
  if (rc != 0)
    return rc;
  if (status != 404) {
    g_printerr ("faulted seal returned HTTP %u: %s\n", status, body);
    return 121;
  }
  WylFactGraphRuntimeStatus aborted_status = { 0 };
  if (wyl_handle_get_fact_graph_runtime_status (handle, WYL_TENANT_DEFAULT,
      "orders", &aborted_status) != WYRELOG_E_OK
      || aborted_status.admission != WYL_FACT_GRAPH_ADMISSION_OPEN) {
    wyl_fact_graph_runtime_status_clear (&aborted_status);
    g_printerr ("faulted seal left the graph closed\n");
    return 122;
  }
  wyl_fact_graph_runtime_status_clear (&aborted_status);
#endif

  /* A graph still provisioning cannot be sealed.  The store refuses before
   * any durable write and the seal reopens admission, so the answer is a
   * definite refusal: 409, never the 500 that tells an operator the outcome
   * is unknown (#1274). */
  {
    const wyl_policy_fact_graph_column_t pending_columns[] = {
      {"order_id", "symbol"},
    };
    const wyl_policy_fact_graph_relation_t pending_relations[] = {
      {"pending-rel", pending_columns, G_N_ELEMENTS (pending_columns)},
    };
    const wyl_policy_fact_graph_create_options_t pending_opts = {
      .tenant_id = WYL_TENANT_DEFAULT,
      .graph_id = "pending-seal",
      .fact_root = fact_root,
      .schema_version = 1,
      .owner_scope = WYL_TENANT_DEFAULT,
      .relations = pending_relations,
      .n_relations = G_N_ELEMENTS (pending_relations),
    };
    gchar pending_op[WYL_ID_STRING_BUF] = { 0 };
    if (wyl_policy_store_create_fact_graph_provisioning
          (wyl_handle_get_policy_store (handle), &pending_opts, NULL,
        pending_op) != WYRELOG_E_OK)
      return 123;
    g_autofree gchar *pending_query =
        g_strdup_printf ("tenant=%s&graph=pending-seal&%s",
            WYL_TENANT_DEFAULT, FACT_GUARD);
    g_clear_pointer (&body, g_free);
    rc = send_raw (session, "POST", base_url, "/graphs/seal", pending_query,
            admin_token, NULL, &status, &body);
    if (rc != 0)
      return rc;
    if (status != 409
        || g_strcmp0 (body, "{\"error\":\"graph_not_sealable\"}") != 0) {
      g_printerr ("provisioning seal returned HTTP %u: %s\n", status, body);
      return 124;
    }
    WylPolicyGraphAuthorityRecord *pending_authority = NULL;
    if (wyl_policy_store_read_graph_authority
          (wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT,
        "pending-seal", &pending_authority) != WYRELOG_E_OK
        || pending_authority->lifecycle_state
        != WYL_POLICY_GRAPH_LIFECYCLE_PROVISIONING) {
      wyl_policy_graph_authority_record_free (pending_authority);
      return 125;
    }
    wyl_policy_graph_authority_record_free (pending_authority);
  }

  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url, "/graphs/seal", seal_query,
          admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"sealed\":true") == NULL)
    return 31;
  /* The HTTP route must drive the handle lifecycle, not only flip the
   * durable policy bit.  A direct policy-store write leaves the runtime
   * admission barrier open, which is the regression covered by #973 AC6. */
  WylFactGraphRuntimeStatus sealed_status = { 0 };
  if (wyl_handle_get_fact_graph_runtime_status (handle, WYL_TENANT_DEFAULT,
      "orders", &sealed_status) != WYRELOG_E_OK
      || sealed_status.admission != WYL_FACT_GRAPH_ADMISSION_CLOSED
      || sealed_status.queryable) {
    wyl_fact_graph_runtime_status_clear (&sealed_status);
    return 108;
  }
  wyl_fact_graph_runtime_status_clear (&sealed_status);
#ifdef WYL_HAS_AUDIT
  /* Sealing is irreversible and closes the graph to every mutation, and it
   * emitted nothing.  wyl_decide does audit the authorization, but its record
   * names the tenant as the resource -- byte-identical for every graph in that
   * tenant, and for a list call using the same permission -- so the existing
   * stream cannot say which graph was sealed, or whether the seal completed.
   * There is no batch here, so deny_reason is empty. */
  {
    LifecycleAuditProbe seal_audit = {
      .subject_id = "facts-admin",
      .action = "graph_seal",
      .resource_id = "__wr_default/orders",
      .deny_reason = "",
    };
    if (wyl_policy_store_foreach_audit_event (wyl_handle_get_policy_store
          (handle), lifecycle_audit_probe_cb, &seal_audit) != WYRELOG_E_OK)
      return 106;
    if (seal_audit.matches != 1) {
      g_printerr ("graph seal left no control-plane record (matches=%u)\n",
          seal_audit.matches);
      return 107;
    }
  }
#endif

  g_clear_pointer (&body, g_free);
  g_autofree gchar *sealed_append_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-6&"
          "idempotency_key=key-6&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:append", sealed_append_query,
          admin_token, fact_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 409 || strstr (body, "\"graph_sealed\"") == NULL)
    return 32;

  /* Retract case 6: sealed graph -> 409 graph_sealed. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *sealed_retract_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=batch-r6&"
          "idempotency_key=key-r6&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:retract", sealed_retract_query,
          admin_token, "order_id\tamount\no-1\t42\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 409 || strstr (body, "\"graph_sealed\"") == NULL)
    return 408;

  /* Forget case 3: sealed graph -> 409 graph_sealed.  Before the gate this
   * returned 200 and destroyed rows, while the append and retract cases just
   * above were already refused -- the three differed only in which verb
   * reached the store.
   *
   * Absolute counts, not a delta: a delta is only evaluated once the status
   * check has passed, so it could never fail in the case it exists to catch. */
  g_clear_pointer (&body, g_free);
  rc = check_fact_projection_row_count (fact_root, "orders", 3);
  if (rc != 0)
    return rc;
  rc = send_raw (session, "DELETE", base_url,
          "/facts/__wr_default/orders/orders:forget", forget_query, admin_token,
          "{\"batch_id\":\"batch-7\",\"operator\":\"admin\","
          "\"reason\":\"sealed-should-refuse\"}", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 409 || strstr (body, "\"graph_sealed\"") == NULL) {
    g_printerr ("sealed forget not refused: status=%u body=%s\n", status,
        body != NULL ? body : "(null)");
    return 409;
  }
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/orders/orders:repair", forget_query,
          admin_token,
          "{\"batch_id\":\"batch-7\",\"operator\":\"admin\","
          "\"reason\":\"sealed\"}", &status, &body);
  if (rc != 0 || status != 409
      || strstr (body, "\"graph_sealed\"") == NULL)
    return 2139;
#ifdef WYL_HAS_AUDIT
  /* A refused hard delete against a sealed graph is a security-relevant
   * occurrence and left no trace.  It is emitted, unlike the other refusals
   * on this route, because it is the only one reachable solely by a caller
   * who already authenticated and passed authorization -- the 400s and 405s
   * ahead of it are pre-auth, and emitting there would let an unauthenticated
   * client drive audit writes. */
  {
    LifecycleAuditProbe refused_audit = {
      .subject_id = "facts-admin",
      .action = "fact_forget",
      .resource_id = "__wr_default/orders",
      .deny_reason = "batch-7",
    };
    if (wyl_policy_store_foreach_audit_event (wyl_handle_get_policy_store
          (handle), lifecycle_audit_probe_cb, &refused_audit) != WYRELOG_E_OK)
      return 104;
    if (refused_audit.matches != 1) {
      g_printerr ("a refused sealed forget left no record (matches=%u)\n",
          refused_audit.matches);
      return 105;
    }
  }
#endif
  /* The refusal destroyed nothing.  Only 304 means the count moved; the
   * helper's other codes are fixture failures and must not be reported as a
   * gate regression. */
  rc = check_fact_projection_row_count (fact_root, "orders", 3);
  if (rc == 304) {
    g_printerr ("sealed forget mutated the orders projection\n");
    return 410;
  }
  if (rc != 0)
    return rc;

  /* Forget case 2: no permission -> 403 fact_denied. */
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "DELETE", base_url,
          "/facts/__wr_default/orders/orders:forget", forget_query, deny_token,
          "{\"batch_id\":\"batch-1\",\"operator\":\"deny\","
          "\"reason\":\"test\"}", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 403 || strstr (body, "\"fact_denied\"") == NULL)
    return 501;

  /* Use a separate graph so the barrier assertion cannot alter the durable
   * row counts and sealed-refusal checks above. */
  g_clear_pointer (&body, g_free);
  g_autofree gchar *barrier_create_query = g_strdup_printf
        ("tenant=%s&graph=barrier&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/graphs/create",
          barrier_create_query, admin_token, NULL, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"created\":true") == NULL)
    return 502;
  g_autofree gchar *barrier_schema_query = g_strdup_printf
        ("tenant=%s&graph=barrier&namespace=shop&relation=orders&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          barrier_schema_query, admin_token, schema_body, &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"ok\":true") == NULL)
    return 503;
  g_autofree gchar *barrier_append_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=barrier-1&"
          "idempotency_key=barrier-key-1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  g_clear_pointer (&body, g_free);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/barrier/orders:append", barrier_append_query,
          admin_token, "order_id\tamount\nbarrier-1\t43\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200 || strstr (body, "\"inserted\":true") == NULL)
    return 504;

  rc = wyl_handle_set_fact_graph_admission_for_test
        (handle, WYL_TENANT_DEFAULT, "barrier", FALSE);
  if (rc != WYRELOG_E_OK)
    return 505;
  gboolean barrier_graph_active = FALSE;
  if (wyl_policy_store_fact_graph_is_active (store, WYL_TENANT_DEFAULT,
      "barrier", &barrier_graph_active) != WYRELOG_E_OK
      || !barrier_graph_active)
    return 506;
  WylFactGraphRuntimeStatus barrier_status = { 0 };
  rc = wyl_handle_get_fact_graph_runtime_status (handle, WYL_TENANT_DEFAULT,
          "barrier", &barrier_status);
  if (rc != WYRELOG_E_OK || barrier_status.admission
      != WYL_FACT_GRAPH_ADMISSION_CLOSED) {
    wyl_fact_graph_runtime_status_clear (&barrier_status);
    return 507;
  }
  wyl_fact_graph_runtime_status_clear (&barrier_status);
  g_clear_pointer (&body, g_free);
  g_autofree gchar *barrier_mutation_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=barrier-2&"
          "idempotency_key=barrier-key-2&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/barrier/orders:append",
          barrier_mutation_query, admin_token,
          "order_id\tamount\nbarrier-2\t44\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200) {
    g_printerr ("barrier mutation returned HTTP %u: %s\n", status, body);
    return 508;
  }
  if (strstr (body, "\"mutation_class\":\"committed_barrier\"")
      == NULL) {
    g_printerr ("barrier mutation class was not committed_barrier: %s\n",
        body);
    return 509;
  }
  if (strstr (body, "\"reconcile\":true") == NULL) {
    g_printerr ("barrier mutation omitted reconcile=true: %s\n", body);
    return 510;
  }
  if (strstr (body, "\"degraded_class\"") != NULL) {
    g_printerr ("barrier mutation exposed degraded_class: %s\n", body);
    return 511;
  }

  rc = wyl_handle_set_fact_graph_admission_for_test
        (handle, WYL_TENANT_DEFAULT, "barrier", TRUE);
  if (rc != WYRELOG_E_OK)
    return 545;
  barrier_status = (WylFactGraphRuntimeStatus) { 0 };
  rc = wyl_handle_get_fact_graph_runtime_status (handle, WYL_TENANT_DEFAULT,
          "barrier", &barrier_status);
  if (rc != WYRELOG_E_OK || barrier_status.admission
      != WYL_FACT_GRAPH_ADMISSION_OPEN || !barrier_status.queryable) {
    wyl_fact_graph_runtime_status_clear (&barrier_status);
    return 513;
  }
  wyl_fact_graph_runtime_status_clear (&barrier_status);

  gint64 rows_before_degraded = 0;
  rc = read_fact_projection_row_count (fact_root, "barrier",
          &rows_before_degraded);
  if (rc != 0)
    return rc;
  wyl_fact_replay_set_test_fault (
    WYL_FACT_REPLAY_TEST_FAULT_OPEN_GRAPH_ENGINE);
  g_clear_pointer (&body, g_free);
  g_autofree gchar *degraded_mutation_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=barrier-3&"
          "idempotency_key=barrier-key-3&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/barrier/orders:append",
          degraded_mutation_query, admin_token,
          "order_id\tamount\nbarrier-3\t45\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200) {
    g_printerr ("degraded mutation returned HTTP %u: %s\n", status, body);
    return 514;
  }
  if (strstr (body, "\"committed\":true") == NULL) {
    g_printerr ("degraded mutation omitted committed=true: %s\n", body);
    return 515;
  }
  if (strstr (body, "\"inserted\":true") == NULL) {
    g_printerr ("degraded mutation omitted inserted=true: %s\n", body);
    return 516;
  }
  if (strstr (body, "\"mutation_class\":\"committed_degraded\"")
      == NULL) {
    g_printerr ("degraded mutation class was not committed_degraded: %s\n",
        body);
    return 517;
  }
  if (strstr (body, "\"degraded_class\":\"store_unavailable\"")
      == NULL) {
    g_printerr ("degraded mutation class was not store_unavailable: %s\n",
        body);
    return 518;
  }
  if (strstr (body, "\"reconcile\":true") == NULL) {
    g_printerr ("degraded mutation omitted reconcile=true: %s\n", body);
    return 519;
  }
  if (strstr (body, "\"mutation_class\":\"committed_barrier\"")
      != NULL) {
    g_printerr ("degraded mutation was also classified as barrier: %s\n",
        body);
    return 520;
  }
  gint64 rows_after_degraded = 0;
  rc = read_fact_projection_row_count (fact_root, "barrier",
          &rows_after_degraded);
  if (rc != 0)
    return rc;
  if (rows_after_degraded != rows_before_degraded + 1)
    return 521;

  g_clear_pointer (&body, g_free);
  g_autofree gchar *recovered_mutation_query = g_strdup_printf
        ("tenant=%s&namespace=shop&schema_version=1&batch_id=barrier-4&"
          "idempotency_key=barrier-key-4&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/barrier/orders:append",
          recovered_mutation_query, admin_token,
          "order_id\tamount\nbarrier-4\t46\n", &status, &body);
  if (rc != 0)
    return rc;
  if (status != 200) {
    g_printerr ("recovered mutation returned HTTP %u: %s\n", status, body);
    return 522;
  }
  if (strstr (body, "\"mutation_class\":\"committed_ready\"")
      == NULL) {
    g_printerr ("recovered mutation was not committed_ready: %s\n", body);
    return 523;
  }
  WylPolicyFactQuotaConfig write_rate_config = {
    .has_limit = TRUE,
    .rate_per_second = 1,
    .burst = 3,
  };
  if (wyl_policy_store_set_fact_quota_config (store, WYL_TENANT_DEFAULT,
      WYL_POLICY_FACT_QUOTA_WRITE_RATE, &write_rate_config) != WYRELOG_E_OK)
    return 524;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "DELETE FROM fact_tenant_write_rate_state WHERE tenant_id='"
      "__wr_default';", NULL, NULL, NULL) != SQLITE_OK)
    return 5241;
  g_autofree gchar *rate_graph_query = g_strdup_printf
        ("tenant=%s&graph=rate&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/graphs/create",
          rate_graph_query, admin_token, NULL, &status, &body);
  if (rc != 0 || status != 200)
    return 525;
  g_clear_pointer (&body, g_free);
  g_autofree gchar *rate_schema_query = g_strdup_printf
        ("tenant=%s&graph=rate&namespace=shop&relation=orders&"
          "schema_version=1&%s", WYL_TENANT_DEFAULT, FACT_GUARD);
  rc = send_raw (session, "POST", base_url, "/facts/schema/register",
          rate_schema_query, admin_token,
          "column_name\tcolumn_type\tnullable\tvisible\n"
          "value\tstring\tfalse\ttrue\n", &status, &body);
  if (rc != 0 || status != 200)
    return 526;
  g_clear_pointer (&body, g_free);
  const gchar *rate_append_path = "/facts/__wr_default/rate/orders:append";
  const gchar *rate_bad_query = "tenant=__wr_default&namespace=shop&"
      "schema_version=1&batch_id=rate-bad&idempotency_key=rate-bad&"
      FACT_GUARD;
  rc = send_raw (session, "POST", base_url, rate_append_path,
          rate_bad_query, admin_token, "wrong\twidth\textra\n", &status, &body);
  if (rc != 0 || status != 400)
    return 527;
  g_clear_pointer (&body, g_free);
  gboolean rate_state_exists = FALSE;
  guint64 rate_tokens = 0;
  if (read_write_rate_tokens (wyl_policy_store_get_db (store),
      WYL_TENANT_DEFAULT, &rate_state_exists, &rate_tokens) != 0
      || rate_state_exists)
    return 5270;
  rc = send_raw (session, "POST", base_url, rate_append_path,
          rate_bad_query, NULL, "value\nunauthenticated\n", &status, &body);
  if (rc != 0 || status != 401)
    return 5271;
  g_clear_pointer (&body, g_free);
  if (read_write_rate_tokens (wyl_policy_store_get_db (store),
      WYL_TENANT_DEFAULT, &rate_state_exists, &rate_tokens) != 0
      || rate_state_exists)
    return 52711;
  const gchar *forged_tenant_query = "tenant=tenant-b&namespace=shop&"
      "schema_version=1&batch_id=rate-forged&idempotency_key=rate-forged&"
      FACT_GUARD;
  rc = send_raw (session, "POST", base_url, rate_append_path,
          forged_tenant_query, admin_token, "value\nforged\n", &status, &body);
  if (rc != 0 || status != 403)
    return 5272;
  g_clear_pointer (&body, g_free);
  if (read_write_rate_tokens (wyl_policy_store_get_db (store),
      WYL_TENANT_DEFAULT, &rate_state_exists, &rate_tokens) != 0
      || rate_state_exists)
    return 52721;
  const gchar *rate_good_query = "tenant=__wr_default&namespace=shop&"
      "schema_version=1&batch_id=rate-good&idempotency_key=rate-good&"
      FACT_GUARD;
  rc = send_raw (session, "POST", base_url, rate_append_path,
          rate_good_query, admin_token, "value\nrate-good\n", &status, &body);
  if (rc != 0 || status != 200)
    return 528;
  g_clear_pointer (&body, g_free);
  if (read_write_rate_tokens (wyl_policy_store_get_db (store),
      WYL_TENANT_DEFAULT, &rate_state_exists, &rate_tokens) != 0
      || !rate_state_exists || rate_tokens != 2)
    return 5280;
  /* Keep the request sequence deterministic under sanitizer builds: the
   * admission clock is real, so a slow preceding HTTP request must not refill
   * a token before the next debit assertion. */
  g_autofree gchar *reset_rate_clock = g_strdup_printf
        ("UPDATE fact_tenant_write_rate_state SET last_refill_at=%" G_GINT64_FORMAT
          ",refill_remainder=0"
          " WHERE tenant_id='__wr_default';", g_get_real_time ()
          + G_GINT64_CONSTANT (3600) * G_USEC_PER_SEC);
  if (sqlite3_exec (wyl_policy_store_get_db (store), reset_rate_clock,
      NULL, NULL, NULL) != SQLITE_OK)
    return 52801;
  const gchar *rate_retract_query = "tenant=__wr_default&namespace=shop&"
      "schema_version=1&batch_id=rate-retract&idempotency_key=rate-retract&"
      FACT_GUARD;
  rc = send_raw (session, "POST", base_url,
          "/facts/__wr_default/rate/orders:retract", rate_retract_query,
          admin_token, "value\nrate-good\n", &status, &body);
  if (rc != 0 || status != 200)
    return 5281;
  g_clear_pointer (&body, g_free);
  if (read_write_rate_tokens (wyl_policy_store_get_db (store),
      WYL_TENANT_DEFAULT, &rate_state_exists, &rate_tokens) != 0
      || !rate_state_exists || rate_tokens != 1)
    return 52811;
  g_clear_pointer (&reset_rate_clock, g_free);
  reset_rate_clock = g_strdup_printf
        ("UPDATE fact_tenant_write_rate_state SET last_refill_at=%" G_GINT64_FORMAT
          ",refill_remainder=0"
          " WHERE tenant_id='__wr_default';", g_get_real_time ()
          + G_GINT64_CONSTANT (3600) * G_USEC_PER_SEC);
  if (sqlite3_exec (wyl_policy_store_get_db (store), reset_rate_clock,
      NULL, NULL, NULL) != SQLITE_OK)
    return 52812;
  const gchar *rate_second_query = "tenant=__wr_default&namespace=shop&"
      "schema_version=1&batch_id=rate-second&idempotency_key=rate-second&"
      FACT_GUARD;
  rc = send_raw (session, "POST", base_url, rate_append_path,
          rate_second_query, admin_token, "value\nrate-second\n", &status, &body);
  if (rc != 0 || status != 200)
    return 5282;
  g_clear_pointer (&body, g_free);
  if (read_write_rate_tokens (wyl_policy_store_get_db (store),
      WYL_TENANT_DEFAULT, &rate_state_exists, &rate_tokens) != 0
      || !rate_state_exists || rate_tokens != 0)
    return 52821;
  gint64 freeze_anchor_us = g_get_real_time ()
      + G_GINT64_CONSTANT (3600) * G_USEC_PER_SEC;
  g_autofree gchar *freeze_rate_state = g_strdup_printf
        ("UPDATE fact_tenant_write_rate_state SET tokens=0,"
          "last_refill_at=%" G_GINT64_FORMAT
          " WHERE tenant_id='%s';", freeze_anchor_us,
          WYL_TENANT_DEFAULT);
  if (sqlite3_exec (wyl_policy_store_get_db (store), freeze_rate_state, NULL,
      NULL, NULL) != SQLITE_OK)
    return 5281;
  const gchar *rate_excess_query = "tenant=__wr_default&namespace=shop&"
      "schema_version=1&batch_id=rate-excess&idempotency_key=rate-excess&"
      FACT_GUARD;
  gint64 request_started_us = g_get_real_time ();
  g_autofree gchar *retry_after = NULL;
  rc = send_raw_with_request_id (session, "POST", base_url, rate_append_path,
          rate_excess_query, admin_token, "value\nrate-excess\n", &status, &body,
          NULL, &retry_after);
  gint64 request_finished_us = g_get_real_time ();
  guint64 retry_after_seconds = retry_after == NULL ? 0
        : g_ascii_strtoull (retry_after, NULL, 10);
  guint64 retry_min_us = freeze_anchor_us > request_finished_us
        ? (guint64) (freeze_anchor_us - request_finished_us)
      + G_USEC_PER_SEC : G_USEC_PER_SEC;
  guint64 retry_max_us = freeze_anchor_us > request_started_us
        ? (guint64) (freeze_anchor_us - request_started_us)
      + G_USEC_PER_SEC : G_USEC_PER_SEC;
  guint64 retry_min_seconds = (retry_min_us + G_USEC_PER_SEC - 1)
      / G_USEC_PER_SEC;
  guint64 retry_max_seconds = (retry_max_us + G_USEC_PER_SEC - 1)
      / G_USEC_PER_SEC;
  if (rc != 0 || status != 429
      || strstr (body, "\"error\":\"fact_quota_exceeded\"") == NULL
      || strstr (body, "\"dimension\":\"write_rate\"") == NULL
      || retry_after_seconds < retry_min_seconds
      || retry_after_seconds > retry_max_seconds) {
    g_printerr ("write-rate response rc=%d status=%u retry=%s body=%s\n", rc,
        status, retry_after != NULL ? retry_after : "(null)",
        body != NULL ? body : "(null)");
    return 529;
  }
  if (check_fact_batch_absent (fact_root, "rate", "rate-excess") != 0)
    return 5291;
  if (read_write_rate_tokens (wyl_policy_store_get_db (store),
      WYL_TENANT_DEFAULT, &rate_state_exists, &rate_tokens) != 0
      || !rate_state_exists || rate_tokens != 0)
    return 5292;

  g_clear_pointer (&body, g_free);
  return 0;
}

/* These responses are flat, compact JSON objects. Match a whole scalar,
 * including its delimiter, so generation 1 cannot match generation 10.
 * Quoted-key absence also rejects an unexpected field with a null value. */
static void
assert_schema_field (const gchar *body, const gchar *key,
    const gchar *expected)
{
  g_autofree gchar *quoted_key = g_strdup_printf ("\"%s\"", key);
  const gchar *field = strstr (body, quoted_key);
  if (expected == NULL) {
    g_assert_null (field);
    return;
  }
  g_assert_nonnull (field);
  g_assert_null (strstr (field + strlen (quoted_key), quoted_key));
  field += strlen (quoted_key);
  g_assert_cmpint (*field, ==, ':');
  field++;
  if (!g_str_has_prefix (field, expected))
    g_printerr ("schema field %s: expected %s, body=%s\n", key, expected, body);
  g_assert_true (g_str_has_prefix (field, expected));
  const gchar delimiter = field[strlen (expected)];
  g_assert_true (delimiter == ',' || delimiter == '}');
}

typedef struct
{
  const gchar *mutation_class;
  gboolean queryable;
  gboolean reconcile;
  const gchar *degraded_class;
  guint64 engine_generation;
} SchemaMutationExpectation;

static void
identity_schema_post (WylHandle *handle, SoupSession *session,
    const gchar *base_url, const gchar *token, const gchar *graph,
    const gchar *query, const gchar *schema,
    const SchemaMutationExpectation *expected)
{
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_autofree gchar *mutation = NULL;
  g_assert_cmpint (send_raw_with_headers (session, "POST", base_url,
      "/facts/schema/register", query, token, schema, &status, &body,
      NULL, NULL, &mutation), ==, 0);
  g_assert_cmpuint (status, ==, 200);
  assert_schema_field (body, "ok", "true");
  if (expected == NULL) {
    const gchar *const keys[] = {
      "committed", "mutation_class", "queryable", "reconcile",
      "degraded_class", "engine_generation",
    };
    g_assert_null (mutation);
    for (gsize i = 0; i < G_N_ELEMENTS (keys); i++)
      assert_schema_field (body, keys[i], NULL);
    return;
  }
  g_assert_cmpstr (mutation, ==, expected->mutation_class);
  g_autofree gchar *class_json = g_strdup_printf ("\"%s\"",
          expected->mutation_class);
  assert_schema_field (body, "mutation_class", class_json);
  assert_schema_field (body, "committed", "true");
  assert_schema_field (body, "queryable", expected->queryable ? "true" : "false");
  assert_schema_field (body, "reconcile", expected->reconcile ? "true" : "false");
  g_autofree gchar *degraded_json = expected->degraded_class != NULL
      ? g_strdup_printf ("\"%s\"", expected->degraded_class) : NULL;
  assert_schema_field (body, "degraded_class", degraded_json);
  g_autofree gchar *generation = g_strdup_printf ("%" G_GUINT64_FORMAT,
          expected->engine_generation);
  assert_schema_field (body, "engine_generation", generation);
  if (expected->degraded_class == NULL) {
    /* Ready starts a live engine; barrier keeps its existing generation.
     * Compare with runtime state, independently of the serialized body. */
    WylFactGraphRuntimeStatus runtime = { 0 };
    g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (handle,
        WYL_TENANT_DEFAULT, graph, &runtime), ==, WYRELOG_E_OK);
    g_assert_cmpuint (expected->engine_generation, >, 0);
    g_assert_cmpuint (runtime.engine_generation, ==, expected->engine_generation);
    g_assert_true (runtime.queryable);
    wyl_fact_graph_runtime_status_clear (&runtime);
  }
}

typedef struct
{
  GMutex mutex;
  GCond cond;
  gboolean entered;
  gboolean release;
  WylFactGraphSnapshot *snapshot;
} EmptySnapshotCall;

static wyrelog_error_t
hold_empty_snapshot (WylEngine *engine, gpointer data)
{
  EmptySnapshotCall *call = data;
  g_assert_nonnull (engine);
  g_mutex_lock (&call->mutex);
  call->entered = TRUE;
  g_cond_signal (&call->cond);
  while (!call->release)
    g_cond_wait (&call->cond, &call->mutex);
  g_mutex_unlock (&call->mutex);
  return WYRELOG_E_OK;
}

static gpointer
use_empty_snapshot (gpointer data)
{
  EmptySnapshotCall *call = data;
  g_assert_cmpint (wyl_fact_graph_snapshot_use (call->snapshot,
      hold_empty_snapshot, call), ==, WYRELOG_E_OK);
  return NULL;
}

typedef struct
{
  GMutex mutex;
  GCond changed;
  SoupServer *server;
  const gchar *base_url;
  const gchar *token;
  const gchar *schema;
  gboolean replay_entered;
  gboolean release_replay;
  gboolean replay_timed_out;
  gboolean writer_entered;
  gboolean writer_done;
  wyrelog_error_t writer_rc;
  gboolean snapshot_valid;
  WylDaemonPolicyWriteFinalizeSnapshot snapshot;
} SchemaReplayWriteRace;

static void
hold_schema_replay (WylFactReplayJobContext *context, gpointer data)
{
  (void) context;
  SchemaReplayWriteRace *race = data;
  g_mutex_lock (&race->mutex);
  race->snapshot_valid =
      wyl_daemon_http_policy_write_finalize_snapshot_for_test (race->server,
          &race->snapshot);
  race->replay_entered = TRUE;
  g_cond_broadcast (&race->changed);
  gint64 deadline = g_get_monotonic_time () + 15 * G_TIME_SPAN_SECOND;
  while (!race->release_replay) {
    if (!g_cond_wait_until (&race->changed, &race->mutex, deadline)) {
      race->replay_timed_out = TRUE;
      break;
    }
  }
  g_mutex_unlock (&race->mutex);
}

static gpointer
register_schema_during_replay (gpointer data)
{
  SchemaReplayWriteRace *race = data;
  g_autoptr (SoupSession) session = soup_session_new ();
  identity_http_post (session, race->base_url, race->token,
      "/facts/schema/register",
      "tenant=__wr_default&graph=live-sibling&namespace=shop&relation=extra&"
      "schema_version=1&" FACT_GUARD, race->schema, 200,
      "\"mutation_class\":\"committed_ready\"");
  return NULL;
}

static void
schema_replay_writer_entered (gpointer data)
{
  SchemaReplayWriteRace *race = data;
  g_mutex_lock (&race->mutex);
  race->writer_entered = TRUE;
  g_cond_broadcast (&race->changed);
  g_mutex_unlock (&race->mutex);
}

static gpointer
write_policy_during_schema_replay (gpointer data)
{
  SchemaReplayWriteRace *race = data;
  wyrelog_error_t rc = wyl_daemon_http_policy_write_for_test (race->server,
          schema_replay_writer_entered, race);
  g_mutex_lock (&race->mutex);
  race->writer_rc = rc;
  race->writer_done = TRUE;
  g_cond_broadcast (&race->changed);
  g_mutex_unlock (&race->mutex);
  return NULL;
}

static void
check_schema_replay_releases_write (WylHandle *handle, SoupServer *server,
    const gchar *base_url, const gchar *token, const gchar *schema)
{
  WylDaemonPolicyWriteFinalizeSnapshot before = { 0 };
  g_assert_true (wyl_daemon_http_policy_write_finalize_snapshot_for_test
        (server, &before));
  SchemaReplayWriteRace race = {
    .server = server, .base_url = base_url, .token = token, .schema = schema,
  };
  g_mutex_init (&race.mutex);
  g_cond_init (&race.changed);
  wyl_fact_replay_set_validation_connected_test_hook (hold_schema_replay,
      &race);
  GThread *request = g_thread_new ("schema-refresh",
          register_schema_during_replay, &race);
  g_mutex_lock (&race.mutex);
  gint64 deadline = g_get_monotonic_time () + 5 * G_TIME_SPAN_SECOND;
  while (!race.replay_entered
      && g_cond_wait_until (&race.changed, &race.mutex, deadline))
    ;
  gboolean entered = race.replay_entered;
  g_mutex_unlock (&race.mutex);

  WylFactReplayAdmission *admission = NULL;
  wyrelog_error_t admission_rc = WYRELOG_E_INTERNAL;
  GThread *writer = NULL;
  if (entered) {
    admission_rc = wyl_handle_fact_replay_admission_acquire (handle,
            WYL_TENANT_DEFAULT, "live-sibling", NULL, &admission);
    writer = g_thread_new ("schema-policy-writer",
            write_policy_during_schema_replay, &race);
  }
  g_mutex_lock (&race.mutex);
  deadline = g_get_monotonic_time () + 5 * G_TIME_SPAN_SECOND;
  while (entered && !race.writer_done
      && g_cond_wait_until (&race.changed, &race.mutex, deadline))
    ;
  gboolean progressed = race.writer_entered && race.writer_done
      && !race.replay_timed_out;
  race.release_replay = TRUE;
  g_cond_broadcast (&race.changed);
  g_mutex_unlock (&race.mutex);
  /* Release and join before asserting, including on the old lock ordering. */
  g_thread_join (request);
  if (writer != NULL)
    g_thread_join (writer);
  wyl_fact_replay_set_validation_connected_test_hook (NULL, NULL);
  wyl_handle_fact_replay_admission_free (admission);
  g_cond_clear (&race.changed);
  g_mutex_clear (&race.mutex);

  g_assert_true (entered);
  g_assert_true (progressed);
  g_assert_cmpint (race.writer_rc, ==, WYRELOG_E_OK);
  g_assert_cmpint (admission_rc, ==, WYRELOG_E_BUSY);
  g_assert_null (admission);
  g_assert_true (race.snapshot_valid);
  g_assert_cmpuint (race.snapshot.generation, >, before.generation);
  g_assert_cmpstr (race.snapshot.owner_name, ==, "schema_register");
  g_assert_cmpint (race.snapshot.cleanup_rc, ==, WYRELOG_E_OK);
  g_assert_cmpuint (race.snapshot.primary_status, ==, 200);
  g_assert_cmpuint (race.snapshot.pre_finalize_status, ==, 0);
  g_assert_cmpuint (race.snapshot.pre_finalize_header_count, ==, 0);
  g_assert_cmpuint (race.snapshot.pre_finalize_body_length, ==, 0);
  g_assert_false (race.snapshot.post_finalize_lease_live);
  g_assert_false (race.snapshot.post_finalize_store_live);
  g_assert_false (race.snapshot.post_finalize_transaction_active);
  g_assert_cmpuint (race.snapshot.post_finalize_thread_pins, ==, 0);
  g_assert_cmpuint (race.snapshot.post_finalize_rank_mask, ==, 0);
  g_assert_cmpint (wyl_handle_fact_replay_admission_acquire (handle,
      WYL_TENANT_DEFAULT, "live-sibling", NULL, &admission), ==, WYRELOG_E_OK);
  wyl_handle_fact_replay_admission_free (admission);
}

static void
count_schema_replay (WylFactReplayJobContext *context, gpointer data)
{
  (void) context;
  guint *calls = data;
  (*calls)++;
}

static void
check_schema_cleanup_failure_skips_replay (WylHandle *handle,
    SoupServer *server, SoupSession *session, const gchar *base_url,
    const gchar *token, const gchar *schema)
{
  /* A cleanup fault latches authority unavailable: this is the last request
   * in the fixture. Maintenance must not consume the one-shot WRITE fault. */
  wyl_daemon_http_suspend_service_auth_maintenance_for_test (server);
  guint replay_calls = 0;
  wyl_fact_replay_set_validation_connected_test_hook (count_schema_replay,
      &replay_calls);
  wyl_daemon_http_fail_next_policy_write_finalize_for_test (server,
      WYL_DAEMON_POLICY_WRITE_FINALIZE_FAULT_PREVALIDATION);
  identity_http_post (session, base_url, token, "/facts/schema/register",
      "tenant=__wr_default&graph=live-sibling&namespace=shop&"
      "relation=cleanup&schema_version=1&" FACT_GUARD, schema,
      500, "policy_write_cleanup_failed");
  wyl_fact_replay_set_validation_connected_test_hook (NULL, NULL);
  g_assert_cmpuint (replay_calls, ==, 0);
  gboolean exists = FALSE;
  g_assert_cmpint (wyl_policy_store_fact_relation_schema_exists
        (wyl_handle_get_policy_store (handle), WYL_TENANT_DEFAULT,
      "live-sibling", "shop", "cleanup", 1, &exists), ==, WYRELOG_E_OK);
  g_assert_true (exists);
  WylDaemonPolicyWriteFinalizeSnapshot snapshot = { 0 };
  g_assert_true (wyl_daemon_http_policy_write_finalize_snapshot_for_test
        (server, &snapshot));
  g_assert_cmpstr (snapshot.owner_name, ==, "schema_register");
  g_assert_cmpint (snapshot.cleanup_rc, ==, WYRELOG_E_INTERNAL);
  g_assert_false (snapshot.post_finalize_lease_live);
  g_assert_false (snapshot.post_finalize_store_live);
  g_assert_false (snapshot.post_finalize_transaction_active);
  g_assert_cmpuint (snapshot.post_finalize_thread_pins, ==, 0);
  g_assert_cmpuint (snapshot.post_finalize_rank_mask, ==, 0);
  WylFactReplayAdmission *admission = NULL;
  g_assert_cmpint (wyl_handle_fact_replay_admission_acquire (handle,
      WYL_TENANT_DEFAULT, "live-sibling", NULL, &admission), ==, WYRELOG_E_OK);
  wyl_handle_fact_replay_admission_free (admission);
}

static gint
check_live_empty_schema (WylHandle *handle, SoupServer *server,
    const gchar *base_url, gboolean recompute_cleanup)
{
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  g_assert_cmpint (wyl_policy_store_grant_direct_permission (store,
      "facts-admin", "wr.sys.admin", WYL_TENANT_DEFAULT), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_set_permission_state (store,
      "facts-admin", "wr.sys.admin", WYL_TENANT_DEFAULT, "armed"), ==, WYRELOG_E_OK);
  register_test_human (store, "facts-reader");
  g_assert_cmpint (wyl_policy_store_grant_direct_permission (store,
      "facts-reader", "wr.datalog.query", WYL_TENANT_DEFAULT), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_set_permission_state (store,
      "facts-reader", "wr.datalog.query", WYL_TENANT_DEFAULT, "armed"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_handle_reload_engine_pair (handle), ==, WYRELOG_E_OK);
  g_autoptr (WylClient) admin = NULL;
  g_autoptr (WylClient) reader = NULL;
  g_assert_cmpint (wyl_client_new (base_url, &admin), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_client_new (base_url, &reader), ==, WYRELOG_E_OK);
  wyl_handle_set_login_skip_mfa_allowed (handle, TRUE);
  g_assert_cmpint (wyl_client_login_skip_mfa (admin, "facts-admin"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_client_login_skip_mfa (reader, "facts-reader"),
      ==, WYRELOG_E_OK);
  wyl_handle_set_login_skip_mfa_allowed (handle, FALSE);
  g_autofree gchar *admin_token = wyl_client_dup_access_token (admin);
  g_autofree gchar *reader_token = wyl_client_dup_access_token (reader);
  g_autoptr (SoupSession) session = soup_session_new ();
  const gchar *guard = "tenant=__wr_default&" FACT_GUARD;
  const gchar *schema = "column_name\tcolumn_type\tnullable\tvisible\n"
      "order_id\tsymbol\tfalse\ttrue\namount\tint64\tfalse\ttrue\n";
  const gchar *schema_query = "tenant=__wr_default&graph=live-empty&"
      "namespace=shop&relation=orders&schema_version=1&max_rows=10&" FACT_GUARD;
  const gchar *query_path = "/datalog/__wr_default/live-empty/query";
  const gchar *query = "{\"query\":\"orders(O,A)\",\"output\":\"json\","
      "\"limit\":10}";
  /* Both ready registrations are the first visible schema in a fresh graph. */
  const SchemaMutationExpectation ready = {
    .mutation_class = "committed_ready", .queryable = TRUE,
    .reconcile = FALSE, .engine_generation = 1,
  };
  identity_http_post (session, base_url, admin_token, "/graphs/create",
      "tenant=__wr_default&graph=live-hidden-first&" FACT_GUARD, NULL,
      200, "\"created\":true");
  /* A hidden relation has no post-commit refresh, so its registration takes
   * no replay admission and is not refused while another replay holds the
   * graph (#1461).  The visible registration under the same hold is the
   * control: the scheduler refuses it, which shows the hold is effective. */
  WylFactReplayAdmission *held = NULL;
  g_assert_cmpint (wyl_handle_fact_replay_admission_acquire (handle,
      WYL_TENANT_DEFAULT, "live-hidden-first", NULL, &held),
      ==, WYRELOG_E_OK);
  g_assert_nonnull (held);
  identity_schema_post (handle, session, base_url, admin_token,
      "live-hidden-first",
      "tenant=__wr_default&graph=live-hidden-first&namespace=shop&"
      "relation=hidden&schema_version=1&relation_visible=false&" FACT_GUARD,
      schema, NULL);
  identity_http_post (session, base_url, admin_token, "/facts/schema/register",
      "tenant=__wr_default&graph=live-hidden-first&namespace=shop&"
      "relation=orders&schema_version=1&max_rows=10&" FACT_GUARD,
      schema, 503, "fact_replay_admission_failed");
  wyl_handle_fact_replay_admission_free (held);
  gboolean hidden_exists = FALSE;
  gboolean refused_exists = TRUE;
  g_assert_cmpint (wyl_policy_store_fact_relation_schema_exists (store,
      WYL_TENANT_DEFAULT, "live-hidden-first", "shop", "hidden", 1,
      &hidden_exists), ==, WYRELOG_E_OK);
  g_assert_true (hidden_exists);
  g_assert_cmpint (wyl_policy_store_fact_relation_schema_exists (store,
      WYL_TENANT_DEFAULT, "live-hidden-first", "shop", "orders", 0,
      &refused_exists), ==, WYRELOG_E_OK);
  g_assert_false (refused_exists);
  identity_http_post (session, base_url, reader_token,
      "/datalog/__wr_default/live-hidden-first/query", guard,
      "{\"query\":\"hidden(O,A)\",\"output\":\"json\"}", 403,
      "datalog_relation_denied");
  identity_schema_post (handle, session, base_url, admin_token,
      "live-hidden-first",
      "tenant=__wr_default&graph=live-hidden-first&namespace=shop&"
      "relation=orders&schema_version=1&max_rows=10&" FACT_GUARD, schema, &ready);
  identity_http_post (session, base_url, reader_token,
      "/datalog/__wr_default/live-hidden-first/query", guard, query,
      200, "\"row_count\":0");
  identity_http_post (session, base_url, admin_token, "/graphs/create",
      "tenant=__wr_default&graph=live-sibling&" FACT_GUARD, NULL,
      200, "\"created\":true");
  identity_http_post (session, base_url, admin_token, "/facts/schema/register",
      "tenant=__wr_default&graph=live-sibling&namespace=shop&relation=orders&"
      "schema_version=1&" FACT_GUARD, schema, 200, "\"ok\":true");
  identity_http_post (session, base_url, admin_token,
      "/facts/__wr_default/live-sibling/orders:append",
      "tenant=__wr_default&namespace=shop&schema_version=1&batch_id=sibling&"
      "idempotency_key=sibling&" FACT_GUARD, "order_id\tamount\nsibling\t17\n",
      200, "\"committed\":true");
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  identity_http_post (session, base_url, admin_token,
      "/facts/quota/physical/recompute",
      "tenant=__wr_default&graph=live-sibling&" FACT_GUARD, NULL,
      200, "\"committed\":true");
  WylClientFactPhysicalQuotaRecomputeResult recomputed = { 0 };
  g_assert_cmpint (wyl_client_fact_physical_quota_recompute (admin,
      WYL_TENANT_DEFAULT, "live-sibling", 123, "trusted", 29, &recomputed), ==, WYRELOG_E_OK);
  g_assert_true (recomputed.committed);
  wyl_client_fact_physical_quota_recompute_result_clear (&recomputed);
#else
  identity_http_post (session, base_url, admin_token,
      "/facts/quota/physical/recompute",
      "tenant=__wr_default&graph=live-sibling&" FACT_GUARD, NULL,
      503, "fact_physical_quota_recompute_unavailable");
#endif
  identity_http_post (session, base_url, reader_token,
      "/facts/quota/physical/recompute",
      "tenant=__wr_default&graph=live-sibling&" FACT_GUARD, NULL,
      403, "fact_quota_denied");
  identity_http_post (session, base_url, admin_token,
      "/facts/quota/physical/recompute", "tenant=__wr_default&" FACT_GUARD,
      NULL, 400, "invalid_fact_quota_request");
  identity_http_post (session, base_url, admin_token,
      "/facts/quota/physical/recompute",
      "tenant=__wr_default&graph=live-sibling&limit=0&" FACT_GUARD,
      NULL, 400, "invalid_fact_quota_request");
  WylFactGraphRuntimeStatus sibling_before = { 0 };
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (handle,
      WYL_TENANT_DEFAULT, "live-sibling", &sibling_before), ==, WYRELOG_E_OK);
  identity_http_post (session, base_url, admin_token, "/graphs/create",
      "tenant=__wr_default&graph=live-empty&" FACT_GUARD, NULL,
      200, "\"created\":true");
  identity_http_post (session, base_url, reader_token, "/facts/schema/register",
      schema_query, schema, 403, "schema_denied");
  identity_schema_post (handle, session, base_url, admin_token, "live-empty",
      schema_query, schema, &ready);
  identity_http_post (session, base_url, reader_token, query_path, guard, query,
      200, "\"row_count\":0");
  identity_http_post (session, base_url, reader_token, query_path, guard,
      "{\"query\":\"unknown(X)\",\"output\":\"json\"}", 403,
      "datalog_relation_denied");
  identity_schema_post (handle, session, base_url, admin_token, "live-empty",
      "tenant=__wr_default&graph=live-empty&namespace=shop&relation=hidden&"
      "schema_version=1&relation_visible=false&" FACT_GUARD, schema, NULL);
  identity_http_post (session, base_url, reader_token, query_path, guard,
      "{\"query\":\"hidden(O,A)\",\"output\":\"json\"}", 403,
      "datalog_relation_denied");
  identity_http_post (session, base_url, reader_token, query_path, guard,
      "{\"query\":\"hidden(O,A)\",\"infer\":false}", 403,
      "datalog_relation_denied");

  g_autoptr (WylFactGraphRuntimeManager) manager =
      wyl_handle_fact_graph_runtime_ref (handle);
  WylFactGraphKey key = { 0 };
  g_assert_cmpint (wyl_fact_graph_key_init (&key, WYL_TENANT_DEFAULT,
      "live-empty"), ==, WYRELOG_E_OK);
  g_autoptr (WylFactGraphSnapshot) snapshot = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_acquire_snapshot (manager,
      &key, &snapshot), ==, WYRELOG_E_OK);
  EmptySnapshotCall call = { .snapshot = snapshot };
  g_mutex_init (&call.mutex);
  g_cond_init (&call.cond);
  GThread *thread = g_thread_new ("empty-snapshot", use_empty_snapshot, &call);
  g_mutex_lock (&call.mutex);
  while (!call.entered)
    g_cond_wait (&call.cond, &call.mutex);
  g_mutex_unlock (&call.mutex);
  WylFactGraphQuiescenceToken *token = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_quiesce (manager, &key, 0,
      &token), ==, WYRELOG_E_BUSY);
  g_assert_null (token);
  g_mutex_lock (&call.mutex);
  call.release = TRUE;
  g_cond_signal (&call.cond);
  g_mutex_unlock (&call.mutex);
  g_thread_join (thread);
  g_assert_cmpint (wyl_fact_graph_runtime_manager_quiesce (manager, &key, 0,
      &token), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_snapshot_use (snapshot, hold_empty_snapshot,
      &call), ==, WYRELOG_E_BUSY);
  const gchar *late_schema = "tenant=__wr_default&graph=live-empty&"
      "namespace=shop&relation=late&schema_version=1&" FACT_GUARD;
  /* The schema commits before the refresh, so a refused refresh is reported
   * on the success response: a 5xx would invite a retry that can only meet
   * schema_already_registered. */
  /* Quiescence refuses refresh before filling status, so no engine is
   * reported even though the prior runtime engine remains retained. */
  const SchemaMutationExpectation degraded = {
    .mutation_class = "committed_degraded", .queryable = FALSE,
    .reconcile = TRUE, .degraded_class = "none", .engine_generation = 0,
  };
  identity_schema_post (handle, session, base_url, admin_token, "live-empty",
      late_schema, schema, &degraded);
  identity_http_post (session, base_url, admin_token, "/facts/schema/register",
      late_schema, schema, 409, "schema_already_registered");
  gboolean exists = FALSE;
  g_assert_cmpint (wyl_policy_store_fact_relation_schema_exists (store,
      WYL_TENANT_DEFAULT, "live-empty", "shop", "late", 1, &exists),
      ==, WYRELOG_E_OK);
  g_assert_true (exists);
  wyl_fact_graph_quiescence_token_release (token);
  g_assert_cmpint (wyl_fact_graph_runtime_manager_close_admission (manager,
      &key), ==, WYRELOG_E_OK);
  gboolean evicted = FALSE;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_evict_closed (manager,
      &key, &evicted), ==, WYRELOG_E_OK);
  g_assert_true (evicted);
  g_assert_cmpint (wyl_fact_graph_runtime_manager_open_admission (manager,
      &key), ==, WYRELOG_E_OK);
  const wyl_policy_fact_graph_info_t info = {
    .tenant_id = WYL_TENANT_DEFAULT, .graph_id = "live-empty",
    .schema_version = 1,
  };
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &info, NULL),
      ==, WYRELOG_E_OK);
  identity_http_post (session, base_url, reader_token, query_path, guard, query,
      200, "\"row_count\":0");
  identity_http_post (session, base_url, reader_token, query_path, guard,
      "{\"query\":\"late(O,A)\",\"output\":\"json\"}", 200, "\"row_count\":0");
  WylFactGraphRuntimeStatus sibling_after = { 0 };
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (handle,
      WYL_TENANT_DEFAULT, "live-sibling", &sibling_after), ==, WYRELOG_E_OK);
  g_assert_cmpuint (sibling_after.engine_generation, ==,
      sibling_before.engine_generation);
  wyl_fact_graph_runtime_status_clear (&sibling_before);
  wyl_fact_graph_runtime_status_clear (&sibling_after);
  identity_http_post (session, base_url, reader_token,
      "/datalog/__wr_default/live-sibling/query", guard, query,
      200, "{\"O\":\"sibling\",\"A\":17}");
  check_schema_replay_releases_write (handle, server, base_url, admin_token,
      schema);
  identity_http_post (session, base_url, reader_token,
      "/datalog/__wr_default/live-sibling/query", guard, query,
      200, "{\"O\":\"sibling\",\"A\":17}");
  identity_http_post (session, base_url, reader_token,
      "/datalog/__wr_default/live-sibling/query", guard,
      "{\"query\":\"extra(O,A)\",\"output\":\"json\"}",
      200, "\"row_count\":0");
  g_assert_cmpint (wyl_fact_graph_runtime_manager_close_admission (manager,
      &key), ==, WYRELOG_E_OK);
  WylFactGraphRuntimeStatus barrier_before = { 0 };
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (handle,
      WYL_TENANT_DEFAULT, "live-empty", &barrier_before), ==, WYRELOG_E_OK);
  g_assert_cmpint (barrier_before.admission, ==, WYL_FACT_GRAPH_ADMISSION_CLOSED);
  g_assert_true (barrier_before.queryable);
  const SchemaMutationExpectation barrier = {
    .mutation_class = "committed_barrier", .queryable = TRUE,
    .reconcile = TRUE, .engine_generation = barrier_before.engine_generation,
  };
  identity_schema_post (handle, session, base_url, admin_token, "live-empty",
      "tenant=__wr_default&graph=live-empty&namespace=shop&relation=barrier&"
      "schema_version=1&" FACT_GUARD, schema, &barrier);
  wyl_fact_graph_runtime_status_clear (&barrier_before);
  g_assert_cmpint (wyl_fact_graph_runtime_manager_open_admission (manager,
      &key), ==, WYRELOG_E_OK);
  WylPolicyAuthorityMutationResult result;
  g_assert_cmpint (wyl_policy_store_transition_fact_graph_materialization
        (store, WYL_TENANT_DEFAULT, "live-empty",
      WYL_POLICY_GRAPH_MATERIALIZATION_NEVER,
      WYL_POLICY_GRAPH_MATERIALIZATION_PENDING, &result),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_transition_fact_graph_materialization
        (store, WYL_TENANT_DEFAULT, "live-empty",
      WYL_POLICY_GRAPH_MATERIALIZATION_PENDING,
      WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED, &result),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_runtime_manager_close_admission (manager,
      &key), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_runtime_manager_evict_closed (manager,
      &key, &evicted), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_runtime_manager_open_admission (manager,
      &key), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &info, NULL),
      ==, WYRELOG_E_IO);
  identity_http_post (session, base_url, reader_token, query_path, guard, query,
      403, "datalog_relation_denied");
  g_cond_clear (&call.cond);
  g_mutex_clear (&call.mutex);
  wyl_fact_graph_key_clear (&key);
  if (!recompute_cleanup)
    check_schema_cleanup_failure_skips_replay (handle, server, session,
        base_url, admin_token, schema);
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  if (recompute_cleanup) {
    wyl_daemon_http_suspend_service_auth_maintenance_for_test (server);
    wyl_daemon_http_fail_next_policy_write_finalize_for_test (server,
        WYL_DAEMON_POLICY_WRITE_FINALIZE_FAULT_PREVALIDATION);
    g_assert_cmpint (wyl_client_fact_physical_quota_recompute (admin,
        WYL_TENANT_DEFAULT, "live-sibling", 123, "trusted", 29, &recomputed), ==, WYRELOG_E_IO);
    g_assert_true (recomputed.committed);
    wyl_client_fact_physical_quota_recompute_result_clear (&recomputed);
  }
#endif
  return 0;
}

#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE) && !defined(G_OS_WIN32)
/* POST /graphs/reconcile (#1619).  Each graph is provisioned through the
 * store, as a forced clear would leave it: a main with one committed batch
 * and no runtime engine. */
static wyl_policy_fact_relation_schema_options_t
reconcile_schema (const gchar *tenant, const gchar *graph,
    const wyl_policy_fact_relation_schema_column_t *columns, gsize n_columns)
{
  wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = tenant, .graph_id = graph, .namespace_id = "shop",
    .relation_name = "orders", .schema_version = 1,
    .relation_visible = TRUE, .columns = columns, .n_columns = n_columns,
  };
  return schema;
}

/* One batch through the graph's provisioned store.  With keep_wal the
 * shutdown checkpoint is off, so the batch stays in a WAL no engine owns. */
static void
reconcile_append (wyl_policy_store_t *policy, const gchar *fact_root,
    const gchar *tenant, const gchar *graph, const gchar *batch_id,
    gboolean keep_wal)
{
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE}, {"amount", "int64", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = reconcile_schema
        (tenant, graph, columns, G_N_ELEMENTS (columns));
  wyl_fact_store_t *store = NULL;
  g_assert_cmpint (wyl_fact_store_open_provisioned_graph (policy, fact_root,
      tenant, graph, TRUE, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
  if (keep_wal)
    g_assert_cmpint (wyl_fact_store_test_exec_sql (store,
        "PRAGMA disable_checkpoint_on_shutdown;"), ==, WYRELOG_E_OK);
  wyl_fact_value_t values[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = batch_id},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 7},
  };
  wyl_fact_row_t rows[] = { {values, G_N_ELEMENTS (values)} };
  const wyl_fact_store_batch_t batch = {
    .batch_id = batch_id, .tenant_id = tenant, .graph_id = graph,
    .namespace_id = "shop", .relation_name = "orders", .schema_version = 1,
    .source = "test", .idempotency_key = batch_id,
    .op = WYL_FACT_STORE_OP_ASSERT, .rows = rows,
    .n_rows = G_N_ELEMENTS (rows),
  };
  gboolean inserted = FALSE;
  g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch,
      &inserted), ==, WYRELOG_E_OK);
  g_assert_true (inserted);
  g_assert_cmpint (wyl_fact_store_close_checked (store), ==, WYRELOG_E_OK);
}

static void
reconcile_provision (wyl_policy_store_t *policy, const gchar *fact_root,
    const gchar *tenant, const gchar *graph)
{
  const wyl_policy_fact_graph_column_t graph_columns[] = {
    {"order_id", "symbol"}, {"amount", "int64"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"orders", graph_columns, G_N_ELEMENTS (graph_columns)},
  };
  const wyl_policy_fact_graph_create_options_t opts = {
    .tenant_id = tenant, .graph_id = graph, .fact_root = fact_root,
    .schema_version = 1, .owner_scope = tenant,
    .relations = graph_relations, .n_relations = G_N_ELEMENTS (graph_relations),
  };
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_policy_store_create_fact_graph_provisioning (policy,
      &opts, NULL, op_uuid), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_provisioning_recover (policy, op_uuid,
      fact_root, NULL), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE}, {"amount", "int64", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = reconcile_schema
        (tenant, graph, columns, G_N_ELEMENTS (columns));
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &schema), ==, WYRELOG_E_OK);
  reconcile_append (policy, fact_root, tenant, graph, "committed", FALSE);
}

static WylPolicyGraphLifecycleState
reconcile_state (wyl_policy_store_t *policy, const gchar *tenant,
    const gchar *graph)
{
  WylPolicyGraphAuthorityRecord *authority = NULL;
  g_assert_cmpint (wyl_policy_store_read_graph_authority (policy, tenant,
      graph, &authority), ==, WYRELOG_E_OK);
  WylPolicyGraphLifecycleState state = authority->lifecycle_state;
  wyl_policy_graph_authority_record_free (authority);
  return state;
}

/* ACTIVE to DEGRADED (a failed replay) or to SEALED, through the store. */
static void
reconcile_move (wyl_policy_store_t *policy, const gchar *tenant,
    const gchar *graph, WylPolicyGraphLifecycleState next)
{
  WylPolicyGraphAuthorityRecord *authority = NULL;
  g_assert_cmpint (wyl_policy_store_read_graph_authority (policy, tenant,
      graph, &authority), ==, WYRELOG_E_OK);
  WylPolicyAuthorityMutationResult mutation =
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  g_assert_cmpint (wyl_policy_store_transition_graph_authority (policy,
      tenant, graph, WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE, next,
      next == WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED
      ? WYL_POLICY_GRAPH_ERROR_REPLAY : WYL_POLICY_GRAPH_ERROR_NONE,
      authority->lifecycle_generation, authority->reconciliation_generation,
      &mutation), ==, WYRELOG_E_OK);
  g_assert_cmpint (mutation, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
  wyl_policy_graph_authority_record_free (authority);
}

static gchar *
reconcile_graph_file (const gchar *fact_root, const gchar *tenant,
    const gchar *graph, const gchar *name)
{
  WylFactGraphLocator locator = { 0 };
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, tenant, graph), ==,
      WYRELOG_E_OK);
  g_autofree gchar *dir = wyl_fact_graph_locator_descriptive_path (fact_root,
          &locator);
  wyl_fact_graph_locator_clear (&locator);
  g_assert_nonnull (dir);
  return g_build_filename (dir, name, NULL);
}

static void
reconcile_plant (const gchar *path)
{
  g_autoptr (GError) error = NULL;
  g_assert_true (g_file_set_contents (path, "stray", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (path, 0600), ==, 0);
}

/* POST /graphs/reconcile for tenant/graph; the body must be exactly
 * expected_body, or the mutation shape for state sealed when it is NULL. */
static void
reconcile_post (SoupSession *session, const gchar *base_url,
    const gchar *token, const gchar *tenant, const gchar *graph,
    guint expected_status, const gchar *expected_body)
{
  g_autofree gchar *query = g_strdup_printf ("tenant=%s&graph=%s&%s", tenant,
          graph, FACT_GUARD);
  g_autofree gchar *sealed = g_strdup_printf ("{\"ok\":true,\"tenant_id\":"
          "\"%s\",\"graph_id\":\"%s\",\"sealed\":true}", tenant, graph);
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_assert_cmpint (send_raw (session, "POST", base_url, "/graphs/reconcile",
      query, token, NULL, &status, &body), ==, 0);
  if (status != expected_status)
    g_printerr ("reconcile %s/%s: status=%u body=%s\n", tenant, graph,
        status, body != NULL ? body : "(null)");
  g_assert_cmpuint (status, ==, expected_status);
  g_assert_cmpstr (body, ==, expected_body != NULL ? expected_body : sealed);
}

/* The record the route emitted since the last call (none when outcome is
 * NULL), through the recorder seam; and, through the real audit body when
 * it is built, the number of graph_reconcile events stored for the graph,
 * exactly one of them carrying this record's fields. */
static void
reconcile_expect_audit (WylHandle *handle, GPtrArray *records,
    const gchar *tenant, const gchar *graph, const gchar *batch,
    const gchar *outcome, guint stored)
{
  if (outcome == NULL) {
    g_assert_cmpuint (records->len, ==, 0);
  } else {
    g_autofree gchar *expected = g_strdup_printf
          ("facts-admin graph_reconcile %s/%s %s %s", tenant, graph, batch,
            outcome);
    g_assert_cmpuint (records->len, ==, 1);
    g_assert_cmpstr (g_ptr_array_index (records, 0), ==, expected);
  }
  g_ptr_array_set_size (records, 0);
#ifdef WYL_HAS_AUDIT
  g_autofree gchar *resource = g_strdup_printf ("%s/%s", tenant, graph);
  LifecycleAuditProbe all = {
    .subject_id = "facts-admin", .action = "graph_reconcile",
    .resource_id = resource, .require_allow = TRUE,
  };
  g_assert_cmpint (wyl_policy_store_foreach_audit_event
        (wyl_handle_get_policy_store (handle), lifecycle_audit_probe_cb, &all),
      ==, WYRELOG_E_OK);
  g_assert_cmpuint (all.matches, ==, stored);
  if (outcome != NULL) {
    LifecycleAuditProbe exact = all;
    exact.deny_reason = batch;
    exact.deny_origin = outcome;
    exact.matches = 0;
    g_assert_cmpint (wyl_policy_store_foreach_audit_event
          (wyl_handle_get_policy_store (handle), lifecycle_audit_probe_cb,
        &exact), ==, WYRELOG_E_OK);
    g_assert_cmpuint (exact.matches, ==, 1);
  }
#else
  (void) handle;
  (void) stored;
#endif
}

/* A sibling graph restore journal in the tenant, created through the
 * journal store as a restore begin would. */
static void
reconcile_plant_journal (wyl_policy_store_t *policy, const gchar *fact_root,
    const gchar *tenant)
{
  const wyl_policy_fact_graph_column_t graph_columns[] = {
    {"order_id", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"orders", graph_columns, G_N_ELEMENTS (graph_columns)},
  };
  const wyl_policy_fact_graph_create_options_t opts = {
    .tenant_id = tenant, .graph_id = "beta", .fact_root = fact_root,
    .schema_version = 1, .owner_scope = tenant,
    .relations = graph_relations, .n_relations = G_N_ELEMENTS (graph_relations),
  };
  g_assert_cmpint (wyl_policy_store_create_fact_graph (policy, &opts, NULL),
      ==, WYRELOG_E_OK);
  WylFactOfflineBackupManifest manifest = { 0 };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_init (&manifest, tenant,
      7), ==, WYRELOG_E_OK);
  WylFactOfflineBackupArtifact artifact = {
    .graph_id = "beta", .store_uuid = "store-restore",
    .format_version = 1, .path_encoding_version = 1,
    .schema_digest = "schema-beta", .logical_bytes = 10,
    .physical_bytes = 4096, .checksum = "sha256:beta",
  };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_add (&manifest,
      &artifact), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) manifest_bytes = NULL;
  g_assert_cmpint (wyl_fact_offline_backup_manifest_encode (&manifest,
      &manifest_bytes), ==, WYRELOG_E_OK);
  wyl_fact_offline_backup_manifest_clear (&manifest);
  g_autoptr (GPtrArray) targets = g_ptr_array_new_with_free_func
        ((GDestroyNotify) wyl_fact_offline_restore_target_graph_free);
  WylFactOfflineRestoreTargetGraph *target = g_new0
        (WylFactOfflineRestoreTargetGraph, 1);
  target->graph_id = g_strdup ("beta");
  target->lifecycle_generation = 11;
  target->reconciliation_generation = 12;
  target->expected_main_absent = TRUE;
  g_ptr_array_add (targets, target);
  g_auto (WylFactOfflineRestoreJournal) initial = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&initial,
      manifest_bytes, "018f22d0-7b6d-7a5b-8c31-123456789abd",
      WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "beta", 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreStoreResult created = 0;
  g_auto (WylFactOfflineRestoreJournal) current = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create (policy,
      &initial, &created, &current), ==, WYRELOG_E_OK);
  g_assert_cmpint (created, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
}

static void
reconcile_new_tenant (wyl_policy_store_t *policy, const gchar *tenant)
{
  gboolean created = FALSE;
  register_test_human (policy, "reconcile-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (policy, tenant,
      "reconcile-owner", &created), ==, WYRELOG_E_OK);
  g_assert_true (created);
}

static gint
check_graph_reconcile (WylHandle *handle, SoupServer *server,
    const gchar *fact_root, const gchar *base_url)
{
  const gchar *dflt = WYL_TENANT_DEFAULT;
  const gchar *not_reconcilable = "{\"error\":\"graph_not_reconcilable\"}";
  const gchar *failed = "{\"error\":\"graph_mutation_failed\"}";
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);
  /* The operation needs the critical system permission at the default
   * tenant; graph management alone is refused. */
  g_assert_cmpint (wyl_policy_store_grant_direct_permission (policy,
      "facts-admin", "wr.sys.admin", dflt), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_set_permission_state (policy,
      "facts-admin", "wr.sys.admin", dflt, "armed"), ==, WYRELOG_E_OK);
  register_test_human (policy, "graph-manager");
  g_assert_cmpint (wyl_policy_store_grant_direct_permission (policy,
      "graph-manager", "wr.graph.manage", dflt), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_set_permission_state (policy,
      "graph-manager", "wr.graph.manage", dflt, "armed"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_handle_reload_engine_pair (handle), ==, WYRELOG_E_OK);
  g_autoptr (WylClient) admin = NULL;
  g_autoptr (WylClient) manager = NULL;
  g_assert_cmpint (wyl_client_new (base_url, &admin), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_client_new (base_url, &manager), ==, WYRELOG_E_OK);
  wyl_handle_set_login_skip_mfa_allowed (handle, TRUE);
  g_assert_cmpint (wyl_client_login_skip_mfa (admin, "facts-admin"), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_client_login_skip_mfa (manager, "graph-manager"), ==,
      WYRELOG_E_OK);
  wyl_handle_set_login_skip_mfa_allowed (handle, FALSE);
  g_autofree gchar *token = wyl_client_dup_access_token (admin);
  g_autofree gchar *manager_token = wyl_client_dup_access_token (manager);
  g_autoptr (SoupSession) session = soup_session_new ();
  g_autoptr (GPtrArray) records = g_ptr_array_new_with_free_func (g_free);
  wyl_daemon_http_record_fact_lifecycle_audit_for_test (server, records);

  /* Request shape: POST only, and a graph is required. */
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_assert_cmpint (send_raw (session, "GET", base_url, "/graphs/reconcile",
      "tenant=__wr_default&graph=rc-degraded&" FACT_GUARD, token, NULL,
      &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 405);
  g_clear_pointer (&body, g_free);
  g_assert_cmpint (send_raw (session, "POST", base_url, "/graphs/reconcile",
      "tenant=__wr_default&" FACT_GUARD, token, NULL, &status, &body), ==, 0);
  g_assert_cmpuint (status, ==, 400);
  g_assert_cmpstr (body, ==, "{\"error\":\"invalid_graph_request\"}");
  g_clear_pointer (&body, g_free);

  /* DEGRADED with clean files: validated and sealed in one store
   * transaction, the runtime closed and not queryable, and the change
   * audited through the real body as sealed with the engine evicted. */
  reconcile_provision (policy, fact_root, dflt, "rc-degraded");
  reconcile_move (policy, dflt, "rc-degraded",
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  reconcile_post (session, base_url, manager_token, dflt, "rc-degraded", 403,
      "{\"error\":\"graph_denied\"}");
  g_assert_cmpint (reconcile_state (policy, dflt, "rc-degraded"), ==,
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  reconcile_expect_audit (handle, records, dflt, "rc-degraded", "", NULL, 0);
  reconcile_post (session, base_url, token, dflt, "rc-degraded", 200, NULL);
  g_assert_cmpint (reconcile_state (policy, dflt, "rc-degraded"), ==,
      WYL_POLICY_GRAPH_LIFECYCLE_SEALED);
  WylFactGraphRuntimeStatus runtime = { 0 };
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (handle, dflt,
      "rc-degraded", &runtime), ==, WYRELOG_E_OK);
  g_assert_cmpint (runtime.admission, ==, WYL_FACT_GRAPH_ADMISSION_CLOSED);
  g_assert_false (runtime.queryable);
  wyl_fact_graph_runtime_status_clear (&runtime);
  reconcile_expect_audit (handle, records, dflt, "rc-degraded", "",
      "sealed", 1);

  /* The same graph again: SEALED with no WAL name, so nothing changes and
   * the answer is the same 200, with no second record. */
  reconcile_post (session, base_url, token, dflt, "rc-degraded", 200, NULL);
  reconcile_expect_audit (handle, records, dflt, "rc-degraded", "", NULL, 1);

  /* SEALED with a real WAL: folded into the main, audited as absorbed. */
  reconcile_provision (policy, fact_root, dflt, "rc-absorb");
  reconcile_append (policy, fact_root, dflt, "rc-absorb", "in-wal", TRUE);
  reconcile_move (policy, dflt, "rc-absorb",
      WYL_POLICY_GRAPH_LIFECYCLE_SEALED);
  g_autofree gchar *absorb_wal = reconcile_graph_file (fact_root, dflt,
          "rc-absorb", "facts.duckdb.wal");
  g_assert_true (g_file_test (absorb_wal, G_FILE_TEST_IS_REGULAR));
  reconcile_post (session, base_url, token, dflt, "rc-absorb", 200, NULL);
  g_assert_false (g_file_test (absorb_wal, G_FILE_TEST_EXISTS));
  reconcile_expect_audit (handle, records, dflt, "rc-absorb", "",
      "absorbed", 1);

  /* Refusals that change nothing: 409 graph_not_reconcilable, no record. */
  reconcile_provision (policy, fact_root, dflt, "rc-active");
  reconcile_post (session, base_url, token, dflt, "rc-active", 409,
      not_reconcilable);
  g_assert_cmpint (reconcile_state (policy, dflt, "rc-active"), ==,
      WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE);
  reconcile_expect_audit (handle, records, dflt, "rc-active", "", NULL, 0);

  reconcile_provision (policy, fact_root, dflt, "rc-truncated");
  reconcile_move (policy, dflt, "rc-truncated",
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  g_autofree gchar *truncated = reconcile_graph_file (fact_root, dflt,
          "rc-truncated", "facts.duckdb");
  g_assert_cmpint (truncate (truncated, 4096), ==, 0);
  reconcile_post (session, base_url, token, dflt, "rc-truncated", 409,
      not_reconcilable);
  g_assert_cmpint (reconcile_state (policy, dflt, "rc-truncated"), ==,
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  reconcile_expect_audit (handle, records, dflt, "rc-truncated", "", NULL, 0);

  reconcile_provision (policy, fact_root, dflt, "rc-missing");
  reconcile_move (policy, dflt, "rc-missing",
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  g_autofree gchar *missing = reconcile_graph_file (fact_root, dflt,
          "rc-missing", "facts.duckdb");
  g_assert_cmpint (g_remove (missing), ==, 0);
  reconcile_post (session, base_url, token, dflt, "rc-missing", 409,
      not_reconcilable);
  g_assert_false (g_file_test (missing, G_FILE_TEST_EXISTS));
  g_assert_cmpint (reconcile_state (policy, dflt, "rc-missing"), ==,
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  reconcile_expect_audit (handle, records, dflt, "rc-missing", "", NULL, 0);

  /* Only a graph the registry does not hold is 404. */
  reconcile_post (session, base_url, token, dflt, "rc-unknown-graph", 404,
      "{\"error\":\"graph_not_found\"}");
  reconcile_expect_audit (handle, records, dflt, "rc-unknown-graph", "",
      NULL, 0);

  /* A store transaction whose commit is unknown is 500, never the 409 that
   * says nothing changed, and is not audited: nothing is known durable. */
  reconcile_provision (policy, fact_root, dflt, "rc-unknown");
  reconcile_move (policy, dflt, "rc-unknown",
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  wyl_policy_store_graph_authority_mutation_fail_once (policy,
      WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_AFTER_UPDATE);
  reconcile_post (session, base_url, token, dflt, "rc-unknown", 500, failed);
  g_assert_cmpint (reconcile_state (policy, dflt, "rc-unknown"), ==,
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  reconcile_expect_audit (handle, records, dflt, "rc-unknown", "", NULL, 0);

  /* A real WAL beside a .wal.recovery DuckDB cannot use: the open folds the
   * WAL before the stray name refuses the call.  A durable change with an
   * error is 500, never 409, and is audited as the fold with its failure,
   * absorbed_failed, with the engine left in place. */
  reconcile_provision (policy, fact_root, dflt, "rc-partial");
  reconcile_append (policy, fact_root, dflt, "rc-partial", "in-wal", TRUE);
  reconcile_move (policy, dflt, "rc-partial",
      WYL_POLICY_GRAPH_LIFECYCLE_SEALED);
  g_autofree gchar *partial_wal = reconcile_graph_file (fact_root, dflt,
          "rc-partial", "facts.duckdb.wal");
  g_autofree gchar *stray = reconcile_graph_file (fact_root, dflt,
          "rc-partial", "facts.duckdb.wal.recovery");
  reconcile_plant (stray);
  reconcile_post (session, base_url, token, dflt, "rc-partial", 500, failed);
  g_assert_false (g_file_test (partial_wal, G_FILE_TEST_EXISTS));
  g_assert_true (g_file_test (stray, G_FILE_TEST_IS_REGULAR));
  reconcile_expect_audit (handle, records, dflt, "rc-partial",
      "engine_not_evicted", "absorbed_failed", 1);
  g_assert_cmpint (g_remove (stray), ==, 0);

  /* The tenant gate does not apply: a graph under a sealed tenant is
   * reconciled, authorized at the default tenant. */
  reconcile_new_tenant (policy, "rc-sealed-tenant");
  reconcile_provision (policy, fact_root, "rc-sealed-tenant", "orders");
  reconcile_move (policy, "rc-sealed-tenant", "orders",
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  g_assert_cmpint (wyl_policy_store_set_tenant_sealed (policy,
      "rc-sealed-tenant", TRUE), ==, WYRELOG_E_OK);
  reconcile_post (session, base_url, token, "rc-sealed-tenant", "orders",
      200, NULL);
  g_assert_cmpint (reconcile_state (policy, "rc-sealed-tenant", "orders"), ==,
      WYL_POLICY_GRAPH_LIFECYCLE_SEALED);
  reconcile_expect_audit (handle, records, "rc-sealed-tenant", "orders", "",
      "sealed", 1);

  /* A pending restore in the tenant is its own 409, ahead of the catch-all,
   * and changes nothing. */
  reconcile_new_tenant (policy, "rc-pending");
  reconcile_provision (policy, fact_root, "rc-pending", "orders");
  reconcile_move (policy, "rc-pending", "orders",
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  reconcile_plant_journal (policy, fact_root, "rc-pending");
  reconcile_post (session, base_url, token, "rc-pending", "orders", 409,
      "{\"error\":\"graph_restore_pending\"}");
  g_assert_cmpint (reconcile_state (policy, "rc-pending", "orders"), ==,
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED);
  reconcile_expect_audit (handle, records, "rc-pending", "orders", "", NULL, 0);

  wyl_daemon_http_record_fact_lifecycle_audit_for_test (server, NULL);
  return 0;
}
#endif

static gint
run_fact_http_fixture (gboolean empty_schema_only, gboolean recompute_cleanup,
    gboolean graph_reconcile)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *fact_root = wyl_test_make_secure_fact_root
        ("wyl-daemon-facts-XXXXXX", &error);
  if (fact_root == NULL)
    return wyl_test_normalize_exit_status (1);

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions open_opts = {
    .template_dir = WYL_TEST_TEMPLATE_DIR,
    .fact_root = fact_root,
  };
  if (wyl_handle_open_with_options (&open_opts, &handle) != WYRELOG_E_OK)
    return wyl_test_normalize_exit_status (3);
  if (grant_fact_http_authority (handle, "facts-admin") != WYRELOG_E_OK)
    return wyl_test_normalize_exit_status (4);

  WylDaemonOptions opts = {
    .template_dir = WYL_TEST_TEMPLATE_DIR,
    .listen_port = 0,
    .fact_root = fact_root,
  };
  WylDaemonRuntime runtime = {
    .handle = handle,
  };
  if (wyl_daemon_start_delta_callbacks (handle, &runtime) != WYRELOG_E_OK)
    return wyl_test_normalize_exit_status (5);
  TestHttpServer http = { 0 };
  http.loop = g_main_loop_new (NULL, FALSE);
  http.server = wyl_daemon_start_http_server_with_runtime (&opts, handle,
          &runtime, &error);
  if (http.server == NULL) {
    g_printerr ("daemon HTTP server start failed: %s\n",
        error != NULL ? error->message : "no error detail");
    return wyl_test_normalize_exit_status (6);
  }
  GThread *thread = g_thread_new ("daemon-http-facts",
          test_http_server_thread, &http);

  GSList *uris = soup_server_get_uris (http.server);
  if (uris == NULL)
    return wyl_test_normalize_exit_status (7);
  g_autofree gchar *base_url = g_uri_to_string (uris->data);
  g_slist_free_full (uris, (GDestroyNotify) g_uri_unref);

  gint rc;
#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE) && !defined(G_OS_WIN32)
  if (graph_reconcile)
    rc = check_graph_reconcile (handle, http.server, fact_root, base_url);
  else
#else
  (void) graph_reconcile;
#endif
    rc = empty_schema_only
      ? check_live_empty_schema (handle, http.server, base_url, recompute_cleanup)
      : check_fact_http_contract (handle, http.server, fact_root, base_url);
  if (rc != 0)
    g_printerr ("fact HTTP contract failed rc=%d\n", rc);

  g_main_loop_quit (http.loop);
  g_thread_join (thread);
  soup_server_disconnect (http.server);
  g_clear_object (&http.server);
  g_clear_pointer (&http.loop, g_main_loop_unref);
  g_clear_object (&handle);
  remove_tree (fact_root);
  return wyl_test_normalize_exit_status (rc);
}

/* Each run builds one fixture.  The empty-schema checks and the main contract
 * both need a fresh default tenant, so meson registers them as two tests,
 * daemon-http-facts and daemon-http-facts-empty-schema (#1467).  The graph
 * reconcile route (#1619) runs as a third, daemon-http-facts-graph-reconcile,
 * so the main contract keeps its measured time. */
int
main (int argc, char **argv)
{
  gboolean empty_schema_only = argc == 2
      && g_strcmp0 (argv[1], "--empty-schema-only") == 0;
  gint rc;
  if (argc == 1 || empty_schema_only) {
    rc = run_fact_http_fixture (empty_schema_only, FALSE, FALSE);
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
    /* Each injected cleanup fault makes its authority terminal. */
    if (rc == 0 && empty_schema_only)
      rc = run_fact_http_fixture (TRUE, TRUE, FALSE);
#endif
#if defined(WYL_HAS_SECURE_DUCKDB_BRIDGE) && !defined(G_OS_WIN32)
  } else if (argc == 2 && g_strcmp0 (argv[1], "--graph-reconcile") == 0) {
    rc = run_fact_http_fixture (FALSE, FALSE, TRUE);
#endif
  } else {
    g_printerr ("usage: %s [--empty-schema-only | --graph-reconcile]\n",
        argv[0]);
    rc = 2;
  }
  return wyl_test_normalize_exit_status (rc);
}
